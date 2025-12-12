"""
Machine scan-remote command - API-based secret detection using GitGuardian.

This command sends files to the GitGuardian API for comprehensive scanning
with 500+ secret detectors. It provides full metadata including detector type,
validity status, and known incident matching.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

import click
from pygitguardian.models import TokenScope


if TYPE_CHECKING:
    from ggshield.verticals.hmsl.collection import PreparedSecrets
    from ggshield.verticals.machine.analyzer import AnalysisResult
    from ggshield.verticals.machine.output import LeakedSecretInfo

from ggshield.cmd.machine.common_options import (
    hmsl_options,
    inventory_options,
    output_option,
    scan_common_options,
)
from ggshield.cmd.utils.common_options import (
    add_common_options,
    json_option,
    text_json_format_option,
)
from ggshield.cmd.utils.context_obj import ContextObj
from ggshield.core import ui
from ggshield.core.client import check_client_api_key, create_client_from_config
from ggshield.core.errors import ExitCode
from ggshield.core.filter import init_exclusion_regexes
from ggshield.core.text_utils import pluralize
from ggshield.verticals.machine.output import SOURCE_LABELS
from ggshield.verticals.machine.secret_gatherer import (
    GatheringConfig,
    MachineSecretGatherer,
    SourceResult,
    SourceStatus,
)
from ggshield.verticals.machine.sources import GatheredSecret, SourceType


logger = logging.getLogger(__name__)


# Progress spinner characters (braille pattern)
SPINNER_CHARS = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]


def _format_source_status(result: SourceResult) -> str:
    """Format status string based on source type."""
    if result.source_type == SourceType.ENVIRONMENT_VAR:
        return str(result.secrets_found)
    elif result.source_type == SourceType.GITHUB_TOKEN:
        return result.message or ("found" if result.secrets_found else "not found")
    elif result.source_type == SourceType.NPMRC:
        return result.message or "not found"
    elif result.source_type == SourceType.ENV_FILE:
        return (
            f"{result.files_scanned} {pluralize('file', result.files_scanned)}, "
            f"{result.secrets_found} {pluralize('secret', result.secrets_found)}"
        )
    elif result.source_type == SourceType.PRIVATE_KEY:
        return f"{result.files_scanned} {pluralize('file', result.files_scanned)}"
    elif result.source_type == SourceType.DEEP_SCAN:
        return (
            f"{result.files_scanned} {pluralize('file', result.files_scanned)}, "
            f"{result.secrets_found} {pluralize('secret', result.secrets_found)}"
        )
    return str(result.secrets_found)


class ScanProgressReporter:
    """Reports scan progress with live source status updates."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled and sys.stderr.isatty()
        self.spinner_index = 0
        self._current_spinner_line: Optional[str] = None
        self._total_files_visited = 0
        self._elapsed_seconds = 0.0

    def __enter__(self) -> "ScanProgressReporter":
        return self

    def __exit__(self, *args: Any) -> None:
        self._clear_spinner()

    def _clear_spinner(self) -> None:
        """Clear the current spinner line if any."""
        if self.enabled and self._current_spinner_line:
            sys.stderr.write("\r" + " " * 80 + "\r")
            sys.stderr.flush()
            self._current_spinner_line = None

    def _write_line(self, line: str) -> None:
        """Write a permanent line (clears spinner first)."""
        if not self.enabled:
            return
        self._clear_spinner()
        sys.stderr.write(line + "\n")
        sys.stderr.flush()

    def on_source_complete(self, result: SourceResult) -> None:
        """Handle source completion - print status line."""
        if not self.enabled:
            return

        label = SOURCE_LABELS.get(result.source_type, result.source_type.name)
        status = _format_source_status(result)

        # Use checkmark for completed, x for not found
        icon = "○" if result.status == SourceStatus.NOT_FOUND else "✓"

        self._write_line(f"  {icon} {label}: {status}")

        # For DEEP_SCAN, show detector breakdown
        if result.source_type == SourceType.DEEP_SCAN and result.detector_counts:
            # Sort by count descending
            sorted_detectors = sorted(
                result.detector_counts.items(), key=lambda x: -x[1]
            )
            for detector, count in sorted_detectors:
                self._write_line(f"      {detector}: {count}")

    def on_progress(self, phase: str, files_visited: int, elapsed: float) -> None:
        """Update the spinner during filesystem scans."""
        if not self.enabled:
            return

        self._total_files_visited = files_visited
        self._elapsed_seconds = elapsed

        spinner = SPINNER_CHARS[self.spinner_index % len(SPINNER_CHARS)]
        self.spinner_index += 1

        # Handle unified phase format "Scanning home directory | .env: N | keys: N"
        if " | " in phase:
            parts = phase.split(" | ")
            base_phase = parts[0]
            counts = " | ".join(parts[1:])
            msg = (
                f"\r  {spinner} {base_phase}... "
                f"{files_visited:,} files ({elapsed:.1f}s) | {counts}"
            )
        else:
            msg = f"\r  {spinner} {phase}... {files_visited:,} files ({elapsed:.1f}s)"

        self._current_spinner_line = msg
        sys.stderr.write(msg)
        sys.stderr.flush()

    def show_summary(self, stats: Any) -> None:
        """Show final summary line."""
        if not self.enabled:
            return

        self._clear_spinner()

        # Show total files visited and time
        if stats.total_files_visited > 0:
            self._write_line(
                f"  Total: {stats.total_files_visited:,} files visited "
                f"({stats.elapsed_seconds:.1f}s)"
            )


def _prepare_secrets_for_hmsl(
    secrets: List[GatheredSecret],
) -> PreparedSecrets:
    """Convert gathered secrets to HMSL format."""
    from ggshield.verticals.hmsl.collection import (
        NAMING_STRATEGIES,
        SecretWithKey,
        prepare,
    )

    secrets_with_keys = [
        SecretWithKey(
            key=f"{s.metadata.secret_name} ({s.metadata.source_path})",
            value=s.value,
        )
        for s in secrets
    ]
    naming_strategy = NAMING_STRATEGIES["key"]
    return prepare(secrets_with_keys, naming_strategy, full_hashes=True)


def check_secrets_against_hmsl(
    ctx: click.Context,
    secrets: List[GatheredSecret],
    full_hashes: bool = False,
) -> Tuple[Dict[str, LeakedSecretInfo], PreparedSecrets]:
    """
    Check secrets against HMSL and return leaked secret info.

    Returns:
        Tuple of (leaked_info dict mapping key -> LeakedSecretInfo, prepared_data)
    """
    from ggshield.verticals.hmsl.client import HMSLClient
    from ggshield.verticals.hmsl.utils import get_client
    from ggshield.verticals.machine.output import LeakedSecretInfo

    prepared_data = _prepare_secrets_for_hmsl(secrets)

    # Build reverse mapping from key to secret value
    key_to_value: Dict[str, str] = {}
    for s in secrets:
        key = f"{s.metadata.secret_name} ({s.metadata.source_path})"
        key_to_value[key] = s.value

    # Get HMSL client and check
    ctx_obj = ContextObj.get(ctx)
    hmsl_client: HMSLClient = get_client(ctx_obj.config, ctx.command_path)

    # Query HMSL
    found_secrets = hmsl_client.check(prepared_data.payload, full_hashes=full_hashes)

    # Extract leaked info with full details
    leaked_info: Dict[str, LeakedSecretInfo] = {}
    for secret in found_secrets:
        name = prepared_data.mapping.get(secret.hash)
        if name:
            leaked_info[name] = LeakedSecretInfo(
                key=name,
                count=secret.count,
                url=secret.url,
                secret_value=key_to_value.get(name, ""),
            )

    return leaked_info, prepared_data


def _merge_hmsl_results(
    secrets: List[GatheredSecret],
    result: AnalysisResult,
    leaked_info: Dict[str, LeakedSecretInfo],
) -> None:
    """Merge HMSL leaked status and details into analysis results."""
    for analyzed in result.analyzed_secrets:
        metadata = analyzed.gathered_secret.metadata
        key = f"{metadata.secret_name} ({metadata.source_path})"
        info = leaked_info.get(key)
        if info:
            analyzed.hmsl_leaked = True
            analyzed.hmsl_occurrences = info.count
            analyzed.hmsl_url = info.url
        else:
            analyzed.hmsl_leaked = False


@click.command(name="scan-remote")
@click.pass_context
@add_common_options()
@text_json_format_option
@json_option
@scan_common_options
@hmsl_options
@inventory_options
@output_option
def scan_remote_cmd(
    ctx: click.Context,
    timeout: int,
    min_chars: int,
    exclude: Tuple[str, ...],
    ignore_config_exclusions: bool,
    check_leaks: bool,
    full_hashes: bool,
    leaked_threshold: int,
    create_inventory: Optional[Path],
    upload_inventory: bool,
    output: Optional[Path],
    **kwargs: Any,
) -> int:
    """
    Scan for secrets using GitGuardian API (comprehensive detection).

    This command sends file contents to the GitGuardian API for scanning with
    500+ secret detectors. It provides comprehensive results including:

    \b
    - Detector type (e.g., AWS Keys, GitHub Token)
    - Validity status (valid/invalid/unknown)
    - Known incident matching

    \b
    PRIVACY NOTE: This command sends file contents to GitGuardian for analysis.
    GitGuardian does NOT store any of the transmitted data - it is processed
    in memory and immediately discarded after returning results.
    For local-only detection (no data sent), use: ggshield machine scan-local

    \b
    TOKEN REQUIREMENTS:
      Base scan:          Requires token with 'scan' scope
      --check-leaks:      Requires token (any scope) for HMSL JWT
      --upload-inventory: Requires token with 'nhi:send-inventory' scope

    \b
    Sources scanned:
      - Environment variables
      - GitHub CLI token (if `gh` is installed)
      - ~/.npmrc configuration
      - .env* files (recursive scan from home directory)
      - Private key files (SSH, SSL, crypto keys)
      - 100+ credential file sources (AWS, GCP, Docker, etc.)
      - Config files (.json, .yaml, .toml, etc.) via API

    \b
    Options:
      --check-leaks             Check if secrets leaked publicly (sends hashes only)
      --create-inventory FILE   Create NHI inventory JSON file
      --upload-inventory        Upload inventory to GitGuardian

    \b
    Examples:
      ggshield machine scan-remote                    # Full API scan
      ggshield machine scan-remote --check-leaks     # Also check for public leaks
      ggshield machine scan-remote --json            # JSON output
      ggshield machine scan-remote -o results.json   # Save to file
    """
    from ggshield.verticals.machine.analyzer import MachineSecretAnalyzer
    from ggshield.verticals.machine.output import display_analyzed_results

    ctx_obj = ContextObj.get(ctx)

    # Don't show progress for JSON output
    show_progress = not ctx_obj.use_json

    # Create client (always needed for remote scan)
    client = create_client_from_config(ctx_obj.config)
    check_client_api_key(client, {TokenScope.SCAN})

    # Build exclusion patterns from config and CLI options
    exclusion_patterns: set[str] = set()

    # Add patterns from config unless ignored
    if not ignore_config_exclusions:
        exclusion_patterns.update(ctx_obj.config.user_config.secret.ignored_paths)

    # Add patterns from CLI --exclude options
    exclusion_patterns.update(exclude)

    # Convert to regex patterns
    exclusion_regexes = init_exclusion_regexes(exclusion_patterns)

    if show_progress:
        ui.display_info("Scanning machine for secrets (remote API mode)...\n")

    with ScanProgressReporter(enabled=show_progress) as progress:
        config = GatheringConfig(
            timeout=timeout,
            min_chars=min_chars,
            verbose=ui.is_verbose(),
            on_progress=progress.on_progress,
            on_source_complete=progress.on_source_complete,
            exclusion_regexes=exclusion_regexes,
            deep_scan=True,  # Remote mode - use API for detection
            client=client,
        )

        gatherer = MachineSecretGatherer(config)
        secrets: List[GatheredSecret] = list(gatherer.gather())

        # Show summary after all sources complete
        progress.show_summary(gatherer.stats)

    # Show timeout warning
    if gatherer.stats.timed_out:
        ui.display_warning(
            "Scan timed out. Some files may not have been scanned. "
            "Use --timeout to increase the limit."
        )

    if not secrets:
        if not ctx_obj.use_json:
            ui.display_info("\nNo secrets found.")
        return ExitCode.SUCCESS

    if show_progress:
        ui.display_info(f"\nAnalyzing {len(secrets)} secrets with GitGuardian API...")

    # Run analysis (for secrets that weren't already analyzed by deep scan)
    analyzer = MachineSecretAnalyzer(client)
    result = analyzer.analyze(secrets)

    # Check for leaks if requested
    leaked_info: Dict[str, Any] = {}
    if check_leaks:
        if show_progress:
            ui.display_info("Checking secrets against HasMySecretLeaked...")

        leaked_info, _ = check_secrets_against_hmsl(
            ctx, secrets, full_hashes=full_hashes
        )
        _merge_hmsl_results(secrets, result, leaked_info)

        leaked_count = sum(1 for a in result.analyzed_secrets if a.hmsl_leaked)
        if leaked_count > 0:
            ui.display_warning(f"Found {leaked_count} leaked secrets!")

    # Handle inventory creation/upload
    if create_inventory or upload_inventory:
        _handle_inventory(
            secrets=secrets,
            result=result,
            leaked_info=leaked_info,
            create_inventory=create_inventory,
            upload_inventory=upload_inventory,
            ctx=ctx,
        )

    # Display results
    display_analyzed_results(
        result,
        json_output=ctx_obj.use_json,
        verbose=ui.is_verbose(),
        output_file=output,
        leaked_threshold=leaked_threshold,
    )

    # Return appropriate exit code
    if result.detected_count > 0:
        return ExitCode.SCAN_FOUND_PROBLEMS
    return ExitCode.SUCCESS


def _handle_inventory(
    secrets: List[GatheredSecret],
    result: AnalysisResult,
    leaked_info: Dict[str, Any],
    create_inventory: Optional[Path],
    upload_inventory: bool,
    ctx: click.Context,
) -> None:
    """Handle inventory creation and/or upload."""
    from ggshield.core.client import check_client_api_key, create_client_from_config
    from ggshield.verticals.machine.inventory import (
        InventoryUploadError,
        MachineInventoryConfig,
        create_inventory_summary,
        create_machine_inventory,
    )
    from ggshield.verticals.machine.inventory import (
        upload_inventory as do_upload_inventory,
    )
    from ggshield.verticals.machine.inventory import write_inventory_to_file

    # For remote scan, we can enrich secrets with detector info from analysis
    # Update secret metadata with detector info
    for analyzed in result.analyzed_secrets:
        if analyzed.detector_name:
            analyzed.gathered_secret.metadata.detector_name = analyzed.detector_name
        if analyzed.validity:
            analyzed.gathered_secret.metadata.validity = analyzed.validity
        if analyzed.known_secret:
            analyzed.gathered_secret.metadata.known_secret = analyzed.known_secret

    # Create inventory
    config = MachineInventoryConfig(include_hashed_values=True)
    inventory = create_machine_inventory(
        secrets=secrets,
        leaked_info=leaked_info,
        config=config,
    )

    if create_inventory:
        write_inventory_to_file(inventory, create_inventory)
        summary = create_inventory_summary(inventory)
        ui.display_info(
            f"\nInventory written to {create_inventory} "
            f"({summary['total_secrets']} secrets)"
        )

    if upload_inventory:
        ctx_obj = ContextObj.get(ctx)

        # Create client and check for required scope
        # We reuse the existing client from scan if possible, otherwise create new
        client = create_client_from_config(ctx_obj.config)
        check_client_api_key(client, {TokenScope.NHI_SEND_INVENTORY})

        ui.display_info("\nUploading inventory to GitGuardian...")
        try:
            upload_result = do_upload_inventory(inventory, client)
            ui.display_info(
                f"Inventory uploaded successfully "
                f"({len(inventory.get('items', []))} secrets)"
            )
            if upload_result.get("id"):
                ui.display_info(f"Inventory ID: {upload_result['id']}")
        except InventoryUploadError as e:
            ui.display_error(str(e))
            raise click.Abort() from e
