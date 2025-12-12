"""
Machine scan command - detect secrets on your local machine.

This command scans your machine for secrets in environment variables,
configuration files, and private key files.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

import click
from pygitguardian.models import TokenScope

from ggshield.cmd.machine.common_options import (
    check_leaked_option,
    output_option,
    path_options,
    remote_option,
    scan_common_options,
    source_filter_options,
)
from ggshield.cmd.utils.common_options import (
    add_common_options,
    json_option,
    text_json_format_option,
)
from ggshield.cmd.utils.context_obj import ContextObj
from ggshield.core import ui
from ggshield.core.errors import ExitCode
from ggshield.core.filter import init_exclusion_regexes
from ggshield.core.text_utils import pluralize
from ggshield.verticals.machine.output import SOURCE_LABELS, display_scan_results
from ggshield.verticals.machine.secret_gatherer import (
    GatheringConfig,
    MachineSecretGatherer,
    SourceResult,
    SourceStatus,
)
from ggshield.verticals.machine.sources import GatheredSecret, SourceType


if TYPE_CHECKING:
    from ggshield.verticals.hmsl.collection import PreparedSecrets
    from ggshield.verticals.machine.output import LeakedSecretInfo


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


@click.command(name="scan")
@click.pass_context
@add_common_options()
@text_json_format_option
@json_option
@scan_common_options
@path_options
@remote_option
@check_leaked_option
@source_filter_options
@output_option
def scan_cmd(
    ctx: click.Context,
    timeout: int,
    min_chars: int,
    exclude: Tuple[str, ...],
    ignore_config_exclusions: bool,
    scan_paths: Tuple[Path, ...],
    skip_home: bool,
    remote: bool,
    check_leaked: bool,
    full_hashes: bool,
    include_dev: bool,
    include_all: bool,
    include_source: Tuple[str, ...],
    exclude_source: Tuple[str, ...],
    leaked_threshold: int,
    output: Optional[Path],
    **kwargs: Any,
) -> int:
    """
    Scan your machine for secrets.

    This command detects secrets in environment variables, configuration files,
    and private key files on your local machine.

    By default, scans the user's home directory. Use --path to add additional
    directories, or --no-home --path to scan only specific paths (useful for
    servers or CI/CD environments).

    \b
    Sources scanned:
      - Environment variables
      - GitHub CLI token (if `gh` is installed)
      - ~/.npmrc configuration
      - .env* files (recursive scan from home directory)
      - Private key files (SSH, SSL, crypto keys)
      - 100+ credential file sources (AWS, GCP, Docker, etc.)

    \b
    PATH OPTIONS:
      (default):          Scan user's home directory
      --path PATH:        Add additional path to scan (can be repeated)
      --no-home:          Don't scan home directory (use with --path)

    \b
    DETECTION MODES:
      Default (local):    Uses regex/heuristics (no data sent to GitGuardian)
      --remote:           Sends files to GitGuardian API for 500+ detectors
                          (file contents NOT stored, processed in memory only)

    \b
    TOKEN REQUIREMENTS:
      Local scan:         No token required (fully offline)
      --remote:           Requires token with 'scan' scope
      --check-leaked:     Requires token (any scope) for HMSL

    \b
    Examples:
      ggshield machine scan                              # Scan home directory
      ggshield machine scan --path /etc --path /opt      # Scan home + /etc + /opt
      ggshield machine scan --no-home --path /opt/myapp  # Scan only /opt/myapp
      ggshield machine scan --remote                     # API-based detection
      ggshield machine scan --check-leaked               # Check for public leaks
      ggshield machine scan --json                       # JSON output
    """
    from ggshield.core.client import check_client_api_key, create_client_from_config

    ctx_obj = ContextObj.get(ctx)

    # Don't show progress for JSON output
    show_progress = not ctx_obj.use_json

    # Create client if needed (for remote scan)
    client = None
    if remote:
        client = create_client_from_config(ctx_obj.config)
        check_client_api_key(client, {TokenScope.SCAN})

    # Build exclusion patterns from config and CLI options
    exclusion_patterns: set[str] = set()

    # Add patterns from config unless ignored
    if not ignore_config_exclusions:
        # Include both secret.ignored_paths and machine.ignored_paths
        exclusion_patterns.update(ctx_obj.config.user_config.secret.ignored_paths)
        exclusion_patterns.update(ctx_obj.config.user_config.machine.ignored_paths)

    # Add patterns from CLI --exclude options
    exclusion_patterns.update(exclude)

    # Convert to regex patterns
    exclusion_regexes = init_exclusion_regexes(exclusion_patterns)

    # Determine sources to scan
    # Default for scan: ALL (set of all SourceTypes)
    # Using a set allows us to remove excluded sources
    target_sources = set(SourceType)

    # Get machine config for source filtering
    machine_config = ctx_obj.config.user_config.machine

    # Apply explicit includes from config (if no CLI include specified)
    if not include_source and machine_config.included_sources:
        for name in machine_config.included_sources:
            try:
                target_sources.add(SourceType[name.upper()])
            except KeyError:
                ui.display_warning(f"Unknown source type in config: {name}")

    # Apply CLI includes
    for name in include_source:
        try:
            target_sources.add(SourceType[name.upper()])
        except KeyError:
            raise click.UsageError(f"Unknown source type: {name}")

    # Apply excludes from config (always applied, CLI can add more)
    for name in machine_config.ignored_sources:
        try:
            target_sources.discard(SourceType[name.upper()])
        except KeyError:
            ui.display_warning(f"Unknown source type in config: {name}")

    # Apply CLI excludes
    for name in exclude_source:
        try:
            target_sources.discard(SourceType[name.upper()])
        except KeyError:
            pass  # Ignore invalid excludes

    # Optimization: if target_sources contains everything, pass None
    if len(target_sources) == len(SourceType):
        target_sources_arg = None
    else:
        target_sources_arg = target_sources

    # Validate path options
    if skip_home and not scan_paths:
        raise click.UsageError("--no-home requires at least one --path to be specified")

    # Get additional paths from config
    machine_config = ctx_obj.config.user_config.machine
    config_paths = [Path(p) for p in machine_config.scan_paths if p]

    # Merge CLI paths with config paths (CLI takes precedence, avoid duplicates)
    all_scan_paths = list(scan_paths)
    for p in config_paths:
        if p not in all_scan_paths:
            all_scan_paths.append(p)

    # Determine if we should scan home (CLI --no-home overrides config)
    scan_home = not skip_home

    mode_label = "remote API" if remote else "local"
    if show_progress:
        if skip_home and all_scan_paths:
            paths_str = ", ".join(str(p) for p in all_scan_paths)
            ui.display_info(
                f"Scanning {paths_str} for secrets ({mode_label} mode)...\n"
            )
        elif all_scan_paths:
            paths_str = ", ".join(str(p) for p in all_scan_paths)
            ui.display_info(
                f"Scanning home directory + {paths_str} for secrets ({mode_label} mode)...\n"
            )
        else:
            ui.display_info(f"Scanning machine for secrets ({mode_label} mode)...\n")

    with ScanProgressReporter(enabled=show_progress) as progress:
        config = GatheringConfig(
            timeout=timeout,
            min_chars=min_chars,
            verbose=ui.is_verbose(),
            scan_paths=all_scan_paths,
            scan_home=scan_home,
            on_progress=progress.on_progress,
            on_source_complete=progress.on_source_complete,
            exclusion_regexes=exclusion_regexes,
            deep_scan=remote,  # Use API detection if --remote
            target_sources=target_sources_arg,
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
        if output:
            output.write_text(json.dumps({"secrets": []}, indent=2))
            ui.display_info(f"\nResults written to {output}")
        return ExitCode.SUCCESS

    # Check for leaks if requested
    leaked_info: Dict[str, Any] = {}
    if check_leaked:
        if show_progress:
            ui.display_info(
                f"\nChecking {len(secrets)} secrets against HasMySecretLeaked..."
            )
        leaked_info, _ = check_secrets_against_hmsl(
            ctx, secrets, full_hashes=full_hashes
        )
        if leaked_info and show_progress:
            ui.display_warning(f"Found {len(leaked_info)} leaked secrets!")

    # Write results to file if requested
    if output:
        results = _build_output_json(secrets, leaked_info, gatherer.stats)
        output.write_text(json.dumps(results, indent=2))
        ui.display_info(f"\nResults written to {output}")

    # Display results
    if check_leaked and leaked_info:
        from ggshield.verticals.machine.output import display_hmsl_check_results

        display_hmsl_check_results(
            secrets,
            leaked_info,
            json_output=ctx_obj.use_json,
            verbose=ui.is_verbose(),
            leaked_threshold=leaked_threshold,
        )
    else:
        display_scan_results(secrets, ctx_obj.use_json, verbose=ui.is_verbose())

    # Return appropriate exit code
    if leaked_info:
        return ExitCode.SCAN_FOUND_PROBLEMS
    return ExitCode.SUCCESS


def _build_output_json(
    secrets: List[GatheredSecret],
    leaked_info: Dict[str, Any],
    stats: Any,
) -> Dict[str, Any]:
    """Build JSON output for results."""
    secrets_data = []
    for secret in secrets:
        key = f"{secret.metadata.secret_name} ({secret.metadata.source_path})"
        leak_info = leaked_info.get(key)

        entry: Dict[str, Any] = {
            "value": secret.value,
            "source_type": secret.metadata.source_type.name,
            "source_path": secret.metadata.source_path,
            "secret_name": secret.metadata.secret_name,
        }

        if leak_info:
            entry["leaked"] = True
            entry["leak_info"] = {
                "occurrences": leak_info.count,
                "url": leak_info.url,
            }
        elif leaked_info:  # HMSL was run but this secret wasn't found
            entry["leaked"] = False

        secrets_data.append(entry)

    return {
        "secrets": secrets_data,
        "stats": {
            "total_secrets": len(secrets),
            "total_files_visited": stats.total_files_visited,
            "elapsed_seconds": stats.elapsed_seconds,
            "timed_out": stats.timed_out,
        },
        "leaked_count": len(leaked_info) if leaked_info else None,
    }
