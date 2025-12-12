"""
Machine inventory command - create and upload NHI inventory to GitGuardian.

This command scans your machine for secrets and creates an NHI (Non-Human Identity)
inventory that can be uploaded to GitGuardian for centralized tracking.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, List, Optional, Set, Tuple

import click
from pygitguardian.models import TokenScope

from ggshield.cmd.machine.common_options import (
    inventory_output_options,
    remote_option,
    scan_common_options,
    source_filter_options,
)
from ggshield.cmd.utils.common_options import add_common_options
from ggshield.cmd.utils.context_obj import ContextObj
from ggshield.core import ui
from ggshield.core.errors import ExitCode
from ggshield.core.filter import init_exclusion_regexes
from ggshield.core.text_utils import pluralize
from ggshield.verticals.machine.inventory import (
    InventoryUploadError,
    create_inventory_summary,
    create_machine_inventory,
)
from ggshield.verticals.machine.inventory import (
    upload_inventory as upload_inventory_to_api,
)
from ggshield.verticals.machine.inventory import write_inventory_to_file
from ggshield.verticals.machine.output import SOURCE_LABELS
from ggshield.verticals.machine.secret_gatherer import (
    GatheringConfig,
    MachineSecretGatherer,
    SourceResult,
    SourceStatus,
)
from ggshield.verticals.machine.sources import GatheredSecret, SourceType
from ggshield.verticals.machine.sources.categories import (
    SourceCategory,
    get_source_types_by_category,
)


if TYPE_CHECKING:
    pass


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


class InventoryProgressReporter:
    """Reports scan progress with live source status updates."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled and sys.stderr.isatty()
        self.spinner_index = 0
        self._current_spinner_line: Optional[str] = None
        self._total_files_visited = 0
        self._elapsed_seconds = 0.0

    def __enter__(self) -> "InventoryProgressReporter":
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


@click.command(name="inventory")
@click.pass_context
@add_common_options()
@scan_common_options
@remote_option
@source_filter_options
@inventory_output_options
def inventory_cmd(
    ctx: click.Context,
    timeout: int,
    min_chars: int,
    exclude: Tuple[str, ...],
    ignore_config_exclusions: bool,
    remote: bool,
    include_dev: bool,
    include_all: bool,
    include_source: Tuple[str, ...],
    exclude_source: Tuple[str, ...],
    create_inventory: Optional[Path],
    upload_inventory: bool,
    **kwargs: Any,
) -> int:
    """
    Create and upload NHI inventory to GitGuardian.

    This command scans your machine for secrets and creates an NHI (Non-Human Identity)
    inventory. The inventory contains hashed secret values and metadata to help track
    and map all credentials on this machine.

    By default, scans for configured credentials (e.g. cloud providers, tools).
    Use --include-dev or --include-all to scan more sources.

    \b
    Sources scanned (default):
      - GitHub CLI token (if `gh` is installed)
      - ~/.npmrc configuration
      - Private key files (SSH, SSL, crypto keys)
      - 100+ credential file sources (AWS, GCP, Docker, etc.)

    \b
    DETECTION MODES:
      Default (local):    Uses regex/heuristics (no data sent to GitGuardian)
      --remote:           Sends files to GitGuardian API for 500+ detectors
                          (file contents NOT stored, processed in memory only)

    \b
    OUTPUT OPTIONS:
      --create FILE:      Save inventory to a local JSON file
      --upload:           Upload inventory to GitGuardian (requires nhi:send-inventory scope)

    \b
    TOKEN REQUIREMENTS:
      Local inventory:         No token required (fully offline)
      --remote:                Requires token with 'scan' scope
      --upload:                Requires token with 'nhi:send-inventory' scope

    \b
    Examples:
      ggshield machine inventory --create inventory.json    # Save locally
      ggshield machine inventory --upload                   # Upload to GitGuardian
      ggshield machine inventory --include-dev --upload     # Include .env files
      ggshield machine inventory --remote --upload          # API detection + upload
    """
    from ggshield.core.client import check_client_api_key, create_client_from_config

    ctx_obj = ContextObj.get(ctx)

    # Validate that at least one output option is specified
    if not create_inventory and not upload_inventory:
        raise click.UsageError(
            "At least one of --create or --upload must be specified."
        )

    # Create client if needed (for remote scan or upload)
    client = None
    if remote or upload_inventory:
        client = create_client_from_config(ctx_obj.config)

        # Check scopes based on what's needed
        required_scopes = set()
        if remote:
            required_scopes.add(TokenScope.SCAN)
        # Note: nhi:send-inventory scope check happens during upload

        if required_scopes:
            check_client_api_key(client, required_scopes)

    # Build exclusion patterns from config and CLI options
    exclusion_patterns: set[str] = set()

    # Add patterns from config unless ignored
    if not ignore_config_exclusions:
        exclusion_patterns.update(ctx_obj.config.user_config.secret.ignored_paths)

    # Add patterns from CLI --exclude options
    exclusion_patterns.update(exclude)

    # Convert to regex patterns
    exclusion_regexes = init_exclusion_regexes(exclusion_patterns)

    # Determine sources to scan
    target_sources: Optional[Set[SourceType]] = None

    if not include_all:
        # Default for inventory: Configured credentials only
        target_sources = get_source_types_by_category(
            SourceCategory.CONFIGURED_CREDENTIAL
        )

        if include_dev:
            target_sources.update(
                get_source_types_by_category(SourceCategory.DEVELOPMENT)
            )

    # If include_all is set, we start with all sources (implicitly None, but we need a set to modify)
    if target_sources is None:
        target_sources = set(SourceType)

    # Apply manual includes
    for name in include_source:
        try:
            target_sources.add(SourceType[name.upper()])
        except KeyError:
            raise click.UsageError(f"Unknown source type: {name}")

    # Apply manual excludes
    for name in exclude_source:
        try:
            target_sources.discard(SourceType[name.upper()])
        except KeyError:
            pass  # Ignore invalid excludes

    # If we selected all sources, pass None to config for optimization
    # But only if no excludes were applied to the full set
    if include_all and not exclude_source and not include_dev and not include_source:
        target_sources = None

    mode_label = "remote API" if remote else "local"
    ui.display_info(f"Scanning machine for secrets ({mode_label} mode)...\n")

    with InventoryProgressReporter(enabled=True) as progress:
        config = GatheringConfig(
            timeout=timeout,
            min_chars=min_chars,
            verbose=ui.is_verbose(),
            on_progress=progress.on_progress,
            on_source_complete=progress.on_source_complete,
            exclusion_regexes=exclusion_regexes,
            deep_scan=remote,  # Use API detection if --remote
            target_sources=target_sources,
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
        ui.display_info("\nNo secrets found. No inventory created.")
        return ExitCode.SUCCESS

    ui.display_info(f"\nFound {len(secrets)} {pluralize('secret', len(secrets))}.")

    # Create the inventory
    inventory = create_machine_inventory(secrets)
    summary = create_inventory_summary(inventory)

    # Display summary
    ui.display_info("\nInventory summary:")
    ui.display_info(f"  Source: {summary['source_name']}")
    ui.display_info(f"  Total secrets: {summary['total_secrets']}")
    if summary.get("secrets_by_source"):
        ui.display_info("  By source:")
        for source, count in sorted(summary["secrets_by_source"].items()):
            ui.display_info(f"    {source}: {count}")

    # Write to file if requested
    if create_inventory:
        write_inventory_to_file(inventory, create_inventory)
        ui.display_info(f"\nInventory written to {create_inventory}")

    # Upload if requested
    if upload_inventory:
        if client is None:
            raise click.UsageError(
                "--upload requires a GitGuardian API token. "
                "Set GITGUARDIAN_API_KEY or configure authentication."
            )

        ui.display_info("\nUploading inventory to GitGuardian...")
        try:
            response = upload_inventory_to_api(inventory, client)
            ui.display_info("Inventory uploaded successfully!")
            if isinstance(response, dict) and response.get("id"):
                ui.display_info(f"  Inventory ID: {response['id']}")
        except InventoryUploadError as e:
            ui.display_error(f"Failed to upload inventory: {e}")
            return ExitCode.UNEXPECTED_ERROR

    return ExitCode.SUCCESS
