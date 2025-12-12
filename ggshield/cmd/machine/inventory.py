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
    path_options,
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


if TYPE_CHECKING:
    pass


# Progress spinner characters (braille pattern)
SPINNER_CHARS = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

# Sources excluded by default from inventory (too noisy or not useful for NHI tracking)
# Users can override this with --include-source or config
DEFAULT_INVENTORY_EXCLUDED_SOURCES = {
    SourceType.SHELL_HISTORY,  # Accidental exposures in command history, not intentional credentials
    SourceType.DEEP_SCAN,  # Finds secrets in code files, more relevant for leak detection
}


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
@path_options
@remote_option
@source_filter_options
@inventory_output_options
def inventory_cmd(
    ctx: click.Context,
    timeout: int,
    min_chars: int,
    exclude: Tuple[str, ...],
    ignore_config_exclusions: bool,
    scan_paths: Tuple[Path, ...],
    skip_home: bool,
    remote: bool,
    include_dev: bool,
    include_all: bool,
    include_source: Tuple[str, ...],
    exclude_source: Tuple[str, ...],
    output_file: Optional[Path],
    upload_inventory: bool,
    **kwargs: Any,
) -> int:
    """
    Create and upload NHI inventory to GitGuardian.

    This command scans your machine for secrets and creates an NHI (Non-Human Identity)
    inventory. The inventory contains hashed secret values and metadata to help track
    and map all credentials on this machine.

    By default, the inventory is uploaded to GitGuardian.
    Use -o/--output to save to a local file instead.

    By default, scans ALL sources (except shell history) to provide complete
    visibility into credentials on your machine, including .env files and
    AI tool configurations. Use --exclude-source to skip specific sources.

    \b
    Sources scanned by default:
      - Environment variables
      - GitHub CLI token (if `gh` is installed)
      - ~/.npmrc configuration
      - .env* files (recursive scan from home directory)
      - Private key files (SSH, SSL, crypto keys)
      - AI tools (Claude, Anthropic, OpenAI, Copilot, etc.)
      - 100+ credential file sources (AWS, GCP, Docker, etc.)

    \b
    Sources excluded by default (use --include-source to add):
      - SHELL_HISTORY (too noisy, accidental exposures)

    \b
    DETECTION MODES:
      Default (local):    Uses regex/heuristics (no data sent to GitGuardian)
      --remote:           Sends files to GitGuardian API for 500+ detectors
                          (file contents NOT stored, processed in memory only)

    \b
    OUTPUT OPTIONS:
      (default):          Upload inventory to GitGuardian
      -o/--output FILE:   Save inventory to a local JSON file (no upload)
      -o FILE --upload:   Save locally AND upload to GitGuardian

    \b
    TOKEN REQUIREMENTS:
      -o/--output only:        No token required (fully offline)
      --remote:                Requires token with 'scan' scope
      Default (upload):        Requires token with 'nhi:send-inventory' scope

    \b
    Examples:
      ggshield machine inventory                       # Upload to GitGuardian (default)
      ggshield machine inventory -o inventory.json    # Save locally only
      ggshield machine inventory -o inv.json --upload  # Save locally + upload
      ggshield machine inventory --remote              # API detection + upload
    """
    from ggshield.core.client import check_client_api_key, create_client_from_config

    ctx_obj = ContextObj.get(ctx)

    # Determine if we should upload:
    # - Default (no -o): upload
    # - With -o but no --upload: don't upload (save locally only)
    # - With -o and --upload: both save and upload
    should_upload = upload_inventory or (output_file is None)

    # Create client if needed (for remote scan or upload)
    client = None
    if remote or should_upload:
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
        # Include both secret.ignored_paths and machine.ignored_paths
        exclusion_patterns.update(ctx_obj.config.user_config.secret.ignored_paths)
        exclusion_patterns.update(ctx_obj.config.user_config.machine.ignored_paths)

    # Add patterns from CLI --exclude options
    exclusion_patterns.update(exclude)

    # Convert to regex patterns
    exclusion_regexes = init_exclusion_regexes(exclusion_patterns)

    # Determine sources to scan
    # Default for inventory: ALL sources except noisy ones (SHELL_HISTORY, DEEP_SCAN)
    # This provides complete visibility into credentials on the machine
    target_sources: Set[SourceType] = set(SourceType)

    # Get machine config for source filtering
    machine_config = ctx_obj.config.user_config.machine

    # Apply default exclusions for inventory (unless --include-all is set)
    effective_include_all = include_all or machine_config.include_all
    if not effective_include_all:
        target_sources -= DEFAULT_INVENTORY_EXCLUDED_SOURCES

    # Apply explicit includes from config (if no CLI include specified)
    if not include_source and machine_config.included_sources:
        for name in machine_config.included_sources:
            try:
                target_sources.add(SourceType[name.upper()])
            except KeyError:
                ui.display_warning(f"Unknown source type in config: {name}")

    # Apply CLI includes (can re-add default-excluded sources)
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
    config_paths = [Path(p) for p in machine_config.scan_paths if p]

    # Merge CLI paths with config paths (CLI takes precedence, avoid duplicates)
    all_scan_paths = list(scan_paths)
    for p in config_paths:
        if p not in all_scan_paths:
            all_scan_paths.append(p)

    # Determine if we should scan home (CLI --no-home overrides config)
    scan_home = not skip_home

    mode_label = "remote API" if remote else "local"
    if skip_home and all_scan_paths:
        paths_str = ", ".join(str(p) for p in all_scan_paths)
        ui.display_info(f"Scanning {paths_str} for secrets ({mode_label} mode)...\n")
    elif all_scan_paths:
        paths_str = ", ".join(str(p) for p in all_scan_paths)
        ui.display_info(
            f"Scanning home directory + {paths_str} for secrets ({mode_label} mode)...\n"
        )
    else:
        ui.display_info(f"Scanning machine for secrets ({mode_label} mode)...\n")

    with InventoryProgressReporter(enabled=True) as progress:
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
    if output_file:
        write_inventory_to_file(inventory, output_file)
        ui.display_info(f"\nInventory written to {output_file}")

    # Upload if requested
    if should_upload:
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
