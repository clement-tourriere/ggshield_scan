"""
Common options for machine commands.
"""

from functools import wraps
from pathlib import Path
from typing import Any, Callable, TypeVar

import click


F = TypeVar("F", bound=Callable[..., Any])


def scan_common_options(f: F) -> F:
    """Common options for all machine scan commands."""

    @click.option(
        "--timeout",
        type=int,
        default=600,
        show_default=True,
        help=(
            "Maximum time in seconds for filesystem scanning. "
            "Use 0 for unlimited. Fast sources (environment variables, "
            "GitHub token) are always scanned regardless of timeout."
        ),
    )
    @click.option(
        "--min-chars",
        type=int,
        default=5,
        show_default=True,
        help="Minimum number of characters for a value to be considered a secret.",
    )
    @click.option(
        "--exclude",
        multiple=True,
        help="Exclude paths matching this glob pattern. Can be specified multiple times.",
        metavar="PATTERNS",
    )
    @click.option(
        "--ignore-config-exclusions",
        is_flag=True,
        default=False,
        help="Don't apply ignored_paths from .gitguardian.yaml config files.",
    )
    @wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return f(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def remote_option(f: F) -> F:
    """Option for --remote flag (send data to GitGuardian API)."""

    @click.option(
        "--remote",
        is_flag=True,
        default=False,
        help=(
            "Send files to GitGuardian API for comprehensive detection with 500+ "
            "secret detectors. Without this flag, only local regex/heuristics are used. "
            "Note: File contents are sent to GitGuardian but NOT stored - processed "
            "in memory and immediately discarded. Requires a token with 'scan' scope."
        ),
    )
    @wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return f(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def check_option(f: F) -> F:
    """Option for --check flag (HMSL leak checking)."""

    @click.option(
        "--check",
        is_flag=True,
        default=False,
        help=(
            "Check secrets against HasMySecretLeaked (HMSL) to detect public exposure. "
            "Only sends cryptographic hashes, not actual secret values. "
            "Requires a GitGuardian token."
        ),
    )
    @click.option(
        "-f",
        "--full-hashes",
        is_flag=True,
        default=False,
        help="Use full hashes for HMSL check (more accurate but uses more credits).",
    )
    @click.option(
        "--leaked-threshold",
        type=int,
        default=100,
        show_default=True,
        help=(
            "Hide leaked secrets with >= N occurrences from details "
            "(likely false positives). Use 0 to show all."
        ),
    )
    @wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return f(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def inventory_output_options(f: F) -> F:
    """Options for inventory creation and upload.

    An NHI (Non-Human Identity) inventory is a JSON document that catalogs all
    secrets found on a machine. It helps companies map and track all non-human
    identities (API keys, tokens, service accounts) across their infrastructure.

    Key features:
    - Secret values are SHA-256 hashed (actual secrets are never stored)
    - Rich metadata: source location, detector type, validity, leak status
    - Can be uploaded to GitGuardian for centralized NHI management
    """

    @click.option(
        "--create",
        "create_inventory",
        type=click.Path(dir_okay=False, writable=True, path_type=Path),
        default=None,
        help=(
            "Create an NHI (Non-Human Identity) inventory JSON file. "
            "The inventory contains hashed secret values and metadata "
            "(source path, detector type) to help track and map "
            "all credentials on this machine. Actual secret values are never stored."
        ),
    )
    @click.option(
        "--upload",
        "upload_inventory",
        is_flag=True,
        default=False,
        help=(
            "Upload the NHI inventory to GitGuardian for centralized "
            "tracking of non-human identities across your organization. "
            "Requires a token with 'nhi:send-inventory' scope."
        ),
    )
    @wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return f(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def source_filter_options(f: F) -> F:
    """Options for filtering which sources to scan."""

    @click.option(
        "--include-dev",
        is_flag=True,
        default=False,
        help="Include development sources (.env files, environment variables).",
    )
    @click.option(
        "--include-all",
        is_flag=True,
        default=False,
        help="Include all available sources.",
    )
    @click.option(
        "--include-source",
        multiple=True,
        help="Include specific source types (e.g., 'AWS_CREDENTIALS', 'NPMRC').",
        metavar="SOURCE_TYPE",
    )
    @click.option(
        "--exclude-source",
        multiple=True,
        help="Exclude specific source types.",
        metavar="SOURCE_TYPE",
    )
    @wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return f(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def output_option(f: F) -> F:
    """Option for writing detailed JSON results to file."""

    @click.option(
        "-o",
        "--output",
        type=click.Path(dir_okay=False, writable=True, path_type=Path),
        default=None,
        help="Write detailed JSON results to file.",
    )
    @wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return f(*args, **kwargs)

    return wrapper  # type: ignore[return-value]
