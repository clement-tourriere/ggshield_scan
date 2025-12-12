"""
NHI (Non-Human Identity) Inventory creation for machine scanning.

An NHI inventory is a JSON document that catalogs all secrets/credentials found
on a machine. It helps companies:

1. **Map all non-human identities** - API keys, tokens, service accounts, etc.
2. **Track where secrets are stored** - environment variables, config files, etc.
3. **Identify leaked credentials** - integrates with HMSL leak detection
4. **Centralize visibility** - upload to GitGuardian for organization-wide tracking

Key design principles:
- **Privacy-first**: Secret values are hashed using HMSL scrypt, never stored in plain text
- **Rich metadata**: Includes source location, detector type, validity, leak status
- **Schema-compliant**: Follows GitGuardian's FetchItems schema for NHI management
- **ggscout-compatible**: Uses 'filesystem' source type with STRING identifiers

IMPORTANT: Source and resource identifiers are STRINGS, not structs/objects.
This matches the Rust GIM format where structs are serialized as strings.

Inventory structure (follows ggscout filesystem scanner format):
    {
        "items": [
            {
                "type": "secretcollection",
                "id": {
                    "type": "filesystem",
                    "source": "myhost.local/7EAC343A-4AEE-58FA-A734-9980D68B8570",
                    "resource": "envfile:/Users/foo/.env",
                    "version": "Latest"
                },
                "kind": {
                    "type": "static",
                    "secrets": [{
                        "kind": {
                            "type": "string",
                            "raw": { "hash": "<64-char HMSL scrypt hex>", "length": 32 }
                        },
                        "sub_path": "API_KEY"
                    }],
                    "metadata": {
                        "fetched_at": "2025-01-01T00:00:00Z",
                        "labels": ["env-file", "machine-scan"],
                        "tags": { "source_type": "ENV_FILE" }
                    }
                }
            }
        ],
        "source": {
            "type": "filesystem",
            "source": "myhost.local/7EAC343A-4AEE-58FA-A734-9980D68B8570"
        }
    }

Resource string formats:
- ENVIRONMENT_VAR -> "processenviron:pid:process_name"
- File-based sources -> "envfile:path" (source_type in tags for differentiation)
- CLI-based sources -> "cli:command" (e.g., "cli:gh" for GitHub CLI token)

Source string format:
- "hostname/system_id" (e.g., "myhost.local/7EAC343A-4AEE-58FA-A734-9980D68B8570")
"""

from __future__ import annotations

import json
import logging
import os
import socket
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from pygitguardian import GGClient

from ggshield.verticals.machine.sources import GatheredSecret, SourceType


logger = logging.getLogger(__name__)


@dataclass
class MachineInventoryConfig:
    """Configuration for machine inventory generation."""

    # Hostname (defaults to system hostname)
    hostname: Optional[str] = None
    # System ID - unique identifier (defaults to machine-id or MAC address)
    system_id: Optional[str] = None
    # Environment classification
    environment: Optional[str] = None  # "production", "development", etc.
    # Whether to include secret values (hashed)
    include_hashed_values: bool = True


def _get_hostname() -> str:
    """Get the system hostname."""
    try:
        return socket.gethostname()
    except Exception:
        return "unknown-host"


def _get_system_id() -> str:
    """
    Get a unique system identifier.

    Priority:
    1. /etc/machine-id (Linux systemd)
    2. /sys/class/dmi/id/product_uuid (Linux DMI)
    3. IOPlatformUUID (macOS)
    4. Random UUID as fallback
    """
    # Try /etc/machine-id (Linux)
    try:
        machine_id_path = Path("/etc/machine-id")
        if machine_id_path.exists():
            machine_id = machine_id_path.read_text().strip()
            if machine_id:
                return machine_id
    except Exception:
        pass

    # Try /sys/class/dmi/id/product_uuid (Linux, may need root)
    try:
        uuid_path = Path("/sys/class/dmi/id/product_uuid")
        if uuid_path.exists():
            sys_uuid = uuid_path.read_text().strip()
            if sys_uuid and sys_uuid != "00000000-0000-0000-0000-000000000000":
                return sys_uuid
    except Exception:
        pass

    # Try macOS IOPlatformUUID
    try:
        import subprocess

        result = subprocess.run(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            for line in result.stdout.split("\n"):
                if "IOPlatformUUID" in line:
                    # Extract UUID from line like: "IOPlatformUUID" = "XXXXXXXX-..."
                    parts = line.split("=")
                    if len(parts) >= 2:
                        uuid_str = parts[1].strip().strip('"')
                        if uuid_str:
                            return uuid_str
    except Exception:
        pass

    # Fallback: generate a random UUID (not ideal, but better than nothing)
    logger.warning("Could not determine system ID, generating random UUID")
    return str(uuid.uuid4())


def _hash_secret_value(value: str) -> Dict[str, Any]:
    """
    Create a hashed representation of a secret value.

    Uses the HMSL scrypt hash (same as used for HasMySecretLeaked lookups)
    and returns as a 64-character hex string, matching the ggscout inventory format.
    """
    from ggshield.verticals.hmsl.crypto import hash_string

    value_bytes = value.encode("utf-8")
    # Use HMSL scrypt hash - returns 64-char hex string
    hash_hex = hash_string(value)

    return {
        "hash": hash_hex,
        "length": len(value_bytes),
    }


def _source_type_to_label(source_type: SourceType) -> str:
    """Convert source type to a human-readable label for the inventory."""
    labels = {
        SourceType.ENVIRONMENT_VAR: "environment-variable",
        SourceType.GITHUB_TOKEN: "github-cli",
        SourceType.NPMRC: "npmrc",
        SourceType.ENV_FILE: "env-file",
        SourceType.PRIVATE_KEY: "private-key",
        SourceType.AWS_CREDENTIALS: "aws-credentials",
        SourceType.KUBERNETES_CONFIG: "kubernetes-config",
        SourceType.DOCKER_CONFIG: "docker-config",
        SourceType.PYPIRC: "pypirc",
        SourceType.GCP_ADC: "gcp-adc",
        SourceType.AZURE_CLI: "azure-cli",
        SourceType.DEEP_SCAN: "deep-scan",
        SourceType.SHELL_HISTORY: "shell-history",
    }
    return labels.get(source_type, source_type.name.lower().replace("_", "-"))


def _create_filesystem_source(hostname: str, system_id: str) -> str:
    """
    Create a filesystem source identifier as a string.

    Format: "hostname/system_id" - matches ggscout's serialized FilesystemSource.
    Example: "GGFRLTA054.local/7EAC343A-4AEE-58FA-A734-9980D68B8570"
    """
    return f"{hostname}/{system_id}"


def _is_valid_file_path(path: str) -> bool:
    """Check if a string looks like a valid file path."""
    if not path:
        return False
    # File paths typically start with / (Unix) or contain path separators
    # and don't contain spaces without being quoted
    return path.startswith(("/", "~", ".")) or "/" in path or "\\" in path


def _create_resource_string(secret: GatheredSecret) -> str:
    """
    Create a resource identifier string for a gathered secret.

    Format follows ggscout's serialized FilesystemResource:
    - ProcessEnviron -> "processenviron:pid:process_name"
    - EnvFile -> "envfile:path"
    - CLI commands -> "cli:command_name" (for gh, aws, etc.)

    Examples:
    - "processenviron:43162:ggshield"
    - "envfile:/Users/foo/.env"
    - "envfile:/Users/foo/.aws/credentials"
    - "cli:gh"
    """
    if secret.metadata.source_type == SourceType.ENVIRONMENT_VAR:
        # Environment variables from current process -> ProcessEnviron
        pid = os.getpid()
        process_name = _get_process_name()
        return f"processenviron:{pid}:{process_name}"

    source_path = secret.metadata.source_path

    # Check if source_path is a valid file path or a CLI command
    if _is_valid_file_path(source_path):
        # File-based sources -> EnvFile
        return f"envfile:{source_path}"
    else:
        # CLI-based sources (e.g., "gh auth token") -> extract command name
        # Format: "cli:command_name"
        command = source_path.split()[0] if source_path else "unknown"
        return f"cli:{command}"


def _create_resource_identifier(
    secret: GatheredSecret,
    hostname: str,
    system_id: str,
) -> Dict[str, Any]:
    """
    Create a resource identifier for a gathered secret.

    Uses 'filesystem' source type to match ggscout's filesystem scanner.
    All identifiers are serialized as strings (not structs) to match Rust GIM format:
    - source: "hostname/system_id"
    - resource: "processenviron:pid:name", "envfile:path", or "cli:command"
    - version: "Latest"
    """
    return {
        "type": "filesystem",
        "source": _create_filesystem_source(hostname, system_id),
        "resource": _create_resource_string(secret),
        "version": "Latest",
    }


def _get_process_name() -> str:
    """
    Get the current process name.

    Returns 'ggshield' for normal CLI usage, or falls back to the actual
    executable name if running in other contexts.
    """
    try:
        import sys

        if not sys.argv or not sys.argv[0]:
            return "ggshield"

        name = Path(sys.argv[0]).name

        # Handle special cases where argv[0] is not a real program name
        if name in ("-c", "-m", "") or name.startswith("-"):
            return "ggshield"

        return name
    except Exception:
        return "ggshield"


def _create_secret_metadata(
    secret: GatheredSecret,
    leaked_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Create metadata for a secret collection item."""
    now = datetime.now(timezone.utc).isoformat()

    # Build labels from source type and other attributes
    labels = [
        _source_type_to_label(secret.metadata.source_type),
        "machine-scan",
    ]

    # Add detector info if available
    if secret.metadata.detector_name:
        labels.append(f"detector:{secret.metadata.detector_name}")

    # Build tags - include source_type for precise categorization
    tags: Dict[str, str] = {
        "source_type": secret.metadata.source_type.name,
        "source_path": secret.metadata.source_path,
        "secret_name": secret.metadata.secret_name,
    }

    if secret.metadata.validity:
        tags["validity"] = secret.metadata.validity

    if secret.metadata.known_secret:
        tags["known_secret"] = "true"

    # Add leak info if available
    key = f"{secret.metadata.secret_name} ({secret.metadata.source_path})"
    if leaked_info and key in leaked_info:
        leak = leaked_info[key]
        tags["hmsl_leaked"] = "true"
        tags["hmsl_occurrences"] = str(getattr(leak, "count", 0))
        if hasattr(leak, "url") and leak.url:
            tags["hmsl_url"] = leak.url

    return {
        "fetched_at": now,
        "is_latest_version": True,
        "labels": labels,
        "tags": tags,
        "created_at": None,
        "updated_at": None,
        "expires_at": None,
        "secret_url": None,
    }


def _create_secret_kind(
    secret: GatheredSecret,
    include_hash: bool = True,
) -> Dict[str, Any]:
    """Create the secret kind structure."""
    if include_hash:
        raw = _hash_secret_value(secret.value)
    else:
        # Use empty hash as placeholder (64 zeros as hex string)
        raw = {
            "hash": "0" * 64,
            "length": len(secret.value.encode("utf-8")),
        }

    return {
        "type": "string",
        "raw": raw,
    }


def _create_secret_collection_item(
    secret: GatheredSecret,
    hostname: str,
    system_id: str,
    leaked_info: Optional[Dict[str, Any]] = None,
    include_hash: bool = True,
) -> Dict[str, Any]:
    """Create a SecretCollection item for a gathered secret."""
    return {
        "type": "secretcollection",
        "id": _create_resource_identifier(secret, hostname, system_id),
        "kind": {
            "type": "static",
            "secrets": [
                {
                    "kind": _create_secret_kind(secret, include_hash),
                    "sub_path": secret.metadata.secret_name,
                }
            ],
            "metadata": _create_secret_metadata(secret, leaked_info),
        },
    }


def create_machine_inventory(
    secrets: List[GatheredSecret],
    leaked_info: Optional[Dict[str, Any]] = None,
    config: Optional[MachineInventoryConfig] = None,
) -> Dict[str, Any]:
    """
    Create an NHI inventory from gathered secrets.

    Args:
        secrets: List of secrets gathered from machine scan
        leaked_info: Optional dict of leaked secret info from HMSL
        config: Optional configuration for inventory generation

    Returns:
        Dictionary in the FetchItems schema format (ggscout-compatible)
    """
    config = config or MachineInventoryConfig()
    hostname = config.hostname or _get_hostname()
    system_id = config.system_id or _get_system_id()

    # Create items (SecretCollections)
    items: List[Dict[str, Any]] = []
    for secret in secrets:
        item = _create_secret_collection_item(
            secret=secret,
            hostname=hostname,
            system_id=system_id,
            leaked_info=leaked_info,
            include_hash=config.include_hashed_values,
        )
        items.append(item)

    # Create source (filesystem source matching ggscout format)
    source: Dict[str, Any] = {
        "type": "filesystem",
        "source": _create_filesystem_source(hostname, system_id),
    }

    # Build the inventory
    inventory: Dict[str, Any] = {
        "items": items,
        "edges": [],  # No edges for machine scan (no relationships between secrets)
        "source": source,
    }

    # Add environment if specified
    if config.environment:
        inventory["env"] = config.environment

    return inventory


def write_inventory_to_file(
    inventory: Dict[str, Any],
    output_path: Path,
) -> None:
    """
    Write inventory to a JSON file.

    Args:
        inventory: The inventory dictionary
        output_path: Path to write the JSON file
    """
    output_path.write_text(json.dumps(inventory, indent=2))


def create_inventory_summary(inventory: Dict[str, Any]) -> Dict[str, Any]:
    """
    Create a summary of the inventory for display.

    Args:
        inventory: The inventory dictionary

    Returns:
        Summary statistics
    """
    items = inventory.get("items", [])
    secrets_by_type: Dict[str, int] = {}

    for item in items:
        if item.get("type") == "secretcollection":
            kind = item.get("kind", {})
            metadata = kind.get("metadata", {})
            labels = metadata.get("labels", [])

            # Find source type label
            for label in labels:
                if label not in ("machine-scan",) and not label.startswith("detector:"):
                    secrets_by_type[label] = secrets_by_type.get(label, 0) + 1
                    break

    return {
        "total_secrets": len(items),
        "secrets_by_source": secrets_by_type,
        "source_name": inventory.get("source", {}).get("name", "unknown"),
    }


class InventoryUploadError(Exception):
    """Error raised when inventory upload fails."""

    pass


def upload_inventory(
    inventory: Dict[str, Any],
    client: GGClient,
) -> Dict[str, Any]:
    """
    Upload inventory to GitGuardian NHI API.

    Args:
        inventory: The inventory dictionary in FetchItems schema format
        client: GGClient instance with 'nhi:send-inventory' scope

    Returns:
        API response as a dictionary

    Raises:
        InventoryUploadError: If the upload fails
    """
    # The NHI inventory endpoint
    endpoint = "/v1/nhi/inventory"

    try:
        response = client.post(
            endpoint=endpoint,
            data=inventory,
        )

        # Check for errors
        if isinstance(response, dict):
            # Success case - return the response
            return response
        elif hasattr(response, "status_code"):
            # Error response
            status_code = getattr(response, "status_code", None)
            detail = getattr(response, "detail", "Unknown error")

            if status_code == 401:
                raise InventoryUploadError(
                    "Authentication failed. Check your API key has 'nhi:send-inventory' scope."
                )
            elif status_code == 403:
                raise InventoryUploadError(
                    "Permission denied. Your API key may not have 'nhi:send-inventory' scope. "
                    "Generate a new token with this scope at your GitGuardian dashboard."
                )
            elif status_code == 422:
                raise InventoryUploadError(f"Invalid inventory format: {detail}")
            else:
                raise InventoryUploadError(
                    f"Upload failed with status {status_code}: {detail}"
                )
        else:
            # Unexpected response type
            logger.warning(
                "Unexpected response type from inventory upload: %s", type(response)
            )
            return {"status": "unknown", "response": str(response)}

    except InventoryUploadError:
        raise
    except Exception as e:
        logger.exception("Failed to upload inventory")
        raise InventoryUploadError(f"Failed to upload inventory: {e}") from e
