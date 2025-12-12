"""
NHI (Non-Human Identity) Inventory creation for machine scanning.

An NHI inventory is a JSON document that catalogs all secrets/credentials found
on a machine. It helps companies:

1. **Map all non-human identities** - API keys, tokens, service accounts, etc.
2. **Track where secrets are stored** - environment variables, config files, etc.
3. **Identify leaked credentials** - integrates with HMSL leak detection
4. **Centralize visibility** - upload to GitGuardian for organization-wide tracking

Key design principles:
- **Privacy-first**: Secret values are SHA-256 hashed, never stored in plain text
- **Rich metadata**: Includes source location, detector type, validity, leak status
- **Schema-compliant**: Follows GitGuardian's FetchItems schema for NHI management

Inventory structure (simplified):
    {
        "items": [
            {
                "type": "secretcollection",
                "id": { "resource": { "Key": { "key": "~/.env:API_KEY" } } },
                "kind": {
                    "secrets": [{
                        "kind": {
                            "raw": { "Hashed": { "hash": [/* SHA-256 */] }, "length": 32 }
                        }
                    }],
                    "metadata": {
                        "labels": ["env-file", "detector:Generic API Key"],
                        "tags": { "hmsl_leaked": "true", "validity": "valid" }
                    }
                }
            }
        ],
        "source": { "name": "machine-scan-hostname" }
    }

Usage:
    # Create inventory locally
    ggshield machine scan-local --create-inventory inventory.json

    # Upload to GitGuardian (requires nhi:send-inventory scope)
    ggshield machine scan-local --upload-inventory
"""

from __future__ import annotations

import hashlib
import json
import logging
import socket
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

    # Machine identifier (defaults to hostname)
    machine_id: Optional[str] = None
    # Environment classification
    environment: Optional[str] = None  # "production", "development", etc.
    # Whether to include secret values (hashed)
    include_hashed_values: bool = True


def _get_machine_id() -> str:
    """Get a unique identifier for this machine."""
    try:
        return socket.gethostname()
    except Exception:
        return "unknown-machine"


def _hash_secret_value(value: str) -> Dict[str, Any]:
    """
    Create a hashed representation of a secret value.

    Uses SHA-256 hash and returns in the HashedValue schema format.
    """
    value_bytes = value.encode("utf-8")
    hash_bytes = hashlib.sha256(value_bytes).digest()

    return {
        "Hashed": {"hash": list(hash_bytes)},  # 32 bytes as array
        "length": len(value_bytes),
    }


def _source_type_to_label(source_type: SourceType) -> str:
    """Convert source type to a human-readable label."""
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
    }
    return labels.get(source_type, source_type.name.lower().replace("_", "-"))


def _create_resource_identifier(
    secret: GatheredSecret,
    machine_id: str,
) -> Dict[str, Any]:
    """
    Create a resource identifier for a gathered secret.

    Uses the 'demo' source type as it's the most flexible for machine scanning
    where we don't have a specific vault/manager source.
    """
    # Create a unique key combining path and name
    unique_key = f"{secret.metadata.source_path}:{secret.metadata.secret_name}"

    return {
        "type": "demo",
        "source": {
            "account_id": machine_id,
        },
        "resource": {
            "Key": {
                "key": unique_key,
            }
        },
        "version": "Latest",
    }


def _create_secret_metadata(
    secret: GatheredSecret,
    leaked_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Create metadata for a secret."""
    now = datetime.now(timezone.utc).isoformat()

    # Build labels from source type and other attributes
    labels = [
        _source_type_to_label(secret.metadata.source_type),
        "machine-scan",
    ]

    # Add detector info if available
    if secret.metadata.detector_name:
        labels.append(f"detector:{secret.metadata.detector_name}")

    # Build tags
    tags: Dict[str, str] = {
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
        # Use empty hash as placeholder
        raw = {
            "Hashed": {"hash": [0] * 32},
            "length": len(secret.value.encode("utf-8")),
        }

    return {
        "type": "string",
        "raw": raw,
    }


def _create_secret_collection_item(
    secret: GatheredSecret,
    machine_id: str,
    leaked_info: Optional[Dict[str, Any]] = None,
    include_hash: bool = True,
) -> Dict[str, Any]:
    """Create a SecretCollection item for a gathered secret."""
    return {
        "type": "secretcollection",
        "id": _create_resource_identifier(secret, machine_id),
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
        Dictionary in the FetchItems schema format
    """
    config = config or MachineInventoryConfig()
    machine_id = config.machine_id or _get_machine_id()

    # Create items (SecretCollections)
    items: List[Dict[str, Any]] = []
    for secret in secrets:
        item = _create_secret_collection_item(
            secret=secret,
            machine_id=machine_id,
            leaked_info=leaked_info,
            include_hash=config.include_hashed_values,
        )
        items.append(item)

    # Create source
    source: Dict[str, Any] = {
        "name": f"machine-scan-{machine_id}",
        "type": "demo",
        "source": {
            "account_id": machine_id,
        },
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
