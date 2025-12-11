"""
Teleport (tsh) secret source.

Scans Teleport CLI configuration for certificates and tokens.
Teleport is widely used for secure infrastructure access.

Locations checked:
- ~/.tsh/
- ~/.tsh/keys/
"""

import json
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class TeleportConfigSource(SecretSource):
    """Collects secrets from Teleport (tsh) configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Teleport config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.TELEPORT_CONFIG

    def _scan_profile(self, profile_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Teleport profile.yaml for tokens."""
        try:
            content = profile_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Look for key material in YAML
        if "-----BEGIN" in content:
            yield GatheredSecret(
                value=content,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(profile_path),
                    secret_name="profile_key",
                ),
            )

    def _scan_keys_directory(self, keys_dir: Path) -> Iterator[GatheredSecret]:
        """Scan the keys directory for private keys and certs."""
        if not keys_dir.exists() or not keys_dir.is_dir():
            return

        try:
            for key_file in keys_dir.rglob("*"):
                if not key_file.is_file():
                    continue

                # Check for key/cert files
                if key_file.suffix in (".key", ".pem", ".crt", ".cert"):
                    try:
                        content = key_file.read_text(encoding="utf-8", errors="ignore")
                        if "-----BEGIN" in content:
                            yield GatheredSecret(
                                value=content,
                                metadata=SecretMetadata(
                                    source_type=self.source_type,
                                    source_path=str(key_file),
                                    secret_name=key_file.name,
                                ),
                            )
                    except (OSError, PermissionError):
                        continue

                # Check for JSON files with tokens
                if key_file.suffix == ".json":
                    try:
                        content = key_file.read_text(encoding="utf-8", errors="ignore")
                        data = json.loads(content)
                        if isinstance(data, dict):
                            for field in ("token", "bearer_token", "jwt"):
                                if field in data:
                                    yield GatheredSecret(
                                        value=data[field],
                                        metadata=SecretMetadata(
                                            source_type=self.source_type,
                                            source_path=str(key_file),
                                            secret_name=field,
                                        ),
                                    )
                    except (OSError, PermissionError, json.JSONDecodeError):
                        continue
        except (OSError, PermissionError):
            return

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Teleport configuration.

        Extracts keys, certificates, and tokens.
        """
        tsh_dir = self._home_dir / ".tsh"
        if not tsh_dir.exists():
            return

        # Scan profile files
        for profile in tsh_dir.glob("*.yaml"):
            yield from self._scan_profile(profile)

        # Scan keys directory
        yield from self._scan_keys_directory(tsh_dir / "keys")
