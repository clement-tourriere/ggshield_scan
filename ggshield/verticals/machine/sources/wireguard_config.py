"""
WireGuard configuration secret source.

Scans WireGuard configuration files for private keys.
Locations checked:
- /etc/wireguard/*.conf (system configs, may not be accessible)
- ~/.config/wireguard/*.conf (user configs)
"""

import re
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class WireGuardConfigSource(SecretSource):
    """Collects secrets from WireGuard configuration files."""

    # Pattern to match PrivateKey in WireGuard config
    PRIVATE_KEY_PATTERN = re.compile(r"^\s*PrivateKey\s*=\s*(.+)$", re.MULTILINE)
    # Pattern to match PresharedKey
    PRESHARED_KEY_PATTERN = re.compile(r"^\s*PresharedKey\s*=\s*(.+)$", re.MULTILINE)

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize WireGuard config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.WIREGUARD_CONFIG

    def _get_config_dirs(self) -> list[Path]:
        """Get WireGuard config directories to check."""
        return [
            self._home_dir / ".config" / "wireguard",
            self._home_dir / "wireguard",
            Path("/etc/wireguard"),  # System config (may not be accessible)
        ]

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a WireGuard config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Extract private keys
        for match in self.PRIVATE_KEY_PATTERN.finditer(content):
            key = match.group(1).strip()
            if key:
                yield GatheredSecret(
                    value=key,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="PrivateKey",
                    ),
                )

        # Extract preshared keys
        for match in self.PRESHARED_KEY_PATTERN.finditer(content):
            key = match.group(1).strip()
            if key:
                yield GatheredSecret(
                    value=key,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="PresharedKey",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from WireGuard configuration files.

        Extracts private keys and preshared keys from .conf files.
        """
        for config_dir in self._get_config_dirs():
            if not config_dir.exists() or not config_dir.is_dir():
                continue

            try:
                for config_file in config_dir.glob("*.conf"):
                    if config_file.is_file():
                        yield from self._scan_config_file(config_file)
            except (OSError, PermissionError):
                continue
