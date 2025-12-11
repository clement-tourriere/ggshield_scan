"""
OpenVPN configuration secret source.

Scans OpenVPN configuration files for embedded credentials.
Locations checked:
- ~/.config/openvpn/*.ovpn
- ~/.openvpn/*.ovpn
- ~/OpenVPN/*.ovpn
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


class OpenVPNConfigSource(SecretSource):
    """Collects secrets from OpenVPN configuration files."""

    # Pattern to match auth-user-pass with inline credentials
    AUTH_PATTERN = re.compile(
        r"<auth-user-pass>\s*\n([^\n]+)\n([^\n]+)\s*\n</auth-user-pass>",
        re.MULTILINE,
    )

    # Pattern to match tls-auth key
    TLS_AUTH_PATTERN = re.compile(
        r"<tls-auth>\s*\n(.+?)\n</tls-auth>",
        re.DOTALL,
    )

    # Pattern to match tls-crypt key
    TLS_CRYPT_PATTERN = re.compile(
        r"<tls-crypt>\s*\n(.+?)\n</tls-crypt>",
        re.DOTALL,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize OpenVPN config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.OPENVPN_CONFIG

    def _get_config_dirs(self) -> list[Path]:
        """Get OpenVPN config directories to check."""
        return [
            self._home_dir / ".config" / "openvpn",
            self._home_dir / ".openvpn",
            self._home_dir / "OpenVPN",
            self._home_dir / "OpenVPN" / "config",
        ]

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan an OpenVPN config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Extract inline auth credentials (password is second line)
        for match in self.AUTH_PATTERN.finditer(content):
            password = match.group(2).strip()
            if password:
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="auth-user-pass/password",
                    ),
                )

        # Extract tls-auth key
        for match in self.TLS_AUTH_PATTERN.finditer(content):
            key = match.group(1).strip()
            if key and "BEGIN" in key:  # Looks like a key
                yield GatheredSecret(
                    value=key,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="tls-auth",
                    ),
                )

        # Extract tls-crypt key
        for match in self.TLS_CRYPT_PATTERN.finditer(content):
            key = match.group(1).strip()
            if key and "BEGIN" in key:
                yield GatheredSecret(
                    value=key,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="tls-crypt",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from OpenVPN configuration files.

        Extracts embedded credentials and TLS keys from .ovpn files.
        """
        for config_dir in self._get_config_dirs():
            if not config_dir.exists() or not config_dir.is_dir():
                continue

            try:
                for config_file in config_dir.glob("*.ovpn"):
                    if config_file.is_file():
                        yield from self._scan_config_file(config_file)

                # Also check .conf files
                for config_file in config_dir.glob("*.conf"):
                    if config_file.is_file():
                        yield from self._scan_config_file(config_file)
            except (OSError, PermissionError):
                continue
