"""
Rclone configuration secret source.

Scans Rclone configuration for remote storage credentials.
Locations checked:
- ~/.config/rclone/rclone.conf (Linux/macOS)
- %APPDATA%/rclone/rclone.conf (Windows)
"""

import configparser
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class RcloneConfigSource(SecretSource):
    """Collects secrets from Rclone configuration."""

    # Secret field names in rclone config
    SECRET_FIELDS = frozenset(
        [
            "pass",
            "password",
            "secret_access_key",
            "client_secret",
            "token",
            "app_key",
            "app_secret",
            "api_key",
            "key",
            "service_account_credentials",
        ]
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Rclone config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.RCLONE_CONFIG

    def _get_config_path(self) -> Path:
        """Get the Rclone config path based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / "rclone" / "rclone.conf"
        return self._home_dir / ".config" / "rclone" / "rclone.conf"

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Rclone configuration.

        Extracts remote storage credentials from rclone.conf (INI format).
        """
        config_path = self._get_config_path()
        if not config_path.exists() or not config_path.is_file():
            return

        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        config = configparser.ConfigParser()
        try:
            config.read_string(content)
        except configparser.Error:
            return

        for section in config.sections():
            for key in config.options(section):
                key_lower = key.lower()
                # Check if this looks like a secret field
                if key_lower in self.SECRET_FIELDS or any(
                    pattern in key_lower
                    for pattern in ("password", "secret", "token", "key", "pass")
                ):
                    value = config.get(section, key)
                    if value:
                        yield GatheredSecret(
                            value=value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=f"{section}/{key}",
                            ),
                        )
