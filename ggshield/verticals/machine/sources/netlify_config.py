"""
Netlify CLI secret source.

Scans Netlify CLI configuration for authentication tokens.
Locations checked:
- Linux: ~/.config/netlify/config.json
- macOS: ~/.config/netlify/config.json
- Windows: %APPDATA%/netlify/config.json
"""

import json
from pathlib import Path
from typing import Iterator, List, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class NetlifyConfigSource(SecretSource):
    """Collects secrets from Netlify CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Netlify config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.NETLIFY_CONFIG

    def _get_config_paths(self) -> List[Path]:
        """Get all possible Netlify config paths for the current platform."""
        paths: List[Path] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "netlify" / "config.json")

        # Linux/macOS path (also fallback for Windows if APPDATA not set)
        paths.append(self._home_dir / ".config" / "netlify" / "config.json")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Netlify CLI configuration.

        Extracts access tokens and API credentials.
        """
        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_config_file(config_path)

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Netlify config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check for access token (users section)
        users = data.get("users", {})
        if isinstance(users, dict):
            for user_id, user_config in users.items():
                if not isinstance(user_config, dict):
                    continue

                auth = user_config.get("auth", {})
                if isinstance(auth, dict):
                    token = auth.get("token")
                    if token and isinstance(token, str):
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=f"users/{user_id}/auth/token",
                            ),
                        )

        # Check for global token
        token = data.get("token")
        if token and isinstance(token, str):
            yield GatheredSecret(
                value=token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(config_path),
                    secret_name="token",
                ),
            )

        # Check for access_token field
        access_token = data.get("access_token")
        if access_token and isinstance(access_token, str):
            yield GatheredSecret(
                value=access_token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(config_path),
                    secret_name="access_token",
                ),
            )
