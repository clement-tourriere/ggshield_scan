"""
Heroku CLI secret source.

Scans Heroku CLI configuration for API tokens.
Locations checked:
- Linux: ~/.config/heroku/config.json, ~/.netrc
- macOS: ~/.config/heroku/config.json, ~/.netrc
- Windows: %APPDATA%/heroku/config.json, ~/_netrc

Note: .netrc/_netrc is scanned by NetrcSource. This source handles config.json.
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


class HerokuConfigSource(SecretSource):
    """Collects secrets from Heroku CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Heroku config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.HEROKU_CONFIG

    def _get_config_paths(self) -> List[Path]:
        """Get all possible Heroku config paths for the current platform."""
        paths: List[Path] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "heroku" / "config.json")

        # Linux/macOS path (also fallback for Windows if APPDATA not set)
        paths.append(self._home_dir / ".config" / "heroku" / "config.json")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Heroku CLI configuration.

        Note: Heroku primarily stores credentials in .netrc, which is
        already scanned by NetrcSource. This source handles the newer
        config.json format used by Heroku CLI v7+.
        """
        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_config_file(config_path)

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Heroku config file for secrets."""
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

        # Check for API key
        api_key = data.get("api_key")
        if api_key and isinstance(api_key, str):
            yield GatheredSecret(
                value=api_key,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(config_path),
                    secret_name="api_key",
                ),
            )

        # Check for OAuth token
        oauth_token = data.get("oauth_token")
        if oauth_token and isinstance(oauth_token, str):
            yield GatheredSecret(
                value=oauth_token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(config_path),
                    secret_name="oauth_token",
                ),
            )
