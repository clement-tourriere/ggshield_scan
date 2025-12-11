"""
Zed editor configuration secret source.

Scans Zed editor configuration for API keys and credentials.
Locations checked:
- ~/.config/zed/settings.json (Linux)
- ~/Library/Application Support/Zed/settings.json (macOS)
- %APPDATA%/Zed/settings.json (Windows)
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
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    is_macos,
    is_windows,
)


class ZedConfigSource(SecretSource):
    """Collects secrets from Zed editor configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Zed config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ZED_CONFIG

    def _get_config_path(self) -> Path:
        """Get the Zed config path based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / "Zed" / "settings.json"
        elif is_macos():
            return (
                self._home_dir
                / "Library"
                / "Application Support"
                / "Zed"
                / "settings.json"
            )
        return self._home_dir / ".config" / "zed" / "settings.json"

    def _extract_secrets_recursive(
        self, data: object, config_path: Path, prefix: str = ""
    ) -> Iterator[GatheredSecret]:
        """Recursively extract potential secrets from config data."""
        if isinstance(data, dict):
            for key, value in data.items():
                current_path = f"{prefix}/{key}" if prefix else key

                # Check for known secret field names
                if isinstance(value, str) and key.lower() in (
                    "api_key",
                    "apikey",
                    "token",
                    "secret",
                    "password",
                    "access_token",
                    "openai_api_key",
                    "anthropic_api_key",
                ):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=current_path,
                        ),
                    )
                else:
                    yield from self._extract_secrets_recursive(
                        value, config_path, current_path
                    )
        elif isinstance(data, list):
            for i, item in enumerate(data):
                yield from self._extract_secrets_recursive(
                    item, config_path, f"{prefix}[{i}]"
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Zed editor configuration.

        Extracts API keys and tokens from settings.json.
        """
        config_path = self._get_config_path()
        if not config_path.exists() or not config_path.is_file():
            return

        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        yield from self._extract_secrets_recursive(data, config_path)
