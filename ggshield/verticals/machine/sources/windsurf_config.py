"""
Windsurf (Codeium) IDE configuration secret source.

Scans Windsurf/Codeium configuration for API keys and tokens.

Locations checked:
- ~/.codeium/config.json
- ~/.codeium/windsurf/mcp_config.json
- ~/Library/Application Support/Codeium/config.json (macOS)
- %APPDATA%/Codeium/config.json (Windows)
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


class WindsurfConfigSource(SecretSource):
    """Collects secrets from Windsurf/Codeium configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Windsurf config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.WINDSURF_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all Windsurf/Codeium config paths to check."""
        paths = [
            self._home_dir / ".codeium" / "config.json",
            self._home_dir / ".codeium" / "windsurf" / "mcp_config.json",
        ]

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "Codeium" / "config.json")
                paths.append(appdata / "Codeium" / "windsurf" / "mcp_config.json")
        elif is_macos():
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "Codeium"
                / "config.json"
            )

        return paths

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
                    "auth_token",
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
        Yield secrets from Windsurf/Codeium configuration.

        Extracts API keys and tokens from config files.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            try:
                data = json.loads(content)
            except json.JSONDecodeError:
                continue

            yield from self._extract_secrets_recursive(data, config_path)
