"""
VS Code configuration secret source.

Scans VS Code settings and extensions for credentials.
Locations checked:
- ~/.config/Code/User/settings.json (Linux)
- ~/Library/Application Support/Code/User/settings.json (macOS)
- %APPDATA%/Code/User/settings.json (Windows)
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


class VSCodeConfigSource(SecretSource):
    """Collects secrets from VS Code configuration."""

    # Known secret field names in VS Code settings
    SECRET_FIELDS = frozenset(
        [
            "api_key",
            "apikey",
            "token",
            "secret",
            "password",
            "access_token",
            "accesstoken",
            "openai.apiKey",
            "github.copilot.advanced.authProvider",
        ]
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize VS Code config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.VSCODE_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all VS Code config paths to check."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "Code" / "User" / "settings.json")
                # VS Code Insiders
                paths.append(appdata / "Code - Insiders" / "User" / "settings.json")
        elif is_macos():
            app_support = self._home_dir / "Library" / "Application Support"
            paths.append(app_support / "Code" / "User" / "settings.json")
            paths.append(app_support / "Code - Insiders" / "User" / "settings.json")
        else:
            # Linux
            paths.append(self._home_dir / ".config" / "Code" / "User" / "settings.json")
            paths.append(
                self._home_dir
                / ".config"
                / "Code - Insiders"
                / "User"
                / "settings.json"
            )

        return paths

    def _extract_secrets_recursive(
        self, data: object, config_path: Path, prefix: str = ""
    ) -> Iterator[GatheredSecret]:
        """Recursively extract potential secrets from config data."""
        if isinstance(data, dict):
            for key, value in data.items():
                current_path = f"{prefix}.{key}" if prefix else key

                # Check if this is a potential secret field
                if isinstance(value, str):
                    key_lower = key.lower()
                    # Check for common secret patterns
                    if any(
                        pattern in key_lower
                        for pattern in (
                            "apikey",
                            "api_key",
                            "token",
                            "secret",
                            "password",
                        )
                    ):
                        # Skip if it looks like a placeholder
                        if not value.startswith("$") and not value.startswith("{{"):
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
        Yield secrets from VS Code configuration.

        Extracts API keys and tokens from settings.json files.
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
