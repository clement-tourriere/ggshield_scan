"""
OpenAI configuration secret source.

Scans for OpenAI API keys in common locations:
- Windows: %APPDATA%/openai/config.json
- macOS: ~/Library/Application Support/openai/config.json
- Linux: ~/.config/openai/config.json
- All platforms: ~/.openai/config.json, ~/.openai/credentials.json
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


class OpenAIConfigSource(SecretSource):
    """Collects secrets from OpenAI configuration files."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize OpenAI config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.OPENAI_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all OpenAI config paths to check."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "openai" / "config.json")
        elif is_macos():
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "openai"
                / "config.json"
            )
        else:
            # Linux and other Unix-like systems
            paths.append(self._home_dir / ".config" / "openai" / "config.json")

        # Common alternative location (all platforms)
        paths.append(self._home_dir / ".openai" / "config.json")
        paths.append(self._home_dir / ".openai" / "credentials.json")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from OpenAI configuration files.

        Extracts API keys from config files.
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

            if not isinstance(data, dict):
                continue

            # Check for api_key field
            api_key = (
                data.get("api_key") or data.get("apiKey") or data.get("OPENAI_API_KEY")
            )
            if api_key and isinstance(api_key, str):
                yield GatheredSecret(
                    value=api_key,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="api_key",
                    ),
                )

            # Check for organization key
            org_key = data.get("organization") or data.get("org_id")
            if org_key and isinstance(org_key, str) and org_key.startswith("org-"):
                yield GatheredSecret(
                    value=org_key,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="organization",
                    ),
                )
