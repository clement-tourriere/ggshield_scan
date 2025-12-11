"""
Bitwarden CLI secret source.

Scans Bitwarden CLI configuration for session tokens.
Locations checked:
- ~/.config/Bitwarden CLI/data.json (Linux)
- ~/Library/Application Support/Bitwarden CLI/data.json (macOS)
- %APPDATA%/Bitwarden CLI/data.json (Windows)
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


class BitwardenCliSource(SecretSource):
    """Collects secrets from Bitwarden CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Bitwarden CLI source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.BITWARDEN_CLI

    def _get_data_path(self) -> Path:
        """Get the Bitwarden CLI data.json path based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / "Bitwarden CLI" / "data.json"
        elif is_macos():
            return (
                self._home_dir
                / "Library"
                / "Application Support"
                / "Bitwarden CLI"
                / "data.json"
            )
        return self._home_dir / ".config" / "Bitwarden CLI" / "data.json"

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Bitwarden CLI configuration.

        Extracts session keys and API tokens.
        """
        data_path = self._get_data_path()
        if not data_path.exists() or not data_path.is_file():
            return

        try:
            content = data_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check for session key
        session_key = data.get("session")
        if session_key and isinstance(session_key, str):
            yield GatheredSecret(
                value=session_key,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(data_path),
                    secret_name="session",
                ),
            )

        # Check for API key
        api_key = data.get("apiKey") or data.get("clientSecret")
        if api_key and isinstance(api_key, str):
            yield GatheredSecret(
                value=api_key,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(data_path),
                    secret_name="apiKey",
                ),
            )

        # Check for encrypted keys (master key, etc.)
        for key_name in ("encKey", "privateKey", "key"):
            key_value = data.get(key_name)
            if key_value and isinstance(key_value, str):
                yield GatheredSecret(
                    value=key_value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(data_path),
                        secret_name=key_name,
                    ),
                )
