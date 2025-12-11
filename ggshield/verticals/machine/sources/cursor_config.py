"""
Cursor IDE configuration secret source.

Scans Cursor IDE configuration for API keys and tokens.
Cursor stores credentials in a SQLite database similar to VS Code.

Locations checked:
- ~/Library/Application Support/Cursor/User/globalStorage/state.vscdb (macOS)
- ~/.config/Cursor/User/globalStorage/state.vscdb (Linux)
- %APPDATA%/Cursor/User/globalStorage/state.vscdb (Windows)
"""

import json
import sqlite3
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


class CursorConfigSource(SecretSource):
    """Collects secrets from Cursor IDE configuration."""

    # Keys in state.vscdb that may contain secrets
    SECRET_KEYS = [
        "cursor.accessToken",
        "cursor.refreshToken",
        "anthropic.apiKey",
        "openai.apiKey",
        "github.auth",
    ]

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Cursor config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CURSOR_CONFIG

    def _get_state_db_path(self) -> Optional[Path]:
        """Get the Cursor state.vscdb path based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / "Cursor" / "User" / "globalStorage" / "state.vscdb"
            return None
        elif is_macos():
            return (
                self._home_dir
                / "Library"
                / "Application Support"
                / "Cursor"
                / "User"
                / "globalStorage"
                / "state.vscdb"
            )
        # Linux
        return (
            self._home_dir
            / ".config"
            / "Cursor"
            / "User"
            / "globalStorage"
            / "state.vscdb"
        )

    def _extract_from_sqlite(self, db_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from state.vscdb SQLite database."""
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            # The state is stored in ItemTable with key-value pairs
            cursor.execute("SELECT key, value FROM ItemTable")
            rows = cursor.fetchall()

            for key, value in rows:
                if not value:
                    continue

                # Check if key matches known secret patterns
                key_lower = key.lower() if key else ""
                is_secret_key = any(
                    secret_key.lower() in key_lower for secret_key in self.SECRET_KEYS
                )

                if is_secret_key or any(
                    pattern in key_lower
                    for pattern in ("token", "apikey", "api_key", "secret", "password")
                ):
                    # Value might be JSON encoded
                    try:
                        decoded = json.loads(value)
                        if isinstance(decoded, str):
                            value = decoded
                        elif isinstance(decoded, dict):
                            # Extract token/key from dict
                            for field in ("token", "accessToken", "apiKey", "key"):
                                if field in decoded:
                                    value = decoded[field]
                                    break
                    except (json.JSONDecodeError, TypeError):
                        pass

                    if isinstance(value, str) and len(value) >= 10:
                        yield GatheredSecret(
                            value=value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(db_path),
                                secret_name=key,
                            ),
                        )

            conn.close()
        except (sqlite3.Error, OSError):
            return

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Cursor IDE configuration.

        Extracts API keys and tokens from state.vscdb.
        """
        db_path = self._get_state_db_path()
        if db_path is None or not db_path.exists():
            return

        yield from self._extract_from_sqlite(db_path)
