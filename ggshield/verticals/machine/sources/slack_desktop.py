"""
Slack Desktop secret source.

Scans Slack desktop application for tokens and credentials.
Slack stores workspace tokens and authentication data in various locations.

Locations checked:
- ~/Library/Application Support/Slack/ (macOS)
- %APPDATA%/Slack/ (Windows)
- %LOCALAPPDATA%/Slack/ (Windows)
- ~/.config/Slack/ (Linux)
- /var/lib/slack/ (Linux server/service installations)
- /opt/slack/ (Linux alternative installation)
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
    get_localappdata,
    is_macos,
    is_windows,
)


class SlackDesktopSource(SecretSource):
    """Collects secrets from Slack desktop application."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SLACK_DESKTOP

    def _get_slack_dirs(self) -> list[Path]:
        """Get Slack data directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "Slack")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "Slack")
                # Slack on Windows also uses slack-desktop in some versions
                paths.append(localappdata / "slack-desktop")
        elif is_macos():
            paths.append(self._home_dir / "Library" / "Application Support" / "Slack")
            # Slack can also store data in Containers for sandboxed installations
            paths.append(
                self._home_dir
                / "Library"
                / "Containers"
                / "com.tinyspeck.slackmacgap"
                / "Data"
                / "Library"
                / "Application Support"
                / "Slack"
            )
        else:
            # Linux user config
            paths.append(self._home_dir / ".config" / "Slack")
            # Snap installation
            paths.append(
                self._home_dir / "snap" / "slack" / "current" / ".config" / "Slack"
            )
            # Flatpak installation
            paths.append(
                self._home_dir / ".var" / "app" / "com.slack.Slack" / "config" / "Slack"
            )
            # Server/service paths (less common for desktop app but included for completeness)
            paths.append(Path("/var/lib/slack"))
            paths.append(Path("/opt/slack"))

        return paths

    def _extract_from_storage(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract tokens from Slack storage files."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Look for token patterns in the data
        for key, value in data.items():
            if not isinstance(value, str):
                continue

            key_lower = key.lower()

            # Check for token-like keys
            if any(
                token_key in key_lower
                for token_key in ("token", "oauth", "xoxb", "xoxp", "xoxa", "xoxr")
            ):
                yield GatheredSecret(
                    value=value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=key,
                    ),
                )

            # Check for Slack token patterns in values
            if value.startswith(("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-")):
                yield GatheredSecret(
                    value=value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=key,
                    ),
                )

    def _extract_from_leveldb(self, leveldb_dir: Path) -> Iterator[GatheredSecret]:
        """Extract tokens from LevelDB files (Slack uses this for storage)."""
        # LevelDB stores data in .ldb files - we can do basic text scanning
        try:
            for ldb_file in leveldb_dir.glob("*.ldb"):
                try:
                    content = ldb_file.read_bytes()
                    # Look for Slack token patterns
                    content_str = content.decode("utf-8", errors="ignore")

                    # Search for xox tokens
                    import re

                    token_pattern = re.compile(r"xox[bpars]-[A-Za-z0-9-]{10,}")
                    for match in token_pattern.finditer(content_str):
                        yield GatheredSecret(
                            value=match.group(),
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(ldb_file),
                                secret_name="slack_token",
                            ),
                        )
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            return

    def _extract_from_sqlite(self, db_path: Path) -> Iterator[GatheredSecret]:
        """Extract tokens from SQLite databases."""
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            # Try to find tables with token data
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = cursor.fetchall()

            for (table_name,) in tables:
                try:
                    cursor.execute(f"SELECT * FROM {table_name}")  # noqa: S608
                    columns = [desc[0] for desc in cursor.description]

                    for row in cursor.fetchall():
                        for col_idx, col_name in enumerate(columns):
                            value = row[col_idx]
                            if not isinstance(value, str):
                                continue

                            col_lower = col_name.lower()
                            if "token" in col_lower or value.startswith(
                                ("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-")
                            ):
                                yield GatheredSecret(
                                    value=value,
                                    metadata=SecretMetadata(
                                        source_type=self.source_type,
                                        source_path=str(db_path),
                                        secret_name=f"{table_name}/{col_name}",
                                    ),
                                )
                except sqlite3.Error:
                    continue

            conn.close()
        except (sqlite3.Error, OSError, PermissionError):
            return

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Slack desktop application."""
        for slack_dir in self._get_slack_dirs():
            if not slack_dir.exists():
                continue

            try:
                # Scan JSON storage files
                for json_file in slack_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._extract_from_storage(json_file)

                # Scan storage directory
                storage_dir = slack_dir / "storage"
                if storage_dir.exists():
                    for json_file in storage_dir.rglob("*.json"):
                        yield from self._extract_from_storage(json_file)

                # Scan Local Storage (LevelDB)
                local_storage = slack_dir / "Local Storage" / "leveldb"
                if local_storage.exists():
                    yield from self._extract_from_leveldb(local_storage)

                # Scan SQLite databases
                for db_file in slack_dir.rglob("*.db"):
                    if db_file.is_file():
                        yield from self._extract_from_sqlite(db_file)

                # Check Cookies database for tokens
                cookies_db = slack_dir / "Cookies"
                if cookies_db.exists():
                    yield from self._extract_from_sqlite(cookies_db)
            except (OSError, PermissionError):
                continue
