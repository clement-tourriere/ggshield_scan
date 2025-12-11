"""
Google Cloud credentials database secret source.

Scans GCloud credential databases for tokens.
These SQLite databases contain active OAuth tokens.

Locations checked:
- ~/.config/gcloud/credentials.db
- ~/.config/gcloud/access_tokens.db
- %APPDATA%/gcloud/credentials.db (Windows)
"""

import sqlite3
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class GcloudCredentialsDbSource(SecretSource):
    """Collects secrets from GCloud credential databases."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize GCloud credentials DB source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.GCLOUD_CREDENTIALS_DB

    def _get_gcloud_dir(self) -> Path:
        """Get the gcloud config directory based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / "gcloud"
        return self._home_dir / ".config" / "gcloud"

    def _extract_from_credentials_db(self, db_path: Path) -> Iterator[GatheredSecret]:
        """Extract tokens from credentials.db."""
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            # credentials.db has a 'credentials' table
            cursor.execute("SELECT account_id, value FROM credentials")
            rows = cursor.fetchall()

            for account_id, value in rows:
                if value and isinstance(value, str):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(db_path),
                            secret_name=f"credentials/{account_id}",
                        ),
                    )

            conn.close()
        except (sqlite3.Error, OSError):
            return

    def _extract_from_access_tokens_db(self, db_path: Path) -> Iterator[GatheredSecret]:
        """Extract tokens from access_tokens.db."""
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            # access_tokens.db has an 'access_tokens' table
            cursor.execute("SELECT account_id, access_token FROM access_tokens")
            rows = cursor.fetchall()

            for account_id, access_token in rows:
                if access_token and isinstance(access_token, str):
                    yield GatheredSecret(
                        value=access_token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(db_path),
                            secret_name=f"access_tokens/{account_id}",
                        ),
                    )

            conn.close()
        except (sqlite3.Error, OSError):
            return

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from GCloud credential databases.

        Extracts OAuth tokens from SQLite databases.
        """
        gcloud_dir = self._get_gcloud_dir()
        if not gcloud_dir.exists():
            return

        # Check credentials.db
        credentials_db = gcloud_dir / "credentials.db"
        if credentials_db.exists():
            yield from self._extract_from_credentials_db(credentials_db)

        # Check access_tokens.db
        access_tokens_db = gcloud_dir / "access_tokens.db"
        if access_tokens_db.exists():
            yield from self._extract_from_access_tokens_db(access_tokens_db)
