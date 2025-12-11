"""
pgAdmin secret source.

Scans pgAdmin configuration for PostgreSQL connection passwords.
pgAdmin stores server connections and credentials in various config files.

Locations checked:
- ~/.pgadmin/ (Linux legacy)
- ~/.local/share/pgadmin/ (Linux)
- ~/Library/Application Support/pgAdmin/ (macOS)
- %APPDATA%/pgAdmin/ (Windows)
- /var/lib/pgadmin/ (server mode, Linux)
- /etc/pgadmin/ (system configuration, Linux)
- /pgadmin4/ (Docker/container installations)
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


class PgAdminConfigSource(SecretSource):
    """Collects secrets from pgAdmin configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.PGADMIN_CONFIG

    def _get_pgadmin_dirs(self) -> list[Path]:
        """Get pgAdmin data directories."""
        paths = []

        # Legacy location
        paths.append(self._home_dir / ".pgadmin")

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "pgAdmin")
                paths.append(appdata / "pgAdmin4")
        elif is_macos():
            paths.append(self._home_dir / "Library" / "Application Support" / "pgAdmin")
            paths.append(
                self._home_dir / "Library" / "Application Support" / "pgAdmin4"
            )
        else:
            # Linux desktop mode
            paths.append(self._home_dir / ".local" / "share" / "pgadmin")
            paths.append(self._home_dir / ".local" / "share" / "pgadmin4")

        # Server mode paths (Linux/macOS servers and containers)
        if not is_windows():
            # Server mode data directory
            paths.append(Path("/var/lib/pgadmin"))
            paths.append(Path("/var/lib/pgadmin4"))
            # System configuration
            paths.append(Path("/etc/pgadmin"))
            paths.append(Path("/etc/pgadmin4"))
            # Docker/container common paths
            paths.append(Path("/pgadmin4"))
            paths.append(Path("/var/lib/pgadmin4/storage"))

        return paths

    def _extract_from_servers_json(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from servers.json."""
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

        # pgAdmin stores servers under "Servers" key
        servers = data.get("Servers", {})
        if isinstance(servers, dict):
            for server_id, server_data in servers.items():
                if not isinstance(server_data, dict):
                    continue

                server_name = server_data.get("Name", server_id)

                # Check for password
                password = server_data.get("Password")
                if password and isinstance(password, str):
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{server_name}/password",
                        ),
                    )

                # Check for SSH tunnel password
                ssh_password = server_data.get("TunnelPassword")
                if ssh_password and isinstance(ssh_password, str):
                    yield GatheredSecret(
                        value=ssh_password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{server_name}/tunnel_password",
                        ),
                    )

                # Check for passfile
                passfile = server_data.get("PassFile")
                if passfile and isinstance(passfile, str):
                    yield GatheredSecret(
                        value=passfile,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{server_name}/passfile",
                        ),
                    )

    def _extract_from_sqlite(self, db_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from pgAdmin SQLite database."""
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            # Try to find server credentials
            try:
                cursor.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='server'"
                )
                if cursor.fetchone():
                    cursor.execute("SELECT id, name, password FROM server")
                    for row in cursor.fetchall():
                        server_id, name, password = row
                        if password:
                            yield GatheredSecret(
                                value=password,
                                metadata=SecretMetadata(
                                    source_type=self.source_type,
                                    source_path=str(db_path),
                                    secret_name=f"{name or server_id}/password",
                                ),
                            )
            except sqlite3.Error:
                pass

            conn.close()
        except (sqlite3.Error, OSError, PermissionError):
            return

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from pgAdmin configuration."""
        for pgadmin_dir in self._get_pgadmin_dirs():
            if not pgadmin_dir.exists():
                continue

            try:
                # Scan for servers.json
                for servers_file in pgadmin_dir.rglob("servers.json"):
                    if servers_file.is_file():
                        yield from self._extract_from_servers_json(servers_file)

                # Scan for SQLite databases
                for db_file in pgadmin_dir.rglob("*.db"):
                    if db_file.is_file():
                        yield from self._extract_from_sqlite(db_file)

                # Check pgadmin4.db specifically
                pgadmin_db = pgadmin_dir / "pgadmin4.db"
                if pgadmin_db.exists():
                    yield from self._extract_from_sqlite(pgadmin_db)
            except (OSError, PermissionError):
                continue
