"""
TablePlus database client secret source.

Scans TablePlus configuration for database passwords and connection credentials.
TablePlus stores connection information in plist/JSON files.

Note: TablePlus is only available for macOS and Windows.

Locations checked:
- ~/Library/Application Support/com.tinyapp.TablePlus/ (macOS)
- ~/Library/Application Support/TablePlus/ (macOS alternate)
- %APPDATA%/TablePlus/ (Windows)
- %LOCALAPPDATA%/TablePlus/ (Windows)
"""

import json
import plistlib
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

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


class TablePlusConfigSource(SecretSource):
    """Collects secrets from TablePlus database client configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.TABLEPLUS_CONFIG

    def _get_tableplus_dirs(self) -> list[Path]:
        """Get TablePlus data directories.

        Note: TablePlus is only available for macOS and Windows.
        Linux paths are not included as there is no Linux version.
        """
        paths = []

        if is_windows():
            # Check both APPDATA and LOCALAPPDATA on Windows
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "TablePlus")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "TablePlus")
        elif is_macos():
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "com.tinyapp.TablePlus"
            )
            paths.append(
                self._home_dir / "Library" / "Application Support" / "TablePlus"
            )
        # Note: No Linux paths - TablePlus is not available for Linux

        return paths

    def _extract_secrets_from_connection(
        self, conn_data: Dict[str, Any], file_path: Path, conn_name: str = "unknown"
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from a connection configuration."""
        # Check for password fields
        for key in ("password", "Password", "pass", "Pass"):
            password = conn_data.get(key)
            if password and isinstance(password, str):
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=f"{conn_name}/password",
                    ),
                )

        # SSH/Tunnel password
        for key in ("sshPassword", "ssh_password", "tunnelPassword"):
            ssh_pass = conn_data.get(key)
            if ssh_pass and isinstance(ssh_pass, str):
                yield GatheredSecret(
                    value=ssh_pass,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=f"{conn_name}/ssh_password",
                    ),
                )

        # SSH key passphrase
        for key in ("sshKeyPassphrase", "ssh_key_passphrase"):
            passphrase = conn_data.get(key)
            if passphrase and isinstance(passphrase, str):
                yield GatheredSecret(
                    value=passphrase,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=f"{conn_name}/ssh_passphrase",
                    ),
                )

    def _extract_from_plist(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from a plist file."""
        try:
            with open(file_path, "rb") as f:
                data: Any = plistlib.load(f)
        except (OSError, PermissionError, plistlib.InvalidFileException):
            return

        if isinstance(data, dict):
            # Check if this is a single connection
            if "password" in data or "Password" in data:
                conn_name = data.get("name", data.get("Name", file_path.stem))
                yield from self._extract_secrets_from_connection(
                    data, file_path, conn_name
                )

            # Check for connections array
            connections = data.get("connections", data.get("Connections", []))
            if isinstance(connections, list):
                for conn in connections:
                    if isinstance(conn, dict):
                        conn_name = conn.get("name", conn.get("Name", "unknown"))
                        yield from self._extract_secrets_from_connection(
                            conn, file_path, conn_name
                        )

    def _extract_from_json(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from a JSON file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if isinstance(data, dict):
            # Check if this is a single connection
            if "password" in data or "Password" in data:
                conn_name = data.get("name", data.get("Name", file_path.stem))
                yield from self._extract_secrets_from_connection(
                    data, file_path, conn_name
                )

            # Check for connections array
            connections = data.get("connections", data.get("Connections", []))
            if isinstance(connections, list):
                for conn in connections:
                    if isinstance(conn, dict):
                        conn_name = conn.get("name", conn.get("Name", "unknown"))
                        yield from self._extract_secrets_from_connection(
                            conn, file_path, conn_name
                        )

        elif isinstance(data, list):
            # Array of connections
            for conn in data:
                if isinstance(conn, dict):
                    conn_name = conn.get("name", conn.get("Name", "unknown"))
                    yield from self._extract_secrets_from_connection(
                        conn, file_path, conn_name
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from TablePlus configuration."""
        for tableplus_dir in self._get_tableplus_dirs():
            if not tableplus_dir.exists():
                continue

            try:
                # Scan plist files (macOS)
                for plist_file in tableplus_dir.rglob("*.plist"):
                    if plist_file.is_file():
                        yield from self._extract_from_plist(plist_file)

                # Scan JSON files
                for json_file in tableplus_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._extract_from_json(json_file)

                # Check Connections.plist specifically
                connections_plist = tableplus_dir / "Data" / "Connections.plist"
                if connections_plist.exists():
                    yield from self._extract_from_plist(connections_plist)
            except (OSError, PermissionError):
                continue
