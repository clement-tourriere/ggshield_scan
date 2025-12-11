"""
DBeaver database client secret source.

Scans DBeaver configuration for database passwords and connection credentials.
DBeaver stores connection information including passwords in various config files.

Locations checked:
- ~/.dbeaver/ (legacy, all platforms)
- ~/.dbeaver4/ (legacy, all platforms)
- ~/.local/share/DBeaverData/ (Linux)
- ~/Library/DBeaverData/ (macOS)
- %APPDATA%/DBeaverData/ (Windows)
- /opt/dbeaver/ (server/shared installations)
- /etc/dbeaver/ (system-wide configuration)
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


class DBeaverConfigSource(SecretSource):
    """Collects secrets from DBeaver database client configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.DBEAVER_CONFIG

    def _get_dbeaver_dirs(self) -> list[Path]:
        """Get DBeaver data directories."""
        paths = []

        # Legacy locations (all platforms)
        paths.append(self._home_dir / ".dbeaver")
        paths.append(self._home_dir / ".dbeaver4")

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "DBeaverData")
        elif is_macos():
            paths.append(self._home_dir / "Library" / "DBeaverData")
        else:
            # Linux
            paths.append(self._home_dir / ".local" / "share" / "DBeaverData")

        # Server/shared installation paths (Linux/macOS servers)
        if not is_windows():
            paths.append(Path("/opt/dbeaver"))
            paths.append(Path("/etc/dbeaver"))

        return paths

    def _extract_from_credentials_config(
        self, file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from credentials-config.json."""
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

        # DBeaver stores credentials under connection IDs
        for conn_id, creds in data.items():
            if isinstance(creds, dict):
                # Check for password field
                password = creds.get("password") or creds.get("#password")
                if password and isinstance(password, str):
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{conn_id}/password",
                        ),
                    )

                # Check for other secret fields
                for key in ("secret", "token", "api_key"):
                    value = creds.get(key) or creds.get(f"#{key}")
                    if value and isinstance(value, str):
                        yield GatheredSecret(
                            value=value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=f"{conn_id}/{key}",
                            ),
                        )

    def _extract_from_data_sources(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from data-sources.json."""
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

        # Process connections
        connections = data.get("connections", {})
        if isinstance(connections, dict):
            for conn_id, conn_data in connections.items():
                if not isinstance(conn_data, dict):
                    continue

                # Check configuration section
                config = conn_data.get("configuration", {})
                if isinstance(config, dict):
                    # Password might be stored directly (not recommended but possible)
                    password = config.get("password")
                    if password and isinstance(password, str):
                        yield GatheredSecret(
                            value=password,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=f"{conn_id}/password",
                            ),
                        )

                    # SSH key passphrase
                    ssh_config = config.get("ssh", {})
                    if isinstance(ssh_config, dict):
                        ssh_password = ssh_config.get("password")
                        if ssh_password and isinstance(ssh_password, str):
                            yield GatheredSecret(
                                value=ssh_password,
                                metadata=SecretMetadata(
                                    source_type=self.source_type,
                                    source_path=str(file_path),
                                    secret_name=f"{conn_id}/ssh_password",
                                ),
                            )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from DBeaver configuration."""
        for dbeaver_dir in self._get_dbeaver_dirs():
            if not dbeaver_dir.exists():
                continue

            try:
                # Scan for credentials-config.json files
                for creds_file in dbeaver_dir.rglob("credentials-config.json"):
                    if creds_file.is_file():
                        yield from self._extract_from_credentials_config(creds_file)

                # Scan for data-sources.json files
                for ds_file in dbeaver_dir.rglob("data-sources.json"):
                    if ds_file.is_file():
                        yield from self._extract_from_data_sources(ds_file)

                # Also check .dbeaver-data-sources.xml.bak and similar
                for json_file in dbeaver_dir.rglob("*.json"):
                    if "credential" in json_file.name.lower():
                        yield from self._extract_from_credentials_config(json_file)
            except (OSError, PermissionError):
                continue
