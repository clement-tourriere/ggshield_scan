"""
Drone CI secret source.

Scans Drone CI CLI configuration for API tokens.
Drone is an open-source CI/CD platform.

Locations checked:
- Linux/macOS: ~/.drone/, ~/.config/drone/, $XDG_CONFIG_HOME/drone/
- macOS: ~/Library/Application Support/drone/
- Windows: %APPDATA%/drone/, %LOCALAPPDATA%/drone/
- Server: /etc/drone/, /opt/drone/
"""

import json
import os
import platform
import re
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class DroneConfigSource(SecretSource):
    """Collects secrets from Drone CI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.DRONE_CONFIG

    def _get_drone_paths(self) -> list[Path]:
        """Get Drone configuration paths for all platforms."""
        paths: list[Path] = []
        system = platform.system()

        # Common Unix paths (Linux/macOS)
        paths.extend(
            [
                self._home_dir / ".drone" / "config",
                self._home_dir / ".drone" / "config.json",
                self._home_dir / ".config" / "drone" / "config",
                self._home_dir / ".config" / "drone" / "config.json",
            ]
        )

        # XDG config path
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            xdg_path = Path(xdg_config)
            paths.extend(
                [
                    xdg_path / "drone" / "config",
                    xdg_path / "drone" / "config.json",
                ]
            )

        if system == "Darwin":
            # macOS-specific paths
            paths.extend(
                [
                    self._home_dir
                    / "Library"
                    / "Application Support"
                    / "drone"
                    / "config",
                    self._home_dir
                    / "Library"
                    / "Application Support"
                    / "drone"
                    / "config.json",
                ]
            )
        elif system == "Windows":
            # Windows-specific paths
            appdata = os.environ.get("APPDATA")
            localappdata = os.environ.get("LOCALAPPDATA")
            if appdata:
                appdata_path = Path(appdata)
                paths.extend(
                    [
                        appdata_path / "drone" / "config",
                        appdata_path / "drone" / "config.json",
                    ]
                )
            if localappdata:
                localappdata_path = Path(localappdata)
                paths.extend(
                    [
                        localappdata_path / "drone" / "config",
                        localappdata_path / "drone" / "config.json",
                    ]
                )

        # Server/system-level paths (Linux/Unix servers)
        if system != "Windows":
            paths.extend(
                [
                    Path("/etc/drone/config"),
                    Path("/etc/drone/drone.env"),
                    Path("/etc/drone/.env"),
                    Path("/opt/drone/config"),
                    Path("/opt/drone/.env"),
                    # Drone runner/agent configs
                    Path("/etc/drone-runner-exec/config"),
                    Path("/etc/drone-runner-docker/config"),
                    Path("/etc/drone-runner-ssh/config"),
                ]
            )

        return paths

    def _extract_from_config(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from Drone config file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Try JSON first
        try:
            data = json.loads(content)
            if isinstance(data, dict):
                yield from self._extract_from_dict(data, file_path)
                return
        except json.JSONDecodeError:
            pass

        # Parse key=value format (Drone CLI uses this)
        token_pattern = re.compile(
            r"^(?:DRONE_)?TOKEN\s*=\s*(.+)$", re.MULTILINE | re.IGNORECASE
        )
        for match in token_pattern.finditer(content):
            token = match.group(1).strip().strip('"').strip("'")
            if token:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="token",
                    ),
                )

        # Check for personal tokens
        personal_token_pattern = re.compile(
            r"^(?:DRONE_)?(?:PERSONAL_)?TOKEN\s*=\s*(.+)$", re.MULTILINE | re.IGNORECASE
        )
        for match in personal_token_pattern.finditer(content):
            token = match.group(1).strip().strip('"').strip("'")
            if token:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="personal_token",
                    ),
                )

    def _extract_from_dict(
        self, data: Dict[str, Any], file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from JSON config."""
        # Check for token fields
        for key in ("token", "Token", "TOKEN", "DRONE_TOKEN"):
            token = data.get(key)
            if token and isinstance(token, str):
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="token",
                    ),
                )

        # Check for server-specific tokens
        servers = data.get("servers", {})
        if isinstance(servers, dict):
            for server_name, server_data in servers.items():
                if isinstance(server_data, dict):
                    token = server_data.get("token")
                    if token and isinstance(token, str):
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=f"{server_name}/token",
                            ),
                        )

    def _get_drone_dirs(self) -> list[Path]:
        """Get Drone configuration directories to scan."""
        dirs: list[Path] = []
        system = platform.system()

        # User-level directories
        dirs.extend(
            [
                self._home_dir / ".drone",
                self._home_dir / ".config" / "drone",
            ]
        )

        # XDG config path
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            dirs.append(Path(xdg_config) / "drone")

        if system == "Darwin":
            dirs.append(self._home_dir / "Library" / "Application Support" / "drone")
        elif system == "Windows":
            appdata = os.environ.get("APPDATA")
            localappdata = os.environ.get("LOCALAPPDATA")
            if appdata:
                dirs.append(Path(appdata) / "drone")
            if localappdata:
                dirs.append(Path(localappdata) / "drone")

        # Server/system-level directories
        if system != "Windows":
            dirs.extend(
                [
                    Path("/etc/drone"),
                    Path("/opt/drone"),
                    Path("/etc/drone-runner-exec"),
                    Path("/etc/drone-runner-docker"),
                    Path("/etc/drone-runner-ssh"),
                ]
            )

        return dirs

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Drone CI configuration."""
        for config_path in self._get_drone_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._extract_from_config(config_path)

        # Scan all drone directories
        for drone_dir in self._get_drone_dirs():
            if drone_dir.exists():
                try:
                    for config_file in drone_dir.glob("*"):
                        if config_file.is_file():
                            yield from self._extract_from_config(config_file)
                except (OSError, PermissionError):
                    pass
