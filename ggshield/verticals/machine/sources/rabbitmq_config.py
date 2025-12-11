"""
RabbitMQ secret source.

Scans RabbitMQ configuration for passwords and credentials.
RabbitMQ admin CLI and clients store credentials in config files.

Locations checked:
- Linux/macOS: ~/.rabbitmqadmin.conf, ~/.config/rabbitmq/, ~/.rabbitmq/
- macOS: ~/Library/Application Support/RabbitMQ/
- Windows: %APPDATA%/RabbitMQ/, %LOCALAPPDATA%/RabbitMQ/
- Server: /etc/rabbitmq/, /var/lib/rabbitmq/, /opt/rabbitmq/
- Docker/container paths
"""

import json
import os
import platform
import re
from pathlib import Path
from typing import Any, Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class RabbitMQConfigSource(SecretSource):
    """Collects secrets from RabbitMQ configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.RABBITMQ_CONFIG

    def _get_rabbitmq_paths(self) -> list[Path]:
        """Get RabbitMQ configuration paths for all platforms."""
        paths: list[Path] = []
        system = platform.system()

        # Common Unix paths (Linux/macOS)
        paths.extend(
            [
                self._home_dir / ".rabbitmqadmin.conf",
                self._home_dir / ".config" / "rabbitmq" / "rabbitmqadmin.conf",
                self._home_dir / ".rabbitmq" / "rabbitmqadmin.conf",
            ]
        )

        # XDG config path
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            paths.append(Path(xdg_config) / "rabbitmq" / "rabbitmqadmin.conf")

        if system == "Darwin":
            # macOS-specific paths
            paths.extend(
                [
                    self._home_dir
                    / "Library"
                    / "Application Support"
                    / "RabbitMQ"
                    / "rabbitmqadmin.conf",
                    self._home_dir
                    / "Library"
                    / "Application Support"
                    / "RabbitMQ"
                    / "rabbitmq.conf",
                    # Homebrew installation paths
                    Path("/usr/local/etc/rabbitmq/rabbitmq.conf"),
                    Path("/opt/homebrew/etc/rabbitmq/rabbitmq.conf"),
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
                        appdata_path / "RabbitMQ" / "rabbitmq.conf",
                        appdata_path / "RabbitMQ" / "rabbitmqadmin.conf",
                        appdata_path / "RabbitMQ" / "advanced.config",
                    ]
                )
            if localappdata:
                localappdata_path = Path(localappdata)
                paths.extend(
                    [
                        localappdata_path / "RabbitMQ" / "rabbitmq.conf",
                        localappdata_path / "RabbitMQ" / "rabbitmqadmin.conf",
                    ]
                )
            # Windows default RabbitMQ installation
            paths.extend(
                [
                    Path("C:/ProgramData/RabbitMQ/rabbitmq.conf"),
                    Path("C:/ProgramData/RabbitMQ/advanced.config"),
                ]
            )

        # Server/system-level paths (Linux/Unix servers) - CRITICAL for server environments
        if system != "Windows":
            paths.extend(
                [
                    # Main RabbitMQ config files
                    Path("/etc/rabbitmq/rabbitmq.conf"),
                    Path("/etc/rabbitmq/advanced.config"),
                    Path("/etc/rabbitmq/rabbitmq-env.conf"),
                    Path("/etc/rabbitmq/enabled_plugins"),
                    # Definitions file (contains users/passwords)
                    Path("/etc/rabbitmq/definitions.json"),
                    Path("/etc/rabbitmq/rabbitmq_definitions.json"),
                    # Docker/container common paths
                    Path("/var/lib/rabbitmq/rabbitmq.conf"),
                    Path("/var/lib/rabbitmq/definitions.json"),
                    # Optional installation paths
                    Path("/opt/rabbitmq/etc/rabbitmq/rabbitmq.conf"),
                    Path("/opt/rabbitmq/etc/rabbitmq/advanced.config"),
                ]
            )

        return paths

    def _extract_from_config(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from RabbitMQ config file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        current_section = "default"

        for line in content.splitlines():
            line = line.strip()

            # Skip comments and empty lines
            if not line or line.startswith("#") or line.startswith(";"):
                continue

            # Check for section headers [section_name]
            section_match = re.match(r"^\[([^\]]+)\]$", line)
            if section_match:
                current_section = section_match.group(1)
                continue

            # Parse key = value
            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip().lower()
                value = value.strip().strip('"').strip("'")

                if not value:
                    continue

                # Check for password
                if key == "password":
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{current_section}/password",
                        ),
                    )

                # Check for default_pass
                elif key in ("default_pass", "default_user_password"):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{current_section}/default_password",
                        ),
                    )

                # Check for Erlang cookie (authentication token)
                elif key == "erlang_cookie":
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name="erlang_cookie",
                        ),
                    )

    def _extract_from_erlang_cookie(
        self, cookie_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract the Erlang cookie used for node authentication."""
        try:
            content = cookie_path.read_text(encoding="utf-8", errors="ignore").strip()
        except (OSError, PermissionError):
            return

        if content:
            yield GatheredSecret(
                value=content,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(cookie_path),
                    secret_name="erlang_cookie",
                ),
            )

    def _extract_from_definitions(
        self, definitions_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from RabbitMQ definitions JSON file.

        Definitions files contain exported users, passwords, and other credentials.
        """
        try:
            content = definitions_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Extract user passwords from definitions
        users = data.get("users", [])
        if isinstance(users, list):
            for user in users:
                if isinstance(user, dict):
                    password_hash = user.get("password_hash")
                    password = user.get("password")
                    username = user.get("name", "unknown")

                    if password and isinstance(password, str):
                        yield GatheredSecret(
                            value=password,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(definitions_path),
                                secret_name=f"user/{username}/password",
                            ),
                        )
                    elif password_hash and isinstance(password_hash, str):
                        yield GatheredSecret(
                            value=password_hash,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(definitions_path),
                                secret_name=f"user/{username}/password_hash",
                            ),
                        )

        # Extract parameters that may contain secrets
        parameters = data.get("parameters", [])
        if isinstance(parameters, list):
            for param in parameters:
                if isinstance(param, dict):
                    yield from self._scan_param_for_secrets(param, definitions_path)

    def _scan_param_for_secrets(
        self, param: dict[str, Any], file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Scan a parameter dict for secret values."""
        secret_keys = {"password", "secret", "token", "api_key", "credential"}
        value = param.get("value", {})
        if isinstance(value, dict):
            for key, val in value.items():
                if isinstance(val, str) and any(
                    sk in key.lower() for sk in secret_keys
                ):
                    yield GatheredSecret(
                        value=val,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"parameter/{key}",
                        ),
                    )

    def _get_erlang_cookie_paths(self) -> list[Path]:
        """Get Erlang cookie paths for all platforms."""
        paths: list[Path] = []
        system = platform.system()

        # User home cookie
        paths.append(self._home_dir / ".erlang.cookie")

        if system == "Windows":
            # Windows Erlang cookie locations
            appdata = os.environ.get("APPDATA")
            userprofile = os.environ.get("USERPROFILE")
            if userprofile:
                paths.append(Path(userprofile) / ".erlang.cookie")
            if appdata:
                paths.append(Path(appdata) / ".erlang.cookie")
            # System-level Windows path
            paths.append(Path("C:/Windows/.erlang.cookie"))
            paths.append(Path("C:/Users/Default/.erlang.cookie"))
        else:
            # Linux/macOS server paths
            paths.extend(
                [
                    Path("/var/lib/rabbitmq/.erlang.cookie"),
                    Path("/opt/rabbitmq/.erlang.cookie"),
                    # Root user cookie (for system services)
                    Path("/root/.erlang.cookie"),
                ]
            )

        return paths

    def _get_rabbitmq_dirs(self) -> list[Path]:
        """Get RabbitMQ configuration directories to scan."""
        dirs: list[Path] = []
        system = platform.system()

        # User-level directories
        dirs.extend(
            [
                self._home_dir / ".rabbitmq",
                self._home_dir / ".config" / "rabbitmq",
            ]
        )

        # XDG config path
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            dirs.append(Path(xdg_config) / "rabbitmq")

        if system == "Darwin":
            dirs.extend(
                [
                    self._home_dir / "Library" / "Application Support" / "RabbitMQ",
                    Path("/usr/local/etc/rabbitmq"),
                    Path("/opt/homebrew/etc/rabbitmq"),
                ]
            )
        elif system == "Windows":
            appdata = os.environ.get("APPDATA")
            localappdata = os.environ.get("LOCALAPPDATA")
            if appdata:
                dirs.append(Path(appdata) / "RabbitMQ")
            if localappdata:
                dirs.append(Path(localappdata) / "RabbitMQ")
            dirs.append(Path("C:/ProgramData/RabbitMQ"))

        # Server/system-level directories
        if system != "Windows":
            dirs.extend(
                [
                    Path("/etc/rabbitmq"),
                    Path("/var/lib/rabbitmq"),
                    Path("/opt/rabbitmq/etc/rabbitmq"),
                ]
            )

        return dirs

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from RabbitMQ configuration."""
        for config_path in self._get_rabbitmq_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._extract_from_config(config_path)

        # Check for Erlang cookie (platform-aware)
        for cookie_path in self._get_erlang_cookie_paths():
            if cookie_path.exists():
                yield from self._extract_from_erlang_cookie(cookie_path)

        # Scan all RabbitMQ directories
        for rabbitmq_dir in self._get_rabbitmq_dirs():
            if rabbitmq_dir.exists():
                try:
                    # Scan .conf files
                    for config_file in rabbitmq_dir.glob("*.conf"):
                        if config_file.is_file():
                            yield from self._extract_from_config(config_file)
                    # Scan .config files (Erlang format)
                    for config_file in rabbitmq_dir.glob("*.config"):
                        if config_file.is_file():
                            yield from self._extract_from_config(config_file)
                    # Scan definitions files (JSON with users/passwords)
                    for json_file in rabbitmq_dir.glob("*.json"):
                        if json_file.is_file():
                            yield from self._extract_from_definitions(json_file)
                except (OSError, PermissionError):
                    pass
