"""
Confluent/Kafka secret source.

Scans Confluent CLI and Kafka client configuration for API keys and passwords.
Confluent provides managed Kafka services.

Locations checked:
- Linux/macOS: ~/.confluent/, ~/.config/confluent/, ~/.kafka/, ~/.ccloud/
- macOS: ~/Library/Application Support/confluent/
- Windows: %APPDATA%/confluent/, %LOCALAPPDATA%/confluent/
- Server: /etc/kafka/, /etc/confluent/, /opt/kafka/config/, /opt/confluent/
- Kafka broker configs: server.properties, connect configs, schema registry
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


class ConfluentConfigSource(SecretSource):
    """Collects secrets from Confluent/Kafka configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CONFLUENT_CONFIG

    def _get_confluent_dirs(self) -> list[Path]:
        """Get Confluent configuration directories for all platforms."""
        dirs: list[Path] = []
        system = platform.system()

        # Common Unix paths (Linux/macOS)
        dirs.extend(
            [
                self._home_dir / ".confluent",
                self._home_dir / ".config" / "confluent",
                self._home_dir / ".ccloud",  # Legacy Confluent Cloud CLI
                self._home_dir / ".kafka",
                self._home_dir / ".config" / "kafka",
            ]
        )

        # XDG config path
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            xdg_path = Path(xdg_config)
            dirs.extend(
                [
                    xdg_path / "confluent",
                    xdg_path / "kafka",
                ]
            )

        if system == "Darwin":
            # macOS-specific paths
            dirs.extend(
                [
                    self._home_dir / "Library" / "Application Support" / "confluent",
                    self._home_dir / "Library" / "Application Support" / "kafka",
                    # Homebrew installation paths
                    Path("/usr/local/etc/kafka"),
                    Path("/opt/homebrew/etc/kafka"),
                ]
            )
        elif system == "Windows":
            # Windows-specific paths
            appdata = os.environ.get("APPDATA")
            localappdata = os.environ.get("LOCALAPPDATA")
            if appdata:
                appdata_path = Path(appdata)
                dirs.extend(
                    [
                        appdata_path / "confluent",
                        appdata_path / "kafka",
                        appdata_path / "Confluent",
                    ]
                )
            if localappdata:
                localappdata_path = Path(localappdata)
                dirs.extend(
                    [
                        localappdata_path / "confluent",
                        localappdata_path / "kafka",
                    ]
                )

        # Server/system-level paths (Linux/Unix servers) - CRITICAL for Kafka servers
        if system != "Windows":
            dirs.extend(
                [
                    # Standard Kafka installation paths
                    Path("/etc/kafka"),
                    Path("/etc/confluent"),
                    Path("/opt/kafka/config"),
                    Path("/opt/confluent/etc/kafka"),
                    Path("/opt/confluent/etc/schema-registry"),
                    Path("/opt/confluent/etc/kafka-connect"),
                    # Kafka broker config directories
                    Path("/var/lib/kafka"),
                    Path("/var/lib/confluent"),
                    # Common Confluent Platform paths
                    Path("/etc/confluent-control-center"),
                    Path("/etc/confluent-kafka-rest"),
                    Path("/etc/schema-registry"),
                    Path("/etc/kafka-connect"),
                    # Docker/container common paths
                    Path("/etc/kafka/secrets"),
                    Path("/etc/confluent/docker"),
                ]
            )

        return dirs

    def _extract_from_json(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from JSON config file."""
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

        yield from self._scan_dict(data, file_path)

    def _scan_dict(
        self, data: Dict[str, Any], file_path: Path, prefix: str = ""
    ) -> Iterator[GatheredSecret]:
        """Recursively scan dictionary for secrets."""
        secret_keys = {
            "api_key",
            "api_secret",
            "apikey",
            "apisecret",
            "secret",
            "password",
            "token",
            "auth_token",
            "sasl_password",
            "sasl.password",
        }

        for key, value in data.items():
            full_key = f"{prefix}/{key}" if prefix else key
            key_lower = key.lower().replace(".", "_").replace("-", "_")

            if isinstance(value, dict):
                yield from self._scan_dict(value, file_path, full_key)
            elif isinstance(value, str) and value:
                if key_lower in secret_keys or any(
                    sk in key_lower for sk in ("secret", "password", "token", "key")
                ):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=full_key,
                        ),
                    )

    def _extract_from_properties(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from Java properties file (Kafka client format)."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        for line in content.splitlines():
            line = line.strip()

            # Skip comments and empty lines
            if not line or line.startswith("#") or line.startswith("!"):
                continue

            # Parse key=value or key:value
            match = re.match(r"^([^=:]+)[=:](.*)$", line)
            if not match:
                continue

            key = match.group(1).strip()
            value = match.group(2).strip()

            if not value:
                continue

            key_lower = key.lower()

            # Check for password/secret fields
            if any(
                secret_key in key_lower
                for secret_key in ("password", "secret", "token", "api.key")
            ):
                yield GatheredSecret(
                    value=value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=key,
                    ),
                )

            # Check for SASL JAAS config (contains credentials inline)
            if "sasl.jaas.config" in key_lower:
                # Extract password from JAAS config
                jaas_password_match = re.search(r'password=["\']?([^"\'\s;]+)', value)
                if jaas_password_match:
                    yield GatheredSecret(
                        value=jaas_password_match.group(1),
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name="sasl_password",
                        ),
                    )

    def _get_server_config_files(self) -> list[Path]:
        """Get server-specific Kafka/Confluent config files."""
        paths: list[Path] = []
        system = platform.system()

        if system != "Windows":
            paths.extend(
                [
                    # Kafka broker configs
                    Path("/etc/kafka/server.properties"),
                    Path("/opt/kafka/config/server.properties"),
                    Path("/opt/confluent/etc/kafka/server.properties"),
                    # Zookeeper configs
                    Path("/etc/kafka/zookeeper.properties"),
                    Path("/opt/kafka/config/zookeeper.properties"),
                    # Schema Registry
                    Path("/etc/schema-registry/schema-registry.properties"),
                    Path(
                        "/opt/confluent/etc/schema-registry/schema-registry.properties"
                    ),
                    # Kafka Connect
                    Path("/etc/kafka-connect/connect-distributed.properties"),
                    Path("/etc/kafka-connect/connect-standalone.properties"),
                    Path(
                        "/opt/confluent/etc/kafka-connect/connect-distributed.properties"
                    ),
                    # REST Proxy
                    Path("/etc/kafka-rest/kafka-rest.properties"),
                    Path("/opt/confluent/etc/kafka-rest/kafka-rest.properties"),
                    # Control Center
                    Path("/etc/confluent-control-center/control-center.properties"),
                    # ksqlDB
                    Path("/etc/ksqldb/ksql-server.properties"),
                    Path("/opt/confluent/etc/ksqldb/ksql-server.properties"),
                    # Client configs (often contain credentials)
                    Path("/etc/kafka/client.properties"),
                    Path("/etc/kafka/producer.properties"),
                    Path("/etc/kafka/consumer.properties"),
                    Path("/opt/kafka/config/client.properties"),
                    # JAAS configs (contain credentials)
                    Path("/etc/kafka/kafka_server_jaas.conf"),
                    Path("/etc/kafka/kafka_client_jaas.conf"),
                    Path("/opt/kafka/config/kafka_server_jaas.conf"),
                ]
            )

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Confluent/Kafka configuration."""
        # Scan directory-based configs
        for config_dir in self._get_confluent_dirs():
            if not config_dir.exists():
                continue

            try:
                # Scan JSON files
                for json_file in config_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._extract_from_json(json_file)

                # Scan properties files
                for props_file in config_dir.rglob("*.properties"):
                    if props_file.is_file():
                        yield from self._extract_from_properties(props_file)

                # Scan JAAS config files (contain credentials)
                for jaas_file in config_dir.rglob("*.conf"):
                    if jaas_file.is_file():
                        yield from self._extract_from_properties(jaas_file)

                # Check specific config files
                for config_name in ("config", "credentials", "client"):
                    config_file = config_dir / config_name
                    if config_file.exists() and config_file.is_file():
                        yield from self._extract_from_properties(config_file)
            except (OSError, PermissionError):
                continue

        # Scan server-specific config files
        for config_file in self._get_server_config_files():
            if config_file.exists() and config_file.is_file():
                try:
                    yield from self._extract_from_properties(config_file)
                except (OSError, PermissionError):
                    continue
