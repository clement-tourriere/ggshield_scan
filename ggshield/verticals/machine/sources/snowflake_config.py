"""
Snowflake configuration secret source.

Scans Snowflake CLI and connection configuration for credentials.
Locations checked:
- ~/.snowflake/connections.toml
- ~/.snowsql/config
"""

import configparser
import re
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class SnowflakeConfigSource(SecretSource):
    """Collects secrets from Snowflake configuration files."""

    # Pattern to match password in TOML
    PASSWORD_PATTERN = re.compile(r'password\s*=\s*["\']?([^"\'"\n]+)["\']?')
    TOKEN_PATTERN = re.compile(r'token\s*=\s*["\']?([^"\'"\n]+)["\']?')
    PRIVATE_KEY_PATTERN = re.compile(
        r'private_key_passphrase\s*=\s*["\']?([^"\'"\n]+)["\']?'
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Snowflake config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SNOWFLAKE_CONFIG

    def _scan_connections_toml(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan connections.toml for credentials."""
        if not config_path.exists() or not config_path.is_file():
            return

        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_secrets = set()

        # Extract passwords
        for match in self.PASSWORD_PATTERN.finditer(content):
            password = match.group(1).strip()
            if password and password not in seen_secrets:
                seen_secrets.add(password)
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="password",
                    ),
                )

        # Extract tokens
        for match in self.TOKEN_PATTERN.finditer(content):
            token = match.group(1).strip()
            if token and token not in seen_secrets:
                seen_secrets.add(token)
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="token",
                    ),
                )

        # Extract private key passphrases
        for match in self.PRIVATE_KEY_PATTERN.finditer(content):
            passphrase = match.group(1).strip()
            if passphrase and passphrase not in seen_secrets:
                seen_secrets.add(passphrase)
                yield GatheredSecret(
                    value=passphrase,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="private_key_passphrase",
                    ),
                )

    def _scan_snowsql_config(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan SnowSQL config (INI format) for credentials."""
        if not config_path.exists() or not config_path.is_file():
            return

        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        config = configparser.ConfigParser()
        try:
            config.read_string(content)
        except configparser.Error:
            return

        for section in config.sections():
            # Check for password
            if config.has_option(section, "password"):
                password = config.get(section, "password")
                if password:
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"{section}/password",
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Snowflake configuration files.

        Extracts passwords and tokens from connection configs.
        """
        # Scan connections.toml
        connections_path = self._home_dir / ".snowflake" / "connections.toml"
        yield from self._scan_connections_toml(connections_path)

        # Scan SnowSQL config
        snowsql_path = self._home_dir / ".snowsql" / "config"
        yield from self._scan_snowsql_config(snowsql_path)
