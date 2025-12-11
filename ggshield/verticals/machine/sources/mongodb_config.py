"""
MongoDB configuration secret source.

Scans MongoDB shell and tools configuration for credentials.

Locations checked:
- ~/.mongoshrc.js (mongosh config with potential connection strings)
- ~/.mongodb/config (legacy mongo shell config)
- ~/.mongosh/ directory (mongosh history and config)
"""

import re
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class MongoDBConfigSource(SecretSource):
    """Collects secrets from MongoDB configuration files."""

    # Pattern to match MongoDB connection strings with credentials
    # mongodb://user:password@host:port/db or mongodb+srv://user:password@host/db
    CONNECTION_STRING_PATTERN = re.compile(
        r"mongodb(?:\+srv)?://[^:]+:([^@]+)@[^\s\"'`]+"
    )

    # Pattern to match password assignments in JS config
    PASSWORD_PATTERN = re.compile(
        r"(?:password|pwd)\s*[=:]\s*['\"]([^'\"]+)['\"]", re.IGNORECASE
    )

    # Maximum file size (1MB)
    MAX_FILE_SIZE = 1024 * 1024

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize MongoDB config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.MONGODB_CONFIG

    def _get_config_files(self) -> list[Path]:
        """Get all MongoDB config file paths to check."""
        paths = [
            self._home_dir / ".mongoshrc.js",
            self._home_dir / ".mongorc.js",  # Legacy
            self._home_dir / ".mongodb" / "config",
        ]

        # Check mongosh directory for additional files
        mongosh_dir = self._home_dir / ".mongosh"
        if mongosh_dir.exists() and mongosh_dir.is_dir():
            try:
                for f in mongosh_dir.iterdir():
                    if f.is_file() and f.suffix in (".js", ".json", ""):
                        paths.append(f)
            except (OSError, PermissionError):
                pass

        return paths

    def _scan_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a config file for MongoDB credentials."""
        try:
            stat = config_path.stat()
            if stat.st_size > self.MAX_FILE_SIZE:
                return
        except (OSError, PermissionError):
            return

        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_secrets = set()

        # Extract passwords from connection strings
        for match in self.CONNECTION_STRING_PATTERN.finditer(content):
            password = match.group(1)
            if password and password not in seen_secrets:
                # URL decode common patterns
                password = password.replace("%40", "@").replace("%3A", ":")
                seen_secrets.add(password)
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="connection_string_password",
                    ),
                )

        # Extract password assignments
        for match in self.PASSWORD_PATTERN.finditer(content):
            password = match.group(1)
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

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from MongoDB configuration files.

        Extracts passwords from connection strings and config files.
        """
        for config_path in self._get_config_files():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_file(config_path)
