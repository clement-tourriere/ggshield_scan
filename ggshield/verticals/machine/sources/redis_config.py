"""
Redis configuration and history secret source.

Scans Redis-related files for credentials:
- ~/.rediscli_history - Redis CLI command history (may contain AUTH commands)
- ~/.redis/credentials - Redis credentials file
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


class RedisConfigSource(SecretSource):
    """Collects secrets from Redis configuration and history files."""

    # Pattern to match AUTH commands in history
    # AUTH password or AUTH username password
    AUTH_PATTERN = re.compile(
        r"^\s*AUTH\s+(?:(\S+)\s+)?(\S+)\s*$",
        re.IGNORECASE,
    )

    # Pattern to match CONFIG SET requirepass
    CONFIG_SET_PATTERN = re.compile(
        r"^\s*CONFIG\s+SET\s+(?:requirepass|masterauth)\s+['\"]?(\S+)['\"]?\s*$",
        re.IGNORECASE,
    )

    # Maximum file size (1MB)
    MAX_FILE_SIZE = 1024 * 1024

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Redis config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.REDIS_CONFIG

    def _scan_history_file(self, history_path: Path) -> Iterator[GatheredSecret]:
        """Scan Redis CLI history for AUTH commands."""
        if not history_path.exists() or not history_path.is_file():
            return

        try:
            stat = history_path.stat()
            if stat.st_size > self.MAX_FILE_SIZE:
                return
        except (OSError, PermissionError):
            return

        try:
            content = history_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_passwords = set()

        for line_num, line in enumerate(content.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue

            # Check for AUTH command
            auth_match = self.AUTH_PATTERN.match(line)
            if auth_match:
                # AUTH password or AUTH username password
                password = auth_match.group(2)
                if password and password not in seen_passwords:
                    seen_passwords.add(password)
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(history_path),
                            secret_name=f"AUTH_line_{line_num}",
                        ),
                    )

            # Check for CONFIG SET requirepass
            config_match = self.CONFIG_SET_PATTERN.match(line)
            if config_match:
                password = config_match.group(1)
                if password and password not in seen_passwords:
                    seen_passwords.add(password)
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(history_path),
                            secret_name=f"CONFIG_SET_line_{line_num}",
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Redis configuration and history files.

        Extracts:
        - AUTH passwords from .rediscli_history
        - Passwords from CONFIG SET commands
        """
        # Scan Redis CLI history
        history_path = self._home_dir / ".rediscli_history"
        yield from self._scan_history_file(history_path)

        # Also check alternative location
        alt_history = self._home_dir / ".redis_history"
        yield from self._scan_history_file(alt_history)
