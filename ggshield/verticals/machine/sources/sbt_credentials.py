"""
SBT (Scala Build Tool) credentials secret source.

Scans SBT credential files for repository passwords.
Locations checked:
- ~/.sbt/credentials
- ~/.sbt/.credentials
- ~/.sbt/1.0/credentials.sbt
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


class SbtCredentialsSource(SecretSource):
    """Collects secrets from SBT credential files."""

    # Pattern to match password in SBT credentials format
    # Format: password=value or password = value
    PASSWORD_PATTERN = re.compile(r"^\s*password\s*=\s*(.+)$", re.MULTILINE)

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize SBT credentials source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SBT_CREDENTIALS

    def _get_credential_paths(self) -> list[Path]:
        """Get all SBT credential file paths to check."""
        sbt_dir = self._home_dir / ".sbt"
        return [
            sbt_dir / "credentials",
            sbt_dir / ".credentials",
            sbt_dir / "1.0" / "credentials.sbt",
            sbt_dir / "0.13" / "credentials.sbt",
        ]

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from SBT credential files.

        Extracts passwords from credentials files.
        """
        seen_passwords = set()

        for creds_path in self._get_credential_paths():
            if not creds_path.exists() or not creds_path.is_file():
                continue

            try:
                content = creds_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            for match in self.PASSWORD_PATTERN.finditer(content):
                password = match.group(1).strip().strip("\"'")

                if password and password not in seen_passwords:
                    seen_passwords.add(password)
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(creds_path),
                            secret_name="password",
                        ),
                    )
