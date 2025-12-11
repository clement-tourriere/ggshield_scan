"""
Maven settings secret source.

Scans Maven settings.xml for repository credentials.
Locations checked:
- ~/.m2/settings.xml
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


class MavenSettingsSource(SecretSource):
    """Collects secrets from Maven settings.xml."""

    # Pattern to match password in XML
    PASSWORD_PATTERN = re.compile(r"<password>([^<]+)</password>")
    # Pattern to match server ID for context
    SERVER_PATTERN = re.compile(
        r"<server>\s*<id>([^<]+)</id>.*?<password>([^<]+)</password>",
        re.DOTALL,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Maven settings source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.MAVEN_SETTINGS

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Maven settings.xml.

        Extracts server passwords from settings.xml.
        """
        settings_path = self._home_dir / ".m2" / "settings.xml"
        if not settings_path.exists() or not settings_path.is_file():
            return

        try:
            content = settings_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_passwords = set()

        # Try to match server ID with password for better context
        for match in self.SERVER_PATTERN.finditer(content):
            server_id = match.group(1)
            password = match.group(2).strip()

            # Skip encrypted passwords (Maven encrypted format)
            if password.startswith("{") and password.endswith("}"):
                continue

            if password and password not in seen_passwords:
                seen_passwords.add(password)
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(settings_path),
                        secret_name=f"servers/{server_id}/password",
                    ),
                )

        # Fallback: match any remaining passwords without server context
        for match in self.PASSWORD_PATTERN.finditer(content):
            password = match.group(1).strip()

            if password.startswith("{") and password.endswith("}"):
                continue

            if password and password not in seen_passwords:
                seen_passwords.add(password)
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(settings_path),
                        secret_name="password",
                    ),
                )
