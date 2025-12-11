"""
dbt (data build tool) configuration secret source.

Scans dbt profiles for database credentials.
Locations checked:
- ~/.dbt/profiles.yml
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


class DbtConfigSource(SecretSource):
    """Collects secrets from dbt profiles configuration."""

    # Patterns to match secrets in YAML (simple regex-based parsing)
    SECRET_PATTERNS = [
        (
            re.compile(r"^\s*password:\s*['\"]?([^'\"#\n]+)['\"]?", re.MULTILINE),
            "password",
        ),
        (re.compile(r"^\s*token:\s*['\"]?([^'\"#\n]+)['\"]?", re.MULTILINE), "token"),
        (
            re.compile(
                r"^\s*private_key_passphrase:\s*['\"]?([^'\"#\n]+)['\"]?", re.MULTILINE
            ),
            "private_key_passphrase",
        ),
        (
            re.compile(r"^\s*api_key:\s*['\"]?([^'\"#\n]+)['\"]?", re.MULTILINE),
            "api_key",
        ),
        (
            re.compile(r"^\s*access_token:\s*['\"]?([^'\"#\n]+)['\"]?", re.MULTILINE),
            "access_token",
        ),
    ]

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize dbt config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.DBT_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from dbt profiles.yml.

        Extracts database passwords, tokens, and API keys.
        """
        profiles_path = self._home_dir / ".dbt" / "profiles.yml"
        if not profiles_path.exists() or not profiles_path.is_file():
            return

        try:
            content = profiles_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_secrets = set()

        for pattern, field_name in self.SECRET_PATTERNS:
            for match in pattern.finditer(content):
                secret = match.group(1).strip()
                # Skip environment variable references and placeholders
                if secret and secret not in seen_secrets:
                    if not secret.startswith("{{") and not secret.startswith("$"):
                        seen_secrets.add(secret)
                        yield GatheredSecret(
                            value=secret,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(profiles_path),
                                secret_name=field_name,
                            ),
                        )
