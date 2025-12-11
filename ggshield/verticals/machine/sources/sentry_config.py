"""
Sentry CLI secret source.

Scans Sentry CLI configuration for authentication tokens.
Locations checked:
- ~/.sentryclirc
- .sentryclirc (project-level, not scanned here)
"""

import configparser
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class SentryConfigSource(SecretSource):
    """Collects secrets from Sentry CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Sentry config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SENTRY_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Sentry CLI configuration.

        Extracts auth tokens from .sentryclirc (INI format).
        """
        config_path = self._home_dir / ".sentryclirc"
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

        # Check auth section
        if config.has_section("auth"):
            # Check for token
            if config.has_option("auth", "token"):
                token = config.get("auth", "token")
                if token:
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="auth/token",
                        ),
                    )

            # Check for api_key (legacy)
            if config.has_option("auth", "api_key"):
                api_key = config.get("auth", "api_key")
                if api_key:
                    yield GatheredSecret(
                        value=api_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="auth/api_key",
                        ),
                    )

        # Check defaults section
        if config.has_section("defaults"):
            for key in ("token", "auth_token"):
                if config.has_option("defaults", key):
                    token = config.get("defaults", key)
                    if token:
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=f"defaults/{key}",
                            ),
                        )
