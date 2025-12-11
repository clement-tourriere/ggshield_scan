"""
s3cmd configuration secret source.

Scans s3cmd configuration for AWS credentials.
Locations checked:
- ~/.s3cfg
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


class S3cmdConfigSource(SecretSource):
    """Collects secrets from s3cmd configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize s3cmd config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.S3CMD_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from s3cmd configuration.

        Extracts AWS credentials from .s3cfg (INI format).
        """
        config_path = self._home_dir / ".s3cfg"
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

        # Check default section
        if config.has_section("default"):
            # Check for secret_key
            if config.has_option("default", "secret_key"):
                secret_key = config.get("default", "secret_key")
                if secret_key:
                    yield GatheredSecret(
                        value=secret_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="secret_key",
                        ),
                    )

            # Check for gpg_passphrase
            if config.has_option("default", "gpg_passphrase"):
                passphrase = config.get("default", "gpg_passphrase")
                if passphrase:
                    yield GatheredSecret(
                        value=passphrase,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="gpg_passphrase",
                        ),
                    )
