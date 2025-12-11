"""
Databricks CLI secret source.

Scans Databricks CLI configuration for access tokens.
Locations checked:
- ~/.databrickscfg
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


class DatabricksConfigSource(SecretSource):
    """Collects secrets from Databricks CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Databricks config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.DATABRICKS_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Databricks CLI configuration.

        Extracts access tokens from .databrickscfg (INI format).
        """
        config_path = self._home_dir / ".databrickscfg"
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
            # Check for token
            if config.has_option(section, "token"):
                token = config.get(section, "token")
                if token:
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"{section}/token",
                        ),
                    )

            # Check for password (basic auth)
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
