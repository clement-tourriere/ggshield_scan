"""
Oracle Cloud Infrastructure (OCI) CLI secret source.

Scans OCI CLI configuration for API keys and tokens.
Locations checked:
- ~/.oci/config
- ~/.oci/sessions/*/token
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


class OracleCloudConfigSource(SecretSource):
    """Collects secrets from Oracle Cloud Infrastructure CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize OCI config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ORACLE_CLOUD_CONFIG

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan OCI config file for credentials."""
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
            # Check for security token
            if config.has_option(section, "security_token_file"):
                token_file = config.get(section, "security_token_file")
                if token_file:
                    # Try to read the token file
                    token_path = Path(token_file).expanduser()
                    if token_path.exists():
                        try:
                            token = token_path.read_text(encoding="utf-8").strip()
                            if token:
                                yield GatheredSecret(
                                    value=token,
                                    metadata=SecretMetadata(
                                        source_type=self.source_type,
                                        source_path=str(token_path),
                                        secret_name=f"{section}/security_token",
                                    ),
                                )
                        except (OSError, PermissionError):
                            pass

            # Check for pass_phrase (private key passphrase)
            if config.has_option(section, "pass_phrase"):
                passphrase = config.get(section, "pass_phrase")
                if passphrase:
                    yield GatheredSecret(
                        value=passphrase,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"{section}/pass_phrase",
                        ),
                    )

    def _scan_session_tokens(self, oci_dir: Path) -> Iterator[GatheredSecret]:
        """Scan OCI session token files."""
        sessions_dir = oci_dir / "sessions"
        if not sessions_dir.exists() or not sessions_dir.is_dir():
            return

        try:
            for session_dir in sessions_dir.iterdir():
                if not session_dir.is_dir():
                    continue

                token_file = session_dir / "token"
                if token_file.exists() and token_file.is_file():
                    try:
                        token = token_file.read_text(encoding="utf-8").strip()
                        if token:
                            yield GatheredSecret(
                                value=token,
                                metadata=SecretMetadata(
                                    source_type=self.source_type,
                                    source_path=str(token_file),
                                    secret_name=f"sessions/{session_dir.name}/token",
                                ),
                            )
                    except (OSError, PermissionError):
                        continue
        except (OSError, PermissionError):
            return

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from OCI CLI configuration.

        Extracts security tokens and private key passphrases.
        """
        oci_dir = self._home_dir / ".oci"

        # Scan main config file
        yield from self._scan_config_file(oci_dir / "config")

        # Scan session tokens
        yield from self._scan_session_tokens(oci_dir)
