"""
Conan (C++ package manager) secret source.

Scans Conan configuration for remote credentials.
Locations checked:
- ~/.conan/remotes.json
- ~/.conan2/remotes.json
"""

import json
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class ConanConfigSource(SecretSource):
    """Collects secrets from Conan package manager configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Conan config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CONAN_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all Conan config paths to check."""
        return [
            self._home_dir / ".conan" / "remotes.json",
            self._home_dir / ".conan2" / "remotes.json",
        ]

    def _scan_remotes_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan remotes.json for credentials."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check remotes section
        remotes = data.get("remotes", [])
        if isinstance(remotes, list):
            for remote in remotes:
                if not isinstance(remote, dict):
                    continue

                remote_name = remote.get("name", "unknown")

                # Check for token
                token = remote.get("token")
                if token and isinstance(token, str):
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"remotes/{remote_name}/token",
                        ),
                    )

                # Check for password
                password = remote.get("password")
                if password and isinstance(password, str):
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"remotes/{remote_name}/password",
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Conan configuration.

        Extracts remote credentials from remotes.json.
        """
        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_remotes_file(config_path)
