"""
Fly.io CLI configuration secret source.

Scans Fly.io CLI configuration for access tokens.

Locations checked:
- Linux: ~/.fly/config.yml
- macOS: ~/.fly/config.yml
- Windows: %APPDATA%/fly/config.yml
"""

import re
from pathlib import Path
from typing import Iterator, List, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class FlyConfigSource(SecretSource):
    """Collects secrets from Fly.io CLI configuration."""

    # Pattern to match access_token in YAML
    ACCESS_TOKEN_PATTERN = re.compile(
        r"^\s*access_token\s*:\s*['\"]?([^'\"#\n]+)['\"]?",
        re.MULTILINE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Fly.io config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.FLY_CONFIG

    def _get_config_paths(self) -> List[Path]:
        """Get all possible Fly.io config paths for the current platform."""
        paths: List[Path] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "fly" / "config.yml")

        # Linux/macOS path (also fallback for Windows if APPDATA not set)
        paths.append(self._home_dir / ".fly" / "config.yml")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Fly.io CLI configuration.

        Extracts access tokens from config.yml.
        """
        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_config_file(config_path)

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Fly.io config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        for match in self.ACCESS_TOKEN_PATTERN.finditer(content):
            token = match.group(1).strip()
            if token:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="access_token",
                    ),
                )
                break  # Only one access_token expected
