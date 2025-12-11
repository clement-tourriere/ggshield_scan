"""
DigitalOcean CLI (doctl) secret source.

Scans DigitalOcean CLI configuration for API tokens.

Locations checked:
- Linux: ~/.config/doctl/config.yaml (XDG config)
- macOS: ~/.config/doctl/config.yaml (XDG config)
- Windows: %APPDATA%/doctl/config.yaml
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
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class DigitalOceanConfigSource(SecretSource):
    """Collects secrets from DigitalOcean CLI configuration."""

    # Pattern to match access-token in YAML
    TOKEN_PATTERN = re.compile(r"access-token:\s*['\"]?([^'\"'\n]+)['\"]?")

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize DigitalOcean config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.DIGITALOCEAN_CONFIG

    def _get_config_path(self) -> Path:
        """Get the doctl config path based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / "doctl" / "config.yaml"
        return self._home_dir / ".config" / "doctl" / "config.yaml"

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from DigitalOcean CLI configuration.

        Extracts API access tokens from config.yaml.
        """
        config_path = self._get_config_path()
        if not config_path.exists() or not config_path.is_file():
            return

        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_tokens = set()

        for match in self.TOKEN_PATTERN.finditer(content):
            token = match.group(1).strip()
            if token and token not in seen_tokens:
                seen_tokens.add(token)
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="access-token",
                    ),
                )
