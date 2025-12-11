"""
Supabase CLI secret source.

Scans Supabase CLI configuration for access tokens.
Locations checked:
- Linux: ~/.config/supabase/config.toml
- macOS: ~/.config/supabase/config.toml
- Windows: %APPDATA%/supabase/config.toml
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


class SupabaseConfigSource(SecretSource):
    """Collects secrets from Supabase CLI configuration."""

    # Pattern to match access_token in TOML
    TOKEN_PATTERN = re.compile(r'access_token\s*=\s*["\']?([^"\'"\n]+)["\']?')

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Supabase config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SUPABASE_CONFIG

    def _get_config_paths(self) -> List[Path]:
        """Get all possible Supabase config paths for the current platform."""
        paths: List[Path] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "supabase" / "config.toml")

        # Linux/macOS path (also fallback for Windows if APPDATA not set)
        paths.append(self._home_dir / ".config" / "supabase" / "config.toml")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Supabase CLI configuration.

        Extracts access tokens from config.toml.
        """
        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_config_file(config_path)

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Supabase config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Extract access_token using regex (simple TOML parsing)
        for match in self.TOKEN_PATTERN.finditer(content):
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
