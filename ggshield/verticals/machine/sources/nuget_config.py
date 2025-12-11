"""
NuGet (.NET) configuration secret source.

Scans NuGet configuration for package source credentials.

Locations checked:
- Windows: %APPDATA%/NuGet/NuGet.Config
- macOS: ~/.nuget/NuGet/NuGet.Config
- Linux: ~/.nuget/NuGet/NuGet.Config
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


class NuGetConfigSource(SecretSource):
    """Collects secrets from NuGet configuration."""

    # Pattern to match password in XML (ClearTextPassword or Password)
    PASSWORD_PATTERN = re.compile(
        r"<add\s+key=['\"](?:ClearTextPassword|Password)['\"]"
        r"\s+value=['\"]([^'\"]+)['\"]",
        re.IGNORECASE,
    )

    # Pattern to match API key
    API_KEY_PATTERN = re.compile(
        r"<(?:apikey|apikeys).*?value=['\"]([^'\"]+)['\"]",
        re.IGNORECASE | re.DOTALL,
    )

    # Pattern to match packageSourceCredentials section
    CREDENTIALS_SECTION_PATTERN = re.compile(
        r"<packageSourceCredentials>(.*?)</packageSourceCredentials>",
        re.IGNORECASE | re.DOTALL,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize NuGet config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.NUGET_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all NuGet config file paths to check."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "NuGet" / "NuGet.Config")
        else:
            paths.append(self._home_dir / ".nuget" / "NuGet" / "NuGet.Config")

        # Also check lowercase variant
        paths.append(self._home_dir / ".nuget" / "nuget" / "nuget.config")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from NuGet configuration.

        Extracts passwords and API keys from NuGet.Config (XML format).
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            seen_secrets = set()

            # Extract passwords
            for match in self.PASSWORD_PATTERN.finditer(content):
                password = match.group(1)
                if password and password not in seen_secrets:
                    seen_secrets.add(password)
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="ClearTextPassword",
                        ),
                    )

            # Extract API keys
            for match in self.API_KEY_PATTERN.finditer(content):
                api_key = match.group(1)
                if api_key and api_key not in seen_secrets:
                    seen_secrets.add(api_key)
                    yield GatheredSecret(
                        value=api_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="apiKey",
                        ),
                    )
