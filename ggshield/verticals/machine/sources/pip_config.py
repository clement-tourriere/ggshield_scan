"""
Pip configuration file secret source.

Scans pip configuration files for credentials embedded in index URLs.

Locations checked:
- Linux: ~/.config/pip/pip.conf (XDG config)
- Linux: ~/.pip/pip.conf (legacy user config)
- Linux server: /etc/pip.conf (site-wide legacy)
- Linux server: /etc/pip/pip.conf (site-wide XDG)
- Linux server: /etc/xdg/pip/pip.conf (XDG system config)
- macOS: ~/.config/pip/pip.conf (XDG config)
- macOS: ~/.pip/pip.conf (legacy user config)
- macOS: /Library/Application Support/pip/pip.conf (system-wide)
- Windows: %APPDATA%/pip/pip.ini (user config)
- Windows: %PROGRAMDATA%/pip/pip.ini (system-wide)
"""

import configparser
import re
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    get_programdata,
    is_macos,
    is_windows,
)


class PipConfigSource(SecretSource):
    """Collects secrets from pip configuration files."""

    # Pattern to match credentials in URLs: https://user:password@host/path
    URL_CREDENTIAL_PATTERN = re.compile(r"://([^:]+):([^@]+)@")

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize pip config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.PIP_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all pip config file paths to check."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "pip" / "pip.ini")
            # System-wide config on Windows
            programdata = get_programdata()
            if programdata:
                paths.append(programdata / "pip" / "pip.ini")
        elif is_macos():
            # XDG user location
            paths.append(self._home_dir / ".config" / "pip" / "pip.conf")
            # Legacy user location
            paths.append(self._home_dir / ".pip" / "pip.conf")
            # System-wide config on macOS
            paths.append(Path("/Library/Application Support/pip/pip.conf"))
        else:
            # Linux - XDG user location
            paths.append(self._home_dir / ".config" / "pip" / "pip.conf")
            # Legacy user location
            paths.append(self._home_dir / ".pip" / "pip.conf")
            # Site-wide configs (Linux servers)
            paths.append(Path("/etc/pip.conf"))
            paths.append(Path("/etc/pip/pip.conf"))
            paths.append(Path("/etc/xdg/pip/pip.conf"))

        return paths

    def _extract_credentials_from_url(
        self, url: str, config_path: Path, field_name: str
    ) -> Iterator[GatheredSecret]:
        """Extract credentials from a URL with embedded auth."""
        match = self.URL_CREDENTIAL_PATTERN.search(url)
        if match:
            password = match.group(2)
            if password and len(password) >= 5:
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name=field_name,
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from pip configuration files.

        Extracts credentials from:
        - index-url settings with embedded credentials
        - extra-index-url settings with embedded credentials
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            config = configparser.ConfigParser()
            try:
                config.read_string(content)
            except configparser.Error:
                continue

            # Check global section for index URLs
            for section in config.sections():
                for key in ("index-url", "extra-index-url"):
                    if config.has_option(section, key):
                        url = config.get(section, key)
                        yield from self._extract_credentials_from_url(
                            url, config_path, f"{section}/{key}"
                        )

            # Also check DEFAULT section
            if config.defaults():
                for key in ("index-url", "extra-index-url"):
                    if key in config.defaults():
                        url = config.defaults()[key]
                        yield from self._extract_credentials_from_url(
                            url, config_path, f"DEFAULT/{key}"
                        )
