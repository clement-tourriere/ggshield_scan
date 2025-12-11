"""
ngrok configuration secret source.

Scans ngrok configuration for auth tokens.
ngrok is widely used for exposing local servers.

Locations checked:
- Linux: ~/.config/ngrok/ngrok.yml (ngrok v3 XDG config)
- Linux: ~/.ngrok2/ngrok.yml (ngrok v2 legacy)
- Linux server: /etc/ngrok/ngrok.yml (system-wide agent config)
- Linux server: /opt/ngrok/ngrok.yml (alternative agent install)
- macOS: ~/.config/ngrok/ngrok.yml (ngrok v3)
- macOS: ~/.ngrok2/ngrok.yml (ngrok v2 legacy)
- macOS: /Library/Application Support/ngrok/ngrok.yml (system-wide)
- Windows: %APPDATA%/ngrok/ngrok.yml (ngrok v3)
- Windows: ~/.ngrok2/ngrok.yml (ngrok v2 legacy)
- Windows: %PROGRAMDATA%/ngrok/ngrok.yml (system-wide)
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
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    get_programdata,
    is_macos,
    is_windows,
)


class NgrokConfigSource(SecretSource):
    """Collects secrets from ngrok configuration."""

    # Pattern to match authtoken in YAML
    AUTHTOKEN_PATTERN = re.compile(
        r"^\s*authtoken:\s*['\"]?([a-zA-Z0-9_-]+)['\"]?",
        re.MULTILINE,
    )

    # Pattern to match api_key
    API_KEY_PATTERN = re.compile(
        r"^\s*api_key:\s*['\"]?([a-zA-Z0-9_-]+)['\"]?",
        re.MULTILINE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize ngrok config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.NGROK_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all ngrok config paths to check."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "ngrok" / "ngrok.yml")
            # System-wide config on Windows
            programdata = get_programdata()
            if programdata:
                paths.append(programdata / "ngrok" / "ngrok.yml")
        elif is_macos():
            # ngrok v3 (XDG location)
            paths.append(self._home_dir / ".config" / "ngrok" / "ngrok.yml")
            # System-wide config on macOS
            paths.append(Path("/Library/Application Support/ngrok/ngrok.yml"))
        else:
            # Linux - ngrok v3 (XDG location)
            paths.append(self._home_dir / ".config" / "ngrok" / "ngrok.yml")
            # Server/system-wide paths (Linux)
            paths.append(Path("/etc/ngrok/ngrok.yml"))
            paths.append(Path("/opt/ngrok/ngrok.yml"))

        # ngrok v2 legacy location (all platforms)
        paths.append(self._home_dir / ".ngrok2" / "ngrok.yml")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from ngrok configuration.

        Extracts authtoken and api_key from ngrok.yml.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            # Extract authtoken
            for match in self.AUTHTOKEN_PATTERN.finditer(content):
                token = match.group(1)
                if token:
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="authtoken",
                        ),
                    )
                    break  # Only one authtoken expected

            # Extract api_key
            for match in self.API_KEY_PATTERN.finditer(content):
                key = match.group(1)
                if key:
                    yield GatheredSecret(
                        value=key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="api_key",
                        ),
                    )
                    break
