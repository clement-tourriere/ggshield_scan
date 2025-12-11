"""
Poetry (Python package manager) secret source.

Scans Poetry configuration for repository credentials.

Locations checked:
- Linux: ~/.config/pypoetry/auth.toml (XDG config)
- Linux server: /etc/pypoetry/auth.toml (system-wide)
- Linux server: /root/.config/pypoetry/auth.toml (root user)
- macOS: ~/.config/pypoetry/auth.toml (XDG config)
- macOS: ~/Library/Application Support/pypoetry/auth.toml (App Support)
- Windows: %APPDATA%/pypoetry/auth.toml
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
    is_macos,
    is_windows,
)


class PoetryConfigSource(SecretSource):
    """Collects secrets from Poetry configuration."""

    # Pattern to match password and token in TOML
    PASSWORD_PATTERN = re.compile(r'password\s*=\s*["\']([^"\']+)["\']')
    TOKEN_PATTERN = re.compile(r'token\s*=\s*["\']([^"\']+)["\']')

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Poetry config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.POETRY_CONFIG

    def _get_auth_paths(self) -> list[Path]:
        """Get all Poetry auth.toml paths to check based on the current platform."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "pypoetry" / "auth.toml")
        elif is_macos():
            # XDG user location (Poetry default)
            paths.append(self._home_dir / ".config" / "pypoetry" / "auth.toml")
            # macOS Application Support location
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "pypoetry"
                / "auth.toml"
            )
        else:
            # Linux - XDG user location
            paths.append(self._home_dir / ".config" / "pypoetry" / "auth.toml")
            # Server/system-wide paths (Linux)
            paths.append(Path("/etc/pypoetry/auth.toml"))
            # Root user config (common in server/container environments)
            paths.append(Path("/root/.config/pypoetry/auth.toml"))

        return paths

    def _process_auth_file(self, auth_path: Path) -> Iterator[GatheredSecret]:
        """Process a single auth.toml file and yield secrets."""
        try:
            content = auth_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_secrets: set[str] = set()

        # Extract passwords
        for match in self.PASSWORD_PATTERN.finditer(content):
            password = match.group(1)
            if password and password not in seen_secrets:
                seen_secrets.add(password)
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(auth_path),
                        secret_name="password",
                    ),
                )

        # Extract tokens
        for match in self.TOKEN_PATTERN.finditer(content):
            token = match.group(1)
            if token and token not in seen_secrets:
                seen_secrets.add(token)
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(auth_path),
                        secret_name="token",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Poetry auth.toml files.

        Extracts repository passwords and tokens.
        """
        for auth_path in self._get_auth_paths():
            if not auth_path.exists() or not auth_path.is_file():
                continue
            yield from self._process_auth_file(auth_path)
