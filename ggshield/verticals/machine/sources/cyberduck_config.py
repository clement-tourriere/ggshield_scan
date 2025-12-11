"""
Cyberduck FTP/cloud storage client secret source.

Scans Cyberduck configuration for FTP/SFTP/cloud storage passwords.
Cyberduck stores bookmarks with credentials in various formats.

Locations checked:
- ~/Library/Group Containers/G69SCX94XU.duck/Library/Application Support/duck/Bookmarks/ (macOS)
- ~/Library/Application Support/Cyberduck/Bookmarks/ (macOS legacy)
- %APPDATA%/Cyberduck/Bookmarks/ (Windows)
- %LOCALAPPDATA%/Cyberduck/ (Windows)
- ~/.config/Cyberduck/Bookmarks/ (Linux)
- ~/.config/cyberduck/ (Linux - lowercase)
- ~/.duck/Bookmarks/ (Linux alternative - duck CLI)
- ~/.cyberduck/ (Linux legacy)
"""

import plistlib
import re
from pathlib import Path
from typing import Any, Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    get_localappdata,
    is_macos,
    is_windows,
)


class CyberduckConfigSource(SecretSource):
    """Collects secrets from Cyberduck FTP/cloud client configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CYBERDUCK_CONFIG

    def _get_cyberduck_dirs(self) -> list[Path]:
        """Get Cyberduck data directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "Cyberduck" / "Bookmarks")
                paths.append(appdata / "Cyberduck")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "Cyberduck" / "Bookmarks")
                paths.append(localappdata / "Cyberduck")
        elif is_macos():
            # Modern location (sandboxed app)
            paths.append(
                self._home_dir
                / "Library"
                / "Group Containers"
                / "G69SCX94XU.duck"
                / "Library"
                / "Application Support"
                / "duck"
                / "Bookmarks"
            )
            # Group container root
            paths.append(
                self._home_dir
                / "Library"
                / "Group Containers"
                / "G69SCX94XU.duck"
                / "Library"
                / "Application Support"
                / "duck"
            )
            # Legacy location
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "Cyberduck"
                / "Bookmarks"
            )
            paths.append(
                self._home_dir / "Library" / "Application Support" / "Cyberduck"
            )
        else:
            # Linux - Cyberduck CLI (duck) and GUI
            paths.append(self._home_dir / ".config" / "Cyberduck" / "Bookmarks")
            paths.append(self._home_dir / ".config" / "Cyberduck")
            # Lowercase variant (common on Linux)
            paths.append(self._home_dir / ".config" / "cyberduck" / "Bookmarks")
            paths.append(self._home_dir / ".config" / "cyberduck")
            # duck CLI locations
            paths.append(self._home_dir / ".duck" / "Bookmarks")
            paths.append(self._home_dir / ".duck")
            # Legacy/alternative locations
            paths.append(self._home_dir / ".cyberduck")
            paths.append(self._home_dir / ".local" / "share" / "cyberduck")

        return paths

    def _extract_from_plist(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract credentials from Cyberduck plist bookmark files."""
        try:
            with open(file_path, "rb") as f:
                data: Any = plistlib.load(f)
        except (OSError, PermissionError, plistlib.InvalidFileException):
            return

        if not isinstance(data, dict):
            return

        # Get bookmark name for identification
        nickname = data.get("Nickname", data.get("Hostname", file_path.stem))

        # Check for password
        password = data.get("Password")
        if password and isinstance(password, str):
            yield GatheredSecret(
                value=password,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name=f"{nickname}/password",
                ),
            )

        # Check for secret access key (S3, etc.)
        secret_key = data.get("Secret Access Key")
        if secret_key and isinstance(secret_key, str):
            yield GatheredSecret(
                value=secret_key,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name=f"{nickname}/secret_access_key",
                ),
            )

        # Check for OAuth tokens
        oauth_token = data.get("OAuth Access Token")
        if oauth_token and isinstance(oauth_token, str):
            yield GatheredSecret(
                value=oauth_token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name=f"{nickname}/oauth_token",
                ),
            )

        oauth_refresh = data.get("OAuth Refresh Token")
        if oauth_refresh and isinstance(oauth_refresh, str):
            yield GatheredSecret(
                value=oauth_refresh,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name=f"{nickname}/oauth_refresh_token",
                ),
            )

        # Check for private key passphrase
        key_passphrase = data.get("Private Key Passphrase")
        if key_passphrase and isinstance(key_passphrase, str):
            yield GatheredSecret(
                value=key_passphrase,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name=f"{nickname}/key_passphrase",
                ),
            )

    def _extract_from_xml(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract credentials from XML bookmark files (Windows format)."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Extract passwords using regex
        password_pattern = re.compile(
            r"<key>Password</key>\s*<string>([^<]+)</string>", re.IGNORECASE
        )
        for match in password_pattern.finditer(content):
            password = match.group(1).strip()
            if password:
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="password",
                    ),
                )

        # Extract secret access keys
        secret_key_pattern = re.compile(
            r"<key>Secret Access Key</key>\s*<string>([^<]+)</string>", re.IGNORECASE
        )
        for match in secret_key_pattern.finditer(content):
            secret_key = match.group(1).strip()
            if secret_key:
                yield GatheredSecret(
                    value=secret_key,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="secret_access_key",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Cyberduck configuration."""
        for cyberduck_dir in self._get_cyberduck_dirs():
            if not cyberduck_dir.exists():
                continue

            try:
                # Scan plist bookmark files
                for plist_file in cyberduck_dir.rglob("*.duck"):
                    if plist_file.is_file():
                        yield from self._extract_from_plist(plist_file)

                # Scan regular plist files
                for plist_file in cyberduck_dir.rglob("*.plist"):
                    if plist_file.is_file():
                        yield from self._extract_from_plist(plist_file)

                # Scan XML files (Windows)
                for xml_file in cyberduck_dir.rglob("*.xml"):
                    if xml_file.is_file():
                        yield from self._extract_from_xml(xml_file)
            except (OSError, PermissionError):
                continue
