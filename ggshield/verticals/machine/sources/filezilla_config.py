"""
FileZilla FTP client secret source.

Scans FileZilla configuration for FTP/SFTP passwords and credentials.
FileZilla stores server credentials in XML files.

Locations checked:
- ~/.config/filezilla/ (Linux)
- ~/.filezilla/ (legacy)
- ~/Library/Application Support/FileZilla/ (macOS)
- %APPDATA%/FileZilla/ (Windows)
- %LOCALAPPDATA%/FileZilla/ (Windows)

Server paths:
- /etc/filezilla/ (FileZilla Server on Linux)
- /opt/filezilla/ (alternative server install)
- C:/Program Files/FileZilla Server/ (Windows server)
- C:/Program Files (x86)/FileZilla Server/ (Windows server 32-bit)

Portable installation:
- Portable mode stores config next to executable
"""

import base64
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
    get_localappdata,
    get_programfiles,
    get_programfiles_x86,
    is_macos,
    is_windows,
)


class FileZillaConfigSource(SecretSource):
    """Collects secrets from FileZilla FTP client configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.FILEZILLA_CONFIG

    def _get_filezilla_dirs(self) -> list[Path]:
        """Get FileZilla data directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "FileZilla")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "FileZilla")
            # FileZilla Server on Windows
            programfiles = get_programfiles()
            if programfiles:
                paths.append(programfiles / "FileZilla Server")
            programfiles_x86 = get_programfiles_x86()
            if programfiles_x86:
                paths.append(programfiles_x86 / "FileZilla Server")
            # Common Windows server location
            paths.append(Path("C:/FileZilla Server"))
        elif is_macos():
            paths.append(
                self._home_dir / "Library" / "Application Support" / "FileZilla"
            )
            # Also check common Unix location on macOS
            paths.append(self._home_dir / ".config" / "filezilla")
        else:
            # Linux user config
            paths.append(self._home_dir / ".config" / "filezilla")

        # Legacy location (cross-platform)
        paths.append(self._home_dir / ".filezilla")

        # Server paths (Linux/macOS)
        if not is_windows():
            paths.append(Path("/etc/filezilla"))
            paths.append(Path("/etc/filezilla-server"))
            paths.append(Path("/opt/filezilla"))
            paths.append(Path("/opt/filezilla-server"))
            paths.append(Path("/var/lib/filezilla"))

        return paths

    def _decode_password(self, encoded_pass: str) -> Optional[str]:
        """Decode FileZilla encoded password (base64)."""
        try:
            # FileZilla stores passwords in base64
            decoded = base64.b64decode(encoded_pass).decode("utf-8", errors="ignore")
            return decoded if decoded else None
        except Exception:
            # Return as-is if not encoded
            return encoded_pass

    def _extract_from_xml(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract credentials from FileZilla XML files."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Use regex to extract passwords (avoiding XML parser for simplicity)
        # FileZilla uses <Pass encoding="base64">...</Pass> or <Pass>...</Pass>

        # Pattern for encoded passwords
        encoded_pattern = re.compile(
            r'<Pass\s+encoding="base64">([^<]+)</Pass>', re.IGNORECASE
        )
        for match in encoded_pattern.finditer(content):
            encoded_pass = match.group(1).strip()
            password = self._decode_password(encoded_pass)
            if password:
                # Try to find associated server name
                server_match = re.search(
                    rf"<Server>.*?<Host>([^<]+)</Host>.*?{re.escape(match.group(0))}",
                    content,
                    re.DOTALL | re.IGNORECASE,
                )
                server_name = server_match.group(1) if server_match else "unknown"

                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=f"{server_name}/password",
                    ),
                )

        # Pattern for plain passwords
        plain_pattern = re.compile(r"<Pass>([^<]+)</Pass>", re.IGNORECASE)
        for match in plain_pattern.finditer(content):
            password = match.group(1).strip()
            if password and not any(
                encoded_match.group(0) == match.group(0)
                for encoded_match in encoded_pattern.finditer(content)
            ):
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="password",
                    ),
                )

        # Also check for SSH key passphrases
        keyfile_pattern = re.compile(r"<Keyfile>([^<]+)</Keyfile>", re.IGNORECASE)
        for match in keyfile_pattern.finditer(content):
            keyfile_path = match.group(1).strip()
            if keyfile_path:
                yield GatheredSecret(
                    value=keyfile_path,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="ssh_keyfile_path",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from FileZilla configuration."""
        for filezilla_dir in self._get_filezilla_dirs():
            if not filezilla_dir.exists():
                continue

            try:
                # Scan known credential files
                credential_files = [
                    "sitemanager.xml",
                    "recentservers.xml",
                    "filezilla.xml",
                ]

                for cred_file in credential_files:
                    cred_path = filezilla_dir / cred_file
                    if cred_path.exists():
                        yield from self._extract_from_xml(cred_path)

                # Scan all XML files
                for xml_file in filezilla_dir.rglob("*.xml"):
                    if xml_file.is_file():
                        yield from self._extract_from_xml(xml_file)
            except (OSError, PermissionError):
                continue
