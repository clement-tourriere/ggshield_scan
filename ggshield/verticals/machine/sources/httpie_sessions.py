"""
HTTPie sessions secret source.

Scans HTTPie session files for authentication headers and tokens.

Locations checked:
- ~/.httpie/sessions/
- ~/.config/httpie/sessions/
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
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class HttpieSessionsSource(SecretSource):
    """Collects secrets from HTTPie session files."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize HTTPie sessions source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.HTTPIE_SESSIONS

    def _get_sessions_dirs(self) -> list[Path]:
        """Get HTTPie sessions directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "httpie" / "sessions")
        else:
            paths.append(self._home_dir / ".httpie" / "sessions")
            paths.append(self._home_dir / ".config" / "httpie" / "sessions")

        return paths

    def _scan_session_file(self, session_path: Path) -> Iterator[GatheredSecret]:
        """Scan an HTTPie session file for secrets."""
        try:
            content = session_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check auth section
        auth = data.get("auth", {})
        if isinstance(auth, dict):
            # Basic auth password
            password = auth.get("password")
            if password and isinstance(password, str):
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(session_path),
                        secret_name="auth/password",
                    ),
                )

        # Check headers for Authorization
        headers = data.get("headers", {})
        if isinstance(headers, dict):
            for header_name, header_value in headers.items():
                header_lower = header_name.lower()
                if header_lower in ("authorization", "x-api-key", "x-auth-token"):
                    if header_value and isinstance(header_value, str):
                        yield GatheredSecret(
                            value=header_value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(session_path),
                                secret_name=f"headers/{header_name}",
                            ),
                        )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from HTTPie session files.

        Extracts auth credentials and authorization headers.
        """
        for sessions_dir in self._get_sessions_dirs():
            if not sessions_dir.exists():
                continue

            try:
                for session_file in sessions_dir.rglob("*.json"):
                    if session_file.is_file():
                        yield from self._scan_session_file(session_file)
            except (OSError, PermissionError):
                continue
