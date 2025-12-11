"""
Vercel CLI secret source.

Scans Vercel CLI configuration for authentication tokens.
Locations checked:
- Linux: ~/.config/vercel/auth.json
- macOS: ~/.config/vercel/auth.json
- Windows: %APPDATA%/vercel/auth.json
"""

import json
from pathlib import Path
from typing import Iterator, List, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class VercelConfigSource(SecretSource):
    """Collects secrets from Vercel CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Vercel config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.VERCEL_CONFIG

    def _get_config_dirs(self) -> List[Path]:
        """Get all possible Vercel config directories for the current platform."""
        dirs: List[Path] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                dirs.append(appdata / "vercel")

        # Linux/macOS path (also fallback for Windows if APPDATA not set)
        dirs.append(self._home_dir / ".config" / "vercel")

        return dirs

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Vercel CLI configuration files.

        Extracts authentication tokens from auth.json.
        """
        for config_dir in self._get_config_dirs():
            if not config_dir.exists() or not config_dir.is_dir():
                continue

            # Check auth.json
            auth_path = config_dir / "auth.json"
            if auth_path.exists() and auth_path.is_file():
                yield from self._scan_auth_file(auth_path)

    def _scan_auth_file(self, auth_path: Path) -> Iterator[GatheredSecret]:
        """Scan auth.json for tokens."""
        try:
            content = auth_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check for token field
        token = data.get("token")
        if token and isinstance(token, str):
            yield GatheredSecret(
                value=token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(auth_path),
                    secret_name="token",
                ),
            )

        # Check for tokens in accounts
        accounts = data.get("accounts", [])
        if isinstance(accounts, list):
            for i, account in enumerate(accounts):
                if not isinstance(account, dict):
                    continue
                account_token = account.get("token")
                if account_token and isinstance(account_token, str):
                    account_id = account.get("slug", account.get("id", i))
                    yield GatheredSecret(
                        value=account_token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(auth_path),
                            secret_name=f"accounts/{account_id}/token",
                        ),
                    )
