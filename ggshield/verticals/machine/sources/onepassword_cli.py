"""
1Password CLI secret source.

Scans 1Password CLI configuration for service account tokens and credentials.

Locations checked:
- Linux: ~/.config/op/config (XDG config)
- Linux: ~/.op/config (legacy location)
- Linux server: /etc/op/config (system-wide)
- Linux server: /root/.config/op/config (root user)
- macOS: ~/.config/op/config (XDG config)
- macOS: ~/.op/config (legacy location)
- macOS: ~/Library/Application Support/1Password CLI/config (App Support)
- Windows: %APPDATA%/1Password CLI/config
- Windows: %LOCALAPPDATA%/1Password CLI/config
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
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    get_localappdata,
    is_macos,
    is_windows,
)


class OnePasswordCliSource(SecretSource):
    """Collects secrets from 1Password CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize 1Password CLI source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ONEPASSWORD_CLI

    def _get_config_paths(self) -> list[Path]:
        """Get all 1Password CLI config paths to check."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "1Password CLI" / "config")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "1Password CLI" / "config")
        elif is_macos():
            # XDG location (used by op CLI)
            paths.append(self._home_dir / ".config" / "op" / "config")
            # Alternative legacy location
            paths.append(self._home_dir / ".op" / "config")
            # macOS Application Support location
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "1Password CLI"
                / "config"
            )
        else:
            # Linux - XDG location
            paths.append(self._home_dir / ".config" / "op" / "config")
            # Alternative legacy location
            paths.append(self._home_dir / ".op" / "config")
            # Server/system-wide paths (Linux)
            paths.append(Path("/etc/op/config"))
            # Root user config (common in server/container environments)
            paths.append(Path("/root/.config/op/config"))

        return paths

    def _extract_tokens(
        self, config_path: Path, data: dict[str, object]
    ) -> Iterator[GatheredSecret]:
        """Extract tokens from config data."""
        # Check for service account token
        if "service_account_token" in data:
            token = data["service_account_token"]
            if token and isinstance(token, str):
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="service_account_token",
                    ),
                )

        # Check for accounts with tokens
        accounts = data.get("accounts", [])
        if isinstance(accounts, list):
            for i, account in enumerate(accounts):
                if not isinstance(account, dict):
                    continue

                # Check for various token fields
                for field in ["token", "session_token", "device_uuid"]:
                    value = account.get(field)
                    if value and isinstance(value, str):
                        account_id = account.get("shorthand", account.get("url", i))
                        yield GatheredSecret(
                            value=value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=f"accounts/{account_id}/{field}",
                            ),
                        )

        # Check for latest signin info
        latest_signin = data.get("latest_signin")
        if isinstance(latest_signin, dict):
            for field in ["session_token", "token"]:
                value = latest_signin.get(field)
                if value and isinstance(value, str):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"latest_signin/{field}",
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from 1Password CLI configuration files.

        Extracts:
        - Service account tokens
        - Session tokens from accounts
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            try:
                data = json.loads(content)
            except json.JSONDecodeError:
                continue

            if isinstance(data, dict):
                yield from self._extract_tokens(config_path, data)
