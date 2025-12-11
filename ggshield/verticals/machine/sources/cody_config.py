"""
Sourcegraph Cody AI assistant configuration secret source.

Scans Cody/Sourcegraph CLI configuration for access tokens.

Locations checked:
- ~/Library/Application Support/Cody/ (macOS)
- ~/Library/Application Support/Code/User/globalStorage/sourcegraph.cody-ai/ (macOS VS Code)
- ~/.sourcegraph/config.json (Linux/macOS)
- ~/.config/sourcegraph/config.json (Linux)
- %APPDATA%/sourcegraph/config.json (Windows)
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
    is_macos,
    is_windows,
)


class CodyConfigSource(SecretSource):
    """Collects secrets from Sourcegraph/Cody configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Cody config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CODY_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all Cody/Sourcegraph config paths to check."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "sourcegraph" / "config.json")
                # VS Code extension storage on Windows
                paths.append(
                    appdata / "Code" / "User" / "globalStorage" / "sourcegraph.cody-ai"
                )
        elif is_macos():
            app_support = self._home_dir / "Library" / "Application Support"
            # Cody standalone app
            paths.append(app_support / "Cody")
            # VS Code extension storage on macOS
            paths.append(
                app_support / "Code" / "User" / "globalStorage" / "sourcegraph.cody-ai"
            )
            # Also check standard Unix paths
            paths.append(self._home_dir / ".sourcegraph" / "config.json")
        else:
            # Linux
            paths.append(self._home_dir / ".sourcegraph" / "config.json")
            paths.append(self._home_dir / ".config" / "sourcegraph" / "config.json")
            # VS Code extension storage on Linux
            paths.append(
                self._home_dir
                / ".config"
                / "Code"
                / "User"
                / "globalStorage"
                / "sourcegraph.cody-ai"
            )

        return paths

    def _gather_from_path(self, path: Path) -> Iterator[GatheredSecret]:
        """
        Yield secrets from a single config path.

        Handles both files and directories containing config files.
        """
        if path.is_dir():
            # Check for common config files in directory
            for config_file in ["config.json", "cody.json", "settings.json"]:
                config_path = path / config_file
                if config_path.exists() and config_path.is_file():
                    yield from self._extract_from_file(config_path)
        elif path.is_file():
            yield from self._extract_from_file(path)

    def _extract_from_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from a single config file."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check for access token
        for field in ("accessToken", "access_token", "token"):
            value = data.get(field)
            if value and isinstance(value, str):
                yield GatheredSecret(
                    value=value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name=field,
                    ),
                )

        # Check for accounts with tokens
        accounts = data.get("accounts", {})
        if isinstance(accounts, dict):
            for account_name, account_info in accounts.items():
                if isinstance(account_info, dict):
                    token = account_info.get("accessToken") or account_info.get("token")
                    if token and isinstance(token, str):
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=f"accounts/{account_name}/accessToken",
                            ),
                        )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Cody/Sourcegraph configuration.

        Extracts access tokens from config files.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists():
                continue

            yield from self._gather_from_path(config_path)
