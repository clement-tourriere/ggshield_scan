"""
GitHub Copilot CLI secret source.

Scans GitHub Copilot configuration for OAuth tokens.
Locations checked:
- ~/Library/Application Support/github-copilot/ (macOS)
- ~/.config/github-copilot/ (Linux)
- %APPDATA%/github-copilot/ (Windows)

Files scanned: apps.json, hosts.json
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


class GitHubCopilotSource(SecretSource):
    """Collects secrets from GitHub Copilot configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize GitHub Copilot source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.GITHUB_COPILOT

    def _get_config_dirs(self) -> list[Path]:
        """Get GitHub Copilot config directories based on the current platform."""
        dirs = []
        if is_windows():
            appdata = get_appdata()
            if appdata:
                dirs.append(appdata / "github-copilot")
        elif is_macos():
            dirs.append(
                self._home_dir / "Library" / "Application Support" / "github-copilot"
            )
            # Also check XDG path on macOS for compatibility
            dirs.append(self._home_dir / ".config" / "github-copilot")
        else:
            # Linux
            dirs.append(self._home_dir / ".config" / "github-copilot")
        return dirs

    def _extract_tokens_from_json(
        self, config_path: Path, content: str
    ) -> Iterator[GatheredSecret]:
        """Extract OAuth tokens from a JSON config file."""
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if isinstance(data, dict):
            # apps.json format: {"github.com": {"oauth_token": "..."}}
            # or hosts.json format: {"github.com": {"oauth_token": "..."}}
            for host, host_config in data.items():
                if not isinstance(host_config, dict):
                    continue

                # Check for oauth_token
                oauth_token = host_config.get("oauth_token")
                if oauth_token and isinstance(oauth_token, str):
                    yield GatheredSecret(
                        value=oauth_token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"{host}/oauth_token",
                        ),
                    )

                # Check for token (alternative field name)
                token = host_config.get("token")
                if token and isinstance(token, str):
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"{host}/token",
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from GitHub Copilot configuration files.

        Extracts OAuth tokens from apps.json and hosts.json files.
        """
        config_files = ["apps.json", "hosts.json"]

        for config_dir in self._get_config_dirs():
            if not config_dir.exists() or not config_dir.is_dir():
                continue

            for filename in config_files:
                config_path = config_dir / filename
                if not config_path.exists() or not config_path.is_file():
                    continue

                try:
                    content = config_path.read_text(encoding="utf-8", errors="ignore")
                except (OSError, PermissionError):
                    continue

                yield from self._extract_tokens_from_json(config_path, content)
