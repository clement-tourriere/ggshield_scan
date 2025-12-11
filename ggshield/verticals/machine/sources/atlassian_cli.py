"""
Atlassian CLI secret source.

Scans Atlassian CLI configuration for API tokens (Jira, Confluence, Bitbucket).
The Atlassian CLI tools store authentication tokens in config files.

Locations checked:
- Linux/macOS: ~/.atlassian/, ~/.config/atlassian/, ~/.jira.d/, ~/.bitbucket/
- macOS: ~/Library/Application Support/atlassian/, ~/Library/Preferences/
- Windows: %APPDATA%/atlassian/, %LOCALAPPDATA%/atlassian/
- Various CLI tools: jira-cli, bitbucket-cli, confluence-cli
"""

import json
import os
import platform
import re
from pathlib import Path
from typing import Any, Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class AtlassianCliSource(SecretSource):
    """Collects secrets from Atlassian CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ATLASSIAN_CLI

    def _get_atlassian_dirs(self) -> list[Path]:
        """Get Atlassian configuration directories for all platforms."""
        dirs: list[Path] = []
        system = platform.system()

        # Common Unix paths (Linux/macOS)
        dirs.extend(
            [
                self._home_dir / ".atlassian",
                self._home_dir / ".config" / "atlassian",
                self._home_dir / ".jira.d",
                self._home_dir / ".jira-cli",
                self._home_dir / ".bitbucket",
                self._home_dir / ".config" / "jira",
                self._home_dir / ".config" / "bitbucket",
                self._home_dir / ".config" / "confluence",
                # go-jira CLI
                self._home_dir / ".jira",
                # ankitpokhrel/jira-cli
                self._home_dir / ".config" / ".jira",
            ]
        )

        # XDG config path
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            xdg_path = Path(xdg_config)
            dirs.extend(
                [
                    xdg_path / "atlassian",
                    xdg_path / "jira",
                    xdg_path / "bitbucket",
                    xdg_path / "confluence",
                    xdg_path / ".jira",
                ]
            )

        if system == "Darwin":
            # macOS-specific paths
            dirs.extend(
                [
                    self._home_dir / "Library" / "Application Support" / "atlassian",
                    self._home_dir / "Library" / "Application Support" / "Atlassian",
                    self._home_dir / "Library" / "Application Support" / "JiraCLI",
                    self._home_dir / "Library" / "Application Support" / "jira-cli",
                    self._home_dir / "Library" / "Application Support" / "bitbucket",
                    self._home_dir / "Library" / "Preferences" / "atlassian",
                    # Atlassian SourceTree (often has credentials)
                    self._home_dir / "Library" / "Application Support" / "SourceTree",
                ]
            )
        elif system == "Windows":
            # Windows-specific paths
            appdata = os.environ.get("APPDATA")
            localappdata = os.environ.get("LOCALAPPDATA")
            if appdata:
                appdata_path = Path(appdata)
                dirs.extend(
                    [
                        appdata_path / "atlassian",
                        appdata_path / "Atlassian",
                        appdata_path / "jira-cli",
                        appdata_path / "JiraCLI",
                        appdata_path / "bitbucket",
                        appdata_path / "Bitbucket",
                        # Atlassian SourceTree for Windows
                        appdata_path / "Atlassian" / "SourceTree",
                    ]
                )
            if localappdata:
                localappdata_path = Path(localappdata)
                dirs.extend(
                    [
                        localappdata_path / "atlassian",
                        localappdata_path / "Atlassian",
                        localappdata_path / "jira-cli",
                        localappdata_path / "bitbucket",
                    ]
                )

        return dirs

    def _extract_from_json(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from JSON config file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if isinstance(data, dict):
            yield from self._scan_dict(data, file_path)

    def _scan_dict(
        self, data: dict[str, Any], file_path: Path, prefix: str = ""
    ) -> Iterator[GatheredSecret]:
        """Recursively scan dictionary for secrets."""
        secret_keys = {
            "token",
            "api_token",
            "apitoken",
            "password",
            "secret",
            "auth_token",
            "access_token",
            "personal_access_token",
            "pat",
        }

        for key, value in data.items():
            full_key = f"{prefix}/{key}" if prefix else key
            key_lower = key.lower().replace("-", "_")

            if isinstance(value, dict):
                yield from self._scan_dict(value, file_path, full_key)
            elif isinstance(value, str) and value:
                if key_lower in secret_keys or any(
                    sk in key_lower for sk in ("token", "password", "secret", "key")
                ):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=full_key,
                        ),
                    )

    def _extract_from_yaml_content(
        self, content: str, file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from YAML content using regex."""
        # Token patterns
        token_pattern = re.compile(
            r"(?:token|api_token|apiToken|password|secret):\s*['\"]?([^'\"\n]+)['\"]?",
            re.IGNORECASE,
        )
        for match in token_pattern.finditer(content):
            token = match.group(1).strip()
            if token and len(token) > 5:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="token",
                    ),
                )

    def _extract_from_config(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from generic config file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Try JSON first
        try:
            data = json.loads(content)
            if isinstance(data, dict):
                yield from self._scan_dict(data, file_path)
                return
        except json.JSONDecodeError:
            pass

        # Try YAML-style patterns
        yield from self._extract_from_yaml_content(content, file_path)

        # Parse key=value format
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip().lower()
                value = value.strip().strip('"').strip("'")

                if value and any(
                    sk in key for sk in ("token", "password", "secret", "key")
                ):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=key,
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Atlassian CLI configuration."""
        for config_dir in self._get_atlassian_dirs():
            if not config_dir.exists():
                continue

            try:
                # Scan all files in the directory
                for config_file in config_dir.rglob("*"):
                    if not config_file.is_file():
                        continue

                    if config_file.suffix == ".json":
                        yield from self._extract_from_json(config_file)
                    elif config_file.suffix in (".yaml", ".yml"):
                        try:
                            content = config_file.read_text(
                                encoding="utf-8", errors="ignore"
                            )
                            yield from self._extract_from_yaml_content(
                                content, config_file
                            )
                        except (OSError, PermissionError):
                            continue
                    else:
                        yield from self._extract_from_config(config_file)
            except (OSError, PermissionError):
                continue
