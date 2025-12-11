"""
Buildkite CI secret source.

Scans Buildkite CLI configuration for API tokens.
Buildkite is a CI/CD platform.

Locations checked (user):
- ~/.buildkite/config.json
- ~/.buildkite/config
- ~/.buildkite-agent/buildkite-agent.cfg
- ~/.config/buildkite/config.json
- %APPDATA%/buildkite/ (Windows)
- %LOCALAPPDATA%/buildkite/ (Windows)
- ~/Library/Application Support/buildkite/ (macOS)

Server/agent paths:
- /etc/buildkite-agent/buildkite-agent.cfg (Linux)
- /etc/buildkite-agent/hooks/ (Linux hooks directory)
- /var/lib/buildkite-agent/ (Linux agent home)
- /opt/buildkite-agent/ (Linux alternative)
- C:/buildkite-agent/ (Windows agent)
- C:/Program Files/buildkite-agent/ (Windows agent)
"""

import json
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
    is_macos,
    is_windows,
)


class BuildkiteConfigSource(SecretSource):
    """Collects secrets from Buildkite CI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.BUILDKITE_CONFIG

    def _get_buildkite_paths(self) -> list[Path]:
        """Get Buildkite configuration paths."""
        paths = []

        # User-level config (cross-platform)
        paths.append(self._home_dir / ".buildkite" / "config.json")
        paths.append(self._home_dir / ".buildkite" / "config")
        paths.append(self._home_dir / ".config" / "buildkite" / "config.json")
        paths.append(self._home_dir / ".buildkite-agent" / "buildkite-agent.cfg")

        if is_windows():
            # Windows user locations
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "buildkite" / "config.json")
                paths.append(appdata / "buildkite" / "config")
                paths.append(appdata / "buildkite-agent" / "buildkite-agent.cfg")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "buildkite" / "config.json")
                paths.append(localappdata / "buildkite-agent" / "buildkite-agent.cfg")
            # Windows agent installation paths
            paths.append(Path("C:/buildkite-agent/buildkite-agent.cfg"))
            programfiles = get_programfiles()
            if programfiles:
                paths.append(programfiles / "buildkite-agent" / "buildkite-agent.cfg")
        elif is_macos():
            # macOS user locations
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "buildkite"
                / "config.json"
            )
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "buildkite-agent"
                / "buildkite-agent.cfg"
            )
            # macOS system locations (Homebrew installs)
            paths.append(Path("/usr/local/etc/buildkite-agent/buildkite-agent.cfg"))
            paths.append(Path("/opt/homebrew/etc/buildkite-agent/buildkite-agent.cfg"))

        # Linux/Unix server paths (also checked on macOS for server installs)
        if not is_windows():
            paths.append(Path("/etc/buildkite-agent/buildkite-agent.cfg"))
            paths.append(
                Path("/var/lib/buildkite-agent/.buildkite-agent/buildkite-agent.cfg")
            )
            paths.append(Path("/opt/buildkite-agent/buildkite-agent.cfg"))
            paths.append(Path("/opt/buildkite-agent/etc/buildkite-agent.cfg"))

        return paths

    def _get_buildkite_dirs(self) -> list[Path]:
        """Get Buildkite directories that may contain hook scripts with secrets."""
        dirs = []

        # User-level directories
        dirs.append(self._home_dir / ".buildkite")
        dirs.append(self._home_dir / ".buildkite-agent")
        dirs.append(self._home_dir / ".buildkite-agent" / "hooks")

        if is_windows():
            appdata = get_appdata()
            if appdata:
                dirs.append(appdata / "buildkite")
                dirs.append(appdata / "buildkite-agent")
                dirs.append(appdata / "buildkite-agent" / "hooks")
            # Windows agent paths
            dirs.append(Path("C:/buildkite-agent"))
            dirs.append(Path("C:/buildkite-agent/hooks"))
            programfiles = get_programfiles()
            if programfiles:
                dirs.append(programfiles / "buildkite-agent")
                dirs.append(programfiles / "buildkite-agent" / "hooks")
        elif is_macos():
            dirs.append(
                self._home_dir / "Library" / "Application Support" / "buildkite"
            )
            dirs.append(
                self._home_dir / "Library" / "Application Support" / "buildkite-agent"
            )
            # Homebrew paths
            dirs.append(Path("/usr/local/etc/buildkite-agent"))
            dirs.append(Path("/usr/local/etc/buildkite-agent/hooks"))
            dirs.append(Path("/opt/homebrew/etc/buildkite-agent"))
            dirs.append(Path("/opt/homebrew/etc/buildkite-agent/hooks"))

        # Linux/Unix server directories
        if not is_windows():
            dirs.append(Path("/etc/buildkite-agent"))
            dirs.append(Path("/etc/buildkite-agent/hooks"))
            dirs.append(Path("/var/lib/buildkite-agent"))
            dirs.append(Path("/var/lib/buildkite-agent/.buildkite-agent"))
            dirs.append(Path("/var/lib/buildkite-agent/.buildkite-agent/hooks"))
            dirs.append(Path("/opt/buildkite-agent"))
            dirs.append(Path("/opt/buildkite-agent/hooks"))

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

        if not isinstance(data, dict):
            return

        # Check for API token
        token = data.get("token") or data.get("api_token") or data.get("apiToken")
        if token and isinstance(token, str):
            yield GatheredSecret(
                value=token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name="api_token",
                ),
            )

        # Check for agent token
        agent_token = data.get("agent_token") or data.get("agentToken")
        if agent_token and isinstance(agent_token, str):
            yield GatheredSecret(
                value=agent_token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name="agent_token",
                ),
            )

        # Check for access token
        access_token = data.get("access_token") or data.get("accessToken")
        if access_token and isinstance(access_token, str):
            yield GatheredSecret(
                value=access_token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name="access_token",
                ),
            )

    def _extract_from_cfg(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from agent cfg file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Parse key=value or key="value" format
        token_pattern = re.compile(
            r'^token\s*=\s*["\']?([^"\'\n]+)["\']?', re.MULTILINE
        )
        for match in token_pattern.finditer(content):
            token = match.group(1).strip()
            if token:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="agent_token",
                    ),
                )

        # Also check for environment variables defined in config
        env_pattern = re.compile(
            r'^env\s*=\s*["\']?([^"\'\n]*(?:TOKEN|SECRET|KEY|PASSWORD)[^"\'\n]*)["\']?',
            re.MULTILINE | re.IGNORECASE,
        )
        for match in env_pattern.finditer(content):
            env_value = match.group(1).strip()
            if "=" in env_value:
                _, _, value = env_value.partition("=")
                if value:
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name="env_secret",
                        ),
                    )

    def _extract_from_hook(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from Buildkite hook scripts."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Look for exported environment variables with secret-like names
        export_pattern = re.compile(
            r"^(?:export\s+)?([A-Z_]*(?:TOKEN|SECRET|KEY|PASSWORD|API_KEY|APIKEY)[A-Z_]*)"
            r'\s*=\s*["\']?([^"\'\n]+)["\']?',
            re.MULTILINE | re.IGNORECASE,
        )
        for match in export_pattern.finditer(content):
            var_name = match.group(1).strip()
            value = match.group(2).strip()
            if value and not value.startswith("$"):  # Skip variable references
                yield GatheredSecret(
                    value=value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=f"hook/{var_name}",
                    ),
                )

        # Also look for buildkite-agent meta-data set commands
        metadata_pattern = re.compile(
            r'buildkite-agent\s+meta-data\s+set\s+["\']?([^"\'\s]+)["\']?\s+["\']?([^"\'\n]+)["\']?',
            re.IGNORECASE,
        )
        for match in metadata_pattern.finditer(content):
            key = match.group(1).strip()
            value = match.group(2).strip()
            key_lower = key.lower()
            if value and any(
                secret_word in key_lower
                for secret_word in ("token", "secret", "key", "password", "api")
            ):
                yield GatheredSecret(
                    value=value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=f"metadata/{key}",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Buildkite configuration."""
        # Scan specific config files
        for config_path in self._get_buildkite_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            if config_path.suffix == ".json":
                yield from self._extract_from_json(config_path)
            elif config_path.suffix == ".cfg" or config_path.name == "config":
                yield from self._extract_from_cfg(config_path)

        # Scan Buildkite directories for additional files
        seen_files: set[Path] = set()
        for buildkite_dir in self._get_buildkite_dirs():
            if not buildkite_dir.exists():
                continue

            try:
                # Scan JSON config files
                for json_file in buildkite_dir.glob("*.json"):
                    if json_file.is_file() and json_file not in seen_files:
                        seen_files.add(json_file)
                        yield from self._extract_from_json(json_file)

                # Scan .cfg files
                for cfg_file in buildkite_dir.glob("*.cfg"):
                    if cfg_file.is_file() and cfg_file not in seen_files:
                        seen_files.add(cfg_file)
                        yield from self._extract_from_cfg(cfg_file)

                # Scan hook scripts (environment, pre-command, etc.)
                hooks_dir = (
                    buildkite_dir / "hooks"
                    if "hooks" not in str(buildkite_dir)
                    else buildkite_dir
                )
                if hooks_dir.exists():
                    for hook_file in hooks_dir.iterdir():
                        if hook_file.is_file() and hook_file not in seen_files:
                            seen_files.add(hook_file)
                            yield from self._extract_from_hook(hook_file)
            except (OSError, PermissionError):
                pass
