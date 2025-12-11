"""
Datadog configuration secret source.

Scans Datadog CLI and agent configuration for API keys.

Locations checked:
- ~/.datadog/credentials.json
- ~/.config/datadog/credentials.json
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
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class DatadogConfigSource(SecretSource):
    """Collects secrets from Datadog configuration files."""

    # Pattern to match API key in YAML/config files
    API_KEY_PATTERN = re.compile(
        r"^\s*api_key\s*[=:]\s*['\"]?([a-zA-Z0-9]{32})['\"]?",
        re.MULTILINE,
    )

    # Pattern to match APP key
    APP_KEY_PATTERN = re.compile(
        r"^\s*app_key\s*[=:]\s*['\"]?([a-zA-Z0-9]{40})['\"]?",
        re.MULTILINE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Datadog config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.DATADOG_CONFIG

    def _get_config_paths(self) -> list[tuple[Path, str]]:
        """Get all Datadog config paths with their format type."""
        paths: list[tuple[Path, str]] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append((appdata / "datadog" / "credentials.json", "json"))
        else:
            paths.append((self._home_dir / ".datadog" / "credentials.json", "json"))
            paths.append(
                (self._home_dir / ".config" / "datadog" / "credentials.json", "json")
            )
            # Agent config (if accessible)
            paths.append((self._home_dir / ".datadog-agent" / "datadog.yaml", "yaml"))

        return paths

    def _scan_json_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a JSON credentials file."""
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

        for field in ("api_key", "apiKey", "app_key", "appKey"):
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

    def _scan_yaml_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a YAML config file."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_secrets = set()

        for pattern, name in [
            (self.API_KEY_PATTERN, "api_key"),
            (self.APP_KEY_PATTERN, "app_key"),
        ]:
            for match in pattern.finditer(content):
                key = match.group(1)
                if key and key not in seen_secrets:
                    seen_secrets.add(key)
                    yield GatheredSecret(
                        value=key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=name,
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Datadog configuration files.

        Extracts API and APP keys.
        """
        for config_path, format_type in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            if format_type == "json":
                yield from self._scan_json_file(config_path)
            else:
                yield from self._scan_yaml_file(config_path)
