"""
Cloudflare CLI/Wrangler configuration secret source.

Scans Cloudflare Wrangler and API configuration for tokens.

Locations checked:
- ~/.wrangler/config/default.toml (Wrangler v1)
- ~/.config/.wrangler/config/default.toml (Wrangler v2+)
- ~/.cloudflare/config.json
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


class CloudflareConfigSource(SecretSource):
    """Collects secrets from Cloudflare configuration files."""

    # Pattern to match API token in TOML
    API_TOKEN_PATTERN = re.compile(r'api_token\s*=\s*["\']([^"\']+)["\']')
    API_KEY_PATTERN = re.compile(r'api_key\s*=\s*["\']([^"\']+)["\']')
    OAUTH_TOKEN_PATTERN = re.compile(r'oauth_token\s*=\s*["\']([^"\']+)["\']')

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Cloudflare config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CLOUDFLARE_CONFIG

    def _get_config_paths(self) -> list[tuple[Path, str]]:
        """Get all Cloudflare config paths with their format type."""
        paths: list[tuple[Path, str]] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(
                    (appdata / ".wrangler" / "config" / "default.toml", "toml")
                )
                paths.append((appdata / "cloudflare" / "config.json", "json"))
        else:
            # Wrangler v1
            paths.append(
                (self._home_dir / ".wrangler" / "config" / "default.toml", "toml")
            )
            # Wrangler v2+
            paths.append(
                (
                    self._home_dir
                    / ".config"
                    / ".wrangler"
                    / "config"
                    / "default.toml",
                    "toml",
                )
            )
            # Generic cloudflare config
            paths.append((self._home_dir / ".cloudflare" / "config.json", "json"))

        return paths

    def _scan_toml_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a TOML config file for Cloudflare credentials."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_tokens = set()

        for pattern, name in [
            (self.API_TOKEN_PATTERN, "api_token"),
            (self.API_KEY_PATTERN, "api_key"),
            (self.OAUTH_TOKEN_PATTERN, "oauth_token"),
        ]:
            for match in pattern.finditer(content):
                token = match.group(1)
                if token and token not in seen_tokens:
                    seen_tokens.add(token)
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=name,
                        ),
                    )

    def _scan_json_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a JSON config file for Cloudflare credentials."""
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

        # Check for various token fields
        for field in ("api_token", "apiToken", "api_key", "apiKey", "oauth_token"):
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

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Cloudflare configuration files.

        Extracts API tokens and keys from Wrangler and Cloudflare configs.
        """
        for config_path, format_type in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            if format_type == "toml":
                yield from self._scan_toml_file(config_path)
            else:
                yield from self._scan_json_file(config_path)
