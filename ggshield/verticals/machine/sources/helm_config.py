"""
Helm registry configuration source.

Scans Helm registry config.json for OCI registry credentials.

Locations checked:
- Linux/macOS: ~/.config/helm/registry/config.json (user config)
- Linux server: /etc/helm/registry/config.json (system-wide)
- Linux server: /root/.config/helm/registry/config.json (root user)
- Windows: %APPDATA%/helm/registry/config.json
"""

import base64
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


class HelmConfigSource(SecretSource):
    """Collects secrets from Helm registry config."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialise source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.HELM_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all config file paths to check based on the current platform."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "helm" / "registry" / "config.json")
        else:
            # Linux/macOS - XDG user location
            paths.append(
                self._home_dir / ".config" / "helm" / "registry" / "config.json"
            )

            # Server/system-wide paths (Linux)
            paths.append(Path("/etc/helm/registry/config.json"))

            # Root user config (common in server/container environments)
            paths.append(Path("/root/.config/helm/registry/config.json"))

        return paths

    def _process_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Process a single Helm config file and yield secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            config = json.loads(content)
        except json.JSONDecodeError:
            return

        # Same structure as Docker config: {"auths": {"registry": {"auth": "base64"}}}
        auths = config.get("auths", {})
        if not isinstance(auths, dict):
            return

        for registry, auth_data in auths.items():
            if not isinstance(auth_data, dict):
                continue

            auth_value = auth_data.get("auth")
            if not auth_value or not isinstance(auth_value, str):
                continue

            # Try to decode base64 to extract password
            try:
                decoded = base64.b64decode(auth_value).decode("utf-8", errors="ignore")
                if ":" in decoded:
                    # Format is username:password
                    password = decoded.split(":", 1)[1]
                    if password:
                        yield GatheredSecret(
                            value=password,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=f"{registry}/password",
                            ),
                        )
                        continue
                # Decoded but not in expected format, yield raw auth
                yield GatheredSecret(
                    value=auth_value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name=f"{registry}/auth",
                    ),
                )
            except Exception:
                # If decoding fails, yield the raw auth value
                yield GatheredSecret(
                    value=auth_value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name=f"{registry}/auth",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Helm registry config files.

        Uses same format as Docker config.json with base64-encoded auth.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue
            yield from self._process_config_file(config_path)
