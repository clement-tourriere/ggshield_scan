"""
Podman/Buildah containers auth.json secret source.

Scans containers auth.json for container registry credentials.
This file is used by Podman and Buildah as an alternative to Docker's config.json.

Locations checked:
- Linux/macOS: ~/.config/containers/auth.json (user config)
- Linux server: /etc/containers/auth.json (system-wide)
- Linux server: /run/containers/<uid>/auth.json (runtime)
- Windows: %APPDATA%/containers/auth.json
"""

import base64
import json
import os
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class ContainersAuthSource(SecretSource):
    """Collects secrets from Podman/Buildah containers auth.json."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize containers auth source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CONTAINERS_AUTH

    def _get_auth_paths(self) -> list[Path]:
        """Get all containers auth.json paths to check based on the current platform."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "containers" / "auth.json")
        else:
            # Linux/macOS - XDG user location
            paths.append(self._home_dir / ".config" / "containers" / "auth.json")

            # Server/system-wide paths (Linux)
            paths.append(Path("/etc/containers/auth.json"))

            # Runtime path (Linux) - includes UID for rootless containers
            uid = os.getuid() if hasattr(os, "getuid") else None
            if uid is not None:
                paths.append(Path(f"/run/containers/{uid}/auth.json"))
            # Also check root runtime path
            paths.append(Path("/run/containers/0/auth.json"))

        return paths

    def _process_auth_file(self, auth_path: Path) -> Iterator[GatheredSecret]:
        """Process a single auth.json file and yield secrets."""
        try:
            content = auth_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            config = json.loads(content)
        except json.JSONDecodeError:
            return

        # Extract auths section
        auths = config.get("auths", {})
        if not isinstance(auths, dict):
            return

        for registry, auth_config in auths.items():
            if not isinstance(auth_config, dict):
                continue

            # Check for auth field (base64 encoded username:password)
            auth_value = auth_config.get("auth")
            if auth_value and isinstance(auth_value, str):
                try:
                    decoded = base64.b64decode(auth_value).decode("utf-8")
                    if ":" in decoded:
                        yield GatheredSecret(
                            value=auth_value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(auth_path),
                                secret_name=f"auths/{registry}/auth",
                            ),
                        )
                except (ValueError, UnicodeDecodeError):
                    # If we can't decode, still yield it
                    yield GatheredSecret(
                        value=auth_value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(auth_path),
                            secret_name=f"auths/{registry}/auth",
                        ),
                    )

            # Check for identitytoken (OAuth tokens)
            identity_token = auth_config.get("identitytoken")
            if identity_token and isinstance(identity_token, str):
                yield GatheredSecret(
                    value=identity_token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(auth_path),
                        secret_name=f"auths/{registry}/identitytoken",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from containers auth.json files.

        The format is similar to Docker's config.json with base64-encoded
        auth tokens for container registries.
        """
        for auth_path in self._get_auth_paths():
            if not auth_path.exists() or not auth_path.is_file():
                continue
            yield from self._process_auth_file(auth_path)
