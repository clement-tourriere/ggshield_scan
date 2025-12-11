"""
Lens Kubernetes IDE secret source.

Scans Lens (now OpenLens) configuration for cluster credentials.
Lens is a popular Kubernetes IDE that stores cluster connection data.

Locations checked:
- ~/Library/Application Support/Lens/ (macOS)
- ~/Library/Application Support/OpenLens/ (macOS)
- %APPDATA%/Lens/ (Windows)
- %APPDATA%/OpenLens/ (Windows)
- %LOCALAPPDATA%/Lens/ (Windows)
- %LOCALAPPDATA%/OpenLens/ (Windows)
- ~/.config/Lens/ (Linux)
- ~/.config/OpenLens/ (Linux)
- $XDG_CONFIG_HOME/Lens/ (Linux)
- $XDG_CONFIG_HOME/OpenLens/ (Linux)
- Snap and Flatpak locations (Linux)
"""

import json
import os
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
    is_macos,
    is_windows,
)


class LensConfigSource(SecretSource):
    """Collects secrets from Lens Kubernetes IDE configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.LENS_CONFIG

    def _get_lens_dirs(self) -> list[Path]:
        """Get Lens and OpenLens data directories."""
        paths = []
        app_names = ["Lens", "OpenLens"]

        if is_windows():
            appdata = get_appdata()
            if appdata:
                for app_name in app_names:
                    paths.append(appdata / app_name)

            localappdata = get_localappdata()
            if localappdata:
                for app_name in app_names:
                    paths.append(localappdata / app_name)
        elif is_macos():
            for app_name in app_names:
                paths.append(
                    self._home_dir / "Library" / "Application Support" / app_name
                )
                # Sandboxed app containers (if installed via App Store)
                paths.append(
                    self._home_dir
                    / "Library"
                    / "Containers"
                    / f"com.kontena.{app_name.lower()}"
                    / "Data"
                    / "Library"
                    / "Application Support"
                    / app_name
                )
        else:
            # Linux: XDG config home
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                for app_name in app_names:
                    paths.append(Path(xdg_config) / app_name)

            # Default ~/.config location
            for app_name in app_names:
                paths.append(self._home_dir / ".config" / app_name)

            # Snap installations
            for app_name in app_names:
                paths.append(
                    self._home_dir
                    / "snap"
                    / app_name.lower()
                    / "current"
                    / ".config"
                    / app_name
                )

            # Flatpak installations
            for app_name in app_names:
                # OpenLens flatpak ID
                flatpak_id = (
                    "dev.k8slens.OpenLens"
                    if app_name == "OpenLens"
                    else "com.kontena.lens"
                )
                paths.append(
                    self._home_dir / ".var" / "app" / flatpak_id / "config" / app_name
                )

        return paths

    def _extract_from_kubeconfig(
        self, content: str, file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from embedded kubeconfig data."""
        # Extract client certificates
        cert_pattern = re.compile(
            r"client-certificate-data:\s*([A-Za-z0-9+/=]+)", re.MULTILINE
        )
        for match in cert_pattern.finditer(content):
            cert_data = match.group(1).strip()
            if len(cert_data) > 50:
                yield GatheredSecret(
                    value=cert_data,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="client-certificate-data",
                    ),
                )

        # Extract client keys
        key_pattern = re.compile(r"client-key-data:\s*([A-Za-z0-9+/=]+)", re.MULTILINE)
        for match in key_pattern.finditer(content):
            key_data = match.group(1).strip()
            if len(key_data) > 50:
                yield GatheredSecret(
                    value=key_data,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="client-key-data",
                    ),
                )

        # Extract tokens
        token_pattern = re.compile(r"token:\s*([^\s]+)", re.MULTILINE)
        for match in token_pattern.finditer(content):
            token = match.group(1).strip()
            if len(token) > 10:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="token",
                    ),
                )

    def _extract_from_json(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from Lens JSON config files."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # Try YAML-like content extraction
            yield from self._extract_from_kubeconfig(content, file_path)
            return

        if not isinstance(data, dict):
            return

        # Check for clusters with embedded kubeconfig
        clusters = data.get("clusters", [])
        if isinstance(clusters, list):
            for cluster in clusters:
                if isinstance(cluster, dict):
                    kubeconfig = cluster.get("kubeconfig", "")
                    if kubeconfig:
                        yield from self._extract_from_kubeconfig(kubeconfig, file_path)

        # Check for token fields
        for key in ("token", "accessToken", "bearerToken"):
            token = data.get(key)
            if token and isinstance(token, str) and len(token) > 10:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name=key,
                    ),
                )

    def _extract_from_yaml(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from YAML kubeconfig files."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        yield from self._extract_from_kubeconfig(content, file_path)

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Lens configuration."""
        for lens_dir in self._get_lens_dirs():
            if not lens_dir.exists():
                continue

            try:
                # Scan JSON files
                for json_file in lens_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._extract_from_json(json_file)

                # Scan kubeconfig files
                for yaml_file in lens_dir.rglob("*.yaml"):
                    if yaml_file.is_file():
                        yield from self._extract_from_yaml(yaml_file)
                for yml_file in lens_dir.rglob("*.yml"):
                    if yml_file.is_file():
                        yield from self._extract_from_yaml(yml_file)

                # Check lens-cluster-store.json specifically
                cluster_store = lens_dir / "lens-cluster-store.json"
                if cluster_store.exists():
                    yield from self._extract_from_json(cluster_store)

                # Check state.json
                state_file = lens_dir / "state.json"
                if state_file.exists():
                    yield from self._extract_from_json(state_file)
            except (OSError, PermissionError):
                continue
