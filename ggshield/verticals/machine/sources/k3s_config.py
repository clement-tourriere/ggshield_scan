"""
K3s/K3d Kubernetes secret source.

Scans K3s and K3d configuration for cluster credentials and tokens.
K3s is a lightweight Kubernetes distribution, K3d runs K3s in Docker.

Locations checked:
- /etc/rancher/k3s/k3s.yaml (system K3s)
- /var/lib/rancher/k3s/ (server data directory)
- ~/.kube/k3s.yaml
- ~/.k3d/kubeconfig-*.yaml
- ~/.config/k3d/ (Linux)
- %USERPROFILE%/.k3d/ (Windows)
- %LOCALAPPDATA%/k3d/ (Windows)
- WSL2 integration paths
"""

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
    get_programdata,
    is_windows,
)


class K3sConfigSource(SecretSource):
    """Collects secrets from K3s and K3d configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.K3S_CONFIG

    def _get_k3s_paths(self) -> list[Path]:
        """Get K3s and K3d configuration paths."""
        paths = []

        if is_windows():
            # K3d on Windows (typically using Docker Desktop)
            paths.append(self._home_dir / ".k3d")
            paths.append(self._home_dir / ".kube" / "k3s.yaml")
            paths.append(self._home_dir / ".kube" / "k3s" / "k3s.yaml")

            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "k3d")

            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "k3d")

            programdata = get_programdata()
            if programdata:
                paths.append(programdata / "k3d")

            # WSL2 integration - check common WSL mount points
            # When running from Windows, WSL filesystems may be accessible
            wsl_paths = [
                Path("/mnt/wsl"),
                Path("//wsl$/"),
                Path("//wsl.localhost/"),
            ]
            for wsl_base in wsl_paths:
                if wsl_base.exists():
                    try:
                        # Try to find WSL distros
                        for distro in wsl_base.iterdir():
                            if distro.is_dir():
                                paths.append(
                                    distro / "etc" / "rancher" / "k3s" / "k3s.yaml"
                                )
                                paths.append(distro / "var" / "lib" / "rancher" / "k3s")
                    except (OSError, PermissionError):
                        pass
        else:
            # Linux/macOS: K3s system location (may not be readable without root)
            paths.append(Path("/etc/rancher/k3s/k3s.yaml"))
            paths.append(Path("/etc/rancher/k3s/"))

            # User K3s locations
            paths.append(self._home_dir / ".kube" / "k3s.yaml")
            paths.append(self._home_dir / ".kube" / "k3s" / "k3s.yaml")

            # K3d config directory (XDG)
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                paths.append(Path(xdg_config) / "k3d")
            paths.append(self._home_dir / ".config" / "k3d")

        # K3d locations (cross-platform user directory)
        k3d_dir = self._home_dir / ".k3d"
        if k3d_dir.exists():
            try:
                for kubeconfig in k3d_dir.glob("kubeconfig-*.yaml"):
                    paths.append(kubeconfig)
            except (OSError, PermissionError):
                pass

        return paths

    def _get_server_token_paths(self) -> list[Path]:
        """Get K3s server token paths (Linux/server environments)."""
        paths = []

        if not is_windows():
            # K3s server data directory tokens
            paths.extend(
                [
                    Path("/var/lib/rancher/k3s/server/node-token"),
                    Path("/var/lib/rancher/k3s/server/token"),
                    Path("/var/lib/rancher/k3s/server/agent-token"),
                    Path("/var/lib/rancher/k3s/agent/token"),
                    # K3s credentials
                    Path("/var/lib/rancher/k3s/server/cred/admin.kubeconfig"),
                    Path("/var/lib/rancher/k3s/server/cred/scheduler.kubeconfig"),
                    Path("/var/lib/rancher/k3s/server/cred/controller.kubeconfig"),
                    # TLS secrets
                    Path("/var/lib/rancher/k3s/server/tls/client-admin.key"),
                    Path("/var/lib/rancher/k3s/server/tls/client-ca.key"),
                    # Alternative installation paths
                    Path("/opt/rancher/k3s/server/node-token"),
                    Path("/opt/rancher/k3s/server/token"),
                ]
            )
        else:
            # WSL2 paths accessible from Windows
            wsl_paths = [
                Path("/mnt/wsl"),
                Path("//wsl$/"),
                Path("//wsl.localhost/"),
            ]
            for wsl_base in wsl_paths:
                if wsl_base.exists():
                    try:
                        for distro in wsl_base.iterdir():
                            if distro.is_dir():
                                paths.append(
                                    distro
                                    / "var"
                                    / "lib"
                                    / "rancher"
                                    / "k3s"
                                    / "server"
                                    / "node-token"
                                )
                                paths.append(
                                    distro
                                    / "var"
                                    / "lib"
                                    / "rancher"
                                    / "k3s"
                                    / "server"
                                    / "token"
                                )
                                paths.append(
                                    distro
                                    / "var"
                                    / "lib"
                                    / "rancher"
                                    / "k3s"
                                    / "server"
                                    / "agent-token"
                                )
                    except (OSError, PermissionError):
                        pass

        return paths

    def _extract_from_kubeconfig(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from a kubeconfig file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Extract client certificates
        cert_pattern = re.compile(
            r"client-certificate-data:\s*([A-Za-z0-9+/=]+)", re.MULTILINE
        )
        for match in cert_pattern.finditer(content):
            cert_data = match.group(1).strip()
            if len(cert_data) > 50:  # Ensure it's substantial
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

        # Extract password
        password_pattern = re.compile(r"password:\s*([^\s]+)", re.MULTILINE)
        for match in password_pattern.finditer(content):
            password = match.group(1).strip()
            if len(password) > 3:
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="password",
                    ),
                )

    def _extract_from_k3s_token(self, token_path: Path) -> Iterator[GatheredSecret]:
        """Extract K3s node token."""
        try:
            content = token_path.read_text(encoding="utf-8", errors="ignore").strip()
        except (OSError, PermissionError):
            return

        if content:
            yield GatheredSecret(
                value=content,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(token_path),
                    secret_name="node-token",
                ),
            )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from K3s and K3d configuration."""
        for path in self._get_k3s_paths():
            if path.is_file():
                if path.suffix in (".yaml", ".yml"):
                    yield from self._extract_from_kubeconfig(path)
            elif path.is_dir():
                try:
                    # Scan YAML files in directory
                    for yaml_file in path.rglob("*.yaml"):
                        if yaml_file.is_file():
                            yield from self._extract_from_kubeconfig(yaml_file)
                    for yml_file in path.rglob("*.yml"):
                        if yml_file.is_file():
                            yield from self._extract_from_kubeconfig(yml_file)
                except (OSError, PermissionError):
                    continue

        # Check for K3s server tokens and credentials
        for token_path in self._get_server_token_paths():
            if token_path.exists() and token_path.is_file():
                if token_path.suffix in (".yaml", ".yml", ".kubeconfig"):
                    yield from self._extract_from_kubeconfig(token_path)
                elif token_path.suffix == ".key":
                    yield from self._extract_from_key_file(token_path)
                else:
                    yield from self._extract_from_k3s_token(token_path)

    def _extract_from_key_file(self, key_path: Path) -> Iterator[GatheredSecret]:
        """Extract K3s TLS key file."""
        try:
            content = key_path.read_text(encoding="utf-8", errors="ignore").strip()
        except (OSError, PermissionError):
            return

        if content and ("PRIVATE KEY" in content or len(content) > 50):
            yield GatheredSecret(
                value=content,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(key_path),
                    secret_name=key_path.name,
                ),
            )
