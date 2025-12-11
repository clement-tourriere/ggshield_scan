"""
Rancher CLI secret source.

Scans Rancher CLI configuration for API keys and tokens.
Rancher is an enterprise Kubernetes management platform.

Locations checked:
- ~/.rancher/cli.json (Linux/macOS)
- ~/.rancher/cli2.json (Linux/macOS)
- ~/.config/rancher/ (Linux)
- $XDG_CONFIG_HOME/rancher/ (Linux)
- %APPDATA%/rancher/ (Windows)
- %LOCALAPPDATA%/rancher/ (Windows)
- %USERPROFILE%/.rancher/ (Windows)
- /etc/rancher/ (server configuration)
- /var/lib/rancher/ (server data)
"""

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
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    get_localappdata,
    is_windows,
)


class RancherConfigSource(SecretSource):
    """Collects secrets from Rancher CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.RANCHER_CONFIG

    def _get_rancher_paths(self) -> list[Path]:
        """Get Rancher configuration paths."""
        paths = []

        if is_windows():
            # Windows: %APPDATA%/rancher/
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "rancher" / "cli.json")
                paths.append(appdata / "rancher" / "cli2.json")

            # Windows: %LOCALAPPDATA%/rancher/
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "rancher" / "cli.json")
                paths.append(localappdata / "rancher" / "cli2.json")

            # Windows: %USERPROFILE%/.rancher/ (Unix-style fallback)
            rancher_dir = self._home_dir / ".rancher"
            paths.append(rancher_dir / "cli.json")
            paths.append(rancher_dir / "cli2.json")
        else:
            # Linux/macOS: Main Rancher CLI locations
            rancher_dir = self._home_dir / ".rancher"
            paths.append(rancher_dir / "cli.json")
            paths.append(rancher_dir / "cli2.json")

            # XDG config location
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                paths.append(Path(xdg_config) / "rancher" / "cli.json")
                paths.append(Path(xdg_config) / "rancher" / "cli2.json")

            paths.append(self._home_dir / ".config" / "rancher" / "cli.json")
            paths.append(self._home_dir / ".config" / "rancher" / "cli2.json")

            # Server configuration paths (may require elevated permissions)
            paths.append(Path("/etc/rancher/rancher.yaml"))
            paths.append(Path("/etc/rancher/rke2/rke2.yaml"))
            paths.append(Path("/etc/rancher/k3s/k3s.yaml"))

        return paths

    def _get_server_paths(self) -> list[Path]:
        """Get Rancher server data paths (Linux servers)."""
        paths = []

        if not is_windows():
            # Rancher server data directories
            paths.extend(
                [
                    Path("/var/lib/rancher"),
                    Path("/var/lib/rancher/rke2"),
                    Path("/var/lib/rancher/k3s"),
                    # Rancher management server
                    Path("/var/lib/rancher/management-state"),
                    # RKE state files
                    Path("/opt/rke"),
                    Path("/opt/rancher"),
                ]
            )

        return paths

    def _extract_from_cli_config(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from Rancher CLI config file."""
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

        # Check for Servers section (Rancher CLI v2)
        servers = data.get("Servers", {})
        if isinstance(servers, dict):
            for server_name, server_data in servers.items():
                if not isinstance(server_data, dict):
                    continue

                # Access key (API key)
                access_key = server_data.get("accessKey")
                if access_key and isinstance(access_key, str):
                    yield GatheredSecret(
                        value=access_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{server_name}/accessKey",
                        ),
                    )

                # Secret key
                secret_key = server_data.get("secretKey")
                if secret_key and isinstance(secret_key, str):
                    yield GatheredSecret(
                        value=secret_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{server_name}/secretKey",
                        ),
                    )

                # Token (bearer token)
                token = server_data.get("tokenKey") or server_data.get("token")
                if token and isinstance(token, str):
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{server_name}/token",
                        ),
                    )

        # Check for legacy format (Rancher CLI v1)
        environments = data.get("environments", {})
        if isinstance(environments, dict):
            for env_name, env_data in environments.items():
                if not isinstance(env_data, dict):
                    continue

                access_key = env_data.get("accessKey")
                if access_key and isinstance(access_key, str):
                    yield GatheredSecret(
                        value=access_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{env_name}/accessKey",
                        ),
                    )

                secret_key = env_data.get("secretKey")
                if secret_key and isinstance(secret_key, str):
                    yield GatheredSecret(
                        value=secret_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{env_name}/secretKey",
                        ),
                    )

        # Direct token field
        token = data.get("token")
        if token and isinstance(token, str):
            yield GatheredSecret(
                value=token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name="token",
                ),
            )

    def _extract_from_kubeconfig(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from kubeconfig-style YAML files."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        import re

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

    def _extract_from_token_file(self, token_path: Path) -> Iterator[GatheredSecret]:
        """Extract token from plain token files."""
        try:
            content = token_path.read_text(encoding="utf-8", errors="ignore").strip()
        except (OSError, PermissionError):
            return

        if content and len(content) > 10:
            yield GatheredSecret(
                value=content,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(token_path),
                    secret_name="token",
                ),
            )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Rancher configuration."""
        for config_path in self._get_rancher_paths():
            if config_path.exists() and config_path.is_file():
                if config_path.suffix in (".yaml", ".yml"):
                    yield from self._extract_from_kubeconfig(config_path)
                else:
                    yield from self._extract_from_cli_config(config_path)

        # Scan Rancher directories for additional config files
        rancher_dirs = [self._home_dir / ".rancher"]

        if is_windows():
            appdata = get_appdata()
            if appdata:
                rancher_dirs.append(appdata / "rancher")
            localappdata = get_localappdata()
            if localappdata:
                rancher_dirs.append(localappdata / "rancher")
        else:
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                rancher_dirs.append(Path(xdg_config) / "rancher")
            rancher_dirs.append(self._home_dir / ".config" / "rancher")
            rancher_dirs.append(Path("/etc/rancher"))

        for rancher_dir in rancher_dirs:
            if rancher_dir.exists() and rancher_dir.is_dir():
                try:
                    for json_file in rancher_dir.glob("*.json"):
                        if json_file.is_file():
                            yield from self._extract_from_cli_config(json_file)
                    for yaml_file in rancher_dir.rglob("*.yaml"):
                        if yaml_file.is_file():
                            yield from self._extract_from_kubeconfig(yaml_file)
                    for yml_file in rancher_dir.rglob("*.yml"):
                        if yml_file.is_file():
                            yield from self._extract_from_kubeconfig(yml_file)
                except (OSError, PermissionError):
                    pass

        # Scan server data paths for tokens and credentials
        for server_path in self._get_server_paths():
            if server_path.exists() and server_path.is_dir():
                try:
                    # Look for token files
                    for token_file in server_path.rglob("*token*"):
                        if token_file.is_file():
                            yield from self._extract_from_token_file(token_file)

                    # Look for kubeconfig files
                    for yaml_file in server_path.rglob("*.yaml"):
                        if yaml_file.is_file():
                            yield from self._extract_from_kubeconfig(yaml_file)
                    for yml_file in server_path.rglob("*.yml"):
                        if yml_file.is_file():
                            yield from self._extract_from_kubeconfig(yml_file)

                    # Look for credential files
                    for cred_file in server_path.rglob("*cred*"):
                        if cred_file.is_file() and cred_file.suffix in (
                            ".yaml",
                            ".yml",
                            ".json",
                        ):
                            if cred_file.suffix == ".json":
                                yield from self._extract_from_cli_config(cred_file)
                            else:
                                yield from self._extract_from_kubeconfig(cred_file)
                except (OSError, PermissionError):
                    pass
