"""
ArgoCD GitOps secret source.

Scans ArgoCD CLI configuration for authentication tokens.
ArgoCD is a declarative GitOps CD tool for Kubernetes.

Locations checked:
- ~/.argocd/config (main config)
- ~/.config/argocd/config (Linux)
- $XDG_CONFIG_HOME/argocd/config (Linux)
- %APPDATA%/argocd/config (Windows)
- %LOCALAPPDATA%/argocd/config (Windows)
- %USERPROFILE%/.argocd/config (Windows)
- /etc/argocd/ (server configuration)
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


class ArgoCDConfigSource(SecretSource):
    """Collects secrets from ArgoCD CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ARGOCD_CONFIG

    def _get_argocd_paths(self) -> list[Path]:
        """Get ArgoCD configuration paths."""
        paths = []

        if is_windows():
            # Windows: %APPDATA%/argocd/
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "argocd" / "config")

            # Windows: %LOCALAPPDATA%/argocd/
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "argocd" / "config")

            # Windows: %USERPROFILE%/.argocd/ (Unix-style fallback)
            paths.append(self._home_dir / ".argocd" / "config")
        else:
            # Linux/macOS: XDG_CONFIG_HOME
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                paths.append(Path(xdg_config) / "argocd" / "config")

            # Standard locations
            paths.append(self._home_dir / ".argocd" / "config")
            paths.append(self._home_dir / ".config" / "argocd" / "config")

            # Server configuration paths (may require elevated permissions)
            paths.append(Path("/etc/argocd/config"))
            paths.append(Path("/etc/argocd/argocd-cm.yaml"))

        return paths

    def _extract_from_config(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from ArgoCD config file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # ArgoCD config might be YAML
            yield from self._extract_from_yaml_content(content, file_path)
            return

        if not isinstance(data, dict):
            return

        # Check for contexts with auth tokens
        contexts = data.get("contexts", {})
        if isinstance(contexts, dict):
            for ctx_name, ctx_data in contexts.items():
                if not isinstance(ctx_data, dict):
                    continue

                # Auth token
                auth_token = ctx_data.get("auth-token")
                if auth_token and isinstance(auth_token, str):
                    yield GatheredSecret(
                        value=auth_token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"{ctx_name}/auth-token",
                        ),
                    )

                # User token
                user = ctx_data.get("user", {})
                if isinstance(user, dict):
                    token = user.get("token")
                    if token and isinstance(token, str):
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=f"{ctx_name}/token",
                            ),
                        )

                    password = user.get("password")
                    if password and isinstance(password, str):
                        yield GatheredSecret(
                            value=password,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=f"{ctx_name}/password",
                            ),
                        )

        # Check for users section
        users = data.get("users", {})
        if isinstance(users, dict):
            for user_name, user_data in users.items():
                if not isinstance(user_data, dict):
                    continue

                token = user_data.get("token")
                if token and isinstance(token, str):
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"user/{user_name}/token",
                        ),
                    )

    def _extract_from_yaml_content(
        self, content: str, file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from YAML content."""
        import re

        # Look for auth-token patterns
        auth_token_pattern = re.compile(r"auth-token:\s*([^\s]+)", re.MULTILINE)
        for match in auth_token_pattern.finditer(content):
            token = match.group(1).strip().strip('"').strip("'")
            if token and len(token) > 10:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="auth-token",
                    ),
                )

        # Look for token patterns
        token_pattern = re.compile(r"\btoken:\s*([^\s]+)", re.MULTILINE)
        for match in token_pattern.finditer(content):
            token = match.group(1).strip().strip('"').strip("'")
            if token and len(token) > 10:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="token",
                    ),
                )

        # Look for password patterns
        password_pattern = re.compile(r"password:\s*([^\s]+)", re.MULTILINE)
        for match in password_pattern.finditer(content):
            password = match.group(1).strip().strip('"').strip("'")
            if password and len(password) > 3:
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(file_path),
                        secret_name="password",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from ArgoCD configuration."""
        for config_path in self._get_argocd_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._extract_from_config(config_path)

        # Scan ArgoCD directories for additional config files
        argocd_dirs = [self._home_dir / ".argocd"]

        if is_windows():
            appdata = get_appdata()
            if appdata:
                argocd_dirs.append(appdata / "argocd")
            localappdata = get_localappdata()
            if localappdata:
                argocd_dirs.append(localappdata / "argocd")
        else:
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                argocd_dirs.append(Path(xdg_config) / "argocd")
            argocd_dirs.append(self._home_dir / ".config" / "argocd")
            argocd_dirs.append(Path("/etc/argocd"))

        for argocd_dir in argocd_dirs:
            if argocd_dir.exists() and argocd_dir.is_dir():
                try:
                    for config_file in argocd_dir.glob("*"):
                        if config_file.is_file() and config_file.name != "config":
                            yield from self._extract_from_config(config_file)
                except (OSError, PermissionError):
                    pass
