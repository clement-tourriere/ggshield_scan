"""
Bruno REST client secret source.

Scans Bruno API client configuration for API keys and authentication tokens.
Bruno stores collections with environment variables and request authentication.

Locations checked:
- ~/.config/bruno/ (Linux)
- ~/Library/Application Support/bruno/ (macOS)
- %APPDATA%/bruno/ (Windows)
- Project .bru files in workspaces
"""

import json
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    is_macos,
    is_windows,
)


class BrunoConfigSource(SecretSource):
    """Collects secrets from Bruno API client configuration."""

    # Keys that likely contain secrets
    SECRET_KEYS = frozenset(
        [
            "api_key",
            "apikey",
            "api-key",
            "token",
            "access_token",
            "bearer",
            "authorization",
            "auth_token",
            "secret",
            "password",
            "private_key",
            "client_secret",
        ]
    )

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.BRUNO_CONFIG

    def _get_bruno_dirs(self) -> list[Path]:
        """Get Bruno data directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "bruno")
                paths.append(appdata / "Bruno")
        elif is_macos():
            paths.append(self._home_dir / "Library" / "Application Support" / "bruno")
            paths.append(self._home_dir / "Library" / "Application Support" / "Bruno")
        else:
            paths.append(self._home_dir / ".config" / "bruno")
            paths.append(self._home_dir / ".config" / "Bruno")

        return paths

    def _extract_secrets_from_env(
        self, data: Dict[str, Any], file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from Bruno environment variables."""
        # Bruno stores vars in various formats
        variables = data.get("variables", data.get("vars", {}))
        if isinstance(variables, dict):
            for key, value in variables.items():
                if isinstance(value, dict):
                    # Nested format: {"value": "...", "enabled": true}
                    actual_value = value.get("value", "")
                else:
                    actual_value = value

                if actual_value and isinstance(actual_value, str):
                    key_lower = key.lower()
                    if any(secret_key in key_lower for secret_key in self.SECRET_KEYS):
                        yield GatheredSecret(
                            value=actual_value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=key,
                            ),
                        )

    def _extract_secrets_from_auth(
        self, data: Dict[str, Any], file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from Bruno authentication settings."""
        auth = data.get("auth", {})
        if not isinstance(auth, dict):
            return

        # Bearer token
        bearer = auth.get("bearer", {})
        if isinstance(bearer, dict) and bearer.get("token"):
            yield GatheredSecret(
                value=bearer["token"],
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name="auth/bearer",
                ),
            )

        # Basic auth
        basic = auth.get("basic", {})
        if isinstance(basic, dict) and basic.get("password"):
            yield GatheredSecret(
                value=basic["password"],
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name="auth/basic_password",
                ),
            )

        # API Key
        apikey = auth.get("apikey", {})
        if isinstance(apikey, dict) and apikey.get("value"):
            yield GatheredSecret(
                value=apikey["value"],
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(file_path),
                    secret_name="auth/apikey",
                ),
            )

    def _scan_json_file(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Bruno JSON file for secrets."""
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

        yield from self._extract_secrets_from_env(data, file_path)
        yield from self._extract_secrets_from_auth(data, file_path)

        # Handle environments array
        environments = data.get("environments", [])
        if isinstance(environments, list):
            for env in environments:
                if isinstance(env, dict):
                    yield from self._extract_secrets_from_env(env, file_path)

    def _scan_bru_file(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Scan a .bru file for secrets (Bruno's native format)."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Parse simple key-value pairs from .bru format
        # Format: key: value or key value
        in_auth_section = False
        in_vars_section = False

        for line in content.splitlines():
            line = line.strip()

            if line.startswith("auth"):
                in_auth_section = True
                in_vars_section = False
                continue
            elif line.startswith("vars"):
                in_vars_section = True
                in_auth_section = False
                continue
            elif line.startswith("}"):
                in_auth_section = False
                in_vars_section = False
                continue

            if in_auth_section or in_vars_section:
                # Parse key: value or key value
                if ":" in line:
                    key, _, value = line.partition(":")
                    key = key.strip()
                    value = value.strip().strip('"').strip("'")
                elif " " in line:
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        key, value = parts
                        value = value.strip().strip('"').strip("'")
                    else:
                        continue
                else:
                    continue

                if value:
                    key_lower = key.lower()
                    if any(secret_key in key_lower for secret_key in self.SECRET_KEYS):
                        yield GatheredSecret(
                            value=value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=key,
                            ),
                        )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Bruno configuration."""
        for bruno_dir in self._get_bruno_dirs():
            if not bruno_dir.exists():
                continue

            try:
                # Scan JSON files
                for json_file in bruno_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._scan_json_file(json_file)

                # Scan .bru files
                for bru_file in bruno_dir.rglob("*.bru"):
                    if bru_file.is_file():
                        yield from self._scan_bru_file(bru_file)
            except (OSError, PermissionError):
                continue
