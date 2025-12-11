"""
Insomnia REST client secret source.

Scans Insomnia configuration for API keys and authentication tokens.
Insomnia stores environment variables and request authentication data.

Locations checked:
- ~/.config/Insomnia/ (Linux)
- ~/Library/Application Support/Insomnia/ (macOS)
- %APPDATA%/Insomnia/ (Windows)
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


class InsomniaConfigSource(SecretSource):
    """Collects secrets from Insomnia REST client configuration."""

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
        return SourceType.INSOMNIA_CONFIG

    def _get_insomnia_dirs(self) -> list[Path]:
        """Get Insomnia data directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "Insomnia")
        elif is_macos():
            paths.append(
                self._home_dir / "Library" / "Application Support" / "Insomnia"
            )
        else:
            paths.append(self._home_dir / ".config" / "Insomnia")

        return paths

    def _extract_secrets_from_env(
        self, data: Dict[str, Any], file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from Insomnia environment data."""
        # Check for environment variables in the data field
        env_data = data.get("data", {})
        if isinstance(env_data, dict):
            for key, value in env_data.items():
                if value and isinstance(value, str):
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

    def _extract_secrets_from_request(
        self, data: Dict[str, Any], file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from Insomnia request authentication."""
        # Check authentication section
        auth = data.get("authentication", {})
        if isinstance(auth, dict):
            for key in ("token", "password", "apikey", "bearer"):
                if key in auth and auth[key]:
                    yield GatheredSecret(
                        value=str(auth[key]),
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=f"auth/{key}",
                        ),
                    )

        # Check headers for authorization
        headers = data.get("headers", [])
        if isinstance(headers, list):
            for header in headers:
                if isinstance(header, dict):
                    name = header.get("name", "").lower()
                    value = header.get("value", "")
                    if name in ("authorization", "x-api-key") and value:
                        yield GatheredSecret(
                            value=value,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(file_path),
                                secret_name=f"header/{name}",
                            ),
                        )

    def _scan_json_file(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Scan an Insomnia JSON file for secrets."""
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

        # Check type field to determine how to parse
        doc_type = data.get("_type", "")

        if doc_type == "environment":
            yield from self._extract_secrets_from_env(data, file_path)
        elif doc_type == "request":
            yield from self._extract_secrets_from_request(data, file_path)

        # Handle export format (array of resources)
        resources = data.get("resources", [])
        if isinstance(resources, list):
            for resource in resources:
                if isinstance(resource, dict):
                    res_type = resource.get("_type", "")
                    if res_type == "environment":
                        yield from self._extract_secrets_from_env(resource, file_path)
                    elif res_type == "request":
                        yield from self._extract_secrets_from_request(
                            resource, file_path
                        )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Insomnia configuration."""
        for insomnia_dir in self._get_insomnia_dirs():
            if not insomnia_dir.exists():
                continue

            try:
                # Scan all JSON files
                for json_file in insomnia_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._scan_json_file(json_file)
            except (OSError, PermissionError):
                continue
