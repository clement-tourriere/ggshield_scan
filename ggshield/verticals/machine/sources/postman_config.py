"""
Postman configuration secret source.

Scans Postman data for API keys and environment variables.
Postman collections often contain hardcoded API credentials.

Locations checked:
- ~/Postman/files/
- ~/.config/Postman/
- %APPDATA%/Postman/ (Windows)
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


class PostmanConfigSource(SecretSource):
    """Collects secrets from Postman configuration and collections."""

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
        ]
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Postman config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.POSTMAN_CONFIG

    def _get_postman_dirs(self) -> list[Path]:
        """Get Postman data directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "Postman")
        elif is_macos():
            paths.append(self._home_dir / "Library" / "Application Support" / "Postman")
        else:
            paths.append(self._home_dir / ".config" / "Postman")

        # Common location for Postman files
        paths.append(self._home_dir / "Postman")

        return paths

    def _extract_secrets_from_env(
        self, data: Dict[str, Any], file_path: Path
    ) -> Iterator[GatheredSecret]:
        """Extract secrets from Postman environment files."""
        values = data.get("values", [])
        if not isinstance(values, list):
            return

        for item in values:
            if not isinstance(item, dict):
                continue

            key = item.get("key", "").lower()
            value = item.get("value")

            if value and isinstance(value, str):
                # Check if key looks like it contains a secret
                if any(secret_key in key for secret_key in self.SECRET_KEYS):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=item.get("key", "unknown"),
                        ),
                    )

    def _scan_json_file(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Postman JSON file for secrets."""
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

        # Check if this is an environment file
        if "values" in data:
            yield from self._extract_secrets_from_env(data, file_path)

        # Check for authorization in collections
        if "auth" in data:
            auth = data["auth"]
            if isinstance(auth, dict):
                for field in ("bearer", "apikey", "password"):
                    if field in auth:
                        auth_data = auth[field]
                        if isinstance(auth_data, list):
                            for item in auth_data:
                                if isinstance(item, dict) and "value" in item:
                                    yield GatheredSecret(
                                        value=item["value"],
                                        metadata=SecretMetadata(
                                            source_type=self.source_type,
                                            source_path=str(file_path),
                                            secret_name=f"auth/{field}",
                                        ),
                                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Postman configuration and collections.

        Extracts API keys and tokens from environment files and collections.
        """
        for postman_dir in self._get_postman_dirs():
            if not postman_dir.exists():
                continue

            try:
                # Scan all JSON files
                for json_file in postman_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._scan_json_file(json_file)
            except (OSError, PermissionError):
                continue
