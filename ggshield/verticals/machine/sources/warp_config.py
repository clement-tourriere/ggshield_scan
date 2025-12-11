"""
Warp terminal secret source.

Scans Warp terminal configuration for API keys and authentication tokens.
Warp is a modern terminal application with cloud features.

Locations checked:
- ~/.warp/ (Linux/macOS)
- ~/.config/warp/ (Linux)
- ~/Library/Application Support/dev.warp.Warp-Stable/ (macOS)
- ~/Library/Application Support/Warp/ (macOS)
- %APPDATA%/warp/ (Windows)
- %LOCALAPPDATA%/warp/ (Windows)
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
    get_localappdata,
    is_macos,
    is_windows,
)


class WarpConfigSource(SecretSource):
    """Collects secrets from Warp terminal configuration."""

    # Keys that likely contain secrets
    SECRET_KEYS = frozenset(
        [
            "api_key",
            "apikey",
            "token",
            "access_token",
            "refresh_token",
            "auth_token",
            "secret",
            "password",
            "bearer",
        ]
    )

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.WARP_CONFIG

    def _get_warp_dirs(self) -> list[Path]:
        """Get Warp data directories."""
        paths = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "warp")
                paths.append(appdata / "Warp")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "warp")
                paths.append(localappdata / "Warp")
        elif is_macos():
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "dev.warp.Warp-Stable"
            )
            paths.append(self._home_dir / "Library" / "Application Support" / "Warp")
            # Also check common Unix location on macOS
            paths.append(self._home_dir / ".warp")
        else:
            # Linux
            paths.append(self._home_dir / ".config" / "warp")
            paths.append(self._home_dir / ".warp")
            paths.append(self._home_dir / ".local" / "share" / "warp")

        return paths

    def _extract_from_json(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract secrets from JSON config files."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if isinstance(data, dict):
            yield from self._scan_dict(data, file_path)
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    yield from self._scan_dict(item, file_path)

    def _scan_dict(
        self, data: Dict[str, Any], file_path: Path, prefix: str = ""
    ) -> Iterator[GatheredSecret]:
        """Recursively scan dictionary for secrets."""
        for key, value in data.items():
            full_key = f"{prefix}/{key}" if prefix else key

            if isinstance(value, dict):
                yield from self._scan_dict(value, file_path, full_key)
            elif isinstance(value, str) and value:
                key_lower = key.lower()
                if any(secret_key in key_lower for secret_key in self.SECRET_KEYS):
                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(file_path),
                            secret_name=full_key,
                        ),
                    )

    def gather(self) -> Iterator[GatheredSecret]:
        """Yield secrets from Warp configuration."""
        for warp_dir in self._get_warp_dirs():
            if not warp_dir.exists():
                continue

            try:
                # Scan JSON files
                for json_file in warp_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._extract_from_json(json_file)

                # Check specific config files
                for config_name in (
                    "config.json",
                    "settings.json",
                    "auth.json",
                    "credentials.json",
                ):
                    config_file = warp_dir / config_name
                    if config_file.exists():
                        yield from self._extract_from_json(config_file)
            except (OSError, PermissionError):
                continue
