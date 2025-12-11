"""
Fig/Amazon Q Developer secret source.

Scans Fig (now Amazon Q Developer) configuration for API keys and tokens.
Fig is a terminal autocomplete tool acquired by Amazon.

Locations checked:
- ~/.fig/ (legacy)
- ~/.local/share/fig/ (Linux)
- ~/.config/fig/ (Linux)
- ~/.local/share/amazon-q/ (Linux)
- ~/.config/amazon-q/ (Linux)
- ~/Library/Application Support/fig/ (macOS)
- ~/Library/Application Support/AmazonQ/ (macOS)
- %APPDATA%/fig/ (Windows)
- %APPDATA%/AmazonQ/ (Windows)
- %LOCALAPPDATA%/fig/ (Windows)
- %LOCALAPPDATA%/AmazonQ/ (Windows)
- %LOCALAPPDATA%/aws/amazonq/ (Windows)
- ~/.aws/amazonq/ (Amazon Q)
- ~/.amazonq/ (Amazon Q)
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


class FigConfigSource(SecretSource):
    """Collects secrets from Fig/Amazon Q Developer configuration."""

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
            "id_token",
        ]
    )

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.FIG_CONFIG

    def _get_fig_dirs(self) -> list[Path]:
        """Get Fig and Amazon Q data directories."""
        paths = []

        # Legacy Fig location
        paths.append(self._home_dir / ".fig")

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "fig")
                paths.append(appdata / "Fig")
                paths.append(appdata / "AmazonQ")
                paths.append(appdata / "Amazon" / "AmazonQ")
            localappdata = get_localappdata()
            if localappdata:
                paths.append(localappdata / "fig")
                paths.append(localappdata / "Fig")
                paths.append(localappdata / "AmazonQ")
                paths.append(localappdata / "Amazon" / "AmazonQ")
                paths.append(localappdata / "aws" / "amazonq")
        elif is_macos():
            paths.append(self._home_dir / "Library" / "Application Support" / "fig")
            paths.append(self._home_dir / "Library" / "Application Support" / "Fig")
            paths.append(self._home_dir / "Library" / "Application Support" / "AmazonQ")
            paths.append(
                self._home_dir
                / "Library"
                / "Application Support"
                / "Amazon"
                / "AmazonQ"
            )
        else:
            # Linux
            paths.append(self._home_dir / ".local" / "share" / "fig")
            paths.append(self._home_dir / ".config" / "fig")
            paths.append(self._home_dir / ".local" / "share" / "amazon-q")
            paths.append(self._home_dir / ".config" / "amazon-q")
            paths.append(self._home_dir / ".local" / "share" / "amazonq")
            paths.append(self._home_dir / ".config" / "amazonq")

        # Amazon Q locations (cross-platform)
        paths.append(self._home_dir / ".aws" / "amazonq")
        paths.append(self._home_dir / ".amazonq")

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

    def _extract_from_credentials(self, file_path: Path) -> Iterator[GatheredSecret]:
        """Extract from Fig credentials file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Try JSON first
        try:
            data = json.loads(content)
            if isinstance(data, dict):
                yield from self._scan_dict(data, file_path)
                return
        except json.JSONDecodeError:
            pass

        # Parse simple key=value format
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip().strip('"').strip("'")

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
        """Yield secrets from Fig/Amazon Q configuration."""
        for fig_dir in self._get_fig_dirs():
            if not fig_dir.exists():
                continue

            try:
                # Scan JSON files
                for json_file in fig_dir.rglob("*.json"):
                    if json_file.is_file():
                        yield from self._extract_from_json(json_file)

                # Check credentials file
                creds_file = fig_dir / "credentials"
                if creds_file.exists():
                    yield from self._extract_from_credentials(creds_file)

                # Check auth files
                for auth_name in ("auth.json", "tokens.json", "session.json"):
                    auth_file = fig_dir / auth_name
                    if auth_file.exists():
                        yield from self._extract_from_json(auth_file)
            except (OSError, PermissionError):
                continue
