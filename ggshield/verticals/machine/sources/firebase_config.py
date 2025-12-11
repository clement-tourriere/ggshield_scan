"""
Firebase CLI secret source.

Scans Firebase CLI configuration for authentication tokens.
Locations checked:
- Linux: ~/.config/configstore/firebase-tools.json
- macOS: ~/.config/configstore/firebase-tools.json
- Windows: %APPDATA%/configstore/firebase-tools.json
"""

import json
from pathlib import Path
from typing import Iterator, List, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class FirebaseConfigSource(SecretSource):
    """Collects secrets from Firebase CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Firebase config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.FIREBASE_CONFIG

    def _get_config_paths(self) -> List[Path]:
        """Get all possible Firebase config paths for the current platform."""
        paths: List[Path] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "configstore" / "firebase-tools.json")

        # Linux/macOS path (also fallback for Windows if APPDATA not set)
        paths.append(self._home_dir / ".config" / "configstore" / "firebase-tools.json")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Firebase CLI configuration.

        Extracts OAuth tokens and refresh tokens.
        """
        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_config_file(config_path)

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a Firebase config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check for tokens section
        tokens = data.get("tokens", {})
        if isinstance(tokens, dict):
            # Check refresh_token
            refresh_token = tokens.get("refresh_token")
            if refresh_token and isinstance(refresh_token, str):
                yield GatheredSecret(
                    value=refresh_token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="tokens/refresh_token",
                    ),
                )

            # Check access_token (though it's usually short-lived)
            access_token = tokens.get("access_token")
            if access_token and isinstance(access_token, str):
                yield GatheredSecret(
                    value=access_token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="tokens/access_token",
                    ),
                )

        # Check for user section with tokens
        user = data.get("user", {})
        if isinstance(user, dict):
            user_tokens = user.get("tokens", {})
            if isinstance(user_tokens, dict):
                for token_name in ["refresh_token", "access_token"]:
                    token = user_tokens.get(token_name)
                    if token and isinstance(token, str):
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=f"user/tokens/{token_name}",
                            ),
                        )
