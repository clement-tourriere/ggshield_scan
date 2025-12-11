"""
Twilio CLI secret source.

Scans Twilio CLI configuration for API credentials.
Locations checked:
- Windows: %APPDATA%/.twilio-cli/config.json
- macOS: ~/Library/Application Support/.twilio-cli/config.json
- Linux: ~/.twilio-cli/config.json
"""

import json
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
    is_macos,
    is_windows,
)


class TwilioConfigSource(SecretSource):
    """Collects secrets from Twilio CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Twilio config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.TWILIO_CONFIG

    def _get_config_path(self) -> Path:
        """Get the Twilio CLI config path based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / ".twilio-cli" / "config.json"
        elif is_macos():
            return (
                self._home_dir
                / "Library"
                / "Application Support"
                / ".twilio-cli"
                / "config.json"
            )
        # Linux and other Unix-like systems
        return self._home_dir / ".twilio-cli" / "config.json"

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Twilio CLI configuration.

        Extracts API keys and auth tokens.
        """
        config_path = self._get_config_path()
        if not config_path.exists() or not config_path.is_file():
            return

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

        # Check for profiles
        profiles = data.get("profiles", {})
        if isinstance(profiles, dict):
            for profile_name, profile_config in profiles.items():
                if not isinstance(profile_config, dict):
                    continue

                # Check for API key
                api_key = profile_config.get("apiKey")
                if api_key and isinstance(api_key, str):
                    yield GatheredSecret(
                        value=api_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"profiles/{profile_name}/apiKey",
                        ),
                    )

                # Check for API secret
                api_secret = profile_config.get("apiSecret")
                if api_secret and isinstance(api_secret, str):
                    yield GatheredSecret(
                        value=api_secret,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"profiles/{profile_name}/apiSecret",
                        ),
                    )

                # Check for auth token
                auth_token = profile_config.get("authToken")
                if auth_token and isinstance(auth_token, str):
                    yield GatheredSecret(
                        value=auth_token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=f"profiles/{profile_name}/authToken",
                        ),
                    )
