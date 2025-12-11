"""
Expo (React Native) CLI secret source.

Scans Expo CLI for credentials.

Locations checked:
- ~/.expo/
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


class ExpoConfigSource(SecretSource):
    """Collects secrets from Expo CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.EXPO_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        expo_dir = self._home_dir / ".expo"
        if not expo_dir.exists():
            return

        # Check state.json for tokens
        state_file = expo_dir / "state.json"
        if state_file.exists():
            try:
                data = json.loads(state_file.read_text())
                if isinstance(data, dict):
                    auth = data.get("auth", {})
                    if isinstance(auth, dict):
                        for field in ("accessToken", "sessionSecret"):
                            if field in auth:
                                yield GatheredSecret(
                                    value=auth[field],
                                    metadata=SecretMetadata(
                                        source_type=self.source_type,
                                        source_path=str(state_file),
                                        secret_name=f"auth/{field}",
                                    ),
                                )
            except (OSError, json.JSONDecodeError):
                pass
