"""
Fastlane configuration secret source.

Scans Fastlane for API keys and credentials.

Locations checked:
- ~/.fastlane/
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


class FastlaneConfigSource(SecretSource):
    """Collects secrets from Fastlane configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.FASTLANE_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        fastlane_dir = self._home_dir / ".fastlane"
        if not fastlane_dir.exists():
            return

        for config_file in fastlane_dir.rglob("*.json"):
            try:
                data = json.loads(config_file.read_text())
            except (OSError, json.JSONDecodeError):
                continue

            if not isinstance(data, dict):
                continue

            for field in ("api_key", "key", "password", "token"):
                if field in data and isinstance(data[field], str):
                    yield GatheredSecret(
                        value=data[field],
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_file),
                            secret_name=field,
                        ),
                    )
