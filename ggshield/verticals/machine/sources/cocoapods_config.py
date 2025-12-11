"""
CocoaPods configuration secret source.

Scans CocoaPods for trunk tokens.

Locations checked:
- ~/.netrc (for trunk.cocoapods.org)
- ~/.cocoapods/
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


class CocoaPodsConfigSource(SecretSource):
    """Collects secrets from CocoaPods configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.COCOAPODS_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        cocoapods_dir = self._home_dir / ".cocoapods"
        if not cocoapods_dir.exists():
            return

        for config_file in cocoapods_dir.rglob("*.json"):
            try:
                data = json.loads(config_file.read_text())
            except (OSError, json.JSONDecodeError):
                continue

            if not isinstance(data, dict):
                continue

            for field in ("token", "trunk_token"):
                if field in data and isinstance(data[field], str):
                    yield GatheredSecret(
                        value=data[field],
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_file),
                            secret_name=field,
                        ),
                    )
