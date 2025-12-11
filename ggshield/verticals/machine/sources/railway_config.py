"""
Railway CLI secret source.

Scans Railway CLI configuration for access tokens.

Locations checked:
- ~/.railway/config.json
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


class RailwayConfigSource(SecretSource):
    """Collects secrets from Railway CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.RAILWAY_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        config_path = self._home_dir / ".railway" / "config.json"
        if not config_path.exists():
            return

        try:
            data = json.loads(config_path.read_text())
        except (OSError, json.JSONDecodeError):
            return

        if not isinstance(data, dict):
            return

        for field in ("token", "user_token"):
            if field in data and isinstance(data[field], str):
                yield GatheredSecret(
                    value=data[field],
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name=field,
                    ),
                )
