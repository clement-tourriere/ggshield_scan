"""
PlanetScale CLI secret source.

Scans PlanetScale CLI configuration for access tokens.

Locations checked:
- ~/.config/planetscale/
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


class PlanetScaleConfigSource(SecretSource):
    """Collects secrets from PlanetScale CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.PLANETSCALE_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        config_dir = self._home_dir / ".config" / "planetscale"
        if not config_dir.exists():
            return

        for config_file in config_dir.glob("*.json"):
            try:
                data = json.loads(config_file.read_text())
            except (OSError, json.JSONDecodeError):
                continue

            if not isinstance(data, dict):
                continue

            for field in ("access_token", "token", "service_token"):
                if field in data and isinstance(data[field], str):
                    yield GatheredSecret(
                        value=data[field],
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_file),
                            secret_name=field,
                        ),
                    )
