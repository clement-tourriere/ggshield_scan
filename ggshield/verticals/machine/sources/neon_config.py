"""
Neon (serverless Postgres) CLI secret source.

Scans Neon CLI configuration for API keys.

Locations checked:
- ~/.neon/credentials.json
- ~/.config/neon/credentials.json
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


class NeonConfigSource(SecretSource):
    """Collects secrets from Neon CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.NEON_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        paths = [
            self._home_dir / ".neon" / "credentials.json",
            self._home_dir / ".config" / "neon" / "credentials.json",
        ]

        for config_path in paths:
            if not config_path.exists():
                continue

            try:
                data = json.loads(config_path.read_text())
            except (OSError, json.JSONDecodeError):
                continue

            if not isinstance(data, dict):
                continue

            for field in ("api_key", "token"):
                if field in data and isinstance(data[field], str):
                    yield GatheredSecret(
                        value=data[field],
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name=field,
                        ),
                    )
