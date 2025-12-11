"""
Infisical CLI secret source.

Scans Infisical CLI configuration for tokens.

Locations checked:
- ~/.infisical/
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


class InfisicalConfigSource(SecretSource):
    """Collects secrets from Infisical CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.INFISICAL_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        config_dir = self._home_dir / ".infisical"
        if not config_dir.exists():
            return

        for config_file in config_dir.glob("*.json"):
            try:
                data = json.loads(config_file.read_text())
            except (OSError, json.JSONDecodeError):
                continue

            if not isinstance(data, dict):
                continue

            for field in ("token", "serviceToken", "api_key"):
                if field in data and isinstance(data[field], str):
                    yield GatheredSecret(
                        value=data[field],
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_file),
                            secret_name=field,
                        ),
                    )
