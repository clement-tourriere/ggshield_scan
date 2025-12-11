"""
InfluxDB CLI secret source.

Scans InfluxDB CLI configuration for tokens.

Locations checked:
- ~/.influxdbv2/configs
"""

import re
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class InfluxDBConfigSource(SecretSource):
    """Collects secrets from InfluxDB CLI configuration."""

    TOKEN_PATTERN = re.compile(r'token\s*=\s*["\']?([^"\'"\n]+)["\']?')

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.INFLUXDB_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        config_path = self._home_dir / ".influxdbv2" / "configs"
        if not config_path.exists():
            return

        try:
            content = config_path.read_text()
        except OSError:
            return

        for match in self.TOKEN_PATTERN.finditer(content):
            token = match.group(1).strip()
            if token:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="token",
                    ),
                )
