"""
Doppler CLI secret source.

Scans Doppler CLI configuration for tokens.

Locations checked:
- ~/.doppler/.doppler.yaml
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


class DopplerConfigSource(SecretSource):
    """Collects secrets from Doppler CLI configuration."""

    TOKEN_PATTERN = re.compile(r'token:\s*["\']?([^"\'"\n]+)["\']?')

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.DOPPLER_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        config_path = self._home_dir / ".doppler" / ".doppler.yaml"
        if not config_path.exists():
            return

        try:
            content = config_path.read_text()
        except OSError:
            return

        for match in self.TOKEN_PATTERN.finditer(content):
            token = match.group(1).strip()
            if token and token.startswith("dp."):
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="token",
                    ),
                )
