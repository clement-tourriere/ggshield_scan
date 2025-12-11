"""
SOPS (Secrets OPerationS) configuration secret source.

Scans for SOPS configuration with age keys.

Locations checked:
- ~/.sops.yaml
- ~/.config/sops/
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


class SopsConfigSource(SecretSource):
    """Collects secrets from SOPS configuration."""

    AGE_KEY_PATTERN = re.compile(r'age:\s*["\']?(AGE-SECRET-KEY-[a-zA-Z0-9]+)["\']?')

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SOPS_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        paths = [
            self._home_dir / ".sops.yaml",
            self._home_dir / ".config" / "sops" / "config.yaml",
        ]

        for config_path in paths:
            if not config_path.exists():
                continue

            try:
                content = config_path.read_text()
            except OSError:
                continue

            for match in self.AGE_KEY_PATTERN.finditer(content):
                yield GatheredSecret(
                    value=match.group(1),
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="age_key",
                    ),
                )
