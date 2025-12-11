"""
Age encryption keys secret source.

Scans for age encryption keys.

Locations checked:
- ~/.config/age/keys.txt
- ~/.age/
"""

from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class AgeKeysSource(SecretSource):
    """Collects age encryption keys."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.AGE_KEYS

    def gather(self) -> Iterator[GatheredSecret]:
        paths = [
            self._home_dir / ".config" / "age" / "keys.txt",
            self._home_dir / ".age" / "keys.txt",
        ]

        for key_path in paths:
            if not key_path.exists():
                continue

            try:
                content = key_path.read_text()
            except OSError:
                continue

            for line in content.splitlines():
                line = line.strip()
                # Age secret keys start with AGE-SECRET-KEY-
                if line.startswith("AGE-SECRET-KEY-"):
                    yield GatheredSecret(
                        value=line,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(key_path),
                            secret_name="secret_key",
                        ),
                    )
