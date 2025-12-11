"""
Atuin (shell history sync) secret source.

Scans Atuin for encryption keys and tokens.

Locations checked:
- ~/.local/share/atuin/
- ~/.config/atuin/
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


class AtuinConfigSource(SecretSource):
    """Collects secrets from Atuin configuration."""

    KEY_PATTERN = re.compile(r'key\s*=\s*["\']?([a-zA-Z0-9+/=]+)["\']?')
    SESSION_PATTERN = re.compile(r'session\s*=\s*["\']?([a-zA-Z0-9_-]+)["\']?')

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ATUIN_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        paths = [
            self._home_dir / ".local" / "share" / "atuin" / "key",
            self._home_dir / ".config" / "atuin" / "config.toml",
        ]

        for config_path in paths:
            if not config_path.exists():
                continue

            try:
                content = config_path.read_text()
            except OSError:
                continue

            # Check for encryption key (plain file)
            if config_path.name == "key":
                key = content.strip()
                if key:
                    yield GatheredSecret(
                        value=key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="encryption_key",
                        ),
                    )
                continue

            # Check for key in config
            for match in self.KEY_PATTERN.finditer(content):
                yield GatheredSecret(
                    value=match.group(1),
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="key",
                    ),
                )

            # Check for session token
            for match in self.SESSION_PATTERN.finditer(content):
                yield GatheredSecret(
                    value=match.group(1),
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="session",
                    ),
                )
