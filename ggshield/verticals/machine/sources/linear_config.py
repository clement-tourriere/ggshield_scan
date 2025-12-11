"""
Linear CLI secret source.

Scans Linear CLI configuration for API keys.

Locations checked:
- ~/.linear/credentials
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


class LinearConfigSource(SecretSource):
    """Collects secrets from Linear CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.LINEAR_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        config_path = self._home_dir / ".linear" / "credentials"
        if not config_path.exists():
            return

        try:
            content = config_path.read_text()
            # Try JSON format first
            try:
                data = json.loads(content)
                if isinstance(data, dict):
                    for field in ("api_key", "token"):
                        if field in data:
                            yield GatheredSecret(
                                value=data[field],
                                metadata=SecretMetadata(
                                    source_type=self.source_type,
                                    source_path=str(config_path),
                                    secret_name=field,
                                ),
                            )
            except json.JSONDecodeError:
                # Plain text token
                token = content.strip()
                if token:
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="token",
                        ),
                    )
        except OSError:
            return
