"""
Grafana CLI secret source.

Scans Grafana configuration for API keys.

Locations checked:
- ~/.grafana/
- ~/.config/grafana/
"""

import json
import re
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class GrafanaConfigSource(SecretSource):
    """Collects secrets from Grafana configuration."""

    API_KEY_PATTERN = re.compile(r'api[_-]?key\s*[=:]\s*["\']?([^"\'"\n]+)["\']?', re.I)

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.GRAFANA_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        dirs = [
            self._home_dir / ".grafana",
            self._home_dir / ".config" / "grafana",
        ]

        for config_dir in dirs:
            if not config_dir.exists():
                continue

            for config_file in config_dir.rglob("*"):
                if not config_file.is_file():
                    continue

                try:
                    content = config_file.read_text()
                except OSError:
                    continue

                # Try JSON
                if config_file.suffix == ".json":
                    try:
                        data = json.loads(content)
                        if isinstance(data, dict):
                            for field in ("api_key", "apiKey", "token"):
                                if field in data:
                                    yield GatheredSecret(
                                        value=data[field],
                                        metadata=SecretMetadata(
                                            source_type=self.source_type,
                                            source_path=str(config_file),
                                            secret_name=field,
                                        ),
                                    )
                    except json.JSONDecodeError:
                        pass

                # Try regex
                for match in self.API_KEY_PATTERN.finditer(content):
                    yield GatheredSecret(
                        value=match.group(1),
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_file),
                            secret_name="api_key",
                        ),
                    )
