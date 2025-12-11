"""
Shopify CLI secret source.

Scans Shopify CLI configuration for tokens.

Locations checked:
- ~/.shopify/
- ~/.config/shopify/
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


class ShopifyConfigSource(SecretSource):
    """Collects secrets from Shopify CLI configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SHOPIFY_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        dirs = [
            self._home_dir / ".shopify",
            self._home_dir / ".config" / "shopify",
        ]

        for config_dir in dirs:
            if not config_dir.exists():
                continue

            for config_file in config_dir.rglob("*.json"):
                try:
                    data = json.loads(config_file.read_text())
                except (OSError, json.JSONDecodeError):
                    continue

                if not isinstance(data, dict):
                    continue

                for field in ("token", "accessToken", "api_key", "password"):
                    if field in data and isinstance(data[field], str):
                        yield GatheredSecret(
                            value=data[field],
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_file),
                                secret_name=field,
                            ),
                        )
