"""
Environment variable secret source.
"""

import os
from typing import Iterator

from ggshield.verticals.machine.exclusions import (
    EXCLUDED_ENV_KEYS,
    EXCLUDED_ENV_PREFIXES,
)
from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class EnvironmentSecretSource(SecretSource):
    """Collects secrets from environment variables."""

    @property
    def source_type(self) -> SourceType:
        return SourceType.ENVIRONMENT_VAR

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield potential secrets from environment variables.

        Excludes common non-secret environment variables like PATH, HOME, etc.
        """
        for name, value in os.environ.items():
            upper_name = name.upper()

            # Skip excluded keys (exact match)
            if upper_name in EXCLUDED_ENV_KEYS:
                continue

            # Skip excluded prefixes
            if upper_name.startswith(EXCLUDED_ENV_PREFIXES):
                continue

            yield GatheredSecret(
                value=value,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path="environment",
                    secret_name=name,
                ),
            )
