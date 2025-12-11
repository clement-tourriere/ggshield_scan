"""
AWS SSO cache secret source.

Scans AWS SSO cache for active access tokens.
These tokens are actively used and very sensitive!

Locations checked:
- ~/.aws/sso/cache/*.json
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


class AwsSsoCacheSource(SecretSource):
    """Collects secrets from AWS SSO cache files."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize AWS SSO cache source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.AWS_SSO_CACHE

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from AWS SSO cache files.

        These JSON files contain active accessToken values that
        provide temporary AWS credentials.
        """
        cache_dir = self._home_dir / ".aws" / "sso" / "cache"
        if not cache_dir.exists() or not cache_dir.is_dir():
            return

        try:
            for cache_file in cache_dir.glob("*.json"):
                if not cache_file.is_file():
                    continue

                try:
                    content = cache_file.read_text(encoding="utf-8", errors="ignore")
                except (OSError, PermissionError):
                    continue

                try:
                    data = json.loads(content)
                except json.JSONDecodeError:
                    continue

                if not isinstance(data, dict):
                    continue

                # Extract accessToken (the main secret)
                access_token = data.get("accessToken")
                if access_token and isinstance(access_token, str):
                    yield GatheredSecret(
                        value=access_token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(cache_file),
                            secret_name="accessToken",
                        ),
                    )

                # Also check for clientSecret (from device authorization)
                client_secret = data.get("clientSecret")
                if client_secret and isinstance(client_secret, str):
                    yield GatheredSecret(
                        value=client_secret,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(cache_file),
                            secret_name="clientSecret",
                        ),
                    )

        except (OSError, PermissionError):
            return
