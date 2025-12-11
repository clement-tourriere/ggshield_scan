"""
Yarn package manager secret source.

Scans Yarn configuration for npm registry tokens.

Locations checked:
- ~/.yarnrc.yml (Yarn 2+/Berry)
- ~/.yarnrc (Yarn 1/Classic)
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


class YarnConfigSource(SecretSource):
    """Collects secrets from Yarn configuration files."""

    # Pattern to match npmAuthToken in YAML
    NPM_AUTH_TOKEN_PATTERN = re.compile(r"npmAuthToken:\s*['\"]?([^'\"'\n]+)['\"]?")

    # Pattern to match _authToken in classic .yarnrc
    AUTH_TOKEN_PATTERN = re.compile(
        r"['\"]?//[^:]+/:_authToken['\"]?\s+['\"]?([^'\"'\n]+)['\"]?"
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Yarn config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.YARN_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all Yarn config file paths to check."""
        return [
            self._home_dir / ".yarnrc.yml",
            self._home_dir / ".yarnrc",
        ]

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Yarn configuration files.

        Extracts npm auth tokens from yarnrc files.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            seen_tokens = set()

            # Check for npmAuthToken (Yarn 2+)
            for match in self.NPM_AUTH_TOKEN_PATTERN.finditer(content):
                token = match.group(1).strip()
                if token and token not in seen_tokens:
                    seen_tokens.add(token)
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="npmAuthToken",
                        ),
                    )

            # Check for _authToken (Yarn 1)
            for match in self.AUTH_TOKEN_PATTERN.finditer(content):
                token = match.group(1).strip()
                if token and token not in seen_tokens:
                    seen_tokens.add(token)
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="_authToken",
                        ),
                    )
