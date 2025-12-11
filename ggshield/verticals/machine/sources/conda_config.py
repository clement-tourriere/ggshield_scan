"""
Conda/Mamba package manager secret source.

Scans Conda configuration for channel tokens and credentials.

Locations checked:
- ~/.condarc
- ~/.config/conda/condarc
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


class CondaConfigSource(SecretSource):
    """Collects secrets from Conda configuration files."""

    # Pattern to match channel URLs with tokens
    # e.g., https://conda.example.com/t/TOKEN/channel
    CHANNEL_TOKEN_PATTERN = re.compile(
        r"https?://[^/]+/t/([a-zA-Z0-9_-]+)/",
    )

    # Pattern to match token in channel_alias or custom_channels
    TOKEN_PATTERN = re.compile(
        r"token[=:]\s*['\"]?([a-zA-Z0-9_-]{20,})['\"]?",
        re.IGNORECASE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Conda config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.CONDA_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all Conda config file paths to check."""
        return [
            self._home_dir / ".condarc",
            self._home_dir / ".config" / "conda" / "condarc",
            self._home_dir / ".conda" / "condarc",
        ]

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Conda configuration files.

        Extracts channel tokens from condarc files.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            seen_tokens = set()

            # Extract tokens from channel URLs
            for match in self.CHANNEL_TOKEN_PATTERN.finditer(content):
                token = match.group(1)
                if token and token not in seen_tokens and len(token) >= 10:
                    seen_tokens.add(token)
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="channel_token",
                        ),
                    )

            # Extract explicit token settings
            for match in self.TOKEN_PATTERN.finditer(content):
                token = match.group(1)
                if token and token not in seen_tokens:
                    seen_tokens.add(token)
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="token",
                        ),
                    )
