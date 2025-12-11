"""
GitLab Runner configuration secret source.

Scans GitLab Runner configuration for registration tokens and credentials.
Locations checked:
- ~/.gitlab-runner/config.toml
- /etc/gitlab-runner/config.toml (system config, may not be accessible)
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


class GitLabRunnerSource(SecretSource):
    """Collects secrets from GitLab Runner configuration."""

    # Patterns to match secrets in TOML
    TOKEN_PATTERN = re.compile(r'token\s*=\s*["\']([^"\']+)["\']')
    REGISTRATION_TOKEN_PATTERN = re.compile(
        r'registration[-_]token\s*=\s*["\']([^"\']+)["\']'
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize GitLab Runner source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.GITLAB_RUNNER

    def _get_config_paths(self) -> list[Path]:
        """Get GitLab Runner config paths to check."""
        return [
            self._home_dir / ".gitlab-runner" / "config.toml",
            Path("/etc/gitlab-runner/config.toml"),  # System config
        ]

    def _scan_config_file(self, config_path: Path) -> Iterator[GatheredSecret]:
        """Scan a GitLab Runner config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_tokens = set()

        # Extract runner tokens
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

        # Extract registration tokens
        for match in self.REGISTRATION_TOKEN_PATTERN.finditer(content):
            token = match.group(1)
            if token and token not in seen_tokens:
                seen_tokens.add(token)
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="registration_token",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from GitLab Runner configuration.

        Extracts runner tokens and registration tokens.
        """
        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_config_file(config_path)
