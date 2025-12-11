"""
Jenkins CLI secret source.

Scans for Jenkins CLI credentials and API tokens.

Locations checked:
- ~/.jenkins-cli
- ~/.jenkins/cli-credentials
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


class JenkinsCliSource(SecretSource):
    """Collects secrets from Jenkins CLI configuration."""

    # Pattern to match token or password
    TOKEN_PATTERN = re.compile(
        r"(?:token|password|apiToken|api_token)\s*[=:]\s*['\"]?([^'\"'\n]+)['\"]?",
        re.IGNORECASE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Jenkins CLI source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.JENKINS_CLI

    def _get_config_paths(self) -> list[Path]:
        """Get all Jenkins CLI config paths to check."""
        return [
            self._home_dir / ".jenkins-cli",
            self._home_dir / ".jenkins" / "cli-credentials",
            self._home_dir / ".jenkins" / "credentials",
        ]

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Jenkins CLI configuration.

        Extracts API tokens and passwords.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            seen_tokens = set()

            for match in self.TOKEN_PATTERN.finditer(content):
                token = match.group(1).strip()
                if token and token not in seen_tokens:
                    seen_tokens.add(token)
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="api_token",
                        ),
                    )
