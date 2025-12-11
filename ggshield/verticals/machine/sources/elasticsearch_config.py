"""
Elasticsearch configuration secret source.

Scans Elasticsearch and Kibana configuration for credentials.

Locations checked:
- ~/.elasticsearch/config/elasticsearch.yml
- ~/.kibana/kibana.yml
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


class ElasticsearchConfigSource(SecretSource):
    """Collects secrets from Elasticsearch configuration files."""

    # Pattern to match password fields in YAML
    PASSWORD_PATTERN = re.compile(
        r"^\s*(?:elasticsearch\.password|password|xpack\.security\..*password)"
        r"\s*:\s*['\"]?([^'\"#\n]+)['\"]?",
        re.MULTILINE,
    )

    # Pattern to match API key
    API_KEY_PATTERN = re.compile(
        r"^\s*(?:api_key|apiKey|elasticsearch\.api_key)"
        r"\s*:\s*['\"]?([^'\"#\n]+)['\"]?",
        re.MULTILINE,
    )

    # Pattern to match service token
    SERVICE_TOKEN_PATTERN = re.compile(
        r"^\s*(?:service_token|serviceToken)" r"\s*:\s*['\"]?([^'\"#\n]+)['\"]?",
        re.MULTILINE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Elasticsearch config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ELASTICSEARCH_CONFIG

    def _get_config_paths(self) -> list[Path]:
        """Get all Elasticsearch config file paths to check."""
        return [
            self._home_dir / ".elasticsearch" / "config" / "elasticsearch.yml",
            self._home_dir / ".elasticsearch" / "elasticsearch.yml",
            self._home_dir / ".kibana" / "kibana.yml",
            self._home_dir / ".config" / "elasticsearch" / "elasticsearch.yml",
        ]

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Elasticsearch configuration files.

        Extracts passwords, API keys, and service tokens.
        """
        for config_path in self._get_config_paths():
            if not config_path.exists() or not config_path.is_file():
                continue

            try:
                content = config_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            seen_secrets = set()

            # Extract passwords
            for match in self.PASSWORD_PATTERN.finditer(content):
                password = match.group(1).strip()
                if password and password not in seen_secrets:
                    seen_secrets.add(password)
                    yield GatheredSecret(
                        value=password,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="password",
                        ),
                    )

            # Extract API keys
            for match in self.API_KEY_PATTERN.finditer(content):
                api_key = match.group(1).strip()
                if api_key and api_key not in seen_secrets:
                    seen_secrets.add(api_key)
                    yield GatheredSecret(
                        value=api_key,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="api_key",
                        ),
                    )

            # Extract service tokens
            for match in self.SERVICE_TOKEN_PATTERN.finditer(content):
                token = match.group(1).strip()
                if token and token not in seen_secrets:
                    seen_secrets.add(token)
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(config_path),
                            secret_name="service_token",
                        ),
                    )
