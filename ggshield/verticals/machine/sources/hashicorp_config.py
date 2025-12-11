"""
HashiCorp tools configuration secret source.

Scans HashiCorp Consul, Nomad, and Boundary configurations for tokens.

Locations checked:
- ~/.consul/config.json
- ~/.nomad/config.json
- ~/.boundary/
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


class HashiCorpConfigSource(SecretSource):
    """Collects secrets from HashiCorp tool configurations."""

    # Pattern to match token in HCL
    TOKEN_PATTERN = re.compile(
        r'(?:token|acl_token|secret_id)\s*=\s*["\']([^"\']+)["\']',
        re.IGNORECASE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize HashiCorp config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.HASHICORP_CONFIG

    def _scan_json_config(
        self, config_path: Path, tool_name: str
    ) -> Iterator[GatheredSecret]:
        """Scan a JSON config file for tokens."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        if not isinstance(data, dict):
            return

        # Check for various token fields
        for field in ("token", "acl_token", "secret_id", "auth_token"):
            value = data.get(field)
            if value and isinstance(value, str):
                yield GatheredSecret(
                    value=value,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name=f"{tool_name}/{field}",
                    ),
                )

    def _scan_hcl_config(
        self, config_path: Path, tool_name: str
    ) -> Iterator[GatheredSecret]:
        """Scan an HCL config file for tokens."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        seen_tokens = set()

        for match in self.TOKEN_PATTERN.finditer(content):
            token = match.group(1)
            if token and token not in seen_tokens:
                seen_tokens.add(token)
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name=f"{tool_name}/token",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from HashiCorp tool configurations.

        Extracts tokens from Consul, Nomad, and Boundary configs.
        """
        # Consul
        consul_dir = self._home_dir / ".consul"
        if consul_dir.exists():
            for config_file in ["config.json", "token"]:
                config_path = consul_dir / config_file
                if config_path.exists():
                    if config_file.endswith(".json"):
                        yield from self._scan_json_config(config_path, "consul")
                    else:
                        # Plain token file
                        try:
                            token = config_path.read_text().strip()
                            if token:
                                yield GatheredSecret(
                                    value=token,
                                    metadata=SecretMetadata(
                                        source_type=self.source_type,
                                        source_path=str(config_path),
                                        secret_name="consul/token",
                                    ),
                                )
                        except (OSError, PermissionError):
                            pass

        # Nomad
        nomad_dir = self._home_dir / ".nomad"
        if nomad_dir.exists():
            for config_file in ["config.json", "token"]:
                config_path = nomad_dir / config_file
                if config_path.exists():
                    if config_file.endswith(".json"):
                        yield from self._scan_json_config(config_path, "nomad")
                    else:
                        try:
                            token = config_path.read_text().strip()
                            if token:
                                yield GatheredSecret(
                                    value=token,
                                    metadata=SecretMetadata(
                                        source_type=self.source_type,
                                        source_path=str(config_path),
                                        secret_name="nomad/token",
                                    ),
                                )
                        except (OSError, PermissionError):
                            pass

        # Boundary
        boundary_dir = self._home_dir / ".boundary"
        if boundary_dir.exists():
            for config_file in boundary_dir.glob("*.json"):
                yield from self._scan_json_config(config_file, "boundary")

            # Check for token file
            token_file = boundary_dir / "token"
            if token_file.exists():
                try:
                    token = token_file.read_text().strip()
                    if token:
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(token_file),
                                secret_name="boundary/token",
                            ),
                        )
                except (OSError, PermissionError):
                    pass
