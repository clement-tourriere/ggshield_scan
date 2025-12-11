"""
SSH config secret source.

Scans SSH config for potential secrets in ProxyCommand.

Locations checked:
- ~/.ssh/config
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


class SshConfigSource(SecretSource):
    """Collects potential secrets from SSH config."""

    # Pattern for passwords in ProxyCommand
    PROXY_PASSWORD_PATTERN = re.compile(
        r"ProxyCommand.*(?:-p\s*|--password[=\s])([^\s]+)",
        re.IGNORECASE,
    )

    def __init__(self, home_dir: Optional[Path] = None):
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SSH_CONFIG

    def gather(self) -> Iterator[GatheredSecret]:
        config_path = self._home_dir / ".ssh" / "config"
        if not config_path.exists():
            return

        try:
            content = config_path.read_text()
        except OSError:
            return

        for match in self.PROXY_PASSWORD_PATTERN.finditer(content):
            password = match.group(1).strip()
            if password and not password.startswith("$"):
                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(config_path),
                        secret_name="proxy_password",
                    ),
                )
