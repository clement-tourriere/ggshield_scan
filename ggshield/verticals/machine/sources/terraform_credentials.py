"""
Terraform credentials secret source.

Scans Terraform credential files for API tokens:
- Windows: %APPDATA%/terraform.d/credentials.tfrc.json
- macOS: ~/Library/Application Support/terraform.d/credentials.tfrc.json
- Linux: ~/.terraform.d/credentials.tfrc.json
- All platforms: ~/.terraformrc (legacy configuration)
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
from ggshield.verticals.machine.sources.platform_paths import (
    get_appdata,
    is_macos,
    is_windows,
)


class TerraformCredentialsSource(SecretSource):
    """Collects secrets from Terraform credential files."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Terraform credentials source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.TERRAFORM_CREDENTIALS

    def _get_terraform_dir(self) -> Path:
        """Get the Terraform directory based on the current platform."""
        if is_windows():
            appdata = get_appdata()
            if appdata:
                return appdata / "terraform.d"
        elif is_macos():
            return self._home_dir / "Library" / "Application Support" / "terraform.d"
        # Linux and other Unix-like systems
        return self._home_dir / ".terraform.d"

    def _scan_credentials_json(self, creds_path: Path) -> Iterator[GatheredSecret]:
        """Scan credentials.tfrc.json for tokens."""
        if not creds_path.exists() or not creds_path.is_file():
            return

        try:
            content = creds_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return

        # Format: {"credentials": {"app.terraform.io": {"token": "..."}}}
        credentials = data.get("credentials", {})
        if not isinstance(credentials, dict):
            return

        for host, host_config in credentials.items():
            if not isinstance(host_config, dict):
                continue

            token = host_config.get("token")
            if token and isinstance(token, str):
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(creds_path),
                        secret_name=f"credentials/{host}/token",
                    ),
                )

    def _scan_terraformrc(self, rc_path: Path) -> Iterator[GatheredSecret]:
        """Scan .terraformrc for credentials blocks."""
        if not rc_path.exists() or not rc_path.is_file():
            return

        try:
            content = rc_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        # Parse HCL-style config looking for credentials blocks
        # Format:
        # credentials "app.terraform.io" {
        #   token = "..."
        # }
        import re

        # Pattern to match credentials blocks
        creds_pattern = re.compile(
            r'credentials\s+"([^"]+)"\s*\{[^}]*token\s*=\s*"([^"]+)"',
            re.DOTALL,
        )

        for match in creds_pattern.finditer(content):
            host = match.group(1)
            token = match.group(2)
            if token:
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(rc_path),
                        secret_name=f"credentials/{host}/token",
                    ),
                )

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Terraform credential files.

        Extracts API tokens from:
        - credentials.tfrc.json (JSON format)
        - .terraformrc (HCL format)
        """
        terraform_dir = self._get_terraform_dir()

        # Scan JSON credentials file
        creds_json = terraform_dir / "credentials.tfrc.json"
        yield from self._scan_credentials_json(creds_json)

        # Scan legacy .terraformrc
        terraformrc = self._home_dir / ".terraformrc"
        yield from self._scan_terraformrc(terraformrc)
