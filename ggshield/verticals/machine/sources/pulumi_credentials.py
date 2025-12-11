"""
Pulumi credentials secret source.

Scans Pulumi configuration for access tokens and backend credentials.

Locations checked:
- ~/.pulumi/credentials.json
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


class PulumiCredentialsSource(SecretSource):
    """Collects secrets from Pulumi credentials."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Pulumi credentials source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.PULUMI_CREDENTIALS

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Pulumi credentials.json.

        Extracts access tokens for Pulumi Cloud and other backends.
        """
        creds_path = self._home_dir / ".pulumi" / "credentials.json"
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

        if not isinstance(data, dict):
            return

        # Check for current access token
        current_token = data.get("current")
        if current_token and isinstance(current_token, str):
            yield GatheredSecret(
                value=current_token,
                metadata=SecretMetadata(
                    source_type=self.source_type,
                    source_path=str(creds_path),
                    secret_name="current",
                ),
            )

        # Check for access tokens per backend
        access_tokens = data.get("accessTokens", {})
        if isinstance(access_tokens, dict):
            for backend, token in access_tokens.items():
                if token and isinstance(token, str):
                    yield GatheredSecret(
                        value=token,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(creds_path),
                            secret_name=f"accessTokens/{backend}",
                        ),
                    )

        # Check for accounts with tokens
        accounts = data.get("accounts", {})
        if isinstance(accounts, dict):
            for backend, account_info in accounts.items():
                if isinstance(account_info, dict):
                    token = account_info.get("accessToken")
                    if token and isinstance(token, str):
                        yield GatheredSecret(
                            value=token,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(creds_path),
                                secret_name=f"accounts/{backend}/accessToken",
                            ),
                        )
