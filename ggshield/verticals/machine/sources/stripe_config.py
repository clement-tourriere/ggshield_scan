"""
Stripe CLI secret source.

Scans Stripe CLI configuration for API keys.
Locations checked:
- Linux: ~/.config/stripe/config.toml
- macOS: ~/.config/stripe/config.toml
- Windows: %APPDATA%/stripe/config.toml
"""

import re
from pathlib import Path
from typing import Iterator, List, Optional, Set

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class StripeConfigSource(SecretSource):
    """Collects secrets from Stripe CLI configuration."""

    # Patterns to match API keys and tokens in TOML
    SECRET_PATTERNS = [
        (re.compile(r'api_key\s*=\s*["\']?([^"\'"\n]+)["\']?'), "api_key"),
        (re.compile(r'secret_key\s*=\s*["\']?([^"\'"\n]+)["\']?'), "secret_key"),
        (re.compile(r'device_name\s*=\s*["\']?([^"\'"\n]+)["\']?'), None),  # Skip
        (
            re.compile(r'test_mode_api_key\s*=\s*["\']?([^"\'"\n]+)["\']?'),
            "test_mode_api_key",
        ),
        (
            re.compile(r'live_mode_api_key\s*=\s*["\']?([^"\'"\n]+)["\']?'),
            "live_mode_api_key",
        ),
    ]

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Stripe config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.STRIPE_CONFIG

    def _get_config_paths(self) -> List[Path]:
        """Get all possible Stripe config paths for the current platform."""
        paths: List[Path] = []

        if is_windows():
            appdata = get_appdata()
            if appdata:
                paths.append(appdata / "stripe" / "config.toml")

        # Linux/macOS path (also fallback for Windows if APPDATA not set)
        paths.append(self._home_dir / ".config" / "stripe" / "config.toml")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Stripe CLI configuration.

        Extracts API keys from config.toml.
        """
        seen_secrets: Set[str] = set()

        for config_path in self._get_config_paths():
            if config_path.exists() and config_path.is_file():
                yield from self._scan_config_file(config_path, seen_secrets)

    def _scan_config_file(
        self, config_path: Path, seen_secrets: Set[str]
    ) -> Iterator[GatheredSecret]:
        """Scan a Stripe config file for secrets."""
        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return

        for pattern, field_name in self.SECRET_PATTERNS:
            if field_name is None:
                continue

            for match in pattern.finditer(content):
                secret = match.group(1).strip()
                if secret and secret not in seen_secrets:
                    # Stripe keys start with sk_ or rk_
                    if secret.startswith(("sk_", "rk_")):
                        seen_secrets.add(secret)
                        yield GatheredSecret(
                            value=secret,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(config_path),
                                secret_name=field_name,
                            ),
                        )
