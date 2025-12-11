"""
Hugging Face configuration secret source.

Scans Hugging Face CLI configuration for API tokens.
Locations checked:
- Windows: %LOCALAPPDATA%/huggingface/token
- macOS: ~/Library/Caches/huggingface/token
- Linux: ~/.cache/huggingface/token
- All platforms: ~/.huggingface/token (legacy location)
"""

from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import (
    get_localappdata,
    is_macos,
    is_windows,
)


class HuggingFaceConfigSource(SecretSource):
    """Collects secrets from Hugging Face configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Hugging Face config source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.HUGGINGFACE_CONFIG

    def _get_token_paths(self) -> list[Path]:
        """Get all Hugging Face token paths to check."""
        paths = []

        if is_windows():
            local_appdata = get_localappdata()
            if local_appdata:
                paths.append(local_appdata / "huggingface" / "token")
        elif is_macos():
            # macOS uses ~/Library/Caches for cache data
            paths.append(
                self._home_dir / "Library" / "Caches" / "huggingface" / "token"
            )
        else:
            # Linux: XDG cache location (default)
            paths.append(self._home_dir / ".cache" / "huggingface" / "token")

        # Legacy location (all platforms)
        paths.append(self._home_dir / ".huggingface" / "token")

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Hugging Face token files.

        The token file contains a plain text API token.
        """
        for token_path in self._get_token_paths():
            if not token_path.exists() or not token_path.is_file():
                continue

            try:
                content = token_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            token = content.strip()
            if token:
                # Hugging Face tokens start with "hf_"
                yield GatheredSecret(
                    value=token,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(token_path),
                        secret_name="token",
                    ),
                )
                # Only yield from one file to avoid duplicates
                return
