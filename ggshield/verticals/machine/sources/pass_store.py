"""
Pass (password-store) secret source.

While passwords are encrypted, this source can identify:
- The .gpg-id file revealing who can decrypt
- The structure of stored passwords (what services)
- Any unencrypted metadata

Locations checked:
- ~/.password-store/
- $PASSWORD_STORE_DIR
"""

import os
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class PassStoreSource(SecretSource):
    """Collects metadata from pass (password-store)."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize pass store source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.PASS_STORE

    def _get_store_dir(self) -> Optional[Path]:
        """Get the password store directory."""
        # Check environment variable first
        env_dir = os.environ.get("PASSWORD_STORE_DIR")
        if env_dir:
            return Path(env_dir).expanduser()

        # Default location
        default_dir = self._home_dir / ".password-store"
        if default_dir.exists():
            return default_dir

        return None

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield metadata from password-store.

        Extracts GPG key IDs that can decrypt the store.
        Note: The actual passwords are encrypted - we only extract
        the GPG key IDs which reveal who has access.
        """
        store_dir = self._get_store_dir()
        if store_dir is None or not store_dir.exists():
            return

        # Check for .gpg-id file (reveals who can decrypt)
        gpg_id_file = store_dir / ".gpg-id"
        if gpg_id_file.exists():
            try:
                content = gpg_id_file.read_text(encoding="utf-8", errors="ignore")
                for line in content.strip().splitlines():
                    gpg_id = line.strip()
                    if gpg_id and not gpg_id.startswith("#"):
                        yield GatheredSecret(
                            value=gpg_id,
                            metadata=SecretMetadata(
                                source_type=self.source_type,
                                source_path=str(gpg_id_file),
                                secret_name="gpg_key_id",
                            ),
                        )
            except (OSError, PermissionError):
                pass

        # Check for any .gpg-id files in subdirectories (team stores)
        try:
            for gpg_id_file in store_dir.rglob(".gpg-id"):
                if gpg_id_file == store_dir / ".gpg-id":
                    continue  # Already processed

                try:
                    content = gpg_id_file.read_text(encoding="utf-8", errors="ignore")
                    for line in content.strip().splitlines():
                        gpg_id = line.strip()
                        if gpg_id and not gpg_id.startswith("#"):
                            rel_path = gpg_id_file.relative_to(store_dir)
                            yield GatheredSecret(
                                value=gpg_id,
                                metadata=SecretMetadata(
                                    source_type=self.source_type,
                                    source_path=str(gpg_id_file),
                                    secret_name=f"{rel_path.parent}/gpg_key_id",
                                ),
                            )
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            return
