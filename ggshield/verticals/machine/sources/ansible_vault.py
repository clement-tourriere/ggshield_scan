"""
Ansible Vault password secret source.

Scans for Ansible Vault password files and configuration.
These contain passwords used to decrypt infrastructure secrets.

Locations checked:
- ~/.ansible/vault_password_file
- ~/.vault_pass.txt
- ANSIBLE_VAULT_PASSWORD_FILE from ansible.cfg
"""

import configparser
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource


class AnsibleVaultSource(SecretSource):
    """Collects secrets from Ansible Vault configuration."""

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize Ansible Vault source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.ANSIBLE_VAULT

    def _get_vault_password_files(self) -> list[Path]:
        """Get common vault password file paths."""
        paths = [
            self._home_dir / ".ansible" / "vault_password_file",
            self._home_dir / ".ansible" / "vault_pass",
            self._home_dir / ".vault_pass.txt",
            self._home_dir / ".vault_pass",
            self._home_dir / "vault_password_file",
        ]

        # Also check ansible.cfg for vault_password_file setting
        ansible_cfg = self._home_dir / ".ansible.cfg"
        if ansible_cfg.exists():
            try:
                config = configparser.ConfigParser()
                config.read(str(ansible_cfg))
                if config.has_option("defaults", "vault_password_file"):
                    vault_file = config.get("defaults", "vault_password_file")
                    vault_path = Path(vault_file).expanduser()
                    if vault_path not in paths:
                        paths.append(vault_path)
            except (configparser.Error, OSError):
                pass

        return paths

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from Ansible Vault password files.

        These files contain the password used to decrypt Ansible Vault.
        """
        for password_file in self._get_vault_password_files():
            if not password_file.exists() or not password_file.is_file():
                continue

            try:
                content = password_file.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            # The file typically contains just the password
            password = content.strip()
            if password and not password.startswith("#"):
                # Skip if it looks like a script (starts with shebang)
                if password.startswith("#!/"):
                    continue

                yield GatheredSecret(
                    value=password,
                    metadata=SecretMetadata(
                        source_type=self.source_type,
                        source_path=str(password_file),
                        secret_name="vault_password",
                    ),
                )
