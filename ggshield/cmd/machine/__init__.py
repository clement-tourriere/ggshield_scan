"""
Machine command group for local machine secret scanning.

This module provides two main scanning modes:
- scan-local: Local detection using regex/heuristics (no secrets sent to GitGuardian)
- scan-remote: API-based detection using GitGuardian's 500+ secret detectors
"""

from typing import Any

import click

from ggshield.cmd.machine.scan_local import scan_local_cmd
from ggshield.cmd.machine.scan_remote import scan_remote_cmd
from ggshield.cmd.utils.common_options import add_common_options
from ggshield.utils.click import NaturalOrderGroup


@click.group(
    cls=NaturalOrderGroup,
    commands={
        "scan-local": scan_local_cmd,
        "scan-remote": scan_remote_cmd,
    },
)
@add_common_options()
def machine_group(**kwargs: Any) -> None:
    """
    Commands for machine-wide secret scanning and management.

    [Alpha] This feature is under active development and may change.

    Scan your local machine for secrets in environment variables,
    configuration files, and private key files.

    \b
    Commands:
      scan-local   - Local detection (no secrets sent to GitGuardian)
      scan-remote  - API-based detection with 500+ secret detectors

    \b
    Both commands support:
      --check-leaks         Check if secrets leaked publicly (HMSL)
      --create-inventory    Create NHI inventory JSON file
      --upload-inventory    Upload inventory to GitGuardian

    \b
    NHI Inventory:
      An NHI (Non-Human Identity) inventory is a JSON document that catalogs
      all secrets found on a machine. It helps companies map and track all
      non-human identities (API keys, tokens, service accounts) across their
      infrastructure. Secret values are SHA-256 hashed - actual secrets are
      never stored in the inventory.

    \b
    Token requirements:
      scan-local:           No token required (offline)
      scan-remote:          Token with 'scan' scope
      --check-leaks:        Token (any scope) for HMSL JWT
      --upload-inventory:   Token with 'nhi:send-inventory' scope

    \b
    Examples:
      ggshield machine scan-local                  # Fast local scan (no token)
      ggshield machine scan-local --check-leaks   # Check for public leaks
      ggshield machine scan-remote                 # Full API-based scan
      ggshield machine scan-remote --check-leaks  # API scan + leak check
    """
