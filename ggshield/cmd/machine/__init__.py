"""
Machine command group for local machine secret scanning.

This module provides commands for scanning and cataloging secrets on your machine:
- scan: Detect secrets (local or remote API-based detection)
- inventory: Create and upload NHI inventory to GitGuardian
"""

from typing import Any

import click

from ggshield.cmd.machine.inventory import inventory_cmd
from ggshield.cmd.machine.scan import scan_cmd
from ggshield.cmd.utils.common_options import add_common_options
from ggshield.utils.click import NaturalOrderGroup


@click.group(
    cls=NaturalOrderGroup,
    commands={
        "scan": scan_cmd,
        "inventory": inventory_cmd,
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
      scan        Detect secrets on your machine
      inventory   Create and upload NHI inventory to GitGuardian

    \b
    Detection modes (for scan and inventory commands):
      Default:    Local regex/heuristics (no data sent to GitGuardian)
      --remote:   Send files to GitGuardian API for 500+ detectors

    \b
    Token requirements:
      scan (local):       No token required (fully offline)
      scan --remote:      Token with 'scan' scope
      scan --check:       Token (any scope) for HMSL
      inventory --upload: Token with 'nhi:send-inventory' scope

    \b
    Examples:
      ggshield machine scan                  # Local scan (no token)
      ggshield machine scan --remote         # API-based detection
      ggshield machine scan --check          # Check for public leaks
      ggshield machine inventory --create inv.json  # Save inventory locally
      ggshield machine inventory --upload    # Upload inventory to GitGuardian
    """
