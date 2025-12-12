"""
Categories for machine secret sources.

This module defines categories for secret sources to help distinguish between
intentionally configured credentials (inventory) and accidental exposures (leaks).
"""

from __future__ import annotations

from enum import Enum
from typing import Dict, Set

from ggshield.verticals.machine.sources import SourceType


class SourceCategory(str, Enum):
    """Categories for secret sources based on their nature."""

    # Credentials intentionally configured for tools/services
    # These represent active NHIs that grant access to systems
    CONFIGURED_CREDENTIAL = "configured_credential"

    # Secrets that may have been accidentally exposed
    # Useful for security audits but not NHI inventory
    ACCIDENTAL_EXPOSURE = "accidental_exposure"

    # Development/testing secrets
    # Often not production credentials
    DEVELOPMENT = "development"


# Mapping of SourceType to their primary categories
# Most sources are configured credentials, so we default to that if not specified
SOURCE_TYPE_CATEGORIES: Dict[SourceType, Set[SourceCategory]] = {
    # Accidental exposures
    SourceType.SHELL_HISTORY: {SourceCategory.ACCIDENTAL_EXPOSURE},
    # Development/temporary
    SourceType.ENVIRONMENT_VAR: {SourceCategory.DEVELOPMENT},
    SourceType.ENV_FILE: {SourceCategory.DEVELOPMENT},
    # Deep scan (API-based comprehensive scanning of file contents)
    # This finds secrets in code/files, which are usually accidental leaks
    SourceType.DEEP_SCAN: {SourceCategory.ACCIDENTAL_EXPOSURE},
    # Desktop apps that might have transient/user tokens rather than service accounts
    # (Debatable, but often less critical for NHI inventory)
    SourceType.SLACK_DESKTOP: {SourceCategory.ACCIDENTAL_EXPOSURE},
    SourceType.RAYCAST_CONFIG: {SourceCategory.CONFIGURED_CREDENTIAL},
    SourceType.WARP_CONFIG: {SourceCategory.ACCIDENTAL_EXPOSURE},
    SourceType.FIG_CONFIG: {SourceCategory.ACCIDENTAL_EXPOSURE},
    SourceType.JOPLIN_CONFIG: {SourceCategory.CONFIGURED_CREDENTIAL},
}


def get_source_categories(source_type: SourceType) -> Set[SourceCategory]:
    """Get the categories for a given source type."""
    return SOURCE_TYPE_CATEGORIES.get(
        source_type, {SourceCategory.CONFIGURED_CREDENTIAL}
    )


def get_source_types_by_category(category: SourceCategory) -> Set[SourceType]:
    """Get all source types belonging to a specific category."""
    return {
        source_type
        for source_type in SourceType
        if category in get_source_categories(source_type)
    }
