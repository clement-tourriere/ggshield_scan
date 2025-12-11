"""
Abstract base class for secret sources.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Iterator, Optional

from ggshield.verticals.machine.sources import GatheredSecret, SourceType


class SecretSource(ABC):
    """
    Abstract base class for secret sources.

    Each source implementation is responsible for gathering secrets
    from a specific location (environment variables, files, etc.).
    """

    def __init__(self, home_dir: Optional[Path] = None, **kwargs: Any) -> None:
        """
        Initialize the secret source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
            **kwargs: Additional keyword arguments for subclasses.
        """
        self._home_dir = home_dir or Path.home()

    @property
    @abstractmethod
    def source_type(self) -> SourceType:
        """Return the type of this source."""
        pass

    @abstractmethod
    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield secrets from this source.

        This method should be a generator that yields secrets as they
        are discovered, enabling streaming processing and timeout
        handling.
        """
        pass
