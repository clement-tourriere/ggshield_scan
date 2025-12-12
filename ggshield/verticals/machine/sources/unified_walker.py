"""
Unified filesystem walker for single-pass secret scanning.

This module provides a single os.walk() traversal that dispatches files
to multiple FileMatcher implementations, eliminating duplicate filesystem scans.
"""

import concurrent.futures
import os
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Pattern, Set, Tuple

from ggshield.core.constants import MAX_WORKERS
from ggshield.core.filter import init_exclusion_regexes
from ggshield.utils.files import is_path_excluded
from ggshield.verticals.machine.exclusions import (
    DEFAULT_EXCLUSION_PATTERNS,
    IGNORED_DIRECTORIES,
)
from ggshield.verticals.machine.sources import GatheredSecret, SourceType
from ggshield.verticals.machine.sources.file_matcher import FileMatcher


@lru_cache(maxsize=1)
def get_default_exclusion_regexes() -> frozenset[Pattern[str]]:
    """Get compiled regex patterns for default exclusions (cached)."""
    return frozenset(init_exclusion_regexes(DEFAULT_EXCLUSION_PATTERNS))


# Progress update interval in seconds
PROGRESS_INTERVAL_SECONDS = 0.2


@dataclass
class WalkerStats:
    """Statistics from the unified walk."""

    files_visited: int = 0
    matches_by_type: Dict[SourceType, int] = field(default_factory=dict)
    secrets_by_type: Dict[SourceType, int] = field(default_factory=dict)


# Type for progress callback: (files_visited, matches_by_type) -> None
WalkerProgressCallback = Callable[[int, Dict[SourceType, int]], None]

# Type for candidate file callback: (file_path) -> None
CandidateFileCallback = Callable[[Path], None]

# File extensions that are candidates for deep scan (text-based config files)
DEEP_SCAN_EXTENSIONS = frozenset(
    {
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".conf",
        ".cfg",
        ".properties",
        ".xml",
    }
)


@dataclass
class WalkerConfig:
    """Configuration for the unified filesystem walker."""

    home_dir: Path
    matchers: List[FileMatcher]
    is_timed_out: Callable[[], bool]
    exclusion_regexes: Set[Pattern[str]] = field(default_factory=set)
    on_progress: Optional[WalkerProgressCallback] = None
    # Callback for collecting files for deep scan (API-based scanning)
    on_candidate_file: Optional[CandidateFileCallback] = None


def _scan_file(
    matcher: FileMatcher,
    path: Path,
    exclusion_regexes: Set[Pattern[str]],
) -> Tuple[SourceType, List[GatheredSecret]]:
    """
    Helper to scan a file in a worker thread.

    Consumes the generator to ensure I/O happens in the thread.
    """
    try:
        secrets = list(matcher.extract_secrets(path, exclusion_regexes))
        return matcher.source_type, secrets
    except Exception:
        # If scanning fails (perm error etc not caught by matcher), return empty
        return matcher.source_type, []


class UnifiedFileSystemWalker:
    """
    Performs a single filesystem traversal dispatching to multiple matchers.

    This replaces separate EnvFileSource and PrivateKeySource os.walk() calls
    with a single pass, reducing filesystem I/O by ~50%.

    Performance optimizations:
    - String-based filename matching (no Path object creation in hot loop)
    - Pre-computed union of allowed dot directories
    - Time-based progress throttling to avoid callback overhead
    - Multithreaded file reading and scanning (I/O and CPU bound)
    """

    def __init__(self, config: WalkerConfig):
        self.config = config
        self._stats = WalkerStats()
        self._last_progress_time = 0.0

        # Merge default exclusions with user-provided ones
        self._all_exclusion_regexes: Set[Pattern[str]] = set(config.exclusion_regexes)
        self._all_exclusion_regexes.update(get_default_exclusion_regexes())

        # Initialize match counts for each matcher's source type
        for matcher in config.matchers:
            self._stats.matches_by_type[matcher.source_type] = 0
            self._stats.secrets_by_type[matcher.source_type] = 0

    def walk(self) -> Iterator[GatheredSecret]:
        """
        Walk the filesystem and yield secrets from all matchers.

        Uses a single os.walk() traversal, dispatching files to matchers
        based on filename patterns. Path objects are only created for
        files that match at least one matcher.

        Uses a ThreadPoolExecutor to parallelize file reading and secret extraction.

        Yields:
            GatheredSecret instances from all matched files
        """
        # Set of active futures
        futures: Set[concurrent.futures.Future] = set()

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=MAX_WORKERS, thread_name_prefix="machine_walker"
        ) as executor:
            for root, dirs, files in os.walk(self.config.home_dir):
                self._stats.files_visited += len(files)

                # Report progress periodically
                self._maybe_report_progress()

                if self.config.is_timed_out():
                    return

                # Prune directories we don't want to traverse
                self._prune_directories(root, dirs)

                # Check for completed futures to keep stream flowing
                # and avoid unlimited memory growth
                done, _ = concurrent.futures.wait(
                    futures, timeout=0, return_when=concurrent.futures.FIRST_COMPLETED
                )
                for future in done:
                    futures.remove(future)
                    yield from self._process_future_result(future)

                # Process files with string-based matching first
                for filename in files:
                    matched = False

                    # Find first matcher that matches this filename
                    for matcher in self.config.matchers:
                        if matcher.matches_filename(filename):
                            # Only create Path for matched files
                            file_path = Path(root) / filename

                            # Check exclusion before submitting task
                            if is_path_excluded(file_path, self._all_exclusion_regexes):
                                # If matched but excluded, we stop checking matchers
                                matched = True
                                break

                            # Submit scanning task
                            future = executor.submit(
                                _scan_file,
                                matcher,
                                file_path,
                                self._all_exclusion_regexes,
                            )
                            futures.add(future)

                            # First matcher wins
                            matched = True
                            break

                    # If not matched by dedicated matchers, check for deep scan candidate
                    if not matched and self.config.on_candidate_file is not None:
                        suffix = Path(filename).suffix.lower()
                        if suffix in DEEP_SCAN_EXTENSIONS:
                            file_path = Path(root) / filename
                            # Apply exclusion patterns to deep scan candidates
                            if not is_path_excluded(
                                file_path, self._all_exclusion_regexes
                            ):
                                self.config.on_candidate_file(file_path)

            # Wait for any remaining tasks
            for future in concurrent.futures.as_completed(futures):
                yield from self._process_future_result(future)

    def _process_future_result(
        self,
        future: "concurrent.futures.Future[Tuple[SourceType, List[GatheredSecret]]]",
    ) -> Iterator[GatheredSecret]:
        """Process a completed future and update stats."""
        try:
            source_type, secrets = future.result()

            if secrets:
                # Update stats
                self._stats.matches_by_type[source_type] += 1
                self._stats.secrets_by_type[source_type] += len(secrets)

                # Yield secrets
                yield from secrets
        except Exception:
            # Should be handled in _scan_file, but safety net
            pass

    def _prune_directories(self, root: str, dirs: List[str]) -> None:
        """
        Remove directories we should skip from the traversal list.
        """
        indices_to_remove = []
        root_path = Path(root)

        for i, dirname in enumerate(dirs):
            # Fast check against ignored list
            if dirname in IGNORED_DIRECTORIES:
                indices_to_remove.append(i)
                continue

            # Check exclusion regexes
            # We construct the path to ensure regexes matching full path work
            dir_path = root_path / dirname
            if is_path_excluded(dir_path, self._all_exclusion_regexes):
                indices_to_remove.append(i)

        # Remove in reverse order to preserve indices
        for i in reversed(indices_to_remove):
            del dirs[i]

    def _maybe_report_progress(self) -> None:
        """Report progress if enough time has passed."""
        if self.config.on_progress is None:
            return

        now = time.time()
        if now - self._last_progress_time >= PROGRESS_INTERVAL_SECONDS:
            self._last_progress_time = now
            self.config.on_progress(
                self._stats.files_visited,
                dict(self._stats.matches_by_type),
            )

    @property
    def stats(self) -> WalkerStats:
        """Return walker statistics."""
        return self._stats
