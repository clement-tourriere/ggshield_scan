"""
Deep file scanner for comprehensive secret detection via GitGuardian API.

This module provides API-based file scanning for the machine scan --deep mode,
using GitGuardian's 500+ secret detectors for comprehensive coverage.

Performance optimizations:
- Parallel file reading using a thread pool
- Batched API calls respecting rate limits
- Pre-reading file content before API submission
"""

import concurrent.futures
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from pygitguardian import GGClient
from pygitguardian.models import Detail, MultiScanResult

from ggshield.core.constants import MAX_WORKERS
from ggshield.core.errors import QuotaLimitReachedError, handle_api_error
from ggshield.utils.os import getenv_int
from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)


logger = logging.getLogger(__name__)

# GitGuardian API does not accept paths longer than this
_API_PATH_MAX_LENGTH = 256

# Metadata overhead to account for in payload size calculations
_SIZE_METADATA_OVERHEAD = 10240  # 10 KB

# Number of threads for parallel file reading (I/O bound)
_FILE_READER_THREADS = getenv_int("GG_FILE_READER_THREADS", 8)

# File extensions to scan in deep mode (text-based config files)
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

# Binary file extensions to skip entirely
BINARY_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".mkv",
        ".wav",
        ".flac",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".pyc",
        ".pyo",
        ".class",
        ".o",
        ".obj",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
    }
)


@dataclass
class DeepScanResult:
    """Result of a deep file scan."""

    secrets: List[GatheredSecret]
    files_scanned: int
    files_skipped: int
    errors: List[str]


# Type for progress callback: (files_scanned, total_files) -> None
DeepScanProgressCallback = Callable[[int, int], None]


class DeepFileScanner:
    """
    Scans files via GitGuardian API for comprehensive secret detection.

    Uses ThreadPoolExecutor for parallel batch processing, reusing patterns
    from the existing secret_scanner.py implementation.
    """

    def __init__(self, client: GGClient):
        """
        Initialise the deep file scanner.

        Args:
            client: Authenticated GitGuardian API client
        """
        self.client = client
        self.max_workers = MAX_WORKERS

        # Get limits from client preferences
        self.max_document_size = client.secret_scan_preferences.maximum_document_size
        self.max_documents_per_scan = (
            client.secret_scan_preferences.maximum_documents_per_scan
        )
        self.max_payload_size = client.maximum_payload_size - _SIZE_METADATA_OVERHEAD

    def scan_files(
        self,
        file_paths: List[Path],
        on_progress: Optional[DeepScanProgressCallback] = None,
    ) -> DeepScanResult:
        """
        Scan files via GitGuardian API for secrets.

        Uses parallel file reading for improved I/O performance, then batches
        the pre-read content for API calls.

        Args:
            file_paths: List of file paths to scan
            on_progress: Optional callback for progress updates

        Returns:
            DeepScanResult with secrets found and statistics
        """
        secrets: List[GatheredSecret] = []
        errors: List[str] = []
        files_scanned = 0
        files_skipped = 0

        # Filter out binary and oversized files
        scannable_paths: List[Path] = []
        for path in file_paths:
            if not self._is_scannable(path):
                files_skipped += 1
                continue
            scannable_paths.append(path)

        total_files = len(scannable_paths)

        if total_files == 0:
            return DeepScanResult(
                secrets=secrets,
                files_scanned=0,
                files_skipped=files_skipped,
                errors=errors,
            )

        # Read all files in parallel first (I/O bound operation)
        logger.debug("Reading %d files in parallel", total_files)
        file_contents = self._read_files_parallel(scannable_paths)

        # Create batches with pre-read content (respecting API limits)
        batches = list(
            self._create_batches_with_content(scannable_paths, file_contents)
        )
        logger.debug("Created %d batches for API scanning", len(batches))

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="deep_scan",
        ) as executor:
            # Submit all batches with pre-read content
            futures_to_batch = {
                executor.submit(self._scan_batch_with_content, batch): batch
                for batch in batches
            }

            # Collect results as they complete
            for future in concurrent.futures.as_completed(futures_to_batch):
                batch = futures_to_batch[future]
                files_scanned += len(batch)

                if on_progress:
                    on_progress(files_scanned, total_files)

                try:
                    batch_secrets = self._process_future_with_content(future, batch)
                    secrets.extend(batch_secrets)
                except QuotaLimitReachedError:
                    # Re-raise quota errors - let caller handle
                    raise
                except Exception as e:
                    logger.warning("Deep scan batch failed: %s", str(e))
                    errors.append(f"Batch scan failed: {str(e)}")

        return DeepScanResult(
            secrets=secrets,
            files_scanned=files_scanned,
            files_skipped=files_skipped,
            errors=errors,
        )

    def _is_scannable(self, path: Path) -> bool:
        """
        Check if a file should be scanned.

        Args:
            path: File path to check

        Returns:
            True if the file should be scanned
        """
        # Skip binary files
        suffix = path.suffix.lower()
        if suffix in BINARY_EXTENSIONS:
            return False

        # Skip files that are too large
        try:
            file_size = path.stat().st_size
            if file_size > self.max_document_size:
                logger.debug("Skipping oversized file: %s (%d bytes)", path, file_size)
                return False
            if file_size == 0:
                return False
        except OSError:
            return False

        return True

    def _read_file_content(self, path: Path) -> Tuple[Path, str]:
        """
        Read a single file's content. Designed for parallel execution.

        Args:
            path: File path to read

        Returns:
            Tuple of (path, content). Content is empty string on error.
        """
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            return (path, content)
        except Exception as e:
            logger.debug("Failed to read file %s: %s", path, e)
            return (path, "")

    def _read_files_parallel(self, paths: List[Path]) -> Dict[Path, str]:
        """
        Read multiple files in parallel using a thread pool.

        Args:
            paths: List of file paths to read

        Returns:
            Dict mapping path to content
        """
        contents: Dict[Path, str] = {}

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=_FILE_READER_THREADS,
            thread_name_prefix="file_reader",
        ) as executor:
            futures = {
                executor.submit(self._read_file_content, path): path for path in paths
            }

            for future in concurrent.futures.as_completed(futures):
                try:
                    path, content = future.result()
                    contents[path] = content
                except Exception as e:
                    path = futures[future]
                    logger.debug("Error reading file %s: %s", path, e)
                    contents[path] = ""

        return contents

    def _create_batches_with_content(
        self, paths: List[Path], contents: Dict[Path, str]
    ) -> Iterator[List[Tuple[Path, str]]]:
        """
        Create batches of files with pre-read content, respecting API limits.

        Batches respect both document count and payload size limits.

        Args:
            paths: List of file paths to batch
            contents: Pre-read file contents

        Yields:
            Batches of (path, content) tuples
        """
        batch: List[Tuple[Path, str]] = []
        batch_size = 0

        for path in paths:
            content = contents.get(path, "")
            content_size = len(content.encode("utf-8", errors="ignore"))

            # Check if adding this file would exceed limits
            if (
                len(batch) >= self.max_documents_per_scan
                or batch_size + content_size > self.max_payload_size
            ):
                if batch:
                    yield batch
                batch = []
                batch_size = 0

            batch.append((path, content))
            batch_size += content_size

        if batch:
            yield batch

    def _scan_batch_with_content(
        self, batch: List[Tuple[Path, str]]
    ) -> Tuple[List[Path], MultiScanResult]:
        """
        Send a batch of pre-read files to the GitGuardian API.

        Args:
            batch: List of (path, content) tuples

        Returns:
            Tuple of (paths, MultiScanResult from the API)
        """
        paths = [p for p, _ in batch]
        documents = [
            {
                "document": content,
                "filename": str(path)[-_API_PATH_MAX_LENGTH:],
            }
            for path, content in batch
        ]

        result = self.client.multi_content_scan(
            documents,
            extra_headers={"GG-Scan-Context": "machine-deep"},
            all_secrets=True,
        )
        # multi_content_scan returns Detail on error, MultiScanResult on success
        if isinstance(result, Detail):
            raise ValueError(f"API error: {result.detail}")
        return paths, result

    def _process_future_with_content(
        self,
        future: "concurrent.futures.Future[Tuple[List[Path], MultiScanResult]]",
        batch: List[Tuple[Path, str]],
    ) -> List[GatheredSecret]:
        """
        Process a completed scan future and extract secrets.

        Args:
            future: Completed future from executor (returns paths and result)
            batch: Original (path, content) tuples for this batch

        Returns:
            List of GatheredSecret objects found
        """
        exception = future.exception()
        if exception is not None:
            raise exception

        paths, result = future.result()

        # Handle API error responses
        if isinstance(result, Detail):
            handle_api_error(result)
            return []

        if not isinstance(result, MultiScanResult):
            logger.warning("Unexpected result type: %s", type(result))
            return []

        secrets: List[GatheredSecret] = []

        for path, scan_result in zip(paths, result.scan_results):
            if not scan_result.policy_breaks:
                continue

            for policy_break in scan_result.policy_breaks:
                # Extract the secret value and field name from matches
                secret_value = ""
                match_name = None
                if policy_break.matches:
                    first_match = policy_break.matches[0]
                    secret_value = first_match.match
                    # match_type contains the field name (e.g., "api_key", "token")
                    match_name = first_match.match_type

                if not secret_value:
                    continue

                secrets.append(
                    GatheredSecret(
                        value=secret_value,
                        metadata=SecretMetadata(
                            source_type=SourceType.DEEP_SCAN,
                            source_path=str(path),
                            secret_name=policy_break.break_type,
                            # Store API response fields to avoid re-calling in analyze
                            detector_name=policy_break.detector_name,
                            validity=policy_break.validity,
                            known_secret=policy_break.known_secret,
                            incident_url=policy_break.incident_url,
                            match_name=match_name,
                        ),
                    )
                )

        return secrets


def is_candidate_for_deep_scan(filename: str) -> bool:
    """
    Check if a file is a candidate for deep scanning based on extension.

    This is used during filesystem traversal to collect files for deep scan.

    Args:
        filename: The filename to check

    Returns:
        True if the file should be collected for deep scanning
    """
    suffix = Path(filename).suffix.lower()
    return suffix in DEEP_SCAN_EXTENSIONS
