import concurrent.futures
import logging
import os
import queue
import sys
import threading
from ast import literal_eval
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple, Union

from pygitguardian import GGClient
from pygitguardian.models import Detail, MultiScanResult, TokenScope

from ggshield.core import ui
from ggshield.core.cache import Cache
from ggshield.core.client import check_client_api_key
from ggshield.core.config.user_config import SecretConfig
from ggshield.core.constants import MAX_WORKERS
from ggshield.core.errors import handle_api_error
from ggshield.core.scan import DecodeError, ScanContext, Scannable
from ggshield.core.scan.scannable import NonSeekableFileError
from ggshield.core.scanner_ui.scanner_ui import ScannerUI
from ggshield.core.text_utils import pluralize
from ggshield.utils.os import getenv_int

from .secret_scan_collection import Error, Result, Results


# GitGuardian API does not accept paths longer than this
_API_PATH_MAX_LENGTH = 256
_SIZE_METADATA_OVERHEAD = 10240  # 10 KB

# Number of threads for parallel file content reading
_FILE_READER_THREADS = getenv_int("GG_FILE_READER_THREADS", 8)

# Sentinel value to signal end of file reading
_END_OF_FILES = None


logger = logging.getLogger(__name__)


@dataclass
class PreparedScannable:
    """A scannable with its content already loaded, ready for batching."""

    scannable: Scannable
    content: str
    utf8_encoded_size: int


@dataclass
class SkippedScannable:
    """A scannable that was skipped during preparation."""

    scannable: Scannable
    reason: str


if sys.version_info >= (3, 10):
    ScanFuture = Future[Union[Detail, MultiScanResult]]
else:
    ScanFuture = Future


class SecretScanner:
    """
    A SecretScanner scans a list of Scannable, using multiple threads.

    Uses a producer-consumer pattern for optimal performance:
    1. Multiple reader threads prepare file contents in parallel
    2. A batcher thread groups prepared files into API-sized chunks
    3. Multiple API threads send chunks to GitGuardian concurrently
    """

    def __init__(
        self,
        client: GGClient,
        cache: Cache,
        scan_context: ScanContext,
        secret_config: SecretConfig,
        check_api_key: Optional[bool] = True,
    ):
        if check_api_key:
            scopes = get_required_token_scopes_from_config(secret_config)
            check_client_api_key(client, scopes)

        self.client = client
        self.cache = cache
        self.secret_config = secret_config
        self.headers = scan_context.get_http_headers()
        self.headers.update({"scan_options": secret_config.dump_for_monitoring()})

        self.command_id = scan_context.command_id

        # Cache API limits
        self._max_payload_size = client.maximum_payload_size - _SIZE_METADATA_OVERHEAD
        self._maximum_document_size = int(
            os.getenv(
                "GG_MAX_DOC_SIZE",
                client.secret_scan_preferences.maximum_document_size,
            )
        )
        self._maximum_documents_per_scan = int(
            os.getenv(
                "GG_MAX_DOCS",
                client.secret_scan_preferences.maximum_documents_per_scan,
            )
        )

    def scan(
        self,
        files: Iterable[Scannable],
        scanner_ui: ScannerUI,
        scan_threads: Optional[int] = None,
    ) -> Results:
        """
        Starts the scan, using at most `scan_threads`. If `scan_threads` is not set,
        defaults to MAX_WORKERS.
        Reports progress through `scanner_ui`.
        Returns a Results instance.

        Uses parallel file reading for improved performance on large file sets.
        """
        if scan_threads is None:
            scan_threads = MAX_WORKERS
        logger.debug("command_id=%s scan_threads=%d", self.command_id, scan_threads)
        logger.debug(
            "max_doc_size=%d max_docs=%d",
            self._maximum_document_size,
            self._maximum_documents_per_scan,
        )

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=scan_threads, thread_name_prefix="content_scan"
        ) as executor:
            chunks_for_futures = self._start_scans_parallel(
                executor,
                files,
                scanner_ui,
            )

            return self._collect_results(scanner_ui, chunks_for_futures)

    def _prepare_scannable(
        self, scannable: Scannable
    ) -> Union[PreparedScannable, SkippedScannable]:
        """
        Prepare a single scannable by reading its content.
        Returns PreparedScannable if successful, SkippedScannable if it should be skipped.
        This method is designed to be called from multiple threads.
        """
        try:
            if scannable.is_longer_than(self._maximum_document_size):
                return SkippedScannable(
                    scannable, f"content is over {self._maximum_document_size:,} bytes"
                )
            content = scannable.content
            if not content:
                return SkippedScannable(scannable, "")
            return PreparedScannable(
                scannable=scannable,
                content=content,
                utf8_encoded_size=scannable.utf8_encoded_size,
            )
        except DecodeError:
            return SkippedScannable(scannable, "can't detect encoding")
        except NonSeekableFileError:
            return SkippedScannable(scannable, "file cannot be seeked")
        except FileNotFoundError:
            return SkippedScannable(scannable, "file not found")

    def _scan_chunk_from_prepared(
        self,
        executor: concurrent.futures.ThreadPoolExecutor,
        chunk: List[PreparedScannable],
    ) -> Tuple[ScanFuture, List[Scannable]]:
        """
        Sends a chunk of prepared files to scan to the API.
        Returns tuple of (future, list of original scannables).
        """
        # Build documents from already-loaded content
        documents = [
            {
                "document": p.content,
                "filename": p.scannable.filename[-_API_PATH_MAX_LENGTH:],
            }
            for p in chunk
        ]
        scannables = [p.scannable for p in chunk]

        # Use scan_and_create_incidents if source_uuid is provided, otherwise use multi_content_scan
        if self.secret_config.source_uuid:
            future = executor.submit(
                self.client.scan_and_create_incidents,
                documents,
                self.secret_config.source_uuid,
                extra_headers=self.headers,
            )
        else:
            future = executor.submit(
                self.client.multi_content_scan,
                documents,
                self.headers,
                all_secrets=True,
            )
        return future, scannables

    def _start_scans_parallel(
        self,
        executor: concurrent.futures.ThreadPoolExecutor,
        scannables: Iterable[Scannable],
        scanner_ui: ScannerUI,
    ) -> Dict[ScanFuture, List[Scannable]]:
        """
        Start all scans using parallel file reading for improved performance.

        Uses a producer-consumer pattern:
        1. Reader threads prepare file contents in parallel (I/O bound)
        2. Main thread batches prepared files and submits API calls
        """
        chunks_for_futures: Dict[ScanFuture, List[Scannable]] = {}

        # Queue for prepared scannables (bounded to limit memory usage)
        prepared_queue: queue.Queue[
            Union[PreparedScannable, SkippedScannable, None]
        ] = queue.Queue(maxsize=_FILE_READER_THREADS * 4)

        # Use a separate thread pool for file reading to avoid blocking API threads
        reader_pool = ThreadPoolExecutor(
            max_workers=_FILE_READER_THREADS, thread_name_prefix="file_reader"
        )

        # Track reader futures and completion
        reader_done = threading.Event()
        reader_error: List[Exception] = []

        def reader_worker() -> None:
            """Submit all scannables to be prepared and signal when done."""
            try:
                futures = []
                for scannable in scannables:
                    future = reader_pool.submit(self._prepare_scannable, scannable)
                    futures.append(future)

                # Collect results in order and put them in the queue
                for future in futures:
                    try:
                        result = future.result()
                        prepared_queue.put(result)
                    except Exception as e:
                        logger.warning("Error preparing scannable: %s", e)
                        # Continue with other files
            except Exception as e:
                reader_error.append(e)
                logger.error("Reader worker error: %s", e)
            finally:
                # Signal end of files
                prepared_queue.put(_END_OF_FILES)
                reader_done.set()
                reader_pool.shutdown(wait=False)

        # Start reader worker in background thread
        reader_thread = threading.Thread(target=reader_worker, daemon=True)
        reader_thread.start()

        # Batch prepared files and submit API calls
        chunk: List[PreparedScannable] = []
        utf8_encoded_chunk_size = 0

        try:
            while True:
                # Get next prepared scannable (with timeout to check for errors)
                try:
                    item = prepared_queue.get(timeout=0.1)
                except queue.Empty:
                    if reader_error:
                        raise reader_error[0]
                    continue

                if item is _END_OF_FILES:
                    break

                if isinstance(item, SkippedScannable):
                    scanner_ui.on_skipped(item.scannable, item.reason)
                    continue

                if not isinstance(item, PreparedScannable):
                    # Should never happen, but satisfies type checker
                    continue

                # Check if we need to flush the current chunk
                if (
                    len(chunk) == self._maximum_documents_per_scan
                    or utf8_encoded_chunk_size + item.utf8_encoded_size
                    > self._max_payload_size
                ):
                    future, scans = self._scan_chunk_from_prepared(executor, chunk)
                    chunks_for_futures[future] = scans
                    chunk = []
                    utf8_encoded_chunk_size = 0

                chunk.append(item)
                utf8_encoded_chunk_size += item.utf8_encoded_size

            # Submit final chunk if any
            if chunk:
                future, scans = self._scan_chunk_from_prepared(executor, chunk)
                chunks_for_futures[future] = scans

        finally:
            # Ensure reader thread completes
            reader_thread.join(timeout=5.0)
            reader_pool.shutdown(wait=False)

        return chunks_for_futures

    def _collect_results(
        self,
        scanner_ui: ScannerUI,
        chunks_for_futures: Dict[ScanFuture, List[Scannable]],
    ) -> Results:
        """
        Receive scans as they complete, report progress and collect them and return
        a Results.
        """
        self.cache.purge()

        results = []
        errors = []
        for future in concurrent.futures.as_completed(chunks_for_futures):
            chunk = chunks_for_futures[future]
            scanner_ui.on_scanned(chunk)

            exception = future.exception()
            if exception is None:
                scan = future.result()
            else:
                scan = Detail(detail=str(exception))
                errors.append(
                    Error(
                        files=[(x.filename, x.filemode) for x in chunk],
                        description=scan.detail,
                    )
                )

            if not scan.success:
                assert isinstance(scan, Detail)
                handle_scan_chunk_error(scan, chunk)
                continue

            assert isinstance(scan, MultiScanResult)
            for file, scan_result in zip(chunk, scan.scan_results):
                result = Result.from_scan_result(file, scan_result, self.secret_config)
                for secret in result.secrets:
                    self.cache.add_found_policy_break(
                        secret.detector_display_name,
                        secret.get_ignore_sha(),
                        file.filename,
                    )
                results.append(result)

        self.cache.save()
        return Results(results=results, errors=errors)


def handle_scan_chunk_error(detail: Detail, chunk: List[Scannable]) -> None:
    handle_api_error(detail)
    details = None

    # Handle source_uuid not found error specifically
    if "Source" in detail.detail and "not found" in detail.detail:
        ui.display_error("The provided source was not found in GitGuardian.")
        return

    ui.display_error("Scanning failed. Results may be incomplete.")
    try:
        # try to load as list of dicts to get per file details
        details = literal_eval(detail.detail)
    except Exception:
        pass

    if isinstance(details, list) and details:
        # if the details had per file details
        ui.display_error(
            f"Add the following {pluralize('file', len(details))}"
            " to your ignored_paths:"
        )
        for i, inner_detail in enumerate(details):
            if inner_detail:
                ui.display_error(f"- {chunk[i].filename}: {str(inner_detail)}")
        return
    else:
        # if the details had a request error
        filenames = "\n".join(f"- {file.filename}" for file in chunk)
        ui.display_error(f"The following chunk is affected:\n{filenames}")
        ui.display_error(str(detail))


def get_required_token_scopes_from_config(
    secret_config: SecretConfig,
) -> set[TokenScope]:
    """
    Get the required token scopes based on the secret configuration.

    Args:
        secret_config: The secret configuration to analyze

    Returns:
        A set of TokenScope values required for the given configuration
    """
    scopes = {TokenScope.SCAN}
    if secret_config.with_incident_details:
        scopes.add(TokenScope.INCIDENTS_READ)
    if secret_config.source_uuid:
        scopes.add(TokenScope.SCAN_CREATE_INCIDENTS)
    return scopes
