"""Bounded in-process scan executor with durable job state in SQLite."""
from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

_WORKERS = max(1, min(int(os.getenv("SCAN_WORKERS", "2")), 8))
_QUEUE = max(0, min(int(os.getenv("SCAN_QUEUE_SIZE", "8")), 64))
_EXECUTOR = ThreadPoolExecutor(max_workers=_WORKERS, thread_name_prefix="sentinel-scan")
_CAPACITY = threading.BoundedSemaphore(_WORKERS + _QUEUE)


def submit_job(function: Callable, *args) -> bool:
    """Submit a job if the bounded worker+queue capacity is available."""
    if not _CAPACITY.acquire(blocking=False):
        return False
    try:
        future = _EXECUTOR.submit(function, *args)
        future.add_done_callback(lambda _future: _CAPACITY.release())
        return True
    except Exception:
        _CAPACITY.release()
        raise
