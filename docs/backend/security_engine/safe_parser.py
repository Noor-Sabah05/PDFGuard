"""Run the parser under a time and RSS watchdog with a bounded JSON reply."""
import codecs
import json
import logging
import multiprocessing as mp
import time
import sys
from pathlib import Path

import psutil

from backend.security_engine.confinement import confine_worker
from backend.security_engine.validation import read_pdf_bytes, validate_pdf

MAX_RESULT_BYTES = 4 * 1024 * 1024


class SafeParserError(Exception):
    pass


def _worker(file_path, buffer, length, rules):
    from backend.security_engine.analyzer import analyze_bytes

    # Parser diagnostics may contain untrusted document strings. The API audits outcomes.
    logging.disable(logging.CRITICAL)
    data = read_pdf_bytes(file_path)
    # Lazy imports from the standard library must finish before filesystem access ends.
    for encoding in ("utf-16-be", "utf-16-le", "utf-8", "latin-1", "charmap"):
        codecs.lookup(encoding)
    try:
        confine_worker()
    except Exception:
        length.value = -2
        return
    try:
        result = analyze_bytes(data, rules)
        payload = json.dumps(result, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        if len(payload) > len(buffer):
            raise ValueError("Analysis evidence exceeds reply limit")
        memoryview(buffer).cast("B")[:len(payload)] = payload
        length.value = len(payload)
    except Exception:
        length.value = -1


def safe_analyze_pdf(file_path, timeout_seconds=10, memory_limit_mb=256, rules=None):
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not (0 < timeout_seconds <= 60):
        raise ValueError('Timeout must be between 0 and 60 seconds')
    if isinstance(memory_limit_mb, bool) or not isinstance(memory_limit_mb, int) or not (64 <= memory_limit_mb <= 2048):
        raise ValueError('Memory limit must be 64-2048 MB')
    if rules is not None and not isinstance(rules, dict):
        raise ValueError('Rules must be a dictionary')
    path = Path(file_path)
    validate_pdf(path)
    if sys.platform != "darwin":
        from backend.container_runner import run_container
        return run_container(path, rules, timeout_seconds, memory_limit_mb, MAX_RESULT_BYTES, SafeParserError)
    ctx = mp.get_context('spawn')
    buffer = ctx.RawArray('B', MAX_RESULT_BYTES)
    length = ctx.RawValue('i', 0)
    process = ctx.Process(target=_worker, args=(str(path.resolve()), buffer, length, rules), daemon=True)
    process.start()
    try:
        deadline = time.monotonic() + timeout_seconds
        budget = memory_limit_mb * 1024 * 1024
        while process.is_alive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SafeParserError('PDF analysis timed out')
            try:
                if psutil.Process(process.pid).memory_info().rss > budget:
                    raise SafeParserError('PDF analysis memory limit exceeded')
            except psutil.NoSuchProcess:
                pass
            except psutil.Error:
                raise SafeParserError('Unable to monitor analysis process') from None
            process.join(min(0.025, remaining))

        if length.value == -2:
            raise SafeParserError('Parser confinement unavailable')
        if process.exitcode or not 0 < length.value <= MAX_RESULT_BYTES:
            raise SafeParserError('PDF analysis failed')
        try:
            result = json.loads(bytes(memoryview(buffer).cast("B")[:length.value]))
        except (ValueError, RecursionError):
            raise SafeParserError('PDF analysis failed') from None
        if not isinstance(result, dict):
            raise SafeParserError('PDF analysis failed')
        return result
    finally:
        if process.is_alive():
            process.terminate()
            process.join(timeout=1)
            if process.is_alive():
                process.kill()
        process.join()
        process.close()
