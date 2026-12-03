"""Small shared helpers."""

import time
import uuid


def utcnow() -> int:
    """Current time as integer Unix seconds (UTC)."""
    return int(time.time())


def new_id() -> str:
    """Random opaque identifier, always generated server-side."""
    return uuid.uuid4().hex
