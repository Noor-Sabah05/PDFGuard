"""Enter the macOS computation-only profile after loading input and parser code."""
import ctypes
import sys


def confine_worker():
    if sys.platform != "darwin":
        raise RuntimeError("Native worker confinement requires macOS")
    library = ctypes.CDLL("/usr/lib/libsandbox.1.dylib")
    library.sandbox_init.argtypes = (ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p))
    library.sandbox_init.restype = ctypes.c_int
    library.sandbox_free_error.argtypes = (ctypes.c_char_p,)
    error = ctypes.c_char_p()
    # SANDBOX_NAMED = 1. A failed installation must stop parsing.
    if library.sandbox_init(b"pure-computation", 1, ctypes.byref(error)) != 0:
        if error.value:
            library.sandbox_free_error(error)
        raise RuntimeError("Parser confinement unavailable")
