from __future__ import annotations

import ctypes
import math
import sys

import customtkinter as ctk


def configure_stable_windows_dpi() -> None:
    """Let Windows scale the whole Tk window instead of rebuilding every CTk widget."""

    if sys.platform.startswith("win"):
        # CustomTkinter 5.2.2 temporarily corrupts logical window dimensions
        # while moving between monitors with different DPI. Windows bitmap
        # scaling is stable and avoids the expensive per-widget redraw.
        ctk.deactivate_automatic_dpi_awareness()


def configure_linux_scaling() -> float | None:
    if not sys.platform.startswith("linux"):
        return None

    dpi = _read_xft_dpi()
    if dpi is not None:
        # Set the scale before constructing the root to avoid a resize during initialization.
        scale = dpi / 96
        ctk.set_widget_scaling(scale)
        ctk.set_window_scaling(scale)
    return dpi


def _read_xft_dpi() -> float | None:
    try:
        x11 = ctypes.CDLL("libX11.so.6")
    except OSError:
        return None

    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XGetDefault.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    x11.XGetDefault.restype = ctypes.c_char_p
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

    display = x11.XOpenDisplay(None)
    if not display:
        return None
    try:
        value = x11.XGetDefault(display, b"Xft", b"dpi")
        dpi = float(value) if value else 0
        return dpi if math.isfinite(dpi) and dpi > 0 else None
    except ValueError:
        return None
    finally:
        x11.XCloseDisplay(display)
