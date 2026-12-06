"""Read and write the local clipboard. Nothing is sent over the network."""

from __future__ import annotations

import subprocess
import sys


def read_clipboard() -> str:
    """Return clipboard text. Raise ``ValueError`` without including the text."""

    if sys.platform == "win32":
        return _read_windows()
    if sys.platform == "darwin":
        return _run_text(["pbpaste"])
    return _read_linux()


def write_clipboard(text: str) -> None:
    """Replace the clipboard with ``text``."""

    if sys.platform == "win32":
        _write_windows(text)
        return
    if sys.platform == "darwin":
        _write_command(["pbcopy"], text)
        return
    _write_linux(text)


def _read_linux() -> str:
    commands = (
        ["wl-paste", "--no-newline"],
        ["xclip", "-selection", "clipboard", "-o"],
        ["xsel", "--clipboard", "--output"],
    )
    last_missing = True
    for argv in commands:
        try:
            return _run_text(argv)
        except FileNotFoundError:
            continue
        except ValueError:
            last_missing = False
            continue
    if last_missing:
        raise ValueError("clipboard tools are not available")
    raise ValueError("cannot read the clipboard")


def _write_linux(text: str) -> None:
    commands = (
        ["wl-copy"],
        ["xclip", "-selection", "clipboard", "-i"],
        ["xsel", "--clipboard", "--input"],
    )
    last_missing = True
    for argv in commands:
        try:
            _write_command(argv, text)
            return
        except FileNotFoundError:
            continue
        except ValueError:
            last_missing = False
            continue
    if last_missing:
        raise ValueError("clipboard tools are not available")
    raise ValueError("cannot write the clipboard")


def _run_text(argv: list[str]) -> str:
    completed = _run(argv, input_bytes=None)
    return completed.stdout.decode("utf-8", errors="replace")


def _write_command(argv: list[str], text: str) -> None:
    _run(argv, input_bytes=text.encode("utf-8"))


def _run(argv: list[str], input_bytes: bytes | None) -> subprocess.CompletedProcess[bytes]:
    try:
        completed = subprocess.run(argv, input=input_bytes, capture_output=True, check=False)
    except FileNotFoundError:
        raise
    except OSError:
        raise ValueError("cannot use the clipboard") from None
    if completed.returncode != 0:
        raise ValueError("cannot use the clipboard")
    return completed


def _read_windows() -> str:
    import ctypes

    user32, kernel32 = _windows_dlls()
    if not user32.OpenClipboard(None):
        raise ValueError("cannot read the clipboard")
    try:
        handle = user32.GetClipboardData(13)  # CF_UNICODETEXT
        if not handle:
            return ""
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            raise ValueError("cannot read the clipboard")
        try:
            return ctypes.wstring_at(pointer)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def _write_windows(text: str) -> None:
    import ctypes

    user32, kernel32 = _windows_dlls()
    raw = text.encode("utf-16-le") + b"\x00\x00"
    if not user32.OpenClipboard(None):
        raise ValueError("cannot write the clipboard")
    try:
        if not user32.EmptyClipboard():
            raise ValueError("cannot write the clipboard")
        handle = kernel32.GlobalAlloc(0x0002, len(raw))  # GMEM_MOVEABLE
        if not handle:
            raise ValueError("cannot write the clipboard")
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            raise ValueError("cannot write the clipboard")
        ctypes.memmove(pointer, raw, len(raw))
        kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(13, handle):
            raise ValueError("cannot write the clipboard")
        handle = None
    finally:
        user32.CloseClipboard()
        if handle:
            kernel32.GlobalFree(handle)


def _windows_dlls() -> tuple[object, object]:
    import ctypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    pointer = ctypes.c_void_p
    user32.OpenClipboard.argtypes = [pointer]
    user32.GetClipboardData.argtypes = [ctypes.c_uint]
    user32.GetClipboardData.restype = pointer
    user32.SetClipboardData.argtypes = [ctypes.c_uint, pointer]
    user32.SetClipboardData.restype = pointer
    user32.EmptyClipboard.argtypes = []
    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = pointer
    kernel32.GlobalLock.argtypes = [pointer]
    kernel32.GlobalLock.restype = pointer
    kernel32.GlobalUnlock.argtypes = [pointer]
    kernel32.GlobalFree.argtypes = [pointer]
    return user32, kernel32
