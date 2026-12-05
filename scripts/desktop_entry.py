"""Frozen desktop entry point for PyInstaller (Jdec.exe)."""

from __future__ import annotations

import io
import os
from pathlib import Path
import sys

# Windowed Windows GUI processes start with stdout/stderr set to None, which would
# crash SimpleHTTPRequestHandler.log_message() unless backed by a writable stream.
if sys.stdout is None:
    sys.stdout = io.StringIO()
if sys.stderr is None:
    sys.stderr = io.StringIO()

if os.name == "nt":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

if not getattr(sys, "frozen", False):
    _HERE = Path(__file__).resolve().parent
    _SRC = _HERE.parent / "src"
    if _SRC.is_dir() and str(_SRC) not in sys.path:
        sys.path.insert(0, str(_SRC))

from jdec.desktop import run_desktop_entry  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run_desktop_entry())
