"""Thread-local subprocess cancellation and tree-kill registry.

Long-running desktop jobs (decompile, verify, replay, Ghidra headless) spawn
child JVM / native processes. Registering each live ``Popen`` here lets
``TaskManager.cancel()`` terminate the entire running process tree immediately
instead of waiting for the child timeout to expire.
"""

from __future__ import annotations

import os
import subprocess
import threading
from contextlib import contextmanager
from typing import Iterator


class CancelHandle:
    """Cancellation token tracking every live subprocess spawned by one task."""

    def __init__(self, cancel_event: threading.Event | None = None) -> None:
        self.event = cancel_event or threading.Event()
        self._lock = threading.Lock()
        self._procs: set[subprocess.Popen] = set()

    @property
    def cancelled(self) -> bool:
        return self.event.is_set()

    def register(self, proc: subprocess.Popen) -> None:
        should_kill = False
        with self._lock:
            if self.event.is_set():
                should_kill = True
            else:
                self._procs.add(proc)
        if should_kill:
            kill_process_tree(proc)

    def unregister(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs.discard(proc)

    def cancel(self) -> int:
        """Signal cancellation and terminate all currently live child trees."""
        self.event.set()
        with self._lock:
            live = list(self._procs)
        killed = 0
        for proc in live:
            if proc.poll() is None:
                kill_process_tree(proc)
                killed += 1
        return killed


_TLS = threading.local()


def current_handle() -> CancelHandle | None:
    return getattr(_TLS, "handle", None)


def is_cancelled() -> bool:
    h = current_handle()
    return bool(h is not None and h.cancelled)


@contextmanager
def bind_cancel_handle(handle: CancelHandle | None) -> Iterator[None]:
    prev = getattr(_TLS, "handle", None)
    _TLS.handle = handle
    try:
        yield
    finally:
        _TLS.handle = prev


def kill_process_tree(proc: subprocess.Popen, *, own_group: bool = False) -> None:
    """Terminate *proc* and its descendants safely without hitting our own group."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return
        if own_group:
            os.killpg(os.getpgid(proc.pid), 9)
            return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def run_managed(
    cmd: list[str],
    *,
    timeout: float | None = None,
    own_group: bool = False,
    **popen_kw,
) -> subprocess.CompletedProcess:
    """``subprocess.run`` replacement that registers the child with the active task."""
    handle = current_handle()
    if handle is not None and handle.cancelled:
        raise InterruptedError("task cancelled before starting subprocess")
    popen_kw.setdefault("stdout", subprocess.PIPE)
    popen_kw.setdefault("stderr", subprocess.PIPE)
    if os.name == "nt":
        popen_kw.setdefault("creationflags", getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    elif own_group:
        popen_kw.setdefault("start_new_session", True)
    proc = subprocess.Popen(cmd, **popen_kw)
    if handle is not None:
        handle.register(proc)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_process_tree(proc, own_group=own_group)
        try:
            proc.communicate(timeout=10)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass
        raise
    finally:
        if handle is not None:
            handle.unregister(proc)
    if handle is not None and handle.cancelled:
        raise InterruptedError("task cancelled")
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
