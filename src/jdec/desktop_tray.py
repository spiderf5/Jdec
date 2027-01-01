"""Lightweight pure-stdlib Windows system tray icon for the jdec desktop host.

No third-party dependencies: uses Win32 ``Shell_NotifyIconW`` directly on a
dedicated hidden message window thread and tears down cleanly with ``NIM_DELETE``.
On non-Windows platforms, or when ``JDEC_NO_TRAY=1`` is set, ``DesktopTray`` is
a safe no-op.
"""

from __future__ import annotations

import os
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Callable

from . import config as CFG

_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_COMMAND = 0x0111
_WM_USER = 0x0400
_WM_TRAYICON = _WM_USER + 20
_WM_LBUTTONUP = 0x0202
_WM_LBUTTONDBLCLK = 0x0203
_WM_RBUTTONUP = 0x0205

_NIM_ADD = 0x00000000
_NIM_DELETE = 0x00000002
_NIF_MESSAGE = 0x00000001
_NIF_ICON = 0x00000002
_NIF_TIP = 0x00000004

_MF_STRING = 0x0000
_MF_SEPARATOR = 0x0800
_TPM_RIGHTBUTTON = 0x0002
_TPM_NONOTIFY = 0x0080
_TPM_RETURNCMD = 0x0100
_IDI_APPLICATION = 32512

_ID_OPEN = 1001
_ID_LOGS = 1002
_ID_EXIT = 1003


class DesktopTray:
    """Optional native Windows notification-area icon for quick open/logs/exit."""

    def __init__(
        self,
        url: str,
        on_exit: Callable[[], None],
        *,
        on_open: Callable[[], None] | None = None,
        on_open_logs: Callable[[], None] | None = None,
        tooltip: str = "jdec Workbench",
    ) -> None:
        self._url = url
        self._on_exit = on_exit
        self._on_open = on_open or (lambda: webbrowser.open(self._url))
        self._on_open_logs = on_open_logs or self._default_open_logs
        self._tooltip = tooltip[:120]
        self._thread: threading.Thread | None = None
        self._hwnd: int | None = None
        self._stop_event = threading.Event()
        self._ready = threading.Event()
        self._wndproc_ref = None

    @staticmethod
    def _default_open_logs() -> None:
        from . import web_tasks as WT
        logs = CFG.logs_dir()
        logs.mkdir(parents=True, exist_ok=True)
        try:
            WT.open_folder_native(logs)
        except Exception:
            pass

    @staticmethod
    def supported() -> bool:
        return os.name == "nt" and not os.environ.get("JDEC_NO_TRAY")

    def start(self) -> bool:
        if not self.supported():
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        self._thread = threading.Thread(target=self._run_win32, name="jdec-tray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)
        return self._hwnd is not None

    def stop(self) -> None:
        self._stop_event.set()
        hwnd = self._hwnd
        if hwnd and os.name == "nt":
            try:
                import ctypes
                user32 = ctypes.windll.user32
                user32.PostMessageW(ctypes.c_void_p(hwnd), _WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._hwnd = None

    def _run_win32(self) -> None:  # pragma: no cover - requires interactive Win32 shell
        logger = CFG.get_logger()
        try:
            import ctypes
            from ctypes import wintypes

            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            shell32 = ctypes.WinDLL("shell32", use_last_error=True)

            LRESULT = ctypes.c_ssize_t
            WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

            class WNDCLASSEXW(ctypes.Structure):
                _fields_ = [
                    ("cbSize", wintypes.UINT),
                    ("style", wintypes.UINT),
                    ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE),
                    ("hIcon", wintypes.HICON),
                    ("hCursor", wintypes.HANDLE),
                    ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR),
                    ("lpszClassName", wintypes.LPCWSTR),
                    ("hIconSm", wintypes.HICON),
                ]

            class NOTIFYICONDATAW(ctypes.Structure):
                _fields_ = [
                    ("cbSize", wintypes.DWORD),
                    ("hWnd", wintypes.HWND),
                    ("uID", wintypes.UINT),
                    ("uFlags", wintypes.UINT),
                    ("uCallbackMessage", wintypes.UINT),
                    ("hIcon", wintypes.HICON),
                    ("szTip", ctypes.c_wchar * 128),
                ]

            user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.DefWindowProcW.restype = LRESULT
            user32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
            ]
            user32.CreateWindowExW.restype = wintypes.HWND
            user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
            user32.LoadIconW.restype = wintypes.HICON
            shell32.ExtractIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT]
            shell32.ExtractIconW.restype = wintypes.HICON
            shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
            shell32.Shell_NotifyIconW.restype = wintypes.BOOL
            user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.PostMessageW.restype = wintypes.BOOL
            user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
            user32.GetMessageW.restype = ctypes.c_int
            user32.TrackPopupMenu.argtypes = [
                wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
                ctypes.c_int, wintypes.HWND, wintypes.LPVOID,
            ]
            user32.TrackPopupMenu.restype = ctypes.c_int
            user32.SetForegroundWindow.argtypes = [wintypes.HWND]
            user32.DestroyMenu.argtypes = [wintypes.HMENU]
            user32.DestroyWindow.argtypes = [wintypes.HWND]
            user32.PostQuitMessage.argtypes = [ctypes.c_int]
            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = wintypes.HMODULE

            hinst = kernel32.GetModuleHandleW(None)
            cls_name = f"JdecTrayClass_{os.getpid()}_{id(self)}"
            nid_holder: list[NOTIFYICONDATAW] = []

            def _show_menu(hwnd: int) -> None:
                menu = user32.CreatePopupMenu()
                if not menu:
                    return
                try:
                    user32.AppendMenuW(menu, _MF_STRING, _ID_OPEN, "Open Workbench")
                    user32.AppendMenuW(menu, _MF_STRING, _ID_LOGS, "Open Logs Folder")
                    user32.AppendMenuW(menu, _MF_SEPARATOR, 0, None)
                    user32.AppendMenuW(menu, _MF_STRING, _ID_EXIT, "Exit Jdec")
                    pt = wintypes.POINT()
                    user32.GetCursorPos(ctypes.byref(pt))
                    user32.SetForegroundWindow(hwnd)
                    cmd = user32.TrackPopupMenu(
                        menu, _TPM_RIGHTBUTTON | _TPM_NONOTIFY | _TPM_RETURNCMD,
                        pt.x, pt.y, 0, hwnd, None,
                    )
                    user32.PostMessageW(hwnd, 0, 0, 0)
                    if cmd == _ID_OPEN:
                        threading.Thread(target=self._on_open, daemon=True).start()
                    elif cmd == _ID_LOGS:
                        threading.Thread(target=self._on_open_logs, daemon=True).start()
                    elif cmd == _ID_EXIT:
                        threading.Thread(target=self._on_exit, daemon=True).start()
                finally:
                    user32.DestroyMenu(menu)

            def _wnd_proc(hwnd, msg, wparam, lparam):
                if msg == _WM_TRAYICON:
                    if lparam in (_WM_LBUTTONDBLCLK, _WM_LBUTTONUP):
                        threading.Thread(target=self._on_open, daemon=True).start()
                        return 0
                    if lparam == _WM_RBUTTONUP:
                        _show_menu(hwnd)
                        return 0
                elif msg == _WM_COMMAND:
                    cid = wparam & 0xFFFF
                    if cid == _ID_OPEN:
                        threading.Thread(target=self._on_open, daemon=True).start()
                    elif cid == _ID_LOGS:
                        threading.Thread(target=self._on_open_logs, daemon=True).start()
                    elif cid == _ID_EXIT:
                        threading.Thread(target=self._on_exit, daemon=True).start()
                    return 0
                elif msg == _WM_CLOSE:
                    if nid_holder:
                        shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid_holder[0]))
                    user32.DestroyWindow(hwnd)
                    return 0
                elif msg == _WM_DESTROY:
                    user32.PostQuitMessage(0)
                    return 0
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            self._wndproc_ref = WNDPROC(_wnd_proc)
            wc = WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
            wc.lpfnWndProc = self._wndproc_ref
            wc.hInstance = hinst
            wc.lpszClassName = cls_name
            user32.RegisterClassExW(ctypes.byref(wc))

            hwnd = user32.CreateWindowExW(
                0, cls_name, "jdec-tray", 0, 0, 0, 0, 0, None, None, hinst, None,
            )
            if not hwnd:
                self._ready.set()
                return
            self._hwnd = int(hwnd)

            hicon = None
            exe_path = str(Path(sys.executable).resolve())
            if getattr(sys, "frozen", False) and Path(exe_path).is_file():
                cand = shell32.ExtractIconW(hinst, exe_path, 0)
                if cand and cand != 1:
                    hicon = cand
            if not hicon:
                hicon = user32.LoadIconW(None, ctypes.cast(ctypes.c_void_p(_IDI_APPLICATION), wintypes.LPCWSTR))

            nid = NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            nid.hWnd = hwnd
            nid.uID = 1
            nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
            nid.uCallbackMessage = _WM_TRAYICON
            nid.hIcon = hicon
            nid.szTip = self._tooltip
            nid_holder.append(nid)
            shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid))
            self._ready.set()

            msg = wintypes.MSG()
            while not self._stop_event.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
            if nid_holder:
                shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid_holder[0]))
        except Exception:
            logger.debug("Desktop tray icon unavailable", exc_info=True)
            self._ready.set()
