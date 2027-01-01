"""Windows / cross-platform desktop application host for the jdec Workbench."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

from . import config as CFG


def instance_file() -> Path:
    return CFG.app_data_dir() / "desktop_instance.json"


def _write_instance_record(url: str, port: int, token: str) -> Path:
    p = instance_file()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps({"pid": os.getpid(), "port": port, "url": url, "token": token}),
        encoding="utf-8",
    )
    return p


def _clear_instance_record(token: str) -> None:
    p = instance_file()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if data.get("token") == token:
                p.unlink(missing_ok=True)
    except Exception:
        pass


def try_forward_to_existing_instance(target: Path | None) -> str | None:
    """Forward *target* to an already-running desktop instance, returning its URL on hit."""
    p = instance_file()
    if not p.is_file():
        return None
    try:
        info = json.loads(p.read_text(encoding="utf-8"))
        port = int(info.get("port") or 0)
        token = str(info.get("token") or "")
        url = str(info.get("url") or "")
        if not port or not token or not url.startswith("http://127.0.0.1:"):
            return None
        payload = json.dumps({"path": str(target.resolve()) if target and target.exists() else ""}).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/instance/open",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Jdec-Instance-Token": token,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                if body.get("ok"):
                    return str(body.get("url") or url)
    except (OSError, ValueError, urllib.error.URLError):
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
    return None


def find_app_browser() -> str | None:
    """Locate a Chromium-based browser supporting chromeless ``--app=`` mode."""
    if os.name == "nt":
        program_dirs = [
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        rels = (
            Path("Microsoft") / "Edge" / "Application" / "msedge.exe",
            Path("Google") / "Chrome" / "Application" / "chrome.exe",
            Path("BraveSoftware") / "Brave-Browser" / "Application" / "brave.exe",
        )
        for base in program_dirs:
            if not base:
                continue
            for rel in rels:
                cand = Path(base) / rel
                if cand.is_file():
                    return str(cand)
    elif sys.platform == "darwin":
        for app in (
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ):
            if Path(app).is_file():
                return app
    for cmd in ("microsoft-edge", "msedge", "google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(cmd)
        if found:
            return found
    return None


def show_error_dialog(title: str, message: str) -> None:
    """Show a fatal error dialog in GUI mode instead of silent exit."""
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, str(message), str(title), 0x10)
            return
        except Exception:
            pass
    print(f"{title}: {message}", file=sys.stderr)


def launch_desktop(
    target: Path | None = None,
    *,
    port: int = 0,
    open_browser: bool = True,
    force_browser: bool = False,
    enable_tray: bool | None = None,
    single_instance: bool | None = None,
) -> int:
    """Start the local desktop workbench server and open an app window or browser."""
    from . import web
    from .desktop_tray import DesktopTray

    logger = CFG.get_logger()
    logger.info("Starting jdec desktop (target=%s, port=%s)", target, port)
    resolved_target: Path | None = None
    if target is not None:
        resolved_target = Path(target).resolve()
        if resolved_target.exists():
            CFG.add_recent(resolved_target)

    use_single = (
        single_instance
        if single_instance is not None
        else (not os.environ.get("JDEC_ALLOW_MULTI_INSTANCE"))
    )
    if use_single:
        forwarded_url = try_forward_to_existing_instance(resolved_target)
        if forwarded_url:
            logger.info("Forwarded target=%s to existing instance at %s", resolved_target, forwarded_url)
            if open_browser:
                try:
                    webbrowser.open(forwarded_url)
                except Exception:
                    pass
            return 0

    instance_token = secrets.token_urlsafe(24)
    server, session, url = web.start_session_server(work_dir=resolved_target, port=port)
    session.instance_token = instance_token
    if use_single:
        _write_instance_record(url, int(server.server_address[1]), instance_token)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    logger.info("Workbench listening on %s", url)
    print(f"jdec desktop listening at: {url}")

    tray: DesktopTray | None = None
    use_tray = enable_tray if enable_tray is not None else open_browser
    if use_tray and DesktopTray.supported():
        tray = DesktopTray(url, on_exit=session.shutdown_event.set)
        tray.start()

    tmp_profile: Path | None = None
    try:
        if not open_browser:
            session.shutdown_event.wait()
            return 0

        browser = None if force_browser else find_app_browser()
        if browser:
            tmp_profile = Path(tempfile.mkdtemp(prefix="jdec_ui_profile_"))
            cmd = [
                browser,
                f"--app={url}",
                f"--user-data-dir={tmp_profile}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-features=msEdgeSidebarV2",
                "--window-size=1360,880",
            ]
            t0 = time.monotonic()
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            logger.info("Launched app window via %s (pid=%s)", browser, proc.pid)
            while True:
                if session.shutdown_event.is_set():
                    break
                rc = proc.poll()
                if rc is not None:
                    # If the browser immediately delegated to a pre-existing process,
                    # stay alive until UI Shutdown or Ctrl+C.
                    if time.monotonic() - t0 < 2.0 and not session.shutdown_event.is_set():
                        session.shutdown_event.wait()
                    break
                time.sleep(0.25)
        else:
            webbrowser.open(url)
            session.shutdown_event.wait()
    except KeyboardInterrupt:
        logger.info("Desktop interrupted by user")
    finally:
        logger.info("Shutting down workbench server")
        if tray is not None:
            tray.stop()
        if use_single:
            _clear_instance_record(instance_token)
        server.shutdown()
        server.server_close()
        if tmp_profile is not None:
            shutil.rmtree(tmp_profile, ignore_errors=True)
    return 0


def run_desktop_entry(argv: list[str] | None = None) -> int:
    """Entry point for frozen ``Jdec.exe`` double-click and drag-and-drop."""
    import io
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()
    args = list(sys.argv[1:] if argv is None else argv)
    # Forward explicit CLI subcommands directly if invoked from a terminal
    known_cli = {
        "probe", "ircheck", "reasons", "verify", "behave", "engines", "doctor",
        "strings", "analyze", "decompile", "natives", "nativedb", "opspool",
        "indy", "recover", "pool", "scorecard", "web", "gui", "rename",
        "deflat", "devirt", "bvm", "auto", "pipeline", "reach", "callgraph",
        "project", "export", "--help", "-h", "--version",
    }
    if args and args[0] in known_cli:
        from .cli import main
        return main(args)

    target = Path(args[0]) if args and Path(args[0]).exists() else None
    try:
        return launch_desktop(target=target)
    except Exception as exc:
        logger = CFG.get_logger()
        logger.exception("Unhandled fatal error in Jdec desktop")
        show_error_dialog(
            "jdec Desktop Error",
            f"{type(exc).__name__}: {exc}\n\nDiagnostic log:\n{CFG.logs_dir() / 'desktop.log'}",
        )
        return 1
