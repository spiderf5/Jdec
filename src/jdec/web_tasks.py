"""Background task runner, native file/folder helpers, and diagnostics export for jdec Web/Desktop UI."""

from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

from . import config as CFG
from . import engines as EN
from . import proc_registry as PR


def _parse_cp_list(raw_cp: str) -> list[str]:
    if not raw_cp:
        return []
    parts = [p.strip() for p in raw_cp.replace(";", os.pathsep).split(os.pathsep) if p.strip()]
    return parts


class _LineCapture(io.TextIOBase):
    """Stream stdout/stderr line-by-line into a bounded list under a lock."""

    def __init__(self, target_lines: list[str], lock: threading.Lock,
                 mirror=None, max_lines: int = 2000) -> None:
        self._lines = target_lines
        self._lock = lock
        self._mirror = mirror
        self._max_lines = max_lines
        self._buf = ""

    def write(self, s: str) -> int:
        if not s:
            return 0
        if self._mirror is not None:
            try:
                self._mirror.write(s)
            except Exception:
                pass
        self._buf += s.replace("\r\n", "\n").replace("\r", "\n")
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            with self._lock:
                self._lines.append(line)
                if len(self._lines) > self._max_lines:
                    del self._lines[:len(self._lines) - self._max_lines]
        return len(s)

    def flush(self) -> None:
        if self._buf:
            with self._lock:
                self._lines.append(self._buf)
                self._buf = ""


class TaskManager:
    """Thread-safe queued task runner with cooperative cancellation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counter = 0
        self._active_cancel: PR.CancelHandle | None = None
        self._queue: list[dict] = []
        self._worker_running = False
        self._state: dict = {
            "id": 0,
            "kind": "",
            "target": "",
            "status": "idle",
            "exit_code": None,
            "result_path": None,
            "error": None,
            "started_at": None,
            "finished_at": None,
            "cancel_requested": False,
        }
        self._logs: list[str] = []

    def _snapshot_locked(self, offset: int = 0) -> dict:
        st = dict(self._state)
        st["log_total"] = len(self._logs)
        st["log_lines"] = self._logs[max(0, offset):]
        st["queue"] = [
            {"id": item["id"], "kind": item["kind"], "target": item["target"]}
            for item in self._queue
        ]
        st["queue_len"] = len(self._queue)
        return st

    def snapshot(self, offset: int = 0) -> dict:
        with self._lock:
            return self._snapshot_locked(offset)

    def start(self, kind: str, params: dict, on_complete=None) -> dict:
        spawn = False
        with self._lock:
            self._counter += 1
            tid = self._counter
            target_s = str(params.get("target") or "")
            if self._worker_running or self._state["status"] == "running":
                self._queue.append({
                    "id": tid,
                    "kind": kind,
                    "target": target_s,
                    "params": dict(params),
                    "on_complete": on_complete,
                })
                snap = self._snapshot_locked(0)
                snap["enqueued_id"] = tid
                snap["enqueued_position"] = len(self._queue)
                snap["queued"] = True
                return snap

            self._logs.clear()
            self._active_cancel = PR.CancelHandle()
            self._worker_running = True
            self._state = {
                "id": tid,
                "kind": kind,
                "target": target_s,
                "status": "running",
                "exit_code": None,
                "result_path": None,
                "error": None,
                "started_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "finished_at": None,
                "cancel_requested": False,
            }
            initial_job = {
                "id": tid,
                "kind": kind,
                "target": target_s,
                "params": dict(params),
                "on_complete": on_complete,
                "cancel_event": self._active_cancel,
            }
            spawn = True

        if spawn:
            t = threading.Thread(target=self._run_loop, args=(initial_job,), daemon=True)
            t.start()
        return self.snapshot()

    def cancel(self, task_id: int | None = None) -> dict:
        """Cancel a queued task by ID, or request cancellation of the active job."""
        with self._lock:
            if task_id is not None:
                for idx, item in enumerate(self._queue):
                    if item["id"] == task_id:
                        self._queue.pop(idx)
                        snap = self._snapshot_locked(0)
                        snap["cancelled"] = True
                        snap["cancelled_id"] = task_id
                        snap["cancelled_scope"] = "queued"
                        return snap

            active_id = self._state.get("id")
            if (
                self._state.get("status") == "running"
                and (task_id is None or task_id == active_id)
                and self._active_cancel is not None
            ):
                handle = self._active_cancel
                first = not handle.cancelled
                if first:
                    self._state["cancel_requested"] = True
                    self._logs.append("Cancellation requested by user (terminating active subprocesses)...")
                snap = self._snapshot_locked(0)
                snap["cancelled"] = True
                snap["cancelled_id"] = active_id
                snap["cancelled_scope"] = "running"
            else:
                handle = None
                snap = self._snapshot_locked(0)
                snap["cancelled"] = False
                return snap
        killed = handle.cancel() if handle is not None else 0
        snap["killed_processes"] = killed
        return snap

    def _run_loop(self, job: dict) -> None:
        current: dict | None = job
        while current is not None:
            self._run_single(current)
            with self._lock:
                if self._queue:
                    nxt = self._queue.pop(0)
                    cancel_ev = PR.CancelHandle()
                    self._active_cancel = cancel_ev
                    self._logs.clear()
                    self._state = {
                        "id": nxt["id"],
                        "kind": nxt["kind"],
                        "target": nxt["target"],
                        "status": "running",
                        "exit_code": None,
                        "result_path": None,
                        "error": None,
                        "started_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "finished_at": None,
                        "cancel_requested": False,
                    }
                    current = {**nxt, "cancel_event": cancel_ev}
                else:
                    self._active_cancel = None
                    self._worker_running = False
                    current = None

    def _run_single(self, job: dict) -> None:
        tid = job["id"]
        kind = job["kind"]
        params = job["params"]
        on_complete = job["on_complete"]
        cancel_handle: PR.CancelHandle = job["cancel_event"]
        logger = CFG.get_logger()
        cap = _LineCapture(self._logs, self._lock)
        result_path: str | None = None
        exit_code = 0
        err_msg: str | None = None

        try:
            if cancel_handle.cancelled:
                exit_code = 130
                with self._lock:
                    self._logs.append("Task cancelled before dispatch.")
            else:
                with PR.bind_cancel_handle(cancel_handle), \
                        contextlib.redirect_stdout(cap), contextlib.redirect_stderr(cap):
                    exit_code, result_path = self._dispatch(kind, params)
                    cap.flush()
        except InterruptedError:
            cap.flush()
            exit_code = 130
            with self._lock:
                self._logs.append("Task cancelled.")
        except Exception as exc:
            cap.flush()
            logger.exception("Task %s (%s) failed", tid, kind)
            exit_code = 2
            err_msg = f"{type(exc).__name__}: {exc}"
            with self._lock:
                self._logs.append(f"ERROR: {err_msg}")

        finished = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if cancel_handle.cancelled and not err_msg:
            final_status = "cancelled"
            if exit_code == 0:
                exit_code = 130
        elif err_msg or exit_code >= 2:
            final_status = "error"
        elif exit_code == 1:
            final_status = "partial"
        else:
            final_status = "done"
        with self._lock:
            if self._state["id"] == tid:
                self._state["status"] = final_status
                self._state["exit_code"] = exit_code
                self._state["result_path"] = result_path
                self._state["error"] = err_msg
                self._state["finished_at"] = finished

        if on_complete is not None:
            try:
                on_complete(final_status, exit_code, result_path)
            except Exception:
                logger.exception("Task %s on_complete callback failed", tid)

    def _dispatch(self, kind: str, params: dict) -> tuple[int, str | None]:
        from types import SimpleNamespace
        from . import cli_commands as CM
        from . import decompile as DC
        from . import ghidra_engine as GE
        from . import pipeline as PIPE

        settings = CFG.load_settings()
        engines_dir = Path(params.get("engines_dir") or settings.get("engines_dir") or CM.DEFAULT_ENGINES_DIR)
        if kind == "engines_install":
            print(f"Ensuring decompiler engines in {engines_dir} ...")
            missing = EN.ensure_engines(engines_dir)
            if params.get("with_ghidra"):
                if not GE.find_ghidra(engines_dir=engines_dir):
                    print("Downloading Ghidra Headless ...")
                    GE.download_ghidra(engines_dir)
            for _k, eng in EN.ENGINES.items():
                print(f"  {eng.label:<20}: {'available' if eng.available(engines_dir) else 'MISSING'}")
            return (1 if missing else 0), None

        raw_target = (params.get("target") or "").strip()
        if not raw_target:
            raise ValueError("Target .jar or directory path is required")
        target = Path(raw_target)
        if not target.exists():
            raise FileNotFoundError(f"Target does not exist: {target}")

        raw_out = str(params.get("output") or "").strip()
        cp_str = str(params.get("cp") or "")
        cp_list = _parse_cp_list(cp_str)
        jobs = int(params.get("jobs") or settings.get("jobs") or 0)
        memory = str(params.get("memory") or settings.get("memory") or "2g")

        if kind == "probe":
            return CM.cmd_probe(SimpleNamespace(input=str(target))), str(target)

        if kind == "ircheck":
            return CM.cmd_ircheck(SimpleNamespace(
                input=str(target), limit=10, json=None, allow_undecodable=False,
            )), str(target)

        if kind == "verify":
            return CM.cmd_verify(SimpleNamespace(
                input=str(target), cp=cp_list, siblings=False, limit=0,
                show=10, java=None, timeout=900, focus=None,
                allow_unresolved=True, allow_skipped=False, json=None,
            )), str(target)

        if kind == "deflat":
            out_jar = Path(raw_out) if raw_out else target.with_name(f"{target.stem}_deflat{target.suffix}")
            out_jar.parent.mkdir(parents=True, exist_ok=True)
            rc = CM.cmd_deflat(SimpleNamespace(
                input=str(target), output=str(out_jar), cp=cp_list,
                no_verify=False, byte_patch=False, strip_frames=False,
                recompute_frames=False, no_reasons=False, rewritten=None, jobs=jobs,
            ))
            if out_jar.is_file():
                CFG.add_recent(out_jar, kind="jar")
            return rc, str(out_jar)

        if kind == "devirt":
            out_jar = Path(raw_out) if raw_out else target.with_name(f"{target.stem}_devirt{target.suffix}")
            out_jar.parent.mkdir(parents=True, exist_ok=True)
            rc = CM.cmd_devirt(SimpleNamespace(
                input=str(target), output=str(out_jar), pool=None,
                no_verify=False, cp=cp_list,
            ))
            if out_jar.is_file():
                CFG.add_recent(out_jar, kind="jar")
            return rc, str(out_jar)

        if kind == "opspool":
            out_tsv = Path(raw_out) if raw_out else (target.parent / f"{target.stem}_ops_pool.tsv")
            out_tsv.parent.mkdir(parents=True, exist_ok=True)
            rc = CM.cmd_ops_pool(SimpleNamespace(input=str(target), output=str(out_tsv)))
            return rc, str(out_tsv)

        if kind == "recover":
            out_dir = Path(raw_out) if raw_out else (target.parent / f"{target.stem}_recovered")
            rc = CM.cmd_recover(SimpleNamespace(
                input=str(target), output=str(out_dir), cp=cp_str, java=None,
                limit=0, stop_on_error=False, cp_file=None, timeout=120,
                with_stubs=True, from_frida=None,
                execute=bool(params.get("allow_replay", False)),
                no_sandbox=bool(params.get("no_sandbox", False)),
                rewrite_src=None,
            ))
            return rc, str(out_dir)

        if kind == "natives":
            out_dir = Path(raw_out) if raw_out else (target.parent / f"{target.stem}_natives")
            rc = CM.cmd_natives(SimpleNamespace(
                input=str(target), output=str(out_dir),
                libs_jar=None, libs_dir=None, no_decl=False, decompile=False,
                ghidra=None, fetch_ghidra=False, mappings_tsv=None,
                engines_dir=str(engines_dir),
            ))
            return rc, str(out_dir)

        if kind == "analyze":
            out_dir = Path(raw_out) if raw_out else (target.parent / f"{target.stem}_analysis")
            rc = CM.cmd_analyze(SimpleNamespace(
                input=str(target), output=str(out_dir),
                mc_version=(params.get("mc_version") or None),
                mappings=None, mapping_set=(params.get("mapping_set") or "auto"),
                no_invert=False, limit=0,
            ))
            return rc, str(out_dir)

        if kind == "decompile":
            out_dir = Path(raw_out) if raw_out else (target.parent / f"{target.stem}_out")
            print(f"Decompiling {target} -> {out_dir}")
            EN.ensure_engines(engines_dir, quiet=False)
            rep = DC.decompile(
                target, out_dir, engines_dir=engines_dir,
                jobs=jobs, memory=memory,
                verify_all=bool(params.get("verify_all", False)),
            )
            DC.write_report(rep, out_dir)
            CFG.add_recent(out_dir, kind="dir")
            return DC.decompile_exit_code(rep), str(out_dir)

        if kind == "auto":
            out_dir = Path(raw_out) if raw_out else (target.parent / f"{target.stem}_auto")
            res = PIPE.run_pipeline(
                target=target, out_dir=out_dir, engines_dir=engines_dir,
                mc_version=(params.get("mc_version") or None),
                mapping_set=(params.get("mapping_set") or "auto"),
                no_deflat=bool(params.get("no_deflat", False)),
                no_recover=bool(params.get("no_recover", False)),
                allow_replay=bool(params.get("allow_replay", False)),
                no_natives=bool(params.get("no_natives", False)),
                no_analyze=bool(params.get("no_analyze", False)),
                jobs=jobs,
                export_project=bool(params.get("export_project", False)),
                compile_verify=bool(params.get("compile", False)),
                cp=cp_str,
            )
            CFG.add_recent(out_dir, kind="dir")
            return res.exit_code, str(out_dir)

        raise ValueError(f"Unknown task kind: {kind}")


def open_folder_native(path: Path) -> Path:
    """Open *path* (or its parent if it is a file) in the OS file explorer."""
    target = Path(path).resolve()
    folder = target if target.is_dir() else target.parent
    if not folder.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {folder}")
    if os.environ.get("JDEC_NO_OS_OPEN"):
        return folder
    if os.name == "nt":
        os.startfile(str(folder))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(folder)])
    else:
        opener = shutil.which("xdg-open")
        if opener:
            subprocess.Popen([opener, str(folder)])
    return folder


def pick_path_native(mode: str = "file") -> str | None:
    """Open a native OS file or folder chooser without requiring tkinter."""
    if os.name == "nt":
        ps = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        if mode == "dir":
            script = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$d = New-Object System.Windows.Forms.FolderBrowserDialog; "
                "$d.Description = 'Select Decompiled Workspace or Output Directory'; "
                "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $d.SelectedPath }"
            )
        else:
            script = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$d = New-Object System.Windows.Forms.OpenFileDialog; "
                "$d.Title = 'Open Java Archive or Class File'; "
                "$d.Filter = 'Java Archives (*.jar;*.class)|*.jar;*.class|All files (*.*)|*.*'; "
                "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileName }"
            )
        res = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-STA", "-Command", script],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        picked = (res.stdout or "").strip()
        return picked or None

    if sys.platform == "darwin":
        osa = 'POSIX path of (choose folder with prompt "Select Workspace")' if mode == "dir" else (
            'POSIX path of (choose file with prompt "Open JAR/Class")'
        )
        res = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=120)
        return (res.stdout or "").strip() or None

    zenity = shutil.which("zenity")
    if zenity:
        args = [zenity, "--file-selection"]
        if mode == "dir":
            args.append("--directory")
        res = subprocess.run(args, capture_output=True, text=True, timeout=120)
        return (res.stdout or "").strip() or None
    return None


def build_diagnostics_zip(work_dir: Path | None, tasks: TaskManager) -> bytes:
    """Package sanitized doctor, config, recent, and log artifacts into a zip bundle."""
    from . import cli_commands as CM

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        try:
            doc = CM.collect_doctor_report(verify_engines=True)
            z.writestr("doctor.json", json.dumps(doc, indent=2, ensure_ascii=False))
        except Exception as exc:
            z.writestr("doctor_error.txt", str(exc))

        z.writestr("settings.json", json.dumps(CFG.load_settings(), indent=2, ensure_ascii=False))
        z.writestr("recent.json", json.dumps(CFG.load_recent(), indent=2, ensure_ascii=False))
        snap = tasks.snapshot(0)
        z.writestr("last_task.json", json.dumps(
            {k: v for k, v in snap.items() if k != "log_lines"}, indent=2, ensure_ascii=False))
        z.writestr("last_task.log", "\n".join(snap.get("log_lines") or []))
        dlog = CFG.tail_log(800)
        if dlog:
            z.writestr("desktop.log", dlog)
        if work_dir and work_dir.is_dir():
            for fname in ("report.json", "pipeline_summary.json", "analysis.md", "native-triage.md"):
                fp = work_dir / fname
                if fp.is_file() and fp.stat().st_size <= 5_000_000:
                    z.write(fp, f"workspace/{fname}")
    return buf.getvalue()
