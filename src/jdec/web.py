"""Lightweight web/desktop workbench HTTP server and route dispatcher."""

from __future__ import annotations

import datetime
import difflib
import hmac
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import webbrowser
import zipfile
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import callgraph as CG
from . import classfile as CF
from . import config as CFG
from . import engines as EN
from . import rename as RN
from . import web_tasks as WT
from ._version import __version__
from .web_helpers import (
    HTML_TEMPLATE,
    _analysis_input,
    _cached_jar_audit,
    _class_tags,
    _clear_audit_cache,
    _engine_key,
    _get_source_for_engine,
    _javap_bin,
    _licenses_text,
    _on_demand_source,
    _read_report,
    _report_classes,
    _resolve_engines_dir,
    _resolve_input_from_report,
    _resolve_rel,
    _sibling_work_file,
    _tree_summary,
    _web_cache_root,
)

__all__ = [
    "HTML_TEMPLATE",
    "WorkbenchHandler",
    "WorkbenchSession",
    "_analysis_input",
    "_class_tags",
    "_engine_key",
    "_get_source_for_engine",
    "_on_demand_source",
    "_report_classes",
    "_resolve_engines_dir",
    "_resolve_input_from_report",
    "_sibling_work_file",
    "_tree_summary",
    "_web_cache_root",
    "start_server",
    "start_session_server",
]

_CG_CACHE: dict[tuple[str, int, int], tuple[CG.CallGraph, CG.ReachabilityReport]] = {}
_CG_FAIL: set[tuple[str, int, int]] = set()
_MAX_POST_BYTES = 1_000_000
_MAX_JAR_UPLOAD_BYTES = 150_000_000


class WorkbenchSession:
    """Server-scoped mutable workbench state (active workspace, task runner, shutdown)."""

    def __init__(self, work_dir: Path | None = None) -> None:
        self.work_dir: Path | None = Path(work_dir) if work_dir else None
        self.tasks = WT.TaskManager()
        self.shutdown_event = threading.Event()
        self.instance_token: str | None = None
        self.workspace_seq: int = 0
        self._lock = threading.Lock()

    def clear_caches(self) -> None:
        _CG_CACHE.clear()
        _CG_FAIL.clear()
        _clear_audit_cache()

    def set_work_dir(self, path: Path | str | None) -> Path | None:
        with self._lock:
            resolved = Path(path).resolve() if path else None
            self.clear_caches()
            self.work_dir = resolved
            self.workspace_seq += 1
            return self.work_dir


class WorkbenchHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, work_dir: Path | None = None,
                 session: WorkbenchSession | None = None, **kwargs):
        self._static_work_dir = Path(work_dir) if work_dir else None
        self.session = session
        super().__init__(*args, **kwargs)

    @property
    def work_dir(self) -> Path | None:
        if self.session is not None:
            return self.session.work_dir
        return self._static_work_dir

    def _tasks(self) -> WT.TaskManager:
        if self.session is not None:
            return self.session.tasks
        if not hasattr(self.server, "_fallback_tasks"):
            self.server._fallback_tasks = WT.TaskManager()
        return self.server._fallback_tasks

    def _read_json_body(self, *, allow_empty: bool = False) -> dict | None:
        try:
            content_len = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            self.send_error(400, "invalid Content-Length")
            return None
        if content_len < 0 or content_len > _MAX_POST_BYTES:
            self.send_error(
                413 if content_len > _MAX_POST_BYTES else 400,
                "request body too large" if content_len > _MAX_POST_BYTES else "invalid Content-Length",
            )
            return None
        if content_len == 0:
            if allow_empty:
                return {}
            self.send_error(400, "empty body")
            return None
        try:
            data = json.loads(self.rfile.read(content_len).decode("utf-8"))
        except Exception as exc:
            self.send_error(400, f"Invalid JSON: {exc}")
            return None
        if not isinstance(data, dict):
            self.send_error(400, "JSON body must be an object")
            return None
        return data

    def _get_notes_file(self) -> Path | None:
        wd = self.work_dir
        if wd is None:
            return None
        if wd.is_file():
            return wd.parent / (wd.name + "_notes.json")
        return wd / "audit_notes.json"

    def _get_cached_callgraph(self) -> tuple[CG.CallGraph, CG.ReachabilityReport] | None:
        self._cg_error: str | None = None
        if self.work_dir is None:
            self._cg_error = "no workspace opened yet"
            return None
        target = _analysis_input(self.work_dir)
        if target is None and self.work_dir.is_dir():
            pipe_json = self.work_dir / "pipeline_summary.json"
            if pipe_json.is_file():
                try:
                    p_data = json.loads(pipe_json.read_text(encoding="utf-8"))
                    tgt = p_data.get("target")
                    if tgt:
                        cand = Path(tgt)
                        if not cand.is_absolute() and not cand.exists():
                            rel_cand = self.work_dir / cand
                            if rel_cand.exists():
                                cand = rel_cand
                        if cand.exists():
                            target = cand
                except Exception:
                    pass
            if target is None and (self.work_dir / "src").is_dir():
                target = self.work_dir

        if not target:
            self._cg_error = (
                "no analysis target found (need a .jar, report.json, pipeline_summary.json or src/ in the work dir)"
            )
            return None

        resolved = target.resolve()
        try:
            st = resolved.stat()
            cache_key = (str(resolved), st.st_mtime_ns if resolved.is_file() else 0, st.st_size if resolved.is_file() else 0)
        except OSError:
            cache_key = (str(resolved), 0, 0)

        if cache_key in _CG_CACHE:
            return _CG_CACHE[cache_key]
        if cache_key in _CG_FAIL:
            self._cg_error = "callgraph build failed for this target (see server stderr for the original error)"
            return None

        try:
            cg = CG.build_callgraph(target)
            rep = CG.compute_reachability(cg)
            _CG_CACHE[cache_key] = (cg, rep)
            return (cg, rep)
        except Exception as exc:
            _CG_FAIL.add(cache_key)
            print(f"[callgraph] build failed for {target}: {type(exc).__name__}: {exc}", file=sys.stderr)
            self._cg_error = f"callgraph build failed: {type(exc).__name__}: {exc}"
            return None

    def _cross_site_request(self) -> bool:
        """True when a browser made this request from another origin."""
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            o = urllib.parse.urlparse(origin)
            host_only = (o.hostname or "").lower()
            server_port = getattr(self.server, "server_port", None)
            if o.scheme not in ("http", "https") or host_only not in ("127.0.0.1", "localhost", "::1"):
                return True
            if server_port is not None and o.port not in (None, server_port):
                return True
        sec_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_site in ("cross-site", "same-site"):
            return True
        return False

    def _reject_cross_site(self) -> bool:
        if not self._cross_site_request():
            return False
        self.send_error(403, "cross-site request rejected")
        return True

    def log_message(self, format, *args):
        pass

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/") and self._reject_cross_site():
            return

        if path == "/api/annotations":
            notes_file = self._get_notes_file()
            if notes_file is None:
                self.send_error(400, "No workspace opened yet")
                return
            data = self._read_json_body()
            if data is None:
                return
            cls = data.get("class", "").strip()
            if not cls:
                self.send_error(400, "Missing 'class' key")
                return
            tag = data.get("tag", "").strip()
            note = data.get("note", "").strip()
            status = data.get("status", "").strip()

            notes = {}
            if notes_file.is_file():
                try:
                    notes = json.loads(notes_file.read_text(encoding="utf-8"))
                except Exception:
                    notes = {}

            if not tag and not note and not status:
                notes.pop(cls, None)
            else:
                notes[cls] = {
                    "tag": tag,
                    "note": note,
                    "status": status or ("flagged" if tag in ("suspect", "threat") else "reviewed"),
                    "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }

            try:
                notes_file.parent.mkdir(parents=True, exist_ok=True)
                notes_file.write_text(json.dumps(notes, indent=2, ensure_ascii=False), encoding="utf-8")
            except Exception as e:
                self.send_error(500, f"Failed to save notes: {e}")
                return

            self.send_json({"ok": True, "annotations": notes})
            return

        if path == "/api/workspace/open":
            data = self._read_json_body()
            if data is None:
                return
            raw_p = (data.get("path") or "").strip()
            p = Path(raw_p) if raw_p else None
            if p is None or not p.exists():
                self.send_json({"ok": False, "error": f"Path not found: {raw_p}"}, status=404)
                return
            if self.session is None:
                self.send_error(400, "Workspace switching requires session mode")
                return
            resolved = self.session.set_work_dir(p)
            CFG.add_recent(resolved)
            self.send_json({"ok": True, "work_dir": str(resolved)})
            return

        if path == "/api/open_folder":
            data = self._read_json_body(allow_empty=True)
            if data is None:
                return
            raw_p = (data.get("path") or "").strip()
            target_p = Path(raw_p) if raw_p else self.work_dir
            if target_p is None or not target_p.exists():
                self.send_json({"ok": False, "error": "No existing folder or workspace open"}, status=404)
                return
            try:
                folder = WT.open_folder_native(target_p)
                self.send_json({"ok": True, "folder": str(folder)})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, status=500)
            return

        if path == "/api/upload_jar":
            try:
                content_len = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                self.send_error(400, "invalid Content-Length")
                return
            if content_len <= 0 or content_len > _MAX_JAR_UPLOAD_BYTES:
                self.send_error(
                    413 if content_len > _MAX_JAR_UPLOAD_BYTES else 400,
                    "upload exceeds 150 MB limit" if content_len > _MAX_JAR_UPLOAD_BYTES else "empty upload",
                )
                return
            raw_name = Path(urllib.parse.unquote(self.headers.get("X-Filename") or "uploaded.jar")).name
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name) or "uploaded.jar"
            if not safe_name.lower().endswith((".jar", ".class", ".zip", ".exe")):
                safe_name += ".jar"
            up_dir = CFG.uploads_dir()
            up_dir.mkdir(parents=True, exist_ok=True)
            dest = (up_dir / safe_name).resolve()
            if not dest.is_relative_to(up_dir.resolve()):
                self.send_error(400, "invalid upload filename")
                return
            dest.write_bytes(self.rfile.read(content_len))
            if self.session is not None:
                self.session.set_work_dir(dest)
            else:
                _clear_audit_cache()
            CFG.add_recent(dest, kind="jar")
            self.send_json({"ok": True, "path": str(dest)})
            return

        if path == "/api/settings":
            data = self._read_json_body()
            if data is None:
                return
            saved = CFG.save_settings(data)
            self.send_json({"ok": True, "settings": saved})
            return

        if path in ("/api/task/start", "/api/engines/install"):
            data = self._read_json_body(allow_empty=True)
            if data is None:
                return
            kind = "engines_install" if path == "/api/engines/install" else (data.get("kind") or "auto")
            params = dict(data)
            if kind != "engines_install" and not params.get("target") and self.work_dir is not None:
                inferred = _analysis_input(self.work_dir)
                params["target"] = str(inferred or self.work_dir)
            if not params.get("engines_dir"):
                params["engines_dir"] = str(_resolve_engines_dir(self.work_dir))

            def _on_done(st: str, rc: int, out_p: str | None) -> None:
                _ = rc
                if self.session is not None:
                    self.session.clear_caches()
                else:
                    _clear_audit_cache()
                if out_p and Path(out_p).exists() and self.session is not None:
                    out_obj = Path(out_p)
                    if kind in ("auto", "decompile") and st in ("done", "partial") and out_obj.is_dir():
                        self.session.set_work_dir(out_obj)
                    elif kind in ("deflat", "devirt") and st in ("done", "partial") and out_obj.is_file():
                        self.session.set_work_dir(out_obj)
                    elif self.session.work_dir is None and out_obj.is_file():
                        self.session.set_work_dir(out_obj)

            try:
                snap = self._tasks().start(kind, params, on_complete=_on_done)
                self.send_json({"ok": True, "task": snap})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, status=409)
            return

        if path == "/api/task/cancel":
            data = self._read_json_body(allow_empty=True)
            if data is None:
                return
            raw_tid = data.get("id")
            tid: int | None = None
            if raw_tid is not None:
                try:
                    tid = int(raw_tid)
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "Invalid task id"}, status=400)
                    return
            snap = self._tasks().cancel(tid)
            self.send_json({"ok": True, "task": snap})
            return

        if path == "/api/instance/open":
            # Read bounded body first so Windows loopback does not reset the
            # socket before the client reads a 403 error response.
            data = self._read_json_body(allow_empty=True)
            if data is None:
                return
            if self.session is None or not self.session.instance_token:
                self.send_error(403, "instance forwarding disabled")
                return
            provided = (self.headers.get("X-Jdec-Instance-Token") or "").strip()
            if not provided or not hmac.compare_digest(provided, self.session.instance_token):
                self.send_error(403, "invalid instance token")
                return
            raw_p = (data.get("path") or "").strip()
            if raw_p:
                p = Path(raw_p)
                if not p.exists():
                    self.send_json({"ok": False, "error": f"Path not found: {raw_p}"}, status=404)
                    return
                resolved = self.session.set_work_dir(p)
                CFG.add_recent(resolved)
            server_port = getattr(self.server, "server_port", 0)
            self.send_json({
                "ok": True,
                "url": f"http://127.0.0.1:{server_port}",
                "work_dir": str(self.session.work_dir or ""),
            })
            return

        if path == "/api/shutdown":
            if self.session is not None:
                self.session.shutdown_event.set()
            self.send_json({"ok": True})
            return

        if path == "/api/export_project":
            if self.work_dir is None:
                self.send_error(400, "No target open to export")
                return
            self._handle_export_project()
            return

        self.send_error(404, "Not Found")

    def _handle_export_project(self) -> None:
        from . import project
        target_jar = _analysis_input(self.work_dir) or self.work_dir
        tmp_decomp: Path | None = None
        if self.work_dir.is_file():
            out_proj = self.work_dir.parent / f"{self.work_dir.stem}_project"
            src_dir: Path | None = None
            for cand in (
                self.work_dir.parent / f"{self.work_dir.stem}_out" / "src",
                self.work_dir.parent / f"{self.work_dir.stem}_auto" / "src",
            ):
                if cand.is_dir():
                    src_dir = cand
                    break
            if src_dir is None and target_jar.is_file() and target_jar.suffix.lower() == ".jar":
                engines_dir = _resolve_engines_dir(self.work_dir)
                if any(EN.ENGINES[k].available(engines_dir) for k in EN.ENGINES):
                    from . import decompile as DC
                    tmp_decomp = Path(tempfile.mkdtemp(prefix="jdec_web_proj_"))
                    DC.decompile(target_jar, tmp_decomp, engines_dir=engines_dir)
                    if (tmp_decomp / "src").is_dir():
                        src_dir = tmp_decomp / "src"
        else:
            out_proj = self.work_dir / "project"
            src_dir = self.work_dir / "src"

        try:
            stats = project.export_project(target_jar, out_proj, src_dir=src_dir)
            self.send_json({"ok": True, "project_dir": str(out_proj), "stats": stats})
        except Exception as exc:
            self.send_error(500, f"Failed to export project: {exc}")
        finally:
            if tmp_decomp is not None:
                shutil.rmtree(tmp_decomp, ignore_errors=True)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("", "/"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_TEMPLATE.encode("utf-8"))
            return

        if path.startswith("/api/") and self._reject_cross_site():
            return

        if path == "/api/session":
            wd = self.work_dir
            self.send_json({
                "version": __version__,
                "has_target": wd is not None,
                "work_dir": str(wd) if wd else "",
                "mode": "empty" if wd is None else ("jar" if wd.is_file() else "dir"),
                "recent": CFG.load_recent(),
                "task": self._tasks().snapshot(0),
                "workspace_seq": self.session.workspace_seq if self.session is not None else 0,
            })
            return

        if path == "/api/doctor":
            from . import cli_commands as CM
            verify_flag = "verify" in query and query["verify"][0] in ("1", "true", "yes")
            rep = CM.collect_doctor_report(
                engines_dir=_resolve_engines_dir(self.work_dir),
                verify_engines=verify_flag,
            )
            self.send_json(rep)
            return

        if path == "/api/settings":
            self.send_json({"settings": CFG.load_settings()})
            return

        if path == "/api/pick":
            mode = query.get("mode", ["file"])[0]
            try:
                picked = WT.pick_path_native("dir" if mode == "dir" else "file")
                self.send_json({"ok": bool(picked), "path": picked or ""})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, status=500)
            return

        if path == "/api/task/status":
            try:
                off = int(query.get("offset", ["0"])[0])
            except ValueError:
                off = 0
            self.send_json(self._tasks().snapshot(off))
            return

        if path == "/api/licenses":
            self.send_json({"version": __version__, "text": _licenses_text()})
            return

        if path == "/api/diagnostics/export":
            blob = WT.build_diagnostics_zip(self.work_dir, self._tasks())
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="jdec-diagnostics-{__version__}.zip"')
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)
            return

        if path == "/api/tree":
            if self.work_dir is None:
                self.send_json({
                    "target": "", "work_dir": "", "mode": "empty",
                    "classes": [], "names": {}, "tags": {}, "summary": {},
                })
                return
            classes = []
            if self.work_dir.is_file() and self.work_dir.suffix.lower() == ".jar":
                try:
                    with zipfile.ZipFile(self.work_dir) as z:
                        for n in z.namelist():
                            if n.endswith(".class") and not n.startswith("META-INF/"):
                                classes.append(n[:-6])
                except Exception:
                    pass
            else:
                src_dir = self.work_dir / "src"
                if src_dir.is_dir():
                    for f in src_dir.rglob("*.java"):
                        rel = f.relative_to(src_dir).as_posix()
                        classes.append(rel[:-5] if rel.endswith(".java") else rel)
            names = {}
            for rel in classes:
                if "%" in rel:
                    names[rel] = "/".join(urllib.parse.unquote(seg) for seg in rel.split("/"))
            r_data = _read_report(self.work_dir)
            tags = _class_tags(r_data) if r_data else {}
            summary = _tree_summary(self.work_dir, r_data)
            self.send_json({
                "target": self.work_dir.name,
                "work_dir": str(self.work_dir),
                "mode": "jar" if self.work_dir.is_file() else "dir",
                "classes": sorted(classes),
                "names": names,
                "tags": tags,
                "summary": summary,
            })
            return

        if path == "/api/annotations":
            notes_file = self._get_notes_file()
            notes = {}
            if notes_file is not None and notes_file.is_file():
                try:
                    notes = json.loads(notes_file.read_text(encoding="utf-8"))
                except Exception:
                    notes = {}
            self.send_json(notes)
            return

        if path == "/api/search":
            q = (query.get("q", [""])[0] or "").strip()
            use_regex = query.get("regex", ["0"])[0] in ("1", "true", "yes")
            try:
                limit = max(1, min(500, int(query.get("limit", ["120"])[0])))
            except ValueError:
                limit = 120
            if not q:
                self.send_json({"ok": True, "query": q, "matches": [], "scanned": 0, "truncated": False})
                return
            if self.work_dir is None:
                self.send_json({"ok": True, "query": q, "matches": [], "scanned": 0, "truncated": False, "mode": "empty"})
                return
            self._handle_search(q, use_regex=use_regex, limit=limit)
            return

        if self.work_dir is None:
            if path in ("/api/report", "/api/natives", "/api/threats"):
                self.send_text("# No workspace open yet. Choose or drop a JAR in Home / Runner.")
                return
            if path == "/api/source":
                self.send_text("// No target opened yet.")
                return
            self.send_json({"error": "No workspace opened yet", "ok": False}, status=400)
            return

        if path == "/api/source":
            cls = query.get("class", [""])[0]
            self.send_text(_get_source_for_engine(self.work_dir, cls, "final"))
            return

        if path == "/api/diff":
            cls = query.get("class", [""])[0]
            e1 = query.get("e1", ["final"])[0]
            e2 = query.get("e2", ["cfr"])[0]
            src1 = _get_source_for_engine(self.work_dir, cls, e1)
            src2 = _get_source_for_engine(self.work_dir, cls, e2)
            diff_lines = list(difflib.unified_diff(
                src1.splitlines(keepends=True), src2.splitlines(keepends=True),
                fromfile=f"{cls} ({e1})", tofile=f"{cls} ({e2})",
            ))
            self.send_json({
                "class": cls,
                "e1": e1,
                "e2": e2,
                "identical": src1.strip() == src2.strip(),
                "diff": "".join(diff_lines),
                "stats": {
                    "added": sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++")),
                    "removed": sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---")),
                },
                "lines_count": len(diff_lines),
            })
            return

        if path == "/api/llm_prompt":
            cls = query.get("class", [""])[0]
            if not cls:
                self.send_error(400, "Missing 'class' parameter")
                return
            r_data = _read_report(self.work_dir)
            rel_name = _resolve_rel(cls, r_data)
            src_dir = (self.work_dir / "src").resolve()
            src_file = (src_dir / rel_name).resolve()
            code = ""
            candidates = []
            if src_file.is_relative_to(src_dir) and src_file.is_file():
                try:
                    code = src_file.read_text(encoding="utf-8", errors="replace")
                    candidates = RN.scan_source_file(src_file)
                except Exception:
                    code = ""
                    candidates = []
            elif self.work_dir.is_file() or not src_dir.is_dir():
                fetched = _get_source_for_engine(self.work_dir, cls, "final")
                if fetched and not fetched.startswith(("// Source not found", "// Error reading")):
                    code = fetched
                    try:
                        candidates = RN.scan_source_text(code, cls)
                    except Exception:
                        candidates = []

            strings_list = []
            s_json = _sibling_work_file(self.work_dir, ("_strings", "_auto", "_out"), "strings.json")
            if s_json is not None:
                try:
                    s_data = json.loads(s_json.read_text(encoding="utf-8"))
                    strings_list = s_data.get("strings", {}).get(cls.replace(".", "/"), [])
                except Exception:
                    pass

            hooks_list = [
                line.strip() for line in code.splitlines()
                if "@Inject" in line or "@Overwrite" in line or "@Redirect" in line
            ]
            dotted = cls.replace("/", ".")
            prompt_lines = [
                "You are an expert Java reverse engineer and deobfuscation specialist.",
                f"Analyze the decompiled class '{dotted}' and provide meaningful semantic names for all obfuscated entities.",
                "",
                f"### Target Class: {dotted} (internal: {cls})",
            ]
            if hooks_list:
                prompt_lines.append("### Detected Mixin Hooks:")
                prompt_lines.extend(f"- {h}" for h in hooks_list[:8])
                prompt_lines.append("")
            if strings_list:
                prompt_lines.append("### Detected Sensitive / Key Strings:")
                for s in strings_list[:12]:
                    tags_str = f" [{', '.join(s.get('tags', []))}]" if s.get("tags") else ""
                    prompt_lines.append(f'- "{s.get("string", "")}"{tags_str}')
                prompt_lines.append("")
            if candidates:
                prompt_lines.append(f"### Detected Obfuscated Members ({len(candidates)} items):")
                for c in candidates[:25]:
                    extra = f" (heuristics: {c.suggested_name})" if c.suggested_name else ""
                    prompt_lines.append(f"- {c.return_type} {c.member_name}({c.parameters}){extra}")
                prompt_lines.append("")

            code_lines = code.splitlines()
            code_preview = "\n".join(code_lines[:180])
            if len(code_lines) > 180:
                code_preview += f"\n// ... truncated {len(code_lines) - 180} more lines ..."
            prompt_lines += [
                f"### Decompiled Source Code ({len(code_lines)} lines):",
                "```java",
                code_preview,
                "```",
                "",
                "### Required Output:",
                "1. **Behavior Summary**: 2-3 sentences explaining what this class is doing.",
                "2. **Semantic Renames**: Provide a clean ProGuard mapping block in the following format:",
                "```proguard",
                f"{dotted} -> <NewDescriptiveClassName>:",
                "    <return_type> <old_method_name>(<param_types>) -> <new_method_name>",
                "    <field_type> <old_field_name> -> <new_field_name>",
                "```",
            ]
            self.send_json({
                "class": cls,
                "prompt": "\n".join(prompt_lines),
                "candidate_count": len(candidates),
                "line_count": len(code_lines),
            })
            return

        if path == "/api/bytecode":
            cls = query.get("class", [""])[0]
            if (
                not cls
                or cls.startswith("-")
                or any(ch.isspace() for ch in cls)
                or not CF.is_safe_internal_name(cls)
            ):
                self.send_json({"ok": False, "error": "invalid class name"})
                return
            jar = _analysis_input(self.work_dir)
            javap = _javap_bin()
            if jar is None:
                self.send_json({"ok": False, "error": "no input jar recorded in report.json"})
                return
            if jar.suffix.lower() == ".exe":
                from . import sandbox as SBX
                jar = SBX.plain_jar(jar)
            if javap is None:
                self.send_json({"ok": False, "error": "javap not found (install a JDK)"})
                return
            try:
                proc = subprocess.run(
                    [javap, "-p", "-c", "-classpath", str(jar), cls.replace("/", ".")],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                )
            except Exception as exc:
                self.send_json({"ok": False, "error": f"javap failed: {exc}"})
                return
            if proc.returncode != 0 and not proc.stdout:
                self.send_json({"ok": False, "error": (proc.stderr or "javap failed").strip()[:2000]})
                return
            out = proc.stdout
            if len(out) > 2_000_000:
                out = out[:2_000_000] + "\n// ... output truncated ...\n"
            self.send_json({"ok": True, "class": cls, "bytecode": out})
            return

        if path == "/api/class_info":
            cls = query.get("class", [""])[0]
            info = {"hooks": [], "strings": [], "engine": None, "quality": None, "attempts": [], "status": None}
            r_data = _read_report(self.work_dir)
            if r_data:
                outcomes = _report_classes(r_data)
                if cls in outcomes:
                    co = outcomes[cls]
                    info["engine"] = co.get("engine")
                    info["quality"] = co.get("quality")
                    info["attempts"] = co.get("attempts", [])
                    info["status"] = co.get("status")
                    info["score"] = co.get("score")
            s_json = _sibling_work_file(self.work_dir, ("_strings", "_auto", "_out"), "strings.json")
            if s_json is not None:
                try:
                    s_data = json.loads(s_json.read_text(encoding="utf-8"))
                    info["strings"] = s_data.get("strings", {}).get(cls.replace(".", "/"), [])
                except Exception:
                    pass
            self.send_json(info)
            return

        if path == "/api/callgraph":
            cls = query.get("class", [""])[0]
            if not cls:
                self.send_error(400, "Missing 'class' parameter")
                return
            cg_data = self._get_cached_callgraph()
            if not cg_data:
                self.send_json({"error": getattr(self, "_cg_error", None) or "callgraph unavailable", "class": cls}, status=503)
                return
            cg, rep = cg_data
            reachable = (cls in rep.reachable_classes) if rep.entrypoints else None
            callers, seen_callers = [], set()
            callees, seen_callees = [], set()
            for m in cg.class_methods.get(cls, []):
                for edge in cg.callers.get(m, []):
                    c_key = (str(edge.caller), edge.opcode)
                    if c_key not in seen_callers:
                        seen_callers.add(c_key)
                        callers.append({"caller": edge.caller.display_name, "opcode": edge.opcode})
                for edge in cg.callees.get(m, []):
                    c_key = (str(edge.callee), edge.opcode)
                    if c_key not in seen_callees:
                        seen_callees.add(c_key)
                        callees.append({"callee": edge.callee.display_name, "opcode": edge.opcode})
            path_edges = CG.find_path(rep, cls)
            self.send_json({
                "class": cls,
                "reachable": reachable,
                "entrypoints_count": len(rep.entrypoints),
                "callers": callers[:25],
                "callees": callees[:25],
                "path": [
                    {"from": e.caller.display_name, "to": e.callee.display_name, "opcode": e.opcode}
                    for e in (path_edges or [])
                ],
            })
            return

        if path == "/api/report":
            rep_path = _sibling_work_file(
                self.work_dir, ("_auto", "_out", "_analysis", "_recovered"),
                "pipeline_summary.md", "report.md", "analysis.md",
            )
            content = rep_path.read_text(encoding="utf-8", errors="replace") if rep_path else (
                _cached_jar_audit(self.work_dir, "report") or "# No report generated yet"
            )
            self.send_text(content)
            return

        if path == "/api/natives":
            nat_rep = _sibling_work_file(self.work_dir, ("_natives", "_auto", "_out"), "native-triage.md")
            content = nat_rep.read_text(encoding="utf-8", errors="replace") if nat_rep else (
                _cached_jar_audit(self.work_dir, "natives") or "# No native triage report found"
            )
            self.send_text(content)
            return

        if path == "/api/threats":
            tsv = _sibling_work_file(
                self.work_dir, ("_strings", "_auto", "_out", "_recovered"),
                "strings.tsv", "recovered.tsv",
            )
            if tsv is None:
                cand_ops = self.work_dir.parent / f"{self.work_dir.stem}_ops_pool.tsv"
                if cand_ops.is_file():
                    tsv = cand_ops
            content = tsv.read_text(encoding="utf-8", errors="replace") if tsv else (
                _cached_jar_audit(self.work_dir, "threats") or "# No strings.tsv found"
            )
            self.send_text(content)
            return

        if path == "/api/export_project":
            self._handle_export_project()
            return

        self.send_error(404, "Not Found")

    def _handle_search(self, query_text: str, *, use_regex: bool = False, limit: int = 120) -> None:
        """Search decompiled .java files (or archive UTF-8 literals in raw .jar mode)."""
        if use_regex:
            try:
                pattern = re.compile(query_text, re.IGNORECASE)
            except re.error as exc:
                self.send_json({"ok": False, "error": f"Invalid regex: {exc}"}, status=400)
                return
            needle = ""
        else:
            needle = query_text.lower()
            pattern = None

        matches: list[dict] = []
        scanned = 0
        truncated = False
        src_dir = (self.work_dir / "src").resolve() if self.work_dir.is_dir() else None

        if src_dir is not None and src_dir.is_dir():
            for java_file in sorted(src_dir.rglob("*.java")):
                try:
                    resolved = java_file.resolve()
                    if not resolved.is_relative_to(src_dir):
                        continue
                    rel = resolved.relative_to(src_dir).as_posix()
                    stem = rel[:-5] if rel.endswith(".java") else rel
                    display_name = "/".join(urllib.parse.unquote(seg) for seg in stem.split("/")) if "%" in stem else stem
                    scanned += 1
                    with resolved.open("r", encoding="utf-8", errors="replace") as fh:
                        for lineno, line in enumerate(fh, 1):
                            hit = bool(pattern.search(line)) if pattern is not None else (needle in line.lower())
                            if hit:
                                matches.append({"class": stem, "name": display_name, "line": lineno, "preview": line.strip()[:180]})
                                if len(matches) >= limit:
                                    truncated = True
                                    break
                except OSError:
                    continue
                if truncated:
                    break
            self.send_json({"ok": True, "query": query_text, "mode": "source", "matches": matches, "scanned": scanned, "truncated": truncated})
            return

        if self.work_dir.is_file() and self.work_dir.suffix.lower() == ".jar":
            from . import strings as ST
            try:
                dump = ST.dump_strings(self.work_dir)
                for row_cls, txt, _tags in dump.rows:
                    hit = bool(pattern.search(txt)) if pattern is not None else (needle in txt.lower())
                    if hit:
                        matches.append({"class": row_cls, "name": row_cls, "line": 0, "preview": txt[:180]})
                        if len(matches) >= limit:
                            truncated = True
                            break
                scanned = dump.classes_scanned
            except Exception as exc:
                self.send_json({"ok": False, "error": f"JAR search failed: {exc}"}, status=500)
                return
            self.send_json({"ok": True, "query": query_text, "mode": "jar_strings", "matches": matches, "scanned": scanned, "truncated": truncated})
            return

        self.send_json({"ok": True, "query": query_text, "mode": "empty", "matches": [], "scanned": 0, "truncated": False})

    def send_json(self, data: dict, status: int = 200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, text: str):
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start_session_server(
    work_dir: Path | None = None,
    port: int = 8080,
) -> tuple[ThreadingHTTPServer, WorkbenchSession, str]:
    """Create a session-backed ThreadingHTTPServer bound cleanly on 127.0.0.1."""
    session = WorkbenchSession(work_dir)
    handler = lambda *args, **kwargs: WorkbenchHandler(*args, session=session, **kwargs)
    server = None
    chosen_port = port
    if port == 0:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        chosen_port = server.server_address[1]
    else:
        for p in range(port, port + 10):
            try:
                server = ThreadingHTTPServer(("127.0.0.1", p), handler)
                chosen_port = p
                break
            except OSError:
                continue
        if server is None:
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            chosen_port = server.server_address[1]
    return server, session, f"http://127.0.0.1:{chosen_port}"


def start_server(work_dir: Path | None = None, port: int = 8080, open_browser: bool = True) -> None:
    """Start local web workbench server with port conflict auto-increment."""
    if work_dir is not None and work_dir.exists():
        CFG.add_recent(work_dir)
    server, session, url = start_session_server(work_dir=work_dir, port=port)
    print(f"jdec workbench listening at: {url}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    srv_t = threading.Thread(target=server.serve_forever, daemon=True)
    srv_t.start()
    try:
        session.shutdown_event.wait()
    except KeyboardInterrupt:
        print("\nWorkbench stopped.")
    finally:
        server.shutdown()
        server.server_close()
