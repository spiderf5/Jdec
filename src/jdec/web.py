"""Lightweight web workbench for interactive deobfuscation and reverse engineering audit.

Zero external dependencies (pure Python http.server + HTML5/CSS3/vanilla JS).
Features:
- Package & class hierarchy navigation with live filtering;
- Multi-engine source code comparison (unified diff between CFR, Vineflower, Procyon, and Final);
- Interactive audit annotations & notes (suspect, core, net, threat, hook, benign) persisted to disk;
- One-click LLM semantic rename prompt generator for AI-assisted deobfuscation;
- Integrated Mixin hook target inspector;
- JNI native library C pseudo-code viewer;
- Threat string constants browser with tag filtering.
"""

from __future__ import annotations

import datetime
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import zipfile
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import webbrowser

from . import classfile as CF
from . import engines as EN
from . import rename as RN
from . import callgraph as CG
from . import config as CFG
from . import toolchain as TC
from . import web_tasks as WT
from ._version import __version__

_CG_CACHE: dict[str, tuple[CG.CallGraph, CG.ReachabilityReport]] = {}
_CG_FAIL: set[str] = set()
_AUDIT_CACHE: dict[tuple[str, str, int, int], str] = {}

# Notes payloads are a few KB; anything near a megabyte is either a bug or an
# attempt to make the workbench allocate on demand.
_MAX_POST_BYTES = 1_000_000

_WEB_ASSETS = Path(__file__).with_name("web_assets")
HTML_TEMPLATE = (
    (_WEB_ASSETS / "index.html").read_text(encoding="utf-8")
    .replace("/*__INLINE_CSS__*/", (_WEB_ASSETS / "app.css").read_text(encoding="utf-8"))
    .replace("/*__INLINE_JS__*/", (_WEB_ASSETS / "app.js").read_text(encoding="utf-8"))
)


def _report_classes(data: dict) -> dict:
    """Per-class map out of report.json, under the key the writer uses.

    `decompile.write_report` stores it as `"classes"`; every reader here asked
    for `"outcomes"` and therefore always got {} - which silently disabled the
    rel reverse-lookup for percent-encoded twin classes and made the diff view
    re-decompile classes whose winning engine actually matched. Accept both so
    old report.json files keep working.
    """
    if not isinstance(data, dict):
        return {}
    return data.get("classes") or data.get("outcomes") or {}


def _class_tags(data: dict) -> dict:
    """Badge data for the class tree: quality status, native count, engine.

    Only classes that need a badge are included; a clean class costs no
    payload. Keys are the tree keys (`rel` minus `.java` when report.json
    carries one, otherwise the internal class name).
    """
    tags = {}
    for cls, info in _report_classes(data).items():
        if not isinstance(info, dict):
            continue
        status = info.get("status")
        native = info.get("native_methods") or 0
        if status not in ("failed", "partial") and not native:
            continue
        rel = info.get("rel") or (cls + ".java")
        key = rel[:-5] if isinstance(rel, str) and rel.endswith(".java") else rel
        item = {}
        if status in ("failed", "partial"):
            item["status"] = status
        if native:
            item["native"] = int(native)
        engine = info.get("engine")
        if engine and status in ("failed", "partial"):
            item["engine"] = str(engine)
        score = info.get("score")
        if isinstance(score, (int, float)):
            item["score"] = round(float(score), 1)
        tags[str(key)] = item
    return tags


def _read_report(work_dir: Path) -> dict | None:
    """Load report.json in `work_dir` if present and valid."""
    rep_json = work_dir / "report.json"
    if not rep_json.is_file():
        return None
    try:
        data = json.loads(rep_json.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _resolve_rel(cls: str, r_data: dict | None) -> str:
    """Resolve `cls` to its relative .java path using report.json outcomes."""
    rel_name = cls + ".java"
    if r_data:
        outcomes = _report_classes(r_data)
        info = outcomes.get(cls)
        if isinstance(info, dict) and info.get("rel"):
            rel_name = info["rel"]
    return rel_name


def _resolve_input_from_report(work_dir: Path, data: dict | None) -> Path | None:
    """Resolve `input` recorded inside a parsed report.json."""
    if not data:
        return None
    raw = data.get("input")
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        for base in (work_dir, work_dir.parent):
            cand = base / path
            if cand.is_file():
                return cand
    return path if path.is_file() else None


def _analysis_input(work_dir: Path) -> Path | None:
    """The original jar recorded by the decompiler/pipeline report, if any."""
    if work_dir.is_file() and work_dir.suffix.lower() in (".jar", ".exe"):
        return work_dir
    for base in (work_dir, work_dir.parent / (work_dir.name + "_decompile")):
        found = _resolve_input_from_report(work_dir, _read_report(base))
        if found is not None:
            return found
    return None


def _sibling_work_file(work_dir: Path, suffix_dirs: tuple[str, ...], *filenames: str) -> Path | None:
    """Find an audit artifact inside `work_dir` or in stem/name-derived sibling dirs."""
    search_dirs: list[Path] = []
    if work_dir.is_dir():
        search_dirs.append(work_dir)
    for suf in suffix_dirs:
        search_dirs.append(work_dir.parent / (work_dir.stem + suf))
        if work_dir.name != work_dir.stem:
            search_dirs.append(work_dir.parent / (work_dir.name + suf))
    for d in search_dirs:
        if not d.is_dir():
            continue
        for fname in filenames:
            cand = d / fname
            if cand.is_file():
                return cand
    return None


def _cached_jar_audit(work_dir: Path, kind: str) -> str | None:
    """Compute and cache markdown/TSV triage for a directly opened archive."""
    if not (work_dir.is_file() and work_dir.suffix.lower() in (".jar", ".exe")):
        return None
    try:
        resolved = work_dir.resolve()
        st = resolved.stat()
    except OSError:
        return None
    key = (kind, str(resolved), st.st_mtime_ns, st.st_size)
    if key in _AUDIT_CACHE:
        return _AUDIT_CACHE[key]

    try:
        text: str | None = None
        if kind == "report":
            from . import analyze as AZ
            a = AZ.analyze(work_dir)
            text = AZ.render_markdown(a)
        elif kind == "natives":
            from . import native_scan as NS
            with work_dir.open("rb") as fh:
                is_zip = fh.read(2) == b"PK"
            with tempfile.TemporaryDirectory(prefix="jdec_web_nat_") as td:
                td_p = Path(td)
                tri = NS.triage(work_dir, td_p) if is_zip else NS.triage_raw(work_dir, td_p)
                out_md = td_p / "native-triage.md"
                NS.write_report(tri, work_dir.name, out_md)
                text = out_md.read_text(encoding="utf-8", errors="replace")
        elif kind == "threats":
            from . import strings as ST
            dump = ST.dump_strings(work_dir)
            with tempfile.TemporaryDirectory(prefix="jdec_web_str_") as td:
                out_tsv = Path(td) / "strings.tsv"
                ST.write_tsv(dump, out_tsv)
                text = out_tsv.read_text(encoding="utf-8", errors="replace")
        if text is not None:
            _AUDIT_CACHE[key] = text
        return text
    except Exception:
        return None


def _javap_bin() -> str | None:
    java = EN.find_java()
    if java:
        exe = Path(java).with_name("javap" + Path(java).suffix)
        if exe.is_file():
            return str(exe)
    return shutil.which("javap")


def _engine_key(engine: str) -> str | None:
    """Map a UI engine label to a known engine key, or None.

    The label arrives in a query string and is joined into a path below, so
    an unknown one must never become a directory name.
    """
    key = (engine or "").strip().lower()
    if key in ("", "final", "current"):
        return ""
    return key if key in EN.ENGINES else None


def _web_cache_root(work_dir: Path) -> Path:
    """Cache directory for on-demand single-class decompilation."""
    if work_dir.is_file():
        return work_dir.parent / f".jdec_cache_{work_dir.stem}"
    return work_dir / "_engines_cache"


def _resolve_engines_dir(work_dir: Path | None) -> Path:
    """Resolve the decompiler engines directory for live / diff inspection."""
    env_dir = os.environ.get("JDEC_ENGINES_DIR")
    if env_dir:
        p = Path(env_dir)
        if p.is_dir():
            return p
    cands: list[Path] = [TC.default_engines_dir()]
    if getattr(sys, "frozen", False):
        b_eng = CFG.bundled_engines_dir()
        if b_eng is not None:
            cands.append(b_eng)
    cands.append(Path(__file__).resolve().parents[2] / "engines")
    if work_dir is not None:
        cands.append(work_dir.parent / "engines")
    for cand in cands:
        if cand.is_dir():
            return cand
    return TC.default_engines_dir()


def _licenses_text() -> str:
    """Locate shipped THIRD_PARTY_LICENSES.txt across frozen or source installs."""
    cands = []
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        cands.append(exe_dir / "THIRD_PARTY_LICENSES.txt")
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            cands.append(Path(meipass) / "THIRD_PARTY_LICENSES.txt")
    cands.append(Path(__file__).resolve().parents[2] / "THIRD_PARTY_LICENSES.txt")
    for c in cands:
        if c.is_file():
            return c.read_text(encoding="utf-8", errors="replace")
    return "jdec is licensed under the MIT License.\n"


def _on_demand_source(
    work_dir: Path,
    cls: str,
    rel_name: str,
    eng_key: str,
    input_jar: Path | None,
) -> tuple[str | None, str | None]:
    """Return ``(source_text, error_note)`` via cache or single-class decompilation."""
    cache_dir = (_web_cache_root(work_dir) / eng_key).resolve()
    cache_target = (cache_dir / rel_name).resolve()
    if not cache_target.is_relative_to(cache_dir):
        return None, None
    if cache_target.is_file():
        try:
            return cache_target.read_text(encoding="utf-8", errors="replace"), None
        except Exception as exc:
            return f"// Error reading cached {eng_key} source: {exc}", None

    if input_jar is None or not input_jar.is_file() or eng_key not in EN.ENGINES:
        return None, None

    class_entry = cls.replace("\\", "/").strip("/") + ".class"
    if not cls or ".." in class_entry.split("/"):
        return None, None

    engines_dir = _resolve_engines_dir(work_dir)
    if not EN.ENGINES[eng_key].available(engines_dir):
        return None, None

    try:
        with zipfile.ZipFile(input_jar) as z:
            names_in_jar = z.namelist()
            if class_entry in names_in_jar:
                exact = class_entry
            else:
                suffix = "/" + Path(class_entry).name
                exact = next((n for n in names_in_jar if n.endswith(suffix)), None)
            if not exact:
                return None, None
            cache_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=cache_dir) as td:
                temp_root = Path(td).resolve()
                target_class_file = (temp_root / exact).resolve()
                if not target_class_file.is_relative_to(temp_root):
                    return f"// Unsafe class entry path in archive: {exact}", None
                target_class_file.parent.mkdir(parents=True, exist_ok=True)
                target_class_file.write_bytes(z.read(exact))
                res = EN.run_engine(
                    EN.ENGINES[eng_key], engines_dir, temp_root, cache_dir, timeout=180
                )
                if res.ok and cache_target.is_file():
                    return cache_target.read_text(encoding="utf-8", errors="replace"), None
    except Exception as exc:
        return None, f"// Attempted on-demand decompile with {eng_key} but encountered: {exc}"
    return None, None


def _get_source_for_engine(work_dir: Path, cls: str, engine: str) -> str:
    """Retrieve Java source code for a class produced by a specific decompiler engine."""
    if not cls:
        return "// No class specified"

    r_data = _read_report(work_dir)
    rel_name = _resolve_rel(cls, r_data)

    src_dir = (work_dir / "src").resolve()
    target_path = (src_dir / rel_name).resolve()

    eng_key = _engine_key(engine)
    if eng_key is None:
        return f"// Unknown engine: {engine}"

    input_jar = None
    if work_dir.is_file() and work_dir.suffix.lower() == ".jar":
        input_jar = work_dir
    else:
        input_jar = _resolve_input_from_report(work_dir, r_data)

    if eng_key == "":
        if target_path.is_relative_to(src_dir) and target_path.is_file():
            try:
                return target_path.read_text(encoding="utf-8", errors="replace")
            except Exception as e:
                return f"// Error reading file: {e}"
        if work_dir.is_file() or not src_dir.is_dir():
            for cand_eng in ("cfr", "vineflower", "procyon"):
                src_text, _ = _on_demand_source(work_dir, cls, rel_name, cand_eng, input_jar)
                if src_text is not None:
                    return src_text
        return f"// Source not found for {cls} in src/"

    # 1. Check existing engine directory: engines/<engine>/<rel_name>
    eng_dir = (work_dir / "engines" / eng_key).resolve()
    eng_target = (eng_dir / rel_name).resolve()
    if eng_target.is_relative_to(eng_dir) and eng_target.is_file():
        try:
            return eng_target.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            return f"// Error reading {engine} source: {e}"

    # 2. Check engine cache (outside the archive when work_dir is a .jar)
    # 3. Check pass 2 work directories: _work/out2_<engine>...
    work_sub = work_dir / "_work"
    if work_sub.is_dir():
        work_root = work_sub.resolve()
        for d in work_sub.glob(f"out*_{eng_key}*"):
            f = (d / rel_name).resolve()
            if f.is_relative_to(work_root) and f.is_file():
                try:
                    return f.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    pass

    # 4. Check if the winning engine in report.json happens to match this engine
    if r_data:
        outcomes = _report_classes(r_data)
        info = outcomes.get(cls)
        if isinstance(info, dict) and (info.get("engine") or "").lower() == eng_key:
            if target_path.is_relative_to(src_dir) and target_path.is_file():
                try:
                    return target_path.read_text(encoding="utf-8", errors="replace")
                except Exception as e:
                    return f"// Error reading file: {e}"

    # 5. Cache hit or on-demand single class decompilation
    src_text, err_note = _on_demand_source(work_dir, cls, rel_name, eng_key, input_jar)
    if src_text is not None:
        return src_text
    if err_note:
        return err_note

    return (
        f"// Engine '{engine}' output is not available for {cls}.\n"
        f"// (Run multi-engine decompilation or ensure the original archive is accessible)\n"
    )


class WorkbenchSession:
    """Server-scoped mutable workbench state (active workspace, task runner, shutdown)."""

    def __init__(self, work_dir: Path | None = None) -> None:
        self.work_dir: Path | None = Path(work_dir) if work_dir else None
        self.tasks = WT.TaskManager()
        self.shutdown_event = threading.Event()
        self._lock = threading.Lock()

    def set_work_dir(self, path: Path | str | None) -> Path | None:
        with self._lock:
            resolved = Path(path).resolve() if path else None
            if resolved != self.work_dir:
                _CG_CACHE.clear()
                _CG_FAIL.clear()
                self.work_dir = resolved
            return self.work_dir


_MAX_JAR_UPLOAD_BYTES = 150_000_000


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
            self.send_error(413 if content_len > _MAX_POST_BYTES else 400,
                            "request body too large" if content_len > _MAX_POST_BYTES else "invalid Content-Length")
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
        # None ≠ 合法空数据：配合 self._cg_error 区分"无目标"与"构建失败"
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
            self._cg_error = ("no analysis target found (need a .jar, "
                              "report.json, pipeline_summary.json or src/ "
                              "in the work dir)")
            return None

        cache_key = str(target.resolve())
        if cache_key in _CG_CACHE:
            return _CG_CACHE[cache_key]
        if cache_key in _CG_FAIL:
            self._cg_error = ("callgraph build failed for this target "
                              "(see server stderr for the original error)")
            return None

        try:
            cg = CG.build_callgraph(target)
            rep = CG.compute_reachability(cg)
            _CG_CACHE[cache_key] = (cg, rep)
            return (cg, rep)
        except Exception as exc:
            # 构建失败 ≠ 无数据：留痕到失败缓存（避免每个请求重复重建+刷屏），
            # stderr 告警一次，处理器负责把它变成结构化错误而不是假数据
            _CG_FAIL.add(cache_key)
            print(f"[callgraph] build failed for {target}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            self._cg_error = f"callgraph build failed: {type(exc).__name__}: {exc}"
            return None

    def _cross_site_request(self) -> bool:
        """True when a browser made this request from another origin.

        The workbench has mutating endpoints (notes, project export) and listens
        on 127.0.0.1. "Localhost" is not a security boundary against whatever
        page the user happens to have open: a drive-by <img src> or a plain
        form post can reach this server. Browsers always attach `Origin` to a
        cross-origin POST and `Sec-Fetch-Site: cross-site` to a cross-site
        subresource GET, so either header is enough to refuse. Non-browser
        clients (tests, curl, the CLI) send neither and keep working.
        """
        origin = self.headers.get("Origin")
        if origin:
            host = self.headers.get("Host", "")
            return urllib.parse.urlsplit(origin).netloc != host
        site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        return site in ("cross-site", "same-site")

    def _reject_cross_site(self) -> bool:
        """Send 403 and return True when the request must not run."""
        if not self._cross_site_request():
            return False
        if self.command == "POST":
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                clen = 0
            if 0 < clen <= 65536:
                try:
                    self.rfile.read(clen)
                except OSError:
                    pass
        self.send_error(403, "cross-site request rejected")
        return True

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if self._reject_cross_site():
            return

        if path == "/api/annotations":
            payload = self._read_json_body(allow_empty=True)
            if payload is None:
                return

            cls = str(payload.get("class") or "").strip()
            tag = str(payload.get("tag") or "").strip()
            note = str(payload.get("note") or "").strip()
            status = str(payload.get("status") or "").strip()

            if not cls:
                self.send_error(400, "Missing 'class' field")
                return

            notes_file = self._get_notes_file()
            notes = {}
            if notes_file.is_file():
                try:
                    notes = json.loads(notes_file.read_text(encoding="utf-8"))
                except Exception:
                    notes = {}

            if not tag and not note:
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

        if path == "/api/upload_jar":
            try:
                content_len = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                self.send_error(400, "invalid Content-Length")
                return
            if content_len <= 0 or content_len > _MAX_JAR_UPLOAD_BYTES:
                self.send_error(413 if content_len > _MAX_JAR_UPLOAD_BYTES else 400,
                                "upload exceeds 150 MB limit" if content_len > _MAX_JAR_UPLOAD_BYTES else "empty upload")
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
                if out_p and Path(out_p).exists() and self.session is not None:
                    if kind in ("auto", "decompile") and st in ("done", "partial"):
                        self.session.set_work_dir(out_p)
                    elif self.session.work_dir is None and Path(out_p).is_file():
                        self.session.set_work_dir(out_p)

            try:
                snap = self._tasks().start(kind, params, on_complete=_on_done)
                self.send_json({"ok": True, "task": snap})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, status=409)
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

        # Every /api/ route is refused when a browser says another origin made
        # the request. Read-only routes are included on purpose: /api/bytecode
        # spawns javap and /api/callgraph builds a graph, so a drive-by page
        # could otherwise use the workbench as a local CPU/process amplifier.
        # The UI and direct navigation (Sec-Fetch-Site: none) are unaffected.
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
            self.send_header("Content-Disposition",
                             f'attachment; filename="jdec-diagnostics-{__version__}.zip"')
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)
            return

        if path == "/api/tree":
            if self.work_dir is None:
                self.send_json({"target": "", "mode": "empty",
                                "classes": [], "names": {}, "tags": {}})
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
            # src/ stems are percent-encoded for case twins; send a display
            # name alongside so the tree reads `pkg/A` while requests keep the
            # exact stem the file system (and report.json rel) uses
            names = {}
            for rel in classes:
                if "%" in rel:
                    names[rel] = "/".join(
                        urllib.parse.unquote(seg) for seg in rel.split("/"))
            r_data = _read_report(self.work_dir)
            tags = _class_tags(r_data) if r_data else {}
            self.send_json({"target": self.work_dir.name,
                            "mode": "jar" if self.work_dir.is_file() else "dir",
                            "classes": sorted(classes), "names": names,
                            "tags": tags})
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

            lines1 = src1.splitlines(keepends=True)
            lines2 = src2.splitlines(keepends=True)
            diff_lines = list(difflib.unified_diff(
                lines1, lines2,
                fromfile=f"{cls} ({e1})",
                tofile=f"{cls} ({e2})",
            ))
            diff_text = "".join(diff_lines)
            added = sum(1 for line in diff_lines if line.startswith("+") and not line.startswith("+++"))
            removed = sum(1 for line in diff_lines if line.startswith("-") and not line.startswith("---"))

            self.send_json({
                "class": cls,
                "e1": e1,
                "e2": e2,
                "identical": src1.strip() == src2.strip(),
                "diff": diff_text,
                "stats": {"added": added, "removed": removed},
                "lines_count": len(diff_lines),
            })
            return

        if path == "/api/llm_prompt":
            cls = query.get("class", [""])[0]
            if not cls:
                self.send_error(400, "Missing 'class' parameter")
                return

            rel_name = cls + ".java"
            rep_json = self.work_dir / "report.json"
            if rep_json.is_file():
                try:
                    r_data = json.loads(rep_json.read_text(encoding="utf-8"))
                    outcomes = _report_classes(r_data)
                    if cls in outcomes and outcomes[cls].get("rel"):
                        rel_name = outcomes[cls]["rel"]
                except Exception:
                    pass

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

            # Strings
            strings_list = []
            s_json = _sibling_work_file(self.work_dir, ("_strings", "_auto", "_out"), "strings.json")
            if s_json is not None:
                try:
                    s_data = json.loads(s_json.read_text(encoding="utf-8"))
                    strings_list = s_data.get("strings", {}).get(cls.replace(".", "/"), [])
                except Exception:
                    pass

            # Hooks
            hooks_list = []
            for line in code.splitlines():
                if "@Inject" in line or "@Overwrite" in line or "@Redirect" in line:
                    hooks_list.append(line.strip())

            dotted = cls.replace("/", ".")
            prompt_lines = [
                "You are an expert Java reverse engineer and deobfuscation specialist.",
                f"Analyze the decompiled class '{dotted}' and provide meaningful semantic names for all obfuscated entities.",
                "",
                f"### Target Class: {dotted} (internal: {cls})",
            ]

            if hooks_list:
                prompt_lines.append("### Detected Mixin Hooks:")
                for h in hooks_list[:8]:
                    prompt_lines.append(f"- {h}")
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

            prompt_lines.append(f"### Decompiled Source Code ({len(code_lines)} lines):")
            prompt_lines.append("```java")
            prompt_lines.append(code_preview)
            prompt_lines.append("```")
            prompt_lines.append("")
            prompt_lines.append("### Required Output:")
            prompt_lines.append("1. **Behavior Summary**: 2-3 sentences explaining what this class is doing.")
            prompt_lines.append("2. **Semantic Renames**: Provide a clean ProGuard mapping block in the following format:")
            prompt_lines.append("```proguard")
            prompt_lines.append(f"{dotted} -> <NewDescriptiveClassName>:")
            prompt_lines.append("    <return_type> <old_method_name>(<param_types>) -> <new_method_name>")
            prompt_lines.append("    <field_type> <old_field_name> -> <new_field_name>")
            prompt_lines.append("```")

            prompt = "\n".join(prompt_lines)
            self.send_json({
                "class": cls,
                "prompt": prompt,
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
                self.send_json({"ok": False,
                                "error": "no input jar recorded in report.json"})
                return
            if jar.suffix.lower() == ".exe":
                from . import sandbox as SBX
                jar = SBX.plain_jar(jar)
            if javap is None:
                self.send_json({"ok": False,
                                "error": "javap not found (install a JDK)"})
                return
            try:
                proc = subprocess.run(
                    [javap, "-p", "-c", "-classpath", str(jar),
                     cls.replace("/", ".")],
                    capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=30)
            except Exception as exc:
                self.send_json({"ok": False, "error": f"javap failed: {exc}"})
                return
            if proc.returncode != 0 and not proc.stdout:
                err = (proc.stderr or "javap failed").strip()
                self.send_json({"ok": False, "error": err[:2000]})
                return
            out = proc.stdout
            if len(out) > 2_000_000:
                out = out[:2_000_000] + "\n// ... output truncated ...\n"
            self.send_json({"ok": True, "class": cls, "bytecode": out})
            return

        if path == "/api/class_info":
            cls = query.get("class", [""])[0]
            info = {"hooks": [], "strings": [], "engine": None, "quality": None, "attempts": [], "status": None}
            rep_json = self.work_dir / "report.json"
            if rep_json.is_file():
                try:
                    r_data = json.loads(rep_json.read_text(encoding="utf-8"))
                    outcomes = _report_classes(r_data)
                    if cls in outcomes:
                        co = outcomes[cls]
                        info["engine"] = co.get("engine")
                        info["quality"] = co.get("quality")
                        info["attempts"] = co.get("attempts", [])
                        info["status"] = co.get("status")
                        info["score"] = co.get("score")
                except Exception:
                    pass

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
                # 构建失败/无目标 ≠ 空图：返回结构化错误，禁止合成 reachable:null 假数据
                self.send_json({
                    "error": getattr(self, "_cg_error", None)
                             or "callgraph unavailable",
                    "class": cls,
                }, status=503)
                return

            cg, rep = cg_data
            reachable = (cls in rep.reachable_classes) if rep.entrypoints else None

            callers = []
            seen_callers = set()
            for m in cg.class_methods.get(cls, []):
                for edge in cg.callers.get(m, []):
                    c_key = (str(edge.caller), edge.opcode)
                    if c_key not in seen_callers:
                        seen_callers.add(c_key)
                        callers.append({"caller": edge.caller.display_name, "opcode": edge.opcode})

            callees = []
            seen_callees = set()
            for m in cg.class_methods.get(cls, []):
                for edge in cg.callees.get(m, []):
                    c_key = (str(edge.callee), edge.opcode)
                    if c_key not in seen_callees:
                        seen_callees.add(c_key)
                        callees.append({"callee": edge.callee.display_name, "opcode": edge.opcode})

            path_edges = CG.find_path(rep, cls)
            path_info = []
            if path_edges:
                for e in path_edges:
                    path_info.append({
                        "from": e.caller.display_name,
                        "to": e.callee.display_name,
                        "opcode": e.opcode,
                    })

            self.send_json({
                "class": cls,
                "reachable": reachable,
                "entrypoints_count": len(rep.entrypoints),
                "callers": callers[:25],
                "callees": callees[:25],
                "path": path_info,
            })
            return

        if path == "/api/report":
            rep_path = _sibling_work_file(
                self.work_dir,
                ("_auto", "_out", "_analysis"),
                "pipeline_summary.md",
                "report.md",
                "analysis.md",
            )
            if rep_path is not None:
                content = rep_path.read_text(encoding="utf-8", errors="replace")
            else:
                content = _cached_jar_audit(self.work_dir, "report") or "# No report generated yet"
            self.send_text(content)
            return

        if path == "/api/natives":
            nat_rep = _sibling_work_file(self.work_dir, ("_natives", "_auto", "_out"), "native-triage.md")
            if nat_rep is not None:
                content = nat_rep.read_text(encoding="utf-8", errors="replace")
            else:
                content = _cached_jar_audit(self.work_dir, "natives") or "# No native triage report found"
            self.send_text(content)
            return

        if path == "/api/threats":
            tsv = _sibling_work_file(self.work_dir, ("_strings", "_auto", "_out"), "strings.tsv")
            if tsv is not None:
                content = tsv.read_text(encoding="utf-8", errors="replace")
            else:
                content = _cached_jar_audit(self.work_dir, "threats") or "# No strings.tsv found"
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
                                matches.append({
                                    "class": stem,
                                    "name": display_name,
                                    "line": lineno,
                                    "preview": line.strip()[:180],
                                })
                                if len(matches) >= limit:
                                    truncated = True
                                    break
                except OSError:
                    continue
                if truncated:
                    break
            self.send_json({
                "ok": True, "query": query_text, "mode": "source",
                "matches": matches, "scanned": scanned, "truncated": truncated,
            })
            return

        if self.work_dir.is_file() and self.work_dir.suffix.lower() == ".jar":
            from . import strings as ST
            try:
                dump = ST.dump_strings(self.work_dir)
                for row_cls, txt, _tags in dump.rows:
                    hit = bool(pattern.search(txt)) if pattern is not None else (needle in txt.lower())
                    if hit:
                        matches.append({
                            "class": row_cls,
                            "name": row_cls,
                            "line": 0,
                            "preview": txt[:180],
                        })
                        if len(matches) >= limit:
                            truncated = True
                            break
                scanned = dump.classes_scanned
            except Exception as exc:
                self.send_json({"ok": False, "error": f"JAR search failed: {exc}"}, status=500)
                return
            self.send_json({
                "ok": True, "query": query_text, "mode": "jar_strings",
                "matches": matches, "scanned": scanned, "truncated": truncated,
            })
            return

        self.send_json({"ok": True, "query": query_text, "mode": "empty",
                        "matches": [], "scanned": 0, "truncated": False})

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
