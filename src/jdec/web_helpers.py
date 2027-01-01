"""Shared helper utilities for source lookup, audit caching, and engine resolution in jdec Web/Desktop UI."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

from . import config as CFG
from . import engines as EN
from . import toolchain as TC

_AUDIT_CACHE: dict[tuple[str, str, int, int], str] = {}

_WEB_ASSETS = Path(__file__).with_name("web_assets")
HTML_TEMPLATE = (
    (_WEB_ASSETS / "index.html").read_text(encoding="utf-8")
    .replace("/*__INLINE_CSS__*/", (_WEB_ASSETS / "app.css").read_text(encoding="utf-8"))
    .replace("/*__INLINE_JS__*/", (_WEB_ASSETS / "app.js").read_text(encoding="utf-8"))
)


def _clear_audit_cache() -> None:
    """Drop cached raw-archive audit reports after re-runs or target changes."""
    _AUDIT_CACHE.clear()


def _report_classes(data: dict) -> dict:
    """Per-class map out of report.json, under the key the writer uses."""
    if not isinstance(data, dict):
        return {}
    return data.get("classes") or data.get("outcomes") or {}


def _class_tags(data: dict) -> dict:
    """Badge data for the class tree: quality status, native count, engine."""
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


def _tree_summary(work_dir: Path | None, r_data: dict | None) -> dict:
    """Return compact deobf/pipeline metrics from workspace JSON files (fast, no jar rescan)."""
    out: dict = {}
    if work_dir is None:
        return out
    pipe_json = _sibling_work_file(work_dir, ("_auto",), "pipeline_summary.json")
    if pipe_json is not None:
        try:
            pd = json.loads(pipe_json.read_text(encoding="utf-8"))
            prof = pd.get("profile") or {}
            if prof.get("obfuscator"):
                out["obfuscator"] = prof["obfuscator"]
            deobf = pd.get("deobfuscation") or {}
            if deobf.get("unflattened_methods"):
                out["unflattened"] = int(deobf["unflattened_methods"])
            if deobf.get("indy_recovered"):
                out["indy_recovered"] = int(deobf["indy_recovered"])
            if deobf.get("pool_recovered"):
                out["pool_recovered"] = int(deobf["pool_recovered"])
            nat = pd.get("native") or {}
            if nat.get("libraries"):
                out["native_libs"] = int(nat["libraries"])
            if nat.get("methods"):
                out["native_methods"] = int(nat["methods"])
        except Exception:
            pass
    if "obfuscator" not in out:
        an_json = _sibling_work_file(work_dir, ("_analysis", "_auto"), "analysis.json")
        if an_json is not None:
            try:
                ad = json.loads(an_json.read_text(encoding="utf-8"))
                prof = ad.get("profile") or {}
                if prof.get("obfuscator"):
                    out["obfuscator"] = prof["obfuscator"]
                nat = ad.get("native") or {}
                if nat.get("libraries"):
                    out["native_libs"] = len(nat["libraries"])
                if nat.get("methods"):
                    out["native_methods"] = int(nat["methods"])
            except Exception:
                pass
    if isinstance(r_data, dict):
        stats = r_data.get("summary") or {}
        for k in ("ok", "partial", "failed"):
            if k in stats:
                out[f"decompile_{k}"] = int(stats[k])
    return out


def _javap_bin() -> str | None:
    java = EN.find_java()
    if java:
        exe = Path(java).with_name("javap" + Path(java).suffix)
        if exe.is_file():
            return str(exe)
    return shutil.which("javap")


def _engine_key(engine: str) -> str | None:
    """Map a UI engine label to a known engine key, or None."""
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

    eng_dir = (work_dir / "engines" / eng_key).resolve()
    eng_target = (eng_dir / rel_name).resolve()
    if eng_target.is_relative_to(eng_dir) and eng_target.is_file():
        try:
            return eng_target.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            return f"// Error reading {engine} source: {e}"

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

    if r_data:
        outcomes = _report_classes(r_data)
        info = outcomes.get(cls)
        if isinstance(info, dict) and (info.get("engine") or "").lower() == eng_key:
            if target_path.is_relative_to(src_dir) and target_path.is_file():
                try:
                    return target_path.read_text(encoding="utf-8", errors="replace")
                except Exception as e:
                    return f"// Error reading file: {e}"

    src_text, err_note = _on_demand_source(work_dir, cls, rel_name, eng_key, input_jar)
    if src_text is not None:
        return src_text
    if err_note:
        return err_note

    return (
        f"// Engine '{engine}' output is not available for {cls}.\n"
        f"// (Run multi-engine decompilation or ensure the original archive is accessible)\n"
    )
