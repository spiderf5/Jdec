"""Implementations and compatibility facade for jdec CLI subcommands.

Verification subcommands live in `cli_verify.py` and transform/recovery/UI
subcommands live in `cli_ops.py`; this module retains environment diagnostics,
decompilation, native triage, analysis, and pipeline orchestration while
re-exporting every `cmd_*` entrypoint for callers and tests.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import analyze as AZ
from . import engines as EN
from . import ghidra_engine as GE
from . import mappings as MP
from . import native_scan as NS
from . import toolchain as TC
from ._version import __version__
from .cli_args import DEFAULT_ENGINES_DIR
from .cli_ops import (
    _do_project_export,
    _run_evidence,
    cmd_bvm,
    cmd_deflat,
    cmd_devirt,
    cmd_gui,
    cmd_indy,
    cmd_nativedb,
    cmd_ops_pool,
    cmd_pool,
    cmd_project,
    cmd_reach,
    cmd_recover,
    cmd_rename,
    cmd_scorecard,
    cmd_strings,
    cmd_web,
)
from .cli_verify import (
    _dir_to_jar,
    _print_verify,
    _read_rewritten,
    _write_rewritten,
    cmd_behave,
    cmd_ircheck,
    cmd_probe,
    cmd_reasons,
    cmd_verify,
)
from .decompile import EngineUnavailable, decompile, decompile_exit_code, write_report
from .probe import profile_jar

__all__ = [
    "DEFAULT_ENGINES_DIR",
    "_dir_to_jar",
    "_do_project_export",
    "_load_mapping",
    "_mapping_set_for",
    "_print_verify",
    "_read_rewritten",
    "_resolve_input",
    "_run_evidence",
    "_write_rewritten",
    "cmd_analyze",
    "cmd_auto",
    "cmd_behave",
    "cmd_bvm",
    "cmd_decompile",
    "cmd_deflat",
    "cmd_devirt",
    "cmd_doctor",
    "cmd_engines",
    "cmd_gui",
    "cmd_indy",
    "cmd_ircheck",
    "cmd_nativedb",
    "cmd_natives",
    "cmd_ops_pool",
    "cmd_pool",
    "cmd_probe",
    "cmd_project",
    "cmd_reach",
    "cmd_reasons",
    "cmd_recover",
    "cmd_rename",
    "cmd_scorecard",
    "cmd_strings",
    "cmd_verify",
    "cmd_web",
    "collect_doctor_report",
]


def _write_json_report(path, payload) -> None:
    """Write a CLI JSON report; create parents and pin LF / UTF-8."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                      encoding="utf-8", newline="\n")
    print(f"json      : {path}")


def cmd_engines(args: argparse.Namespace) -> int:
    d = Path(args.engines_dir)
    offline = getattr(args, "offline", False)
    from_dir = getattr(args, "from_dir", None)
    verify_only = getattr(args, "verify_only", False)
    report_path = getattr(args, "json", None)
    mirror = getattr(args, "mirror", None)
    with_ghidra = getattr(args, "with_ghidra", False)
    if mirror:
        os.environ["JDEC_MAVEN_MIRROR"] = mirror
    offline = offline or from_dir is not None
    if with_ghidra and offline:
        print("Ghidra is not part of the offline bundle: "
              "--with-ghidra cannot be combined with --offline")
        return 2
    if with_ghidra and verify_only:
        print("--verify-only is a local integrity check: "
              "--with-ghidra cannot be combined with it")
        return 2
    ghidra_failed = False
    if with_ghidra:
        gh = GE.find_ghidra(engines_dir=d)
        if not gh:
            print("Ghidra not found in engines directory; downloading ...")
            try:
                GE.download_ghidra(d)
            except Exception as exc:
                print(f"Failed to download Ghidra: {exc}")
                ghidra_failed = True
        else:
            print(f"Ghidra is already present at: {gh}")

    bundle = None
    if verify_only or from_dir:
        source = Path(from_dir) if from_dir else d
        bundle = EN.verify_bundle(source)
        for fname, state in bundle["files"].items():
            print(f"  {fname:<40} {state}")
        print(f"bundle    : {'OK' if bundle['ok'] else 'INVALID'} ({source})")
    if verify_only:
        report = {"engines_dir": str(d), "verify_only": True,
                  "bundle": bundle, "offline": offline}
        if report_path:
            _write_json_report(report_path, report)
        return 0 if bundle and bundle["ok"] else 1

    missing = EN.ensure_engines(
        d, offline=offline, source_dir=Path(from_dir) if from_dir else None)
    print(f"engines dir: {d}")
    unavailable = []
    for _key, eng in EN.ENGINES.items():
        ok = eng.available(d)
        print(f"  {eng.label:<24} {'available' if ok else 'MISSING'}")
        if not ok:
            unavailable.append(eng.label)
    gh = GE.find_ghidra(engines_dir=d)
    gh_status = f"available ({gh.name})" if gh else "MISSING (pass --with-ghidra to download)"
    print(f"  {'Ghidra Headless':<24} {gh_status}")
    report = {"engines_dir": str(d), "offline": offline, "bundle": bundle,
              "missing": missing, "unavailable": unavailable}
    if report_path:
        _write_json_report(report_path, report)
    if missing:
        print(f"could not fetch: {', '.join(missing)}")
    if unavailable:
        print(f"unusable: {', '.join(unavailable)} "
              "(Procyon needs javac to build its bridge)")
    return 1 if (missing or unavailable or ghidra_failed) else 0


def _probe_tool_version(exe: str | None, flag: str = "-version") -> str | None:
    """Run ``exe <flag>`` with a short timeout and return its first text line."""
    if not exe:
        return None
    try:
        res = subprocess.run(
            [exe, flag], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=5,
        )
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        for line in out.splitlines():
            line = line.strip()
            if line:
                return line[:120]
    except Exception:
        return None
    return None


def _find_javap(java_exe: str | None, javac_exe: str | None) -> str | None:
    """Locate ``javap`` next to JAVA_HOME / java / javac or on PATH."""
    suffix = ".exe" if os.name == "nt" else ""
    candidates: list[Path] = []
    jh = os.environ.get("JAVA_HOME")
    if jh:
        candidates.append(Path(jh) / "bin" / f"javap{suffix}")
    for sibling in (javac_exe, java_exe):
        if sibling:
            candidates.append(Path(sibling).with_name(f"javap{suffix}"))
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return shutil.which("javap")


def _dir_writable(path: Path) -> bool:
    """Check write access on *path* or its nearest existing ancestor."""
    cur = path
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent
    return os.access(cur, os.W_OK)


def collect_doctor_report(
    engines_dir: Path | None = None,
    verify_engines: bool = False,
) -> dict:
    """Inspect Python runtime, JDK, decompilers, Ghidra, and cache health."""
    from . import config as CFG

    resolved_dir = Path(engines_dir) if engines_dir is not None else Path(DEFAULT_ENGINES_DIR)
    pkg_root = Path(__file__).resolve().parents[2]
    is_frozen = bool(getattr(sys, "frozen", False))
    is_source = not is_frozen and (
        (pkg_root / "jdec.py").is_file() or (pkg_root / ".git").is_dir()
    )
    install_mode = "desktop" if is_frozen else ("source" if is_source else "installed")

    java_home = os.environ.get("JAVA_HOME") or None
    java_exe = EN.find_java()
    javac_exe = EN.find_javac()
    javap_exe = _find_javap(java_exe, javac_exe)
    bundled_jdk = CFG.bundled_jdk_dir()

    engines_status: dict[str, dict] = {}
    for key, eng in EN.ENGINES.items():
        avail = eng.available(resolved_dir)
        entry: dict[str, object] = {
            "label": eng.label,
            "available": avail,
            "jars": {j: (resolved_dir / j).is_file() for j in eng.jars},
        }
        if key == "procyon":
            entry["bridge_class"] = (resolved_dir / "bridge" / "ProcyonBridge.class").is_file()
        engines_status[key] = entry

    bundle = EN.verify_bundle(resolved_dir) if verify_engines else None

    ghidra_path = GE.find_ghidra(engines_dir=resolved_dir)
    frida_cli = shutil.which("frida")
    frida_py = importlib.util.find_spec("frida") is not None
    node_cli = shutil.which("node")

    avail_engines = [k for k, info in engines_status.items() if info["available"]]
    bundle_ok = True if bundle is None else bool(bundle.get("ok"))

    if not java_exe or not avail_engines:
        status = "error"
        exit_code = 2
    elif (not bundle_ok or not javac_exe or not javap_exe
          or len(avail_engines) < len(EN.ENGINES)):
        status = "degraded"
        exit_code = 1
    else:
        status = "ready"
        exit_code = 0

    hints: list[str] = []
    if not java_exe:
        hints.append("Set JAVA_HOME to a JDK or add java to PATH.")
    elif not javac_exe or not javap_exe:
        hints.append("Install a full JDK (not just a JRE) so javac and javap are available.")
    if not avail_engines:
        hints.append(f"Run 'jdec engines' (or 'jdec engines --offline --from-dir <bundle>') "
                     f"to populate {resolved_dir}.")
    elif len(avail_engines) < len(EN.ENGINES):
        missing_names = [k for k in EN.ENGINES if k not in avail_engines]
        hints.append(f"Run 'jdec engines' to restore missing engine(s): {', '.join(missing_names)}.")
    if bundle is not None and not bundle_ok:
        hints.append(f"Engine bundle integrity check failed in {resolved_dir}; re-run 'jdec engines'.")
    if not ghidra_path:
        hints.append("Optional: run 'jdec engines --with-ghidra' or set GHIDRA_HOME for native decompilation.")

    return {
        "version": __version__,
        "status": status,
        "exit_code": exit_code,
        "python": {
            "version": sys.version.split()[0],
            "executable": sys.executable,
            "platform": sys.platform,
            "install_mode": install_mode,
        },
        "jdk": {
            "java_home": java_home,
            "java_home_exists": bool(java_home and Path(java_home).is_dir()),
            "bundled_jdk": str(bundled_jdk) if bundled_jdk else None,
            "java": java_exe,
            "java_version": _probe_tool_version(java_exe, "-version"),
            "javac": javac_exe,
            "javac_version": _probe_tool_version(javac_exe, "-version"),
            "javap": javap_exe,
        },
        "engines_dir": {
            "path": str(resolved_dir),
            "default": str(TC.default_engines_dir()),
            "exists": resolved_dir.exists(),
            "writable": _dir_writable(resolved_dir),
        },
        "engines": engines_status,
        "bundle": bundle,
        "optional": {
            "ghidra": str(ghidra_path) if ghidra_path else None,
            "frida": frida_cli or ("python-module" if frida_py else None),
            "node": node_cli,
        },
        "hints": hints,
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    """Inspect Python runtime, JDK, decompilers, Ghidra, and cache health."""
    engines_dir = Path(getattr(args, "engines_dir", DEFAULT_ENGINES_DIR))
    payload = collect_doctor_report(
        engines_dir=engines_dir,
        verify_engines=getattr(args, "verify_engines", False),
    )
    exit_code = int(payload["exit_code"])
    report_path = getattr(args, "json", None)
    if report_path == "-":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return exit_code

    jdk = payload["jdk"]
    ed = payload["engines_dir"]
    opt = payload["optional"]
    print(f"jdec {__version__} doctor [{payload['status']}]")
    print(f"  python     : {payload['python']['version']} ({payload['python']['install_mode']})")
    print(f"  java       : {jdk['java'] or 'MISSING'}"
          + (f" ({jdk['java_version']})" if jdk["java_version"] else ""))
    print(f"  javac      : {jdk['javac'] or 'MISSING'}")
    print(f"  javap      : {jdk['javap'] or 'MISSING'}")
    print(f"  engines dir: {ed['path']} "
          f"({'exists' if ed['exists'] else 'missing'}, "
          f"{'writable' if ed['writable'] else 'read-only'})")
    for _key, info in payload["engines"].items():
        state = "available" if info["available"] else "MISSING"
        extra = ""
        if _key == "procyon" and not info.get("bridge_class"):
            extra = " (ProcyonBridge.class missing)"
        print(f"    {str(info['label']):<22} {state}{extra}")
    if payload["bundle"] is not None:
        print(f"  bundle sha256: {'OK' if payload['bundle'].get('ok') else 'INVALID'}")
    print(f"  ghidra     : {opt['ghidra'] or 'missing (optional)'}")
    print(f"  frida/node : frida={opt['frida'] or 'no'}, node={opt['node'] or 'no'}")
    for h in payload["hints"]:
        print(f"  hint       : {h}")

    if report_path:
        _write_json_report(report_path, payload)
    return exit_code


def _resolve_input(path: Path) -> tuple[Path, Path | None]:
    """Return (jar_path, temp_dir_or_None)."""
    if path.is_file():
        return path, None
    tmp = Path(tempfile.mkdtemp(prefix="jdec_pack_"))
    return _dir_to_jar(path, tmp / "packed.jar"), tmp


def cmd_decompile(args: argparse.Namespace) -> int:
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file: {raw}")
        return 2
    if EN.find_java() is None:
        print("no Java runtime found: set JAVA_HOME to a JDK (e.g. D:\\java21) "
              "or put java on PATH")
        return 2
    engines_dir = Path(args.engines_dir)
    missing = EN.ensure_engines(engines_dir, quiet=True)
    usable = [k for k in EN.ENGINES if EN.ENGINES[k].available(engines_dir)]
    if not usable:
        print("no engines present; fetching ...")
        EN.ensure_engines(engines_dir)
        usable = [k for k in EN.ENGINES if EN.ENGINES[k].available(engines_dir)]
    if not usable:
        print("no decompiler engines available, aborting")
        return 2
    if missing:
        print(f"note: unavailable engines: {', '.join(missing)}")

    input_path, tmp = _resolve_input(raw)
    out_dir = Path(args.output) if args.output else raw.parent / (raw.stem + "_decompiled")

    jar_for_work = input_path
    try:
        prof = profile_jar(input_path)

        want_deobf = args.mapping_set != "none" and (
            args.deobf or args.mappings is not None
            or (args.mapping_set != "none" and prof.is_minecraft and prof.obfuscation >= 50)
        )
        if want_deobf:
            version = args.mc_version or prof.mc_version
            if args.mappings:
                mp_path = Path(args.mappings)
                print(f"[0/5] loading mappings from {mp_path.name} ...")
                mapping = MP.load_mapping(mp_path, invert=not args.no_invert)
            else:
                if not version:
                    print("[0/5] ! this looks like obfuscated Minecraft, but the version is "
                          "unknown; pass --mc-version or --mappings")
                    mapping = None
                else:
                    try:
                        print(f"[0/5] fetching {args.mapping_set} mappings for {version} ...")
                        cache = out_dir.parent / ".jdec_mappings"
                        mapping = MP.auto_fetch(version, _mapping_set_for(args.mapping_set, prof), cache)
                    except Exception as exc:  # noqa: BLE001
                        print(f"[0/5] ! mapping fetch failed: {exc}")
                        print("      continuing without deobfuscation (pass --mappings FILE to supply one)")
                        mapping = None
            if mapping is not None:
                print(f"      {mapping.describe()}")
                remapped = out_dir.parent / f"{raw.stem}_deobf.jar"
                remapped.parent.mkdir(parents=True, exist_ok=True)
                changed, total = MP.remap_jar(input_path, remapped, mapping, strict=args.strict_remap)
                print(f"      remapped {changed}/{total} classes -> {remapped.name}")
                jar_for_work = remapped

        rep = decompile(
            jar_for_work, out_dir, engines_dir,
            engine_order=[e.strip() for e in args.engine.split(",")] if args.engine else None,
            jobs=args.jobs, memory=args.memory, timeout=args.timeout,
            verify_all=args.verify_all, resume=args.resume, keep_work=args.keep_work,
            clean_work=args.clean_work, limit=args.limit,
        )
        write_report(rep, out_dir)
        print()
        print(f"classes   : {rep.total}")
        print(f"recovered : {rep.ok} clean, {rep.partial} partial, "
              f"{rep.failed + rep.missing} failed")
        print(f"retried   : {rep.retried} (improved {rep.improved})")
        if rep.coverage_avg is not None:
            print(f"recovery  : {rep.coverage_avg * 100:.1f}% member name-hit rate "
                  f"(declared members found in output)")
        print(f"elapsed   : {rep.elapsed:.1f}s")
        print(f"source    : {out_dir / 'src'}")
        print(f"report    : {out_dir / 'report.md'}")
        code = decompile_exit_code(rep)
        if code == 2:
            print("exit 2: nothing was recovered")
        elif code == 1:
            print(f"exit 1: {rep.failed + rep.missing} class(es) failed, {rep.partial} partial")
        return code
    except EngineUnavailable as exc:
        print(str(exc))
        return 2
    finally:
        if tmp and not args.keep_work:
            shutil.rmtree(tmp, ignore_errors=True)


def _mapping_set_for(kind: str, prof) -> str:
    """Use Yarn automatically on Fabric/Quilt jars where Mojang mappings miss intermediary names."""
    if kind == "auto" and getattr(prof, "mc_flavor", None) in ("Fabric", "Quilt"):
        return "yarn"
    return kind


def _load_mapping(args, prof, out_dir: Path):
    """Mapping for translating hook targets. Returns (mapping, description)."""
    if args.mappings:
        p = Path(args.mappings)
        return MP.load_mapping(p, invert=not args.no_invert), p.name
    version = args.mc_version or prof.mc_version
    if args.mapping_set == "none" or not version:
        return None, None
    cache = Path(args.output).parent / ".jdec_mappings" if args.output else out_dir.parent / ".jdec_mappings"
    try:
        m = MP.auto_fetch(version, _mapping_set_for(args.mapping_set, prof), cache)
        return m, m.describe()
    except Exception as exc:  # noqa: BLE001
        print(f"! mapping fetch failed: {exc}")
        return None, None


def cmd_analyze(args: argparse.Namespace) -> int:
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file: {raw}")
        return 2
    out_dir = Path(args.output) if args.output else raw.parent / (raw.stem + "_analysis")
    prof = profile_jar(raw)
    mapping, desc = _load_mapping(args, prof, out_dir)
    if mapping is not None:
        print(f"mapping: {desc}")
    a = AZ.analyze(raw, mapping=mapping, mapping_desc=desc, limit=args.limit)
    md, js = AZ.write_analysis(a, out_dir)
    AZ.print_summary(a)
    print()
    print(f"report: {md}")
    print(f"json  : {js}")
    return 0


def cmd_natives(args: argparse.Namespace) -> int:
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file: {raw}")
        return 2
    out_dir = Path(args.output) if args.output else raw.parent / (raw.stem + "_natives")
    extra: list[Path] = [Path(p) for p in (getattr(args, "libs_jar", None) or [])]
    if getattr(args, "libs_dir", None):
        extra.append(Path(args.libs_dir))
    with raw.open("rb") as magic_fh:
        is_zip = magic_fh.read(2) == b"PK"
    if is_zip:
        tri = NS.triage(raw, out_dir, collect_decl=not args.no_decl, extra_libs=extra or None)
    else:
        tri = NS.triage_raw(raw, out_dir)
        if extra:
            NS.add_libs(tri, extra, out_dir)

    decompiled_info = None
    if getattr(args, "decompile", False):
        engines_dir = Path(args.engines_dir) if hasattr(args, "engines_dir") else DEFAULT_ENGINES_DIR
        gh = GE.find_ghidra(explicit_path=args.ghidra, engines_dir=engines_dir)
        if not gh and getattr(args, "fetch_ghidra", False):
            print("Ghidra not found; fetching Ghidra Headless into engines/ghidra ...")
            try:
                gh = GE.download_ghidra(engines_dir)
            except Exception as e:
                print(f"Failed to download Ghidra: {e}")
        if gh:
            print(f"ghidra engine: {gh}")
            decompiled_info = NS.decompile_libs(
                tri, out_dir, gh,
                mappings_tsv=Path(args.mappings_tsv) if getattr(args, "mappings_tsv", None) else None,
            )
            total_decomp = sum(d.get("decompiled_count", 0) for d in decompiled_info.values())
            print(f"decompiled   : {total_decomp} JNI function(s) exported to C pseudo-code")
        else:
            print("note         : Ghidra Headless not found. Native C decompilation skipped.")
            print("               To download and set up Ghidra automatically, run:")
            print("                 python jdec.py engines --with-ghidra")
            print("               Or run with --fetch-ghidra / specify path via --ghidra <PATH>.")

    report = out_dir / "native-triage.md"
    NS.write_report(tri, raw.name, report, decompiled_info=decompiled_info)
    print(f"libs      : {len(tri.libs)} extracted -> {out_dir}")
    external = [lib for lib in tri.libs if lib.source]
    if external:
        print(f"external  : {len(external)} lib(s) from "
              f"{len({lib.source for lib in external})} separate artifact(s)")
    for lib in tri.libs:
        extra_msg = f"  ({lib.error})" if lib.error else ""
        print(f"  {lib.rel or lib.name}  {lib.size / 1048576:.1f} MB  {lib.format}"
              f"  exports={len(lib.exports)} jni={len(lib.jni_exports)}{extra_msg}")
    print(f"declared  : {len(tri.native_decl)} native methods "
          f"in {len({c for c, _ in tri.native_decl})} classes (java side)")
    print(f"static    : {len(tri.matched_static())} JNI exports matched 1:1; "
          f"the rest need RegisterNatives analysis (see report)")
    jnic_loaders = tri.jnic_loader_bindings()
    if jnic_loaders:
        print(f"jnic      : {len(jnic_loaders)} $jnicLoader trampoline class(es) mapped")
    print(f"report    : {report}")
    return 0


def cmd_auto(args: argparse.Namespace) -> int:
    from . import pipeline
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file or directory: {raw}")
        return 2

    input_path, tmp = _resolve_input(raw)
    out_dir = Path(args.output) if args.output else raw.parent / (raw.stem + "_auto")
    engines_dir = Path(args.engines_dir)

    try:
        res = pipeline.run_pipeline(
            target=input_path,
            out_dir=out_dir,
            engines_dir=engines_dir,
            mc_version=args.mc_version,
            mapping_set=args.mapping_set,
            mappings_file=Path(args.mappings) if args.mappings else None,
            no_deflat=args.no_deflat,
            no_recover=args.no_recover,
            allow_replay=getattr(args, "allow_replay", False),
            no_sandbox=getattr(args, "no_sandbox", False),
            strict=getattr(args, "strict", False),
            with_stubs=getattr(args, "with_stubs", True),
            no_natives=args.no_natives,
            no_analyze=args.no_analyze,
            jobs=args.jobs,
            timeout=args.timeout,
            verify_all=args.verify_all,
            launch_web=args.web,
            web_port=args.port,
            clean_work=args.clean_work,
            export_project=getattr(args, "export_project", False),
            compile_verify=getattr(args, "compile", False),
            cp=getattr(args, "cp", "") or "",
            cp_file=Path(args.cp_file) if getattr(args, "cp_file", None) else None,
        )
        return res.exit_code
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
