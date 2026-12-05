#!/usr/bin/env python3
"""Reproducible public ProGuard-obfuscated corpus lane for third-party verification.

Runs jdec's verification chain (probe, deflat, reasons, ircheck, verify, behave
--engine both, negative control) against ``corpora/public/public-lane-proguard.jar``,
a compact MIT-licensed Java library built from ``corpora/public/src`` and
obfuscated with a fixed ProGuard 7.6.1 configuration.

Use ``--rebuild`` to recompile from Java source and re-run SHA-256 verified
ProGuard 7.6.1 from Maven Central, proving the binary matches source + config.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DIR = ROOT / "corpora" / "public"
SRC_DIR = CORPUS_DIR / "src"
PROGUARD_CFG = CORPUS_DIR / "proguard.pro"
OBF_JAR = CORPUS_DIR / "public-lane-proguard.jar"
MAPPING_TXT = CORPUS_DIR / "mapping.txt"

_MAVEN = "https://repo1.maven.org/maven2"
PROGUARD_ARTIFACTS: list[tuple[str, str, str]] = [
    (
        "proguard-base-7.6.1.jar",
        "com/guardsquare/proguard-base/7.6.1/proguard-base-7.6.1.jar",
        "c2650e666c3443781dc5e9eaee5de8721593f00be44e9d87cec761406357c770",
    ),
    (
        "proguard-core-9.1.7.jar",
        "com/guardsquare/proguard-core/9.1.7/proguard-core-9.1.7.jar",
        "db06fa9f6b43bb7d386420f854f41aa55a11023de36bad68e043c3ac3f33b8d5",
    ),
    (
        "kotlin-stdlib-2.1.0.jar",
        "org/jetbrains/kotlin/kotlin-stdlib/2.1.0/kotlin-stdlib-2.1.0.jar",
        "d6f91b7b0f306cca299fec74fb7c34e4874d6f5ec5b925a0b4de21901e119c3f",
    ),
    (
        "gson-2.11.0.jar",
        "com/google/code/gson/gson/2.11.0/gson-2.11.0.jar",
        "57928d6e5a6edeb2abd3770a8f95ba44dce45f3b23b7a9dc2b309c581552a78b",
    ),
    (
        "log4j-api-2.24.2.jar",
        "org/apache/logging/log4j/log4j-api/2.24.2/log4j-api-2.24.2.jar",
        "0ca3ecbd4c315bdd5f2ef6af127712df718c78334cce5bf6fb7b4aa17fdab126",
    ),
    (
        "log4j-core-2.24.2.jar",
        "org/apache/logging/log4j/log4j-core/2.24.2/log4j-core-2.24.2.jar",
        "7a7b90db866c86a1093b3fde758ca28398ebb2a533da0d79a30cc0a78506b9df",
    ),
    (
        "json-20231013.jar",
        "org/json/json/20231013/json-20231013.jar",
        "0f18192df289114e17aa1a0d0a7f8372cc9f5c7e4f7e39adcf8906fe714fa7d3",
    ),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_checked(url: str, expected_sha256: str, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and _sha256_file(dest) == expected_sha256:
        return dest
    last_err: Exception | None = None
    data = b""
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=45) as resp:
                data = resp.read()
            break
        except Exception as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(1.0)
    else:
        raise RuntimeError(f"failed to download {url}: {last_err}")
    got = hashlib.sha256(data).hexdigest()
    if got != expected_sha256:
        raise RuntimeError(f"sha256 mismatch for {dest.name}: {got} != {expected_sha256}")
    dest.write_bytes(data)
    return dest


def rebuild_corpus(proguard_cache: Path | None = None) -> Path:
    """Compile corpora/public/src and obfuscate with pinned ProGuard 7.6.1."""
    sys.path.insert(0, str(ROOT / "src"))
    from jdec import toolchain as TC

    java_exe = TC.require_java("running ProGuard")
    javac_exe = TC.require_javac("compiling public corpus")
    jmod = Path(java_exe).resolve().parent.parent / "jmods" / "java.base.jmod"
    if not jmod.is_file():
        raise FileNotFoundError(f"Missing java.base.jmod next to {java_exe}")

    cache = proguard_cache or (Path(tempfile.gettempdir()) / "jdec_proguard_761")
    cp = [
        str(_download_checked(f"{_MAVEN}/{rel}", digest, cache / name))
        for name, rel, digest in PROGUARD_ARTIFACTS
    ]

    with tempfile.TemporaryDirectory(prefix="jdec_pub_build_") as td:
        tmp = Path(td)
        cls_dir = tmp / "cls"
        cls_dir.mkdir()
        srcs = [str(p) for p in sorted(SRC_DIR.rglob("*.java"))]
        subprocess.run([javac_exe, "--release", "8", "-d", str(cls_dir)] + srcs, check=True)
        raw_jar = tmp / "raw.jar"
        with zipfile.ZipFile(raw_jar, "w", zipfile.ZIP_DEFLATED) as zf:
            for cls in sorted(cls_dir.rglob("*.class")):
                zf.write(cls, cls.relative_to(cls_dir).as_posix())
        subprocess.run([
            java_exe,
            "-cp", os.pathsep.join(cp),
            "proguard.ProGuard",
            f"@{PROGUARD_CFG}",
            "-injars", str(raw_jar),
            "-outjars", str(OBF_JAR),
            "-libraryjars", f"{jmod}(!**.jar;!module-info.class)",
            "-printmapping", str(MAPPING_TXT),
        ], check=True)
    return OBF_JAR


def _jdec_env() -> dict[str, str]:
    env = os.environ.copy()
    src_str = str(ROOT / "src")
    prev = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_str}{os.pathsep}{prev}" if prev else src_str
    return env


def _run_jdec(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "jdec", *args],
        cwd=str(ROOT),
        env=_jdec_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _tamper_constant(src_jar: Path, dest_jar: Path, candidate_classes: set[str]) -> bool:
    """Create a negative-control jar by mutating CP integer constants in rewritten classes."""
    sys.path.insert(0, str(ROOT / "src"))
    from jdec import classfile as CF

    target_entries = {f"{c}.class" for c in candidate_classes}
    mutated = False
    with zipfile.ZipFile(src_jar) as zin, zipfile.ZipFile(dest_jar, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename in target_entries:
                cf = CF.parse(data)
                cls_changed = False
                for idx in range(1, len(cf.cp)):
                    entry = cf.cp[idx]
                    if entry and entry[0] == CF.C_INTEGER:
                        val = int.from_bytes(entry[1][0], "big", signed=True)
                        new_val = val ^ 1
                        cf.cp[idx] = (CF.C_INTEGER, [new_val.to_bytes(4, "big", signed=True)])
                        cls_changed = True
                        mutated = True
                if cls_changed:
                    data = cf.serialize()
            zout.writestr(info.filename, data)
    return mutated


def _parse_union(stdout: str) -> dict[str, int | float | None]:
    def _pair(pat: str) -> tuple[int | None, int | None, float | None]:
        m = re.search(pat, stdout, re.MULTILINE)
        if not m:
            return None, None, None
        return int(m.group(1)), int(m.group(2)), float(m.group(3))

    u_j, u_t, u_p = _pair(r"^union\s*:\s*(\d+)/(\d+)\s+judged.*?->\s*([\d.]+)%")
    n_j, _, n_p = _pair(r"^union nodeny\s*:\s*(\d+)/(\d+).*?->\s*([\d.]+)%")
    v_j, _, v_p = _pair(r"^union value\s*:\s*(\d+)/(\d+).*?->\s*([\d.]+)%")
    m_diff = re.search(r"^diff\s*:\s*(\d+)\s*$", stdout, re.MULTILINE)
    return {
        "judged": u_j,
        "total": u_t,
        "judged_pct": u_p,
        "nodeny": n_j,
        "nodeny_pct": n_p,
        "value": v_j,
        "value_pct": v_p,
        "interp_diff": int(m_diff.group(1)) if m_diff else None,
    }


def run_lane(json_out: Path | None = None) -> int:
    """Run all jdec gates on the public ProGuard corpus and return 0 on full pass."""
    if not OBF_JAR.is_file():
        raise FileNotFoundError(f"Missing {OBF_JAR}; pass --rebuild to generate it")

    with tempfile.TemporaryDirectory(prefix="jdec_pub_lane_") as td:
        tmp = Path(td)
        deflat_jar = tmp / "deflat.jar"
        rw_txt = tmp / "rewritten.txt"

        probe_p = _run_jdec("probe", str(OBF_JAR), check=True)
        deflat_p = _run_jdec("deflat", str(OBF_JAR), "-o", str(deflat_jar),
                             "--rewritten", str(rw_txt), check=True)
        rw_lines = [ln for ln in rw_txt.read_text(encoding="utf-8").splitlines() if ln.strip()]
        rw_classes = {ln.split("\t", 1)[0] for ln in rw_lines}

        reasons_p = _run_jdec("reasons", str(OBF_JAR), check=True)
        ircheck_p = _run_jdec("ircheck", str(deflat_jar), check=True)
        verify_orig = _run_jdec("verify", str(OBF_JAR), check=True)
        verify_rw = _run_jdec("verify", str(deflat_jar), "--cp", str(OBF_JAR),
                              "--focus", str(rw_txt), check=True)
        behave_json = tmp / "behave.json"
        behave_p = _run_jdec(
            "behave", str(OBF_JAR), str(deflat_jar),
            "--derive", "--from", str(rw_txt), "--execute", "--engine", "both",
            "--json", str(behave_json), check=True,
        )
        behave_data = json.loads(behave_json.read_text(encoding="utf-8"))
        union = _parse_union(behave_p.stdout)

        neg_ok = False
        neg_jar = tmp / "neg_ctrl.jar"
        if rw_classes and _tamper_constant(deflat_jar, neg_jar, rw_classes):
            neg_p = _run_jdec(
                "behave", str(OBF_JAR), str(neg_jar),
                "--derive", "--from", str(rw_txt), "--execute", "--engine", "both",
                check=False,
            )
            neg_ok = neg_p.returncode == 1

        total_diffs = len(behave_data.get("diffs") or []) + (union.get("interp_diff") or 0)
        report = {
            "corpus": str(OBF_JAR.relative_to(ROOT).as_posix()),
            "corpus_sha256": _sha256_file(OBF_JAR),
            "rewritten_methods": len(rw_lines),
            "ircheck_rc": ircheck_p.returncode,
            "verify_orig_rc": verify_orig.returncode,
            "verify_rewritten_rc": verify_rw.returncode,
            "reasons_rc": reasons_p.returncode,
            "behave": behave_data,
            "union": union,
            "total_diffs": total_diffs,
            "negative_control_diff_detected": neg_ok,
            "probe_stdout": probe_p.stdout.strip(),
            "deflat_stdout": deflat_p.stdout.strip(),
            "behave_stdout": behave_p.stdout.strip(),
        }
        if json_out is not None:
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

        print(f"corpus    : {report['corpus']} ({OBF_JAR.stat().st_size} B, sha256={report['corpus_sha256'][:12]}...)")
        print(f"rewritten : {len(rw_lines)} method(s)")
        print(f"ircheck   : rc={ircheck_p.returncode}  verify(orig/rw)={verify_orig.returncode}/{verify_rw.returncode}  reasons={reasons_p.returncode}")
        print(f"behave    : judged={union.get('judged')}/{union.get('total')} ({union.get('judged_pct')}%)  value={union.get('value')} ({union.get('value_pct')}%)  diffs={total_diffs}")
        print(f"neg. ctrl : {'DIFF detected' if neg_ok else 'MISSED'}")

        ok = (
            len(rw_lines) > 0
            and ircheck_p.returncode == 0
            and verify_orig.returncode == 0
            and verify_rw.returncode == 0
            and reasons_p.returncode == 0
            and total_diffs == 0
            and (union.get("judged") or 0) > 0
            and neg_ok
        )
        return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rebuild", action="store_true",
                    help="recompile from source and re-run SHA-256 verified ProGuard 7.6.1")
    ap.add_argument("--json", default=None, help="optional JSON output path")
    args = ap.parse_args(argv)
    if args.rebuild:
        rebuild_corpus()
    return run_lane(Path(args.json) if args.json else None)


if __name__ == "__main__":
    raise SystemExit(main())
