#!/usr/bin/env python3
"""Build a standalone Windows desktop bundle (Jdec.exe + trimmed JDK + engines).

Produces a self-contained portable directory under ``dist_desktop/Jdec/`` and a
redistributable ``.zip`` archive so users can double-click ``Jdec.exe`` or drop a
``.jar`` file onto it without installing Python or a JDK first.
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from jdec import engines as EN  # noqa: E402
from jdec._version import __version__  # noqa: E402

_JLINK_MODULES = ",".join([
    "java.base",
    "java.compiler",
    "java.desktop",
    "java.instrument",
    "java.logging",
    "java.management",
    "java.naming",
    "java.net.http",
    "java.scripting",
    "java.sql",
    "java.xml",
    "jdk.compiler",
    "jdk.crypto.ec",
    "jdk.jdeps",
    "jdk.unsupported",
    "jdk.zipfs",
])


def _write_jdec_ico(dest: Path) -> Path:
    """Write a crisp 32x32 RGBA Windows .ico icon using pure stdlib (no Pillow)."""
    w, h = 32, 32
    bg = (17, 24, 39, 255)
    border = (77, 141, 255, 255)
    fg = (242, 247, 255, 255)
    accent = (86, 182, 194, 255)

    # 7x9 pixel "J" glyph bitmap scaled cleanly inside the 32x32 frame
    glyph = [
        "  11111",
        "     11",
        "     11",
        "     11",
        "     11",
        "1    11",
        "1    11",
        " 11111 ",
    ]
    pixels = bytearray()
    for y_inv in range(h):
        y = h - 1 - y_inv
        for x in range(w):
            r, g, b, a = bg
            if x in (1, w - 2) or y in (1, h - 2):
                r, g, b, a = border
            elif 4 <= y <= 6 and 5 <= x <= 26:
                r, g, b, a = accent
            gx = (x - 9) // 2
            gy = (y - 8) // 2
            if 0 <= gy < len(glyph) and 0 <= gx < len(glyph[gy]) and glyph[gy][gx] == "1":
                r, g, b, a = fg
            pixels.extend((b, g, r, a))

    and_mask = b"\x00" * ((w // 8) * h)
    bmp_header = struct.pack(
        "<IIIHHIIIIII",
        40, w, h * 2, 1, 32, 0, len(pixels) + len(and_mask), 0, 0, 0, 0,
    )
    img_data = bmp_header + bytes(pixels) + and_mask
    ico_dir = struct.pack("<HHH", 0, 1, 1)
    ico_entry = struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(img_data), 6 + 16)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(ico_dir + ico_entry + img_data)
    return dest


def _ensure_pyinstaller(build_venv: Path) -> Path:
    py_exe = build_venv / ("Scripts" if os.name == "nt" else "bin") / (
        "python.exe" if os.name == "nt" else "python"
    )
    if not py_exe.is_file():
        print(f"[1/5] Creating build venv at {build_venv} ...")
        venv.create(build_venv, with_pip=True)
    chk = subprocess.run([str(py_exe), "-c", "import PyInstaller"], capture_output=True)
    if chk.returncode != 0:
        print("[1/5] Installing PyInstaller into build venv ...")
        subprocess.run([str(py_exe), "-m", "pip", "install", "--quiet", "pyinstaller"], check=True)
    print("[1/5] Installing jdec package into build venv ...")
    subprocess.run([str(py_exe), "-m", "pip", "install", "--quiet", "--no-deps", str(ROOT)], check=True)
    return py_exe


def _build_trimmed_jdk(jdk_out: Path) -> bool:
    java = EN.find_java()
    if not java:
        print("  ! No JDK found; skipping bundled runtime/jdk")
        return False
    jlink = Path(java).with_name("jlink.exe" if os.name == "nt" else "jlink")
    if not jlink.is_file():
        print(f"  ! jlink not found next to {java}; skipping trimmed JDK")
        return False
    if jdk_out.exists():
        shutil.rmtree(jdk_out)
    jdk_out.parent.mkdir(parents=True, exist_ok=True)
    print(f"[3/5] Building trimmed JDK 21 runtime via {jlink} ...")
    subprocess.run([
        str(jlink),
        "--add-modules", _JLINK_MODULES,
        "--strip-debug",
        "--no-man-pages",
        "--no-header-files",
        "--compress", "zip-6",
        "--output", str(jdk_out),
    ], check=True)
    return True


def _copy_engines(src_engines: Path, dest_engines: Path) -> bool:
    print(f"[4/5] Bundling SHA256-verified engines from {src_engines} ...")
    dest_engines.mkdir(parents=True, exist_ok=True)
    bundle = EN.verify_bundle(src_engines)
    if not bundle["ok"]:
        print(f"  ! Engine bundle incomplete/unverified in {src_engines}: {bundle['files']}")
        return False
    for fname in bundle["files"]:
        shutil.copy2(src_engines / fname, dest_engines / fname)
    bridge_cls = src_engines / "bridge" / "ProcyonBridge.class"
    if bridge_cls.is_file():
        (dest_engines / "bridge").mkdir(parents=True, exist_ok=True)
        shutil.copy2(bridge_cls, dest_engines / "bridge" / "ProcyonBridge.class")
    return True


def _zip_dir(src_dir: Path, zip_path: Path) -> Path:
    print(f"[5/5] Creating portable archive {zip_path} ...")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for f in sorted(src_dir.rglob("*")):
            if f.is_file():
                z.write(f, f"{src_dir.name}/{f.relative_to(src_dir).as_posix()}")
    return zip_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build standalone jdec Desktop .exe package")
    ap.add_argument("--out-dir", default=str(ROOT / "dist_desktop"))
    ap.add_argument("--work-dir", default=str(ROOT / "build_desktop"))
    ap.add_argument("--build-venv", default=str(Path(os.environ.get("TEMP", ".")) / "jdec_pyinstaller_venv"))
    ap.add_argument("--no-jdk", action="store_true", help="omit jlink trimmed JDK")
    ap.add_argument("--no-engines", action="store_true", help="omit pre-bundled engine jars")
    ap.add_argument("--installer", action="store_true",
                    help="build standalone Windows Setup .exe (Inno Setup or built-in .NET compiler)")
    ap.add_argument("--sign-pfx", default=None,
                    help="optional PFX certificate path for Authenticode signing")
    ap.add_argument("--sign-pass", default="", help="optional PFX password")
    ap.add_argument("--sign-thumbprint", default=None,
                    help="optional CurrentUser/LocalMachine certificate thumbprint for Authenticode signing")
    ap.add_argument("--sign-timestamp", default="http://timestamp.digicert.com",
                    help="RFC3161/Authenticode timestamp server URL (empty to omit)")
    args = ap.parse_args(argv)

    out_dir = Path(args.out_dir).resolve()
    work_dir = Path(args.work_dir).resolve()
    build_venv = Path(args.build_venv).resolve()
    app_dir = out_dir / "Jdec"
    if app_dir.exists():
        for locked_probe in (app_dir / "Jdec.exe", *app_dir.glob("_internal/python3*.dll")):
            if locked_probe.is_file():
                try:
                    with locked_probe.open("r+b"):
                        pass
                except PermissionError as exc:
                    raise RuntimeError(
                        f"Cannot replace {app_dir}: {locked_probe.name} is in use by a running Jdec process. "
                        "Close Jdec.exe first or specify a different --out-dir."
                    ) from exc
        shutil.rmtree(app_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    py_exe = _ensure_pyinstaller(build_venv)
    ico_path = _write_jdec_ico(work_dir / "jdec.ico")

    print(f"[2/5] Freezing jdec {__version__} desktop executable ...")
    sep = ";" if os.name == "nt" else ":"
    # Run PyInstaller from work_dir (never repo root) so `jdec.py` at repo root
    # does not shadow the real `src/jdec` package during --collect-submodules.
    pyi_cmd = [
        str(py_exe), "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--name", "Jdec",
        "--windowed",
        "--icon", str(ico_path),
        "--distpath", str(out_dir),
        "--workpath", str(work_dir / "pyi_work"),
        "--specpath", str(work_dir),
        "--paths", str(ROOT / "src"),
        "--collect-submodules", "jdec",
        "--collect-data", "jdec",
        "--add-data", f"{ROOT / 'THIRD_PARTY_LICENSES.txt'}{sep}.",
        "--add-data", f"{ROOT / 'LICENSE'}{sep}.",
        str(ROOT / "scripts" / "desktop_entry.py"),
    ]
    pyi_env = os.environ.copy()
    pyi_env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run(pyi_cmd, cwd=str(work_dir), env=pyi_env, check=True)
    if not (app_dir / "_internal" / "jdec" / "web_assets" / "index.html").is_file():
        raise RuntimeError("Frozen bundle is missing _internal/jdec/web_assets/index.html")

    for doc_name in ("LICENSE", "THIRD_PARTY_LICENSES.txt", "README.md"):
        src_doc = ROOT / doc_name
        if src_doc.is_file():
            shutil.copy2(src_doc, app_dir / doc_name)

    if not args.no_jdk:
        _build_trimmed_jdk(app_dir / "runtime" / "jdk")
    if not args.no_engines:
        _copy_engines(ROOT / "engines", app_dir / "engines")

    if args.sign_pfx or args.sign_thumbprint:
        _sign_executables(
            [app_dir / "Jdec.exe"],
            pfx=args.sign_pfx,
            password=args.sign_pass,
            thumbprint=args.sign_thumbprint,
            timestamp_url=args.sign_timestamp,
        )

    zip_path = _zip_dir(app_dir, out_dir / f"Jdec-{__version__}-win64.zip")

    installer_path: Path | None = None
    if args.installer:
        iscc = shutil.which("iscc") or r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
        if Path(iscc).is_file():
            subprocess.run([str(iscc), f"/DMyAppVersion={__version__}",
                            str(ROOT / "installer" / "jdec.iss")], check=True)
            cand = out_dir / f"JdecSetup-{__version__}-win64.exe"
            if cand.is_file():
                installer_path = cand
        else:
            scripts_dir = str(Path(__file__).resolve().parent)
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            from build_installer import build_installer as _build_net_installer
            installer_path = _build_net_installer(
                zip_path=zip_path,
                out_exe=out_dir / f"JdecSetup-{__version__}-win64.exe",
                work_dir=work_dir / "installer",
                ico_path=ico_path,
                license_path=ROOT / "LICENSE",
            )
            print(f"  + Windows Setup executable ready: {installer_path}")
        if installer_path is not None and installer_path.is_file() \
                and (args.sign_pfx or args.sign_thumbprint):
            _sign_executables(
                [installer_path],
                pfx=args.sign_pfx,
                password=args.sign_pass,
                thumbprint=args.sign_thumbprint,
                timestamp_url=args.sign_timestamp,
            )

    exe_path = app_dir / ("Jdec.exe" if os.name == "nt" else "Jdec")
    print(f"\nDesktop bundle ready:\n  exe      : {exe_path}\n  zip      : {zip_path}")
    if installer_path is not None:
        print(f"  installer: {installer_path}")
    return 0 if exe_path.is_file() else 1


def _find_signtool() -> str | None:
    st = shutil.which("signtool") or shutil.which("signtool.exe")
    if st:
        return st
    kits = Path(r"C:\Program Files (x86)\Windows Kits\10\bin")
    if kits.is_dir():
        cands = sorted(kits.glob("*/x64/signtool.exe"), reverse=True)
        if cands:
            return str(cands[0])
    return None


def _sign_executables(paths: list[Path], *, pfx: str | None = None,
                      password: str = "", thumbprint: str | None = None,
                      timestamp_url: str = "") -> None:
    signtool = _find_signtool()
    targets = [p for p in paths if p.is_file()]
    if not targets:
        return
    if signtool:
        for target in targets:
            cmd = [signtool, "sign", "/fd", "SHA256"]
            if pfx:
                cmd += ["/f", pfx]
                if password:
                    cmd += ["/p", password]
            elif thumbprint:
                cmd += ["/sha1", thumbprint]
            if timestamp_url:
                cmd += ["/tr", timestamp_url, "/td", "SHA256"]
            cmd.append(str(target))
            subprocess.run(cmd, check=True)
        return

    # Fallback on Windows without Windows SDK signtool.exe: PowerShell Set-AuthenticodeSignature
    ps_script = (
        "$ErrorActionPreference = 'Stop'; "
        "$pfx = $env:JDEC_SIGN_PFX; $pwd = $env:JDEC_SIGN_PASS; "
        "$tp = $env:JDEC_SIGN_TP; $ts = $env:JDEC_SIGN_TS; "
        "if ($pfx) { "
        "  if ($pwd) { $sec = ConvertTo-SecureString -String $pwd -AsPlainText -Force; "
        "    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfx, $sec) } "
        "  else { $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfx) } "
        "} elseif ($tp) { "
        "  $cert = Get-ChildItem Cert:\\CurrentUser\\My\\$tp, Cert:\\LocalMachine\\My\\$tp -ErrorAction SilentlyContinue | Select-Object -First 1 "
        "} else { throw 'No signing certificate specified' } "
        "if (-not $cert) { throw 'Signing certificate not found' } "
        "foreach ($f in ($env:JDEC_SIGN_FILES -split ';')) { "
        "  if (-not $f) { continue } "
        "  $params = @{ FilePath = $f; Certificate = $cert; HashAlgorithm = 'SHA256' }; "
        "  if ($ts) { $params['TimestampServer'] = $ts } "
        "  $res = Set-AuthenticodeSignature @params; "
        "  if ($res.Status -eq 'HashMismatch') { throw ('HashMismatch signing ' + $f) } "
        "}"
    )
    env = os.environ.copy()
    env["JDEC_SIGN_PFX"] = pfx or ""
    env["JDEC_SIGN_PASS"] = password or ""
    env["JDEC_SIGN_TP"] = thumbprint or ""
    env["JDEC_SIGN_TS"] = timestamp_url or ""
    env["JDEC_SIGN_FILES"] = ";".join(str(p) for p in targets)
    subprocess.run(["powershell", "-NoProfile", "-Command", ps_script],
                   env=env, check=True)


if __name__ == "__main__":
    raise SystemExit(main())
