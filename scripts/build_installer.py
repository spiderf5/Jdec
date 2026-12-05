"""Compile standalone Windows GUI Setup (.exe) and Uninstaller using built-in .NET Framework."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from jdec import __version__


def find_csc() -> Path:
    """Locate Microsoft .NET Framework 4.x C# compiler."""
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    candidates = [
        windir / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe",
        windir / "Microsoft.NET" / "Framework" / "v4.0.30319" / "csc.exe",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError("Could not locate .NET Framework csc.exe")


def _framework_ref(csc_path: Path, dll_name: str) -> str:
    return str(csc_path.parent / dll_name)


def _write_build_meta(dest: Path, version: str) -> Path:
    safe_ver = version.replace('"', "")
    content = (
        "namespace JdecInstaller\n"
        "{\n"
        "    internal static class BuildMeta\n"
        "    {\n"
        f'        public const string Version = "{safe_ver}";\n'
        "    }\n"
        "}\n"
    )
    dest.write_text(content, encoding="utf-8")
    return dest


def build_installer(zip_path: Path, out_exe: Path, work_dir: Path,
                    ico_path: Path | None = None,
                    license_path: Path | None = None) -> Path:
    """Compile Uninstall.exe and embed payload zip into Setup .exe."""
    csc = find_csc()
    work_dir.mkdir(parents=True, exist_ok=True)
    out_exe.parent.mkdir(parents=True, exist_ok=True)

    if not zip_path.is_file():
        raise FileNotFoundError(f"Missing portable zip payload: {zip_path}")

    if license_path is None:
        license_path = ROOT / "LICENSE"
    if not license_path.is_file():
        license_path = work_dir / "license_fallback.txt"
        license_path.write_text("MIT License", encoding="utf-8")

    meta_cs = _write_build_meta(work_dir / "BuildMeta.cs", __version__)
    uninst_cs = ROOT / "installer" / "JdecUninstall.cs"
    setup_cs = ROOT / "installer" / "JdecSetup.cs"
    uninst_exe = work_dir / "Uninstall.exe"

    icon_arg = [f"/win32icon:{ico_path}"] if ico_path and ico_path.is_file() else []

    uninst_cmd = [
        str(csc),
        "/nologo",
        "/optimize+",
        "/target:winexe",
        "/platform:anycpu",
        f"/out:{uninst_exe}",
        f"/r:{_framework_ref(csc, 'System.Windows.Forms.dll')}",
        f"/r:{_framework_ref(csc, 'System.Drawing.dll')}",
        *icon_arg,
        str(uninst_cs),
    ]
    subprocess.run(uninst_cmd, check=True)

    setup_cmd = [
        str(csc),
        "/nologo",
        "/optimize+",
        "/target:winexe",
        "/platform:anycpu",
        f"/out:{out_exe}",
        f"/r:{_framework_ref(csc, 'System.Windows.Forms.dll')}",
        f"/r:{_framework_ref(csc, 'System.Drawing.dll')}",
        f"/r:{_framework_ref(csc, 'System.IO.Compression.dll')}",
        f"/r:{_framework_ref(csc, 'System.IO.Compression.FileSystem.dll')}",
        f"/resource:{zip_path},jdec_payload.zip",
        f"/resource:{uninst_exe},jdec_uninstall.exe",
        f"/resource:{license_path},jdec_license.txt",
        *icon_arg,
        str(meta_cs),
        str(setup_cs),
    ]
    subprocess.run(setup_cmd, check=True)
    return out_exe


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build standalone Windows GUI installer .exe")
    ap.add_argument("--zip", default=str(ROOT / "dist_desktop" / f"Jdec-{__version__}-win64.zip"))
    ap.add_argument("--out", default=str(ROOT / "dist_desktop" / f"JdecSetup-{__version__}-win64.exe"))
    ap.add_argument("--work-dir", default=str(ROOT / "build_desktop" / "installer"))
    ap.add_argument("--icon", default=str(ROOT / "build_desktop" / "jdec.ico"))
    args = ap.parse_args(argv)

    ico = Path(args.icon) if args.icon and Path(args.icon).is_file() else None
    built = build_installer(
        zip_path=Path(args.zip).resolve(),
        out_exe=Path(args.out).resolve(),
        work_dir=Path(args.work_dir).resolve(),
        ico_path=ico,
    )
    print(f"Windows installer ready: {built} ({built.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
