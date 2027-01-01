"""Native-library triage: extract shipped libs and read PE / ELF / Mach-O export tables.

jdec 的字节码侧到此为止（native 方法体不在 class 文件里），这个模块把
"711 个方法在 DLL/.so/.dylib 里"变成可执行的下一步：提取库、列出 JNI 导出符号、
识别静态注册与 RegisterNatives 动态注册表，输出给 Ghidra/IDA 分析师的任务清单。
只解析、不执行目标代码——与 jdec 其余部分同一纪律。

二进制解析核心已拆至 `native_parsers.py`、JNIC LZMA2 静态解包已拆至
`native_jnic.py`，本模块保持统一协调接口并向下兼容全部导出符号。
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .native_jnic import (
    _JNIC_MAX_CONTAINER_BYTES,
    _NATIVE_FMT_EXTS,
    _decompress_raw_lzma2,
    _extract_jnic_lzma2_libs,
    _inspect_jnic_loader,
    iter_jnic_container_libs,
)
from .native_parsers import (
    _MACHO_FAT_MAGICS,
    _MACHO_THIN_MAGICS,
    _UNSAFE_SEG,
    NATIVE_EXTS,
    NativeLib,
    _dedup_rel_path,
    _lib_from_bytes,
    _macho_thin_slices,
    _parse_elf_dynamic_segment,
    _parse_macho_thin,
    _read_uleb128,
    _rva_to_offset,
    _safe_member_name,
    _validated_native_format,
    _walk_macho_export_trie,
    detect_format,
    parse_elf_exports,
    parse_macho_exports,
    parse_pe_exports,
    scan_binary_jni_descriptors,
    scan_binary_register_natives,
    scan_register_natives_c,
    scan_reverse_jni_c,
    scan_strings,
)

__all__ = [
    "NATIVE_EXTS",
    "NativeLib",
    "Triage",
    "_JNIC_MAX_CONTAINER_BYTES",
    "_NATIVE_FMT_EXTS",
    "_MACHO_FAT_MAGICS",
    "_MACHO_THIN_MAGICS",
    "_UNSAFE_SEG",
    "_decompress_raw_lzma2",
    "_dedup_rel_path",
    "_extract_jnic_lzma2_libs",
    "_inspect_jnic_loader",
    "_jni_escape",
    "_jni_mangle",
    "_lib_from_bytes",
    "_macho_thin_slices",
    "_parse_elf_dynamic_segment",
    "_parse_macho_thin",
    "_read_uleb128",
    "_rva_to_offset",
    "_safe_member_name",
    "_validated_native_format",
    "_walk_macho_export_trie",
    "add_libs",
    "decompile_libs",
    "detect_format",
    "extract_libs",
    "iter_jnic_container_libs",
    "parse_elf_exports",
    "parse_macho_exports",
    "parse_pe_exports",
    "scan_binary_jni_descriptors",
    "scan_binary_register_natives",
    "scan_register_natives_c",
    "scan_reverse_jni_c",
    "scan_strings",
    "triage",
    "triage_raw",
    "write_ghidra_annotation_script",
    "write_report",
]


def _jni_escape(text: str, *, slash_to_underscore: bool = True) -> str:
    """Escape a class, method, or parameter slice per the JNI specification."""
    out: list[str] = []
    for ch in text:
        if ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        elif slash_to_underscore and ch == "/":
            out.append("_")
        elif not (ch.isascii() and ch.isalnum()):
            out.append(f"_0{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _jni_mangle(cls: str, meth: str, desc: str | None = None) -> str:
    """Build the short or overloaded (`__<params>`) JNI C symbol name."""
    base = f"Java_{_jni_escape(cls)}_{_jni_escape(meth, slash_to_underscore=False)}"
    if desc is None or "(" not in desc or ")" not in desc:
        return base
    params = desc[desc.index("(") + 1:desc.index(")")]
    return f"{base}__{_jni_escape(params)}"


@dataclass
class Triage:
    libs: list[NativeLib]
    native_decl: list[tuple[str, str]] = field(default_factory=list)
    native_decl_sigs: list[tuple[str, str, str]] = field(default_factory=list)
    unreadable_classes: int = 0

    def _decl_entries(self) -> list[tuple[str, str, str | None]]:
        if self.native_decl_sigs:
            return [(c, m, d) for c, m, d in self.native_decl_sigs]
        return [(c, m, None) for c, m in self.native_decl]

    def _overload_counts(self) -> dict[tuple[str, str], int]:
        counts: dict[tuple[str, str], int] = {}
        for cls, meth, _ in self._decl_entries():
            counts[(cls, meth)] = counts.get((cls, meth), 0) + 1
        return counts

    def matched_static(self) -> set[str]:
        """JNI-exported symbol names that correspond to declared methods (short or overloaded)."""
        if not self.libs:
            return set()
        exported = set().union(*[set(l.jni_exports) for l in self.libs])
        want: set[str] = set()
        overloads = self._overload_counts()
        for cls, meth, desc in self._decl_entries():
            short_sym = _jni_mangle(cls, meth)
            if desc is not None:
                long_sym = _jni_mangle(cls, meth, desc)
                if long_sym in exported:
                    want.add(long_sym)
                    continue
                if overloads.get((cls, meth), 1) == 1 and short_sym in exported:
                    want.add(short_sym)
            elif short_sym in exported:
                want.add(short_sym)
            else:
                prefix = short_sym + "__"
                want.update(s for s in exported if s.startswith(prefix))
        return want

    def matched_static_details(self) -> list[dict]:
        """Detailed static JNI bindings including descriptor/overload metadata."""
        out: list[dict] = []
        overloads = self._overload_counts()
        lib_sets = [(lib.name, set(lib.jni_exports)) for lib in self.libs]
        for cls, meth, desc in self._decl_entries():
            short_sym = _jni_mangle(cls, meth)
            long_sym = _jni_mangle(cls, meth, desc) if desc is not None else None
            for lib_name, exps in lib_sets:
                if long_sym and long_sym in exps:
                    out.append({
                        "class": cls, "method": meth, "desc": desc,
                        "symbol": long_sym, "lib": lib_name, "overloaded": True,
                    })
                    break
                if (desc is None or overloads.get((cls, meth), 1) == 1) and short_sym in exps:
                    out.append({
                        "class": cls, "method": meth, "desc": desc,
                        "symbol": short_sym, "lib": lib_name, "overloaded": False,
                    })
                    break
        return out

    def matched_dynamic(self) -> list[dict]:
        """Dynamically registered methods that match declared native methods (with descriptor gating)."""
        out = []
        decls = self._decl_entries()
        for lib in self.libs:
            for dm in lib.dynamic_methods:
                mname = dm.get("name")
                dsig = dm.get("sig")
                for cls, meth, desc in decls:
                    if meth != mname:
                        continue
                    if desc is not None and dsig and desc != dsig:
                        continue
                    out.append({
                        "class": cls, "method": meth, "sig": dsig,
                        "lib": lib.name, "func": dm.get("func"),
                        "sig_matched": (desc is not None and dsig == desc),
                    })
                    break
        return out

    def jnic_loader_bindings(self) -> list[dict]:
        """Link JNIC ``$jnicLoader`` exports to each class's dynamic native targets."""
        decls = self._decl_entries()
        if not decls:
            return []
        by_cls: dict[str, list[tuple[str, str | None]]] = {}
        for cls, meth, desc in decls:
            by_cls.setdefault(cls, []).append((meth, desc))
        static = self.matched_static()
        lib_sets = [(lib.name, set(lib.jni_exports)) for lib in self.libs]
        out: list[dict] = []
        for cls in sorted(by_cls):
            entries = by_cls[cls]
            if not any(m == "$jnicLoader" for m, _ in entries):
                continue
            short_loader = _jni_mangle(cls, "$jnicLoader")
            long_loader = _jni_mangle(cls, "$jnicLoader", "()V")
            matched_sym = short_loader
            matched_lib: str | None = None
            for lib_name, exps in lib_sets:
                if short_loader in exps:
                    matched_sym, matched_lib = short_loader, lib_name
                    break
                if long_loader in exps:
                    matched_sym, matched_lib = long_loader, lib_name
                    break
            targets = sorted({
                f"{m}{d}" if d is not None else m
                for m, d in entries
                if m != "$jnicLoader"
                and _jni_mangle(cls, m) not in static
                and (d is None or _jni_mangle(cls, m, d) not in static)
            })
            out.append({
                "class": cls,
                "loader_symbol": matched_sym,
                "lib": matched_lib,
                "dynamic_targets": targets,
                "has_jnic_clinit": any(m == "$jnicClinit" for m, _ in entries),
            })
        return out


def write_ghidra_annotation_script(tri: Triage, out_file: Path) -> Path:
    """Generate a ready-to-run Ghidra GUI Python script to annotate JNI functions."""
    mappings: list[tuple[str, str, str]] = []
    for cls, meth, desc in tri._decl_entries():
        mappings.append((_jni_mangle(cls, meth), cls, meth))
        if desc is not None:
            mappings.append((_jni_mangle(cls, meth, desc), cls, meth))
    dedup = dict.fromkeys((jni, cls, meth) for jni, cls, meth in mappings)
    jnic_trampolines = {b["loader_symbol"]: b["dynamic_targets"] for b in tri.jnic_loader_bindings()}

    code = [
        "# Ghidra GUI script generated by jdec (native triage)",
        "# In Ghidra: Script Manager -> Run on the active native program",
        "",
        "JNI_BINDINGS = {",
    ]
    for jni, cls, meth in sorted(dedup):
        code.append(f'    "{jni}": ("{cls}", "{meth}"),')
    code += [
        "}",
        "",
        "JNIC_TRAMPOLINES = {",
    ]
    for sym, targets in sorted(jnic_trampolines.items()):
        code.append(f'    "{sym}": {targets!r},')
    code += [
        "}",
        "",
        "def run():",
        "    fm = currentProgram.getFunctionManager()",
        "    count = 0",
        "    for func in fm.getFunctions(True):",
        "        name = func.getName()",
        "        if name in JNI_BINDINGS:",
        "            cls, meth = JNI_BINDINGS[name]",
        "            if name in JNIC_TRAMPOLINES:",
        "                targets = JNIC_TRAMPOLINES[name]",
        '                preview = ", ".join(targets[:6])',
        '                suffix = f" (+{len(targets) - 6} more)" if len(targets) > 6 else ""',
        '                func.setComment(f"JNIC RegisterNatives Trampoline for {cls}: {preview}{suffix}")',
        '                print(f"[jdec] Labeled JNIC trampoline {name} -> {cls} ({len(targets)} target(s))")',
        "            else:",
        '                func.setComment(f"Java Native Binding: {cls}.{meth}()")',
        '                print(f"[jdec] Labeled {name} -> {cls}.{meth}()")',
        "            count += 1",
        '        elif name == "JNI_OnLoad":',
        '            func.setComment("JNI entry point (dynamic registration via RegisterNatives)")',
        '            print("[jdec] Identified JNI_OnLoad entry point")',
        '    print(f"[jdec] Finished: {count} JNI function(s) annotated.")',
        "",
        'if __name__ == "__main__":',
        "    run()",
    ]
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text("\n".join(code) + "\n", encoding="utf-8")
    return out_file


def _iter_extracted_libs(jar: Path, out_dir: Path):
    """Stream native libraries one entry at a time, yielding (jar entry, bytes, on-disk rel)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    used: set[str] = set()
    with zipfile.ZipFile(jar) as zf:
        names = zf.namelist()
        for name in names:
            if not name.lower().endswith(NATIVE_EXTS):
                continue
            data = zf.read(name)
            candidate = _dedup_rel_path(_safe_member_name(name), used)
            dest = out_dir / candidate
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            yield (name, data, candidate)
        yield from _extract_jnic_lzma2_libs(zf, names, out_dir, used)


def extract_libs(jar: Path, out_dir: Path) -> list[tuple[str, bytes, str]]:
    """Extract native libraries, returning (jar entry, bytes, on-disk rel)."""
    return list(_iter_extracted_libs(jar, out_dir))


def triage_raw(path: Path, out_dir: Path) -> Triage:
    """Triage a single raw PE/ELF file (e.g. a DLL dumped by engines/frida)."""
    data = path.read_bytes()
    lib = _lib_from_bytes(path.name, data, "", unknown_error="PE / ELF 以外的格式仅提取不解析")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / path.name).write_bytes(data)
    return Triage(libs=[lib])


def _external_libs(paths: list[Path], out_dir: Path) -> list[NativeLib]:
    """Libraries shipped as separate artifacts (the Maven `natives` classifier)."""
    out: list[NativeLib] = []
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.name.lower().endswith(NATIVE_EXTS):
                    out.append(_lib_from_bytes(child.name, child.read_bytes(), child.name, source=path.name))
            continue
        if path.suffix.lower() in NATIVE_EXTS:
            out.append(_lib_from_bytes(path.name, path.read_bytes(), path.name, source=path.name))
            continue
        try:
            for name, data, rel in _iter_extracted_libs(path, out_dir):
                out.append(_lib_from_bytes(name, data, rel, source=path.name))
        except (OSError, zipfile.BadZipFile):
            continue
    return out


def add_libs(tri: Triage, paths: list[Path], out_dir: Path) -> None:
    """Append libraries shipped as separate artifacts (mutable on `tri`)."""
    tri.libs.extend(_external_libs([Path(p) for p in paths], out_dir))


def triage(jar: Path, out_dir: Path, collect_decl=True, extra_libs: list[Path] | None = None) -> Triage:
    from . import classfile as CF
    tri = Triage(libs=[])
    for name, data, rel in _iter_extracted_libs(jar, out_dir):
        tri.libs.append(_lib_from_bytes(name, data, rel))
    if extra_libs:
        add_libs(tri, extra_libs, out_dir)
    if collect_decl:
        with zipfile.ZipFile(jar) as zf:
            for info in zf.infolist():
                if not info.filename.endswith(".class"):
                    continue
                try:
                    cf = CF.parse(zf.read(info))
                except Exception:
                    tri.unreadable_classes += 1
                    continue
                for m in cf.methods:
                    if m.access_flags & 0x0100:
                        mname = cf.utf8(m.name_index)
                        mdesc = cf.utf8(m.descriptor_index)
                        tri.native_decl.append((cf.name, mname))
                        tri.native_decl_sigs.append((cf.name, mname, mdesc))
    return tri


def decompile_libs(tri: Triage, out_dir: Path, ghidra_home: Path, mappings_tsv: Path | None = None) -> dict:
    """Run Ghidra Headless decompilation for each extracted library."""
    from . import ghidra_engine as GE
    results: dict[str, dict] = {}
    for lib in tri.libs:
        lib_path = out_dir / (lib.rel or lib.name)
        if not lib_path.is_file():
            continue
        lib_out = out_dir / (lib_path.stem + "_decompiled")
        res = GE.decompile_library(ghidra_home, lib_path, lib_out, mappings_tsv=mappings_tsv)
        results[lib.name] = res
        src_dir = lib_out / "src"
        if src_dir.is_dir():
            for c_file in sorted(src_dir.glob("*.c")):
                try:
                    c_txt = c_file.read_text(encoding="utf-8", errors="replace")
                    lib.reverse_jni.extend(scan_reverse_jni_c(c_txt, c_file.name))
                    lib.dynamic_methods.extend(scan_register_natives_c(c_txt, c_file.name))
                except Exception:
                    pass
    return results


def write_report(
    tri: Triage,
    jar_name: str,
    out: Path,
    decompiled_info: dict | None = None,
    ghidra_script: Path | None = None,
) -> None:
    static = tri.matched_static()
    dyn_matched = tri.matched_dynamic()
    dynamic_only = [
        (c, m) for c, m, d in tri._decl_entries()
        if _jni_mangle(c, m) not in static and (d is None or _jni_mangle(c, m, d) not in static)
    ]
    lines = [f"# native-library triage — {jar_name}", ""]
    lines += [
        f"- shipped libraries: {len(tri.libs)}",
        f"- java-side native declarations: {len(tri.native_decl)} (in {len({c for c, _ in tri.native_decl})} classes)",
        f"- statically exported JNI symbols matched: {len(static)}",
        f"- dynamic-registration suspects (no Java_ export): {len(dynamic_only)}",
    ]
    if tri.unreadable_classes:
        lines += [f"- **unreadable classes**: {tri.unreadable_classes} (native declarations inside them are unknown)"]
    if dyn_matched:
        lines += [f"- dynamically registered JNI methods resolved: {len(dyn_matched)}"]
    jnic_loaders = tri.jnic_loader_bindings()
    if jnic_loaders:
        lines += [f"- JNIC ``$jnicLoader`` trampolines detected: {len(jnic_loaders)} class(es)"]
    lines += [""]

    if jnic_loaders:
        lines += ["## JNIC dynamic loader trampolines ($jnicLoader)", ""]
        lines += ["| Java Class | Loader Export | Native Library | Dynamic Native Targets |",
                  "| :--- | :--- | :--- | :--- |"]
        for jl in jnic_loaders:
            targets = ", ".join(jl["dynamic_targets"][:8])
            if len(jl["dynamic_targets"]) > 8:
                targets += f" (+{len(jl['dynamic_targets']) - 8} more)"
            lines += [f"| `{jl['class']}` | `{jl['loader_symbol']}` | `{jl['lib'] or '-'}` | `{targets or '-'}` |"]
        lines += [""]

    ghidra_out = ghidra_script or (out.parent / "ghidra_annotate.py")
    if tri.native_decl:
        write_ghidra_annotation_script(tri, ghidra_out)
        try:
            shown_script = ghidra_out.relative_to(out.parent).as_posix()
        except ValueError:
            shown_script = ghidra_out.name
        lines += [f"- **Ghidra GUI Script**: generated `{shown_script}` (run in Ghidra Script Manager to label functions)", ""]

    for lib in tri.libs:
        shown = lib.rel or lib.name
        lines += [f"## {shown} ({lib.size / 1048576:.1f} MB, {lib.format})", ""]
        if lib.error:
            lines += [f"- {lib.error}", ""]
        lines += [
            f"- exports: {len(lib.exports)} total, {len(lib.jni_exports)} JNI-related",
            f"- strings ≥5 chars: {len(lib.strings)}",
        ]
        if lib.jni_exports:
            lines += [f"- JNI symbols (first 12): `{', '.join(lib.jni_exports[:12])}`"]
        lines += [""]

    if dyn_matched:
        lines += ["## dynamically registered JNI methods (RegisterNatives)", ""]
        lines += ["| Java Class | Method | Descriptor | Native Library | Bound Function |",
                  "| :--- | :--- | :--- | :--- | :--- |"]
        for dm in dyn_matched:
            lines += [f"| `{dm['class']}` | `{dm['method']}` | `{dm.get('sig', '-')}` | `{dm['lib']}` | `{dm.get('func', '-')}` |"]
        lines += [""]

    all_rev = [r for lib in tri.libs for r in lib.reverse_jni]
    if all_rev:
        lines += ["## reverse JNI interactions (Native -> Java calls)", ""]
        lines += ["| Native Function | JNI Call Type | Target Class / Member | Signature |",
                  "| :--- | :--- | :--- | :--- |"]
        for r in all_rev[:30]:
            target = r.get("class") or r.get("method") or r.get("field") or "-"
            sig = r.get("sig") or "-"
            lines += [f"| `{r.get('function', '-')}` | `{r.get('type')}` | `{target}` | `{sig}` |"]
        if len(all_rev) > 30:
            lines += [f"- ... {len(all_rev) - 30} more reverse JNI calls (see decompiled C files)"]
        lines += [""]

    if decompiled_info:
        lines += ["## decompiled C sources (via Ghidra Headless)", ""]
        has_any = False
        for lib_name, dres in decompiled_info.items():
            funcs = dres.get("functions", [])
            if funcs:
                has_any = True
                lines += [f"### {lib_name} ({len(funcs)} functions decompiled)", ""]
                lines += ["| Function Name | Entry Point | Source File |", "| :--- | :--- | :--- |"]
                for fn in funcs:
                    lines += [f"| `{fn.get('name', 'unknown')}` | `{fn.get('entry', '-')}` | `{fn.get('file', '-')}` |"]
                lines += [""]
            elif dres.get("error"):
                lines += [f"### {lib_name}: {dres.get('error')}", ""]
        if not has_any:
            lines += ["- No C pseudo-code produced by Ghidra", ""]

    lines += ["## next steps for a Ghidra/IDA analyst", ""]
    if tri.libs:
        lines += ["1. load the extracted libraries from this output directory"]
    if any(not lib.jni_exports and lib.format in ("PE", "ELF", "Mach-O") for lib in tri.libs):
        lines += ["2. no Java_* exports but Java side declares natives → "
                  "methods are registered dynamically: start at `JNI_OnLoad`, "
                  "find `RegisterNatives` calls to recover the method↔function map"]
    if static:
        lines += [f"3. {len(static)} statically exported JNI symbols map 1:1 to "
                  "declared methods — disassemble those addresses directly"]
    interesting = [
        s for lib in tri.libs for s in lib.strings
        if any(k in s.lower() for k in ("http", ".com", ".cn", "token", "hwid", "license", "auth", "discord", "api"))
    ]
    if interesting:
        lines += ["4. suspicious strings inside the libraries (verify in disassembly):"]
        seen = set()
        for s in interesting[:40]:
            if s not in seen:
                seen.add(s)
                lines += [f"   - `{s}`"]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
