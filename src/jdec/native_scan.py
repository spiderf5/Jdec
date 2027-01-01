"""Native-library triage: extract shipped libs and read PE / ELF / Mach-O export tables.

jdec 的字节码侧到此为止（native 方法体不在 class 文件里），这个模块把
"711 个方法在 DLL/.so/.dylib 里"变成可执行的下一步：提取库、列出 JNI 导出符号、
识别静态注册与 RegisterNatives 动态注册表，输出给 Ghidra/IDA 分析师的任务清单。
只解析、不执行目标代码——与 jdec 其余部分同一纪律。

PE、ELF 与 Mach-O 解析均为纯 struct 的最小实现（PE 导出表/段表 RVA 映射、ELF
.dynsym/.dynstr 与 PT_DYNAMIC 程序头后备解析、Mach-O 32/64/FAT LC_SYMTAB 与
LC_DYLD_EXPORTS_TRIE 导出树、二进制 JNINativeMethod 结构体定位），无第三方依赖。
"""

from __future__ import annotations

import lzma
import os
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

NATIVE_EXTS = (".dll", ".so", ".dylib", ".jnilib")
_JNIC_MAX_CONTAINER_BYTES = 64 * 1024 * 1024
_NATIVE_FMT_EXTS = {"PE": ".dll", "ELF": ".so", "Mach-O": ".dylib"}

# Characters Windows refuses in a path component; none of them are legal in a
# library filename anyway, so replacing them cannot collide with a real entry.
_UNSAFE_SEG = re.compile(r'[<>:"|?*\x00-\x1f]')

_ASCII_RUN_CACHE: dict[int, re.Pattern[bytes]] = {}
_JNI_WS = r"[ \t\r\n]*"
_JNI_STR = r"""["']([^"']+)["']"""
_RX_JNI_CLS = re.compile("FindClass" + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + ")?" + _JNI_STR + _JNI_WS + r"[)]")
_RX_JNI_MID = re.compile(r"(?:GetMethodID|GetStaticMethodID)" + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + r"){1,2}" + _JNI_STR + _JNI_WS + "," + _JNI_WS + _JNI_STR + _JNI_WS + r"[)]")
_RX_JNI_FID = re.compile(r"(?:GetFieldID|GetStaticFieldID)" + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + r"){1,2}" + _JNI_STR + _JNI_WS + "," + _JNI_WS + _JNI_STR + _JNI_WS + r"[)]")
_RX_JNI_CALL = re.compile(r"Call(?:Static)?(?:Object|Boolean|Byte|Char|Short|Int|Long|Float|Double|Void)Method" + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + r"){1,2}([A-Za-z0-9_]+)")
_RX_REG_STRUCT = re.compile(r"[{]" + _JNI_WS + _JNI_STR + _JNI_WS + "," + _JNI_WS + _JNI_STR + _JNI_WS + "," + _JNI_WS + r"([^,}]+)[}]")
_RX_BINARY_JNI_DESC = re.compile(rb"[(][A-Za-z0-9_$/;[]*[)][A-Za-z0-9_$/;[]+")
_RX_JNI_SIG = re.compile(r"^\([A-Za-z0-9_$/;\[]*\)[A-Za-z0-9_$/;\[]+$")
_RX_JNI_NAME = re.compile(r"^[a-zA-Z_$][a-zA-Z0-9_$]*$|^(?:<init>|<clinit>)$")


@dataclass
class NativeLib:
    name: str
    size: int
    format: str            # "PE" | "ELF" | "Mach-O" | "unknown"
    exports: list[str] = field(default_factory=list)
    jni_exports: list[str] = field(default_factory=list)   # Java_* / JNI_OnLoad
    dynamic_methods: list[dict] = field(default_factory=list)  # JNINativeMethod tables: name, sig, address
    reverse_jni: list[dict] = field(default_factory=list)      # FindClass, GetMethodID, GetFieldID calls
    strings: list[str] = field(default_factory=list)
    error: str | None = None
    # path actually used on disk (relative to the triage output directory);
    # differs from `name` when the jar ships the same basename for several
    # architectures, or when the entry lives in a subdirectory
    rel: str = ""
    # artifact the library came from: "" for the input jar, otherwise the
    # separate `natives` classifier jar / directory it was supplied as
    source: str = ""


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
    # java-side native declarations from the jar: (class, method)
    native_decl: list[tuple[str, str]] = field(default_factory=list)
    # optional descriptors preserved alongside native_decl: (class, method, desc)
    native_decl_sigs: list[tuple[str, str, str]] = field(default_factory=list)
    # classes whose bytes could not be parsed: "0 native methods" is not the
    # same answer as "we could not look"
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


# ---------------------------------------------------------------- PE parsing

def _rva_to_offset(sections: list[tuple[int, int, int]], rva: int) -> int | None:
    """Map an RVA to a file offset. sections: (virtual_address, size, raw_ptr).

    The span must be the section's own VirtualSize. It used to be
    ``max(vsz, 1 << 20)``, which made every 1 MiB window overlap the following
    sections: an RVA in the third section was resolved against the first one,
    so the export name table of a normal multi-section DLL was read from the
    wrong place and produced thousands of bogus names (lwjgl64.dll: 6218
    "exports" instead of 2386). A section with VirtualSize 0 - which some
    packers emit - still gets the 1 MiB fallback.
    """
    for va, vsz, raw in sections:
        if va <= rva < va + (vsz or (1 << 20)):
            if raw == 0:
                return None
            return rva - va + raw
    return None


def parse_pe_exports(data: bytes) -> list[str]:
    """Exported symbol names of a PE image; empty on any structural surprise."""
    try:
        if data[:2] != b"MZ":
            return []
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return []
        coff = pe_off + 4
        nsec = struct.unpack_from("<H", data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x20B:      # PE32+
            dd_base = opt + 112
        elif magic == 0x10B:    # PE32
            dd_base = opt + 96
        else:
            return []
        export_rva, export_sz = struct.unpack_from("<II", data, dd_base)
        if not export_rva:
            return []
        sec_tab = opt + opt_size
        sections = []
        for i in range(nsec):
            s = sec_tab + i * 40
            vsz, va, _rsz, raw = struct.unpack_from("<I", data, s + 8)[0], \
                struct.unpack_from("<I", data, s + 12)[0], \
                struct.unpack_from("<I", data, s + 16)[0], \
                struct.unpack_from("<I", data, s + 20)[0]
            sections.append((va, vsz, raw))
        exp = _rva_to_offset(sections, export_rva)
        if exp is None:
            return []
        # IMAGE_EXPORT_DIRECTORY: +20 NumberOfFunctions, +24 NumberOfNames,
        # +28 AddressOfFunctions, +32 AddressOfNames. Reading three u4 from +20
        # and calling the third "names" pointed at the *function* table, so
        # every "export name" was machine code and JNI matching never hit.
        (_n_funcs, n_names, _addr_funcs, addr_names_rva) = \
            struct.unpack_from("<IIII", data, exp + 20)[0:4]
        names_off = _rva_to_offset(sections, addr_names_rva)
        if names_off is None:
            return []
        out = []
        for i in range(n_names):
            nrva = struct.unpack_from("<I", data, names_off + i * 4)[0]
            if nrva == 0:
                continue
            noff = _rva_to_offset(sections, nrva)
            if noff is None:
                continue
            end = data.find(b"\x00", noff, min(noff + 256, len(data)))
            if end < 0:
                continue
            out.append(data[noff:end].decode("ascii", "replace"))
        return out
    except (struct.error, IndexError):
        return []


def _parse_elf_dynamic_segment(data: bytes, is_64: bool, endian: str) -> list[str]:
    """Fallback ELF symbol parser reading PT_DYNAMIC and PT_LOAD program headers (works on stripped .so)."""
    try:
        if is_64:
            if len(data) < 64: return []
            e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 54)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 56)[0]
        else:
            if len(data) < 52: return []
            e_phoff = struct.unpack_from(endian + "I", data, 28)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 42)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 44)[0]

        if not e_phoff or not e_phentsize or not e_phnum:
            return []

        segments: list[tuple[int, int, int]] = []
        dyn_seg: tuple[int, int, int] | None = None
        for i in range(e_phnum):
            p_off = e_phoff + i * e_phentsize
            if p_off + (56 if is_64 else 32) > len(data):
                break
            if is_64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from(
                    endian + "IIQQQQQ", data, p_off
                )[:7]
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from(
                    endian + "IIIIII", data, p_off
                )[:6]
            if p_type == 1:  # PT_LOAD
                segments.append((p_vaddr, p_filesz, p_offset))
            elif p_type == 2:  # PT_DYNAMIC
                dyn_seg = (p_offset, p_filesz, p_vaddr)

        if not dyn_seg:
            return []

        def va_to_off(va: int) -> int | None:
            for vaddr, fsz, off in segments:
                if vaddr <= va < vaddr + fsz:
                    return va - vaddr + off
            return None

        dyn_offset, dyn_size, _ = dyn_seg
        dt_symtab = dt_strtab = dt_strsz = dt_syment = dt_hash = dt_gnu_hash = None
        ent_sz = 16 if is_64 else 8
        pos = dyn_offset
        limit = min(len(data), dyn_offset + dyn_size)
        while pos + ent_sz <= limit:
            if is_64:
                tag, val = struct.unpack_from(endian + "QQ", data, pos)
            else:
                tag, val = struct.unpack_from(endian + "II", data, pos)
            pos += ent_sz
            if tag == 0:  # DT_NULL
                break
            elif tag == 6:   # DT_SYMTAB
                dt_symtab = val
            elif tag == 5:   # DT_STRTAB
                dt_strtab = val
            elif tag == 10:  # DT_STRSZ
                dt_strsz = val
            elif tag == 11:  # DT_SYMENT
                dt_syment = val
            elif tag == 4:   # DT_HASH
                dt_hash = val
            elif tag == 0x6FFFFEF5:  # DT_GNU_HASH
                dt_gnu_hash = val

        if not dt_symtab or not dt_strtab:
            return []

        sym_off = va_to_off(dt_symtab)
        str_off = va_to_off(dt_strtab)
        if sym_off is None or str_off is None:
            return []

        n_syms = 0
        if dt_hash:
            h_off = va_to_off(dt_hash)
            if h_off and h_off + 8 <= len(data):
                nbucket, nchain = struct.unpack_from(endian + "II", data, h_off)
                n_syms = nchain
        elif dt_gnu_hash:
            gh_off = va_to_off(dt_gnu_hash)
            if gh_off and gh_off + 16 <= len(data):
                nbuckets, symoffset, bloom_size, _ = struct.unpack_from(endian + "IIII", data, gh_off)
                bloom_shift_bytes = bloom_size * (8 if is_64 else 4)
                buckets_off = gh_off + 16 + bloom_shift_bytes
                if buckets_off + nbuckets * 4 <= len(data):
                    max_chain_idx = 0
                    for bi in range(nbuckets):
                        b_val = struct.unpack_from(endian + "I", data, buckets_off + bi * 4)[0]
                        if b_val > max_chain_idx:
                            max_chain_idx = b_val
                    if max_chain_idx >= symoffset:
                        chains_off = buckets_off + nbuckets * 4
                        cur_idx = max_chain_idx
                        while chains_off + (cur_idx - symoffset) * 4 + 4 <= len(data):
                            chain_val = struct.unpack_from(endian + "I", data, chains_off + (cur_idx - symoffset) * 4)[0]
                            cur_idx += 1
                            if chain_val & 1:  # End of chain
                                break
                        n_syms = cur_idx

        sym_ent = dt_syment or (24 if is_64 else 16)
        if n_syms == 0:
            if dt_strsz and str_off > sym_off:
                n_syms = (str_off - sym_off) // sym_ent
            else:
                n_syms = 1024  # higher fallback scan limit for modern stripped libs

        symbols = []
        str_limit = str_off + (dt_strsz or 65536)
        for i in range(n_syms):
            cur = sym_off + i * sym_ent
            if cur + sym_ent > len(data):
                break
            if is_64:
                st_name = struct.unpack_from(endian + "I", data, cur)[0]
                st_shndx = struct.unpack_from(endian + "H", data, cur + 6)[0]
            else:
                st_name = struct.unpack_from(endian + "I", data, cur)[0]
                st_shndx = struct.unpack_from(endian + "H", data, cur + 14)[0]

            if st_shndx != 0 and st_name != 0:
                name_ptr = str_off + st_name
                if name_ptr < min(len(data), str_limit):
                    zero_idx = data.find(b"\x00", name_ptr, min(len(data), str_limit))
                    if zero_idx != -1:
                        sym = data[name_ptr:zero_idx].decode("ascii", errors="replace")
                        if sym:
                            symbols.append(sym)
        return symbols
    except Exception:
        return []


def parse_elf_exports(data: bytes) -> list[str]:
    """Exported symbol names of an ELF (.so) shared object; supports ELF32 and ELF64."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return []
    try:
        is_64 = (data[4] == 2)
        endian = "<" if data[5] == 1 else ">"

        if is_64:
            if len(data) < 64:
                return []
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 58)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 60)[0]
        else:
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 46)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 48)[0]

        # If section headers are present, parse sections first
        if e_shoff and e_shentsize and e_shnum:
            sections = []
            for i in range(e_shnum):
                s_off = e_shoff + i * e_shentsize
                if s_off + (64 if is_64 else 40) > len(data):
                    break
                if is_64:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link = struct.unpack_from(
                        endian + "IIQQQQI", data, s_off
                    )[:7]
                    sh_entsize = struct.unpack_from(endian + "Q", data, s_off + 56)[0]
                else:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link = struct.unpack_from(
                        endian + "IIIIIII", data, s_off
                    )[:7]
                    sh_entsize = struct.unpack_from(endian + "I", data, s_off + 36)[0]
                sections.append({
                    "type": sh_type, "offset": sh_offset, "size": sh_size,
                    "link": sh_link, "entsize": sh_entsize
                })

            # SHT_DYNSYM = 11, SHT_SYMTAB = 2
            dynsym = None
            for sec in sections:
                if sec["type"] == 11:
                    dynsym = sec
                    break
                if sec["type"] == 2 and dynsym is None:
                    dynsym = sec

            if dynsym and dynsym["link"] < len(sections):
                strtab = sections[dynsym["link"]]
                str_start = strtab["offset"]
                str_end = str_start + strtab["size"]
                if str_end <= len(data):
                    sym_off = dynsym["offset"]
                    sym_size = dynsym["size"]
                    ent_sz = dynsym["entsize"] or (24 if is_64 else 16)
                    n_syms = sym_size // ent_sz

                    out = []
                    for i in range(n_syms):
                        cur = sym_off + i * ent_sz
                        if cur + ent_sz > len(data):
                            break
                        if is_64:
                            st_name = struct.unpack_from(endian + "I", data, cur)[0]
                            st_shndx = struct.unpack_from(endian + "H", data, cur + 6)[0]
                        else:
                            st_name = struct.unpack_from(endian + "I", data, cur)[0]
                            st_shndx = struct.unpack_from(endian + "H", data, cur + 14)[0]

                        if st_shndx != 0 and st_name != 0:
                            name_ptr = str_start + st_name
                            if name_ptr < str_end:
                                zero_idx = data.find(b"\x00", name_ptr, str_end)
                                if zero_idx != -1:
                                    sym_name = data[name_ptr:zero_idx].decode("ascii", errors="replace")
                                    if sym_name:
                                        out.append(sym_name)
                    if out:
                        return out

        # Fallback to PT_DYNAMIC program headers when section headers are stripped (e_shoff == 0)
        return _parse_elf_dynamic_segment(data, is_64, endian)
    except Exception:
        return []


_MACHO_THIN_MAGICS: dict[bytes, tuple[bool, str]] = {
    b"\xce\xfa\xed\xfe": (False, "<"),
    b"\xfe\xed\xfa\xce": (False, ">"),
    b"\xcf\xfa\xed\xfe": (True, "<"),
    b"\xfe\xed\xfa\xcf": (True, ">"),
}
_MACHO_FAT_MAGICS = (
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
)


def _macho_thin_slices(data: bytes) -> list[bytes]:
    """Return Mach-O thin slices from a thin or Universal FAT binary."""
    if len(data) < 28:
        return []
    head = data[:4]
    if head in _MACHO_THIN_MAGICS:
        return [data]
    if head not in _MACHO_FAT_MAGICS:
        return []
    endian = ">" if head in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") else "<"
    is_fat64 = head in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
    nfat = struct.unpack_from(endian + "I", data, 4)[0]
    # Note: Java .class starts with CAFEBABE + u2 minor + u2 major (>=45); checking
    # nfat bounds + verifying slice magics disambiguates FAT Mach-O reliably.
    if not (1 <= nfat <= 32):
        return []
    arch_sz = 32 if is_fat64 else 20
    if 8 + nfat * arch_sz > len(data):
        return []
    slices: list[bytes] = []
    for i in range(nfat):
        off_rec = 8 + i * arch_sz
        if is_fat64:
            offset, size = struct.unpack_from(endian + "QQ", data, off_rec + 8)
        else:
            offset, size = struct.unpack_from(endian + "II", data, off_rec + 8)
        if offset >= 8 and size >= 28 and offset + size <= len(data):
            sl = data[offset:offset + size]
            if sl[:4] in _MACHO_THIN_MAGICS:
                slices.append(sl)
    return slices


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    end = len(data)
    while pos < end and shift < 64:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("truncated ULEB128")


def _walk_macho_export_trie(trie: bytes) -> list[str]:
    """Traverse a Mach-O LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO export trie."""
    if not trie:
        return []
    out: list[str] = []
    seen_nodes: set[int] = set()
    stack: list[tuple[int, str]] = [(0, "")]
    try:
        while stack:
            off, prefix = stack.pop()
            if off >= len(trie) or off in seen_nodes:
                continue
            seen_nodes.add(off)
            term_sz, p = _read_uleb128(trie, off)
            if term_sz > 0 and prefix:
                out.append(prefix[1:] if prefix.startswith("_") else prefix)
            child_pos = p + term_sz
            if child_pos >= len(trie):
                continue
            child_count = trie[child_pos]
            cur = child_pos + 1
            children: list[tuple[int, str]] = []
            for _ in range(child_count):
                nul = trie.find(b"\x00", cur)
                if nul < 0:
                    return out
                edge = trie[cur:nul].decode("ascii", errors="replace")
                child_off, cur = _read_uleb128(trie, nul + 1)
                children.append((child_off, prefix + edge))
            stack.extend(reversed(children))
    except (ValueError, IndexError):
        return out
    return out


def _parse_macho_thin(data: bytes) -> tuple[list[str], list[tuple[int, int, int]]]:
    """Parse symbols and (vmaddr, filesize, fileoff) segments of one thin Mach-O image."""
    spec = _MACHO_THIN_MAGICS.get(data[:4])
    if spec is None:
        return [], []
    is_64, endian = spec
    hdr_sz = 32 if is_64 else 28
    if len(data) < hdr_sz:
        return [], []
    ncmds, sizeofcmds = struct.unpack_from(endian + "II", data, 16)
    cmd_end = min(len(data), hdr_sz + sizeofcmds)
    pos = hdr_sz
    segments: list[tuple[int, int, int]] = []
    exports: list[str] = []
    seen_sym: set[str] = set()

    def _add_sym(sym: str) -> None:
        clean = sym[1:] if sym.startswith("_") else sym
        if clean and clean not in seen_sym:
            seen_sym.add(clean)
            exports.append(clean)

    for _ in range(ncmds):
        if pos + 8 > cmd_end:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, pos)
        if cmdsize < 8 or pos + cmdsize > cmd_end:
            break
        if cmd == 0x01 and not is_64 and cmdsize >= 40:  # LC_SEGMENT
            vmaddr, _vmsz, fileoff, filesize = struct.unpack_from(endian + "IIII", data, pos + 24)
            if filesize > 0:
                segments.append((vmaddr, filesize, fileoff))
        elif cmd == 0x19 and is_64 and cmdsize >= 56:  # LC_SEGMENT_64
            vmaddr, _vmsz, fileoff, filesize = struct.unpack_from(endian + "QQQQ", data, pos + 24)
            if filesize > 0:
                segments.append((vmaddr, filesize, fileoff))
        elif cmd in (0x22, 0x80000022) and cmdsize >= 48:  # LC_DYLD_INFO(_ONLY)
            exp_off, exp_sz = struct.unpack_from(endian + "II", data, pos + 40)
            if exp_off and exp_sz and exp_off + exp_sz <= len(data):
                for s in _walk_macho_export_trie(data[exp_off:exp_off + exp_sz]):
                    _add_sym(s)
        elif cmd == 0x80000033 and cmdsize >= 16:  # LC_DYLD_EXPORTS_TRIE
            dataoff, datasize = struct.unpack_from(endian + "II", data, pos + 8)
            if dataoff and datasize and dataoff + datasize <= len(data):
                for s in _walk_macho_export_trie(data[dataoff:dataoff + datasize]):
                    _add_sym(s)
        elif cmd == 0x02 and cmdsize >= 24:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", data, pos + 8)
            nlist_fmt = endian + ("IBBHQ" if is_64 else "IBBHI")
            nlist_sz = 16 if is_64 else 12
            str_limit = min(len(data), stroff + strsize)
            for i in range(min(nsyms, 65536)):
                s_off = symoff + i * nlist_sz
                if s_off + nlist_sz > len(data):
                    break
                n_strx, n_type, _n_sect, _n_desc, _n_value = struct.unpack_from(nlist_fmt, data, s_off)
                # External defined section symbol (not N_STAB debug, N_EXT=0x01, N_SECT=0x0E)
                if (n_type & 0xE0) == 0 and (n_type & 0x01) and (n_type & 0x0E) == 0x0E:
                    ptr = stroff + n_strx
                    if stroff <= ptr < str_limit:
                        nul = data.find(b"\x00", ptr, str_limit)
                        if nul > ptr:
                            _add_sym(data[ptr:nul].decode("ascii", errors="replace"))
        pos += cmdsize
    return exports, segments


def parse_macho_exports(data: bytes) -> list[str]:
    """Exported symbol names of a Mach-O (.dylib/.jnilib) binary (32/64-bit & FAT)."""
    out: list[str] = []
    seen: set[str] = set()
    for sl in _macho_thin_slices(data):
        syms, _ = _parse_macho_thin(sl)
        for s in syms:
            if s not in seen:
                seen.add(s)
                out.append(s)
    return out


def write_ghidra_annotation_script(tri: Triage, out_file: Path) -> Path:
    """Generate a ready-to-run Ghidra GUI Python script to annotate JNI functions."""
    mappings: list[tuple[str, str, str]] = []
    for cls, meth, desc in tri._decl_entries():
        mappings.append((_jni_mangle(cls, meth), cls, meth))
        if desc is not None:
            mappings.append((_jni_mangle(cls, meth, desc), cls, meth))
    # Deduplicate keeping first entry per symbol name
    dedup = dict.fromkeys((jni, cls, meth) for jni, cls, meth in mappings)
    jnic_trampolines = {
        b["loader_symbol"]: b["dynamic_targets"]
        for b in tri.jnic_loader_bindings()
    }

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


def scan_strings(data: bytes, min_len: int = 5, limit: int = 4000) -> list[str]:
    """ASCII printable runs; the cheapest cross-check against Java-side constants."""
    if min_len < 1 or limit <= 0 or not data:
        return []
    rx = _ASCII_RUN_CACHE.get(min_len)
    if rx is None:
        rx = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        _ASCII_RUN_CACHE[min_len] = rx
    out: list[str] = []
    for m in rx.finditer(data):
        out.append(m.group(0).decode("ascii"))
        if len(out) >= limit:
            break
    return out


# ------------------------------------------------------------------ pipeline

def detect_format(data: bytes) -> str:
    if data[:2] == b"MZ":
        return "PE"
    if data[:4] == b"\x7fELF":
        return "ELF"
    if data[:4] in _MACHO_THIN_MAGICS:
        return "Mach-O"
    if data[:4] in _MACHO_FAT_MAGICS and _macho_thin_slices(data):
        return "Mach-O"
    return "unknown"


def _safe_member_name(name: str) -> str:
    """Turn a jar entry name into a relative path that is safe to write.

    Keeps the directory structure so two libraries that share a basename
    (`win/x64/lwjgl.dll` vs `win/x86/lwjgl.dll`) stay distinguishable, strips
    traversal/absolute segments, and replaces characters Windows rejects.
    """
    segments = []
    for seg in name.replace("\\", "/").split("/"):
        if seg in ("", ".", ".."):
            continue
        segments.append(_UNSAFE_SEG.sub("_", seg))
    return "/".join(segments) or Path(name).name


def _validated_native_format(data: bytes) -> str:
    """Strict header check for carved/unpacked native slices."""
    if len(data) >= 52 and data[:4] == b"\x7fELF":
        return "ELF"
    if len(data) >= 0x40 and data[:2] == b"MZ":
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if 0x40 <= pe_off <= len(data) - 24 and data[pe_off:pe_off + 4] == b"PE\x00\x00":
            return "PE"
    if len(data) >= 28 and detect_format(data) == "Mach-O":
        return "Mach-O"
    return "unknown"


def _cp_int(cf, index: int | None) -> int | None:
    from . import classfile as CF
    if index is None or not (0 < index < len(cf.cp)):
        return None
    entry = cf.cp[index]
    if not entry or entry[0] != CF.C_INTEGER:
        return None
    return struct.unpack(">i", entry[1][0])[0]


def _cp_long(cf, index: int | None) -> int | None:
    from . import classfile as CF
    if index is None or not (0 < index < len(cf.cp)):
        return None
    entry = cf.cp[index]
    if not entry or entry[0] != CF.C_LONG:
        return None
    return struct.unpack(">q", entry[1][0])[0]


def _cp_strings(cf) -> list[str]:
    from . import classfile as CF
    out: list[str] = []
    for entry in cf.cp:
        if not entry:
            continue
        if entry[0] == CF.C_STRING:
            idx = entry[1][0]
            if 0 < idx < len(cf.cp) and cf.cp[idx] and cf.cp[idx][0] == CF.C_UTF8:
                out.append(cf.utf8(idx))
        elif entry[0] == CF.C_UTF8:
            try:
                out.append(entry[1].decode("utf-8", "replace"))
            except Exception:
                pass
    return out


def _insn_int_const(cf, insn) -> int | None:
    op = insn.op
    if 0x02 <= op <= 0x08:      # iconst_m1..iconst_5
        return op - 3
    if op == 0x10 and insn.arg is not None:  # bipush (signed byte)
        return insn.arg - 256 if insn.arg >= 128 else insn.arg
    if op == 0x11 and insn.arg is not None:  # sipush (signed short)
        return insn.arg - 65536 if insn.arg >= 32768 else insn.arg
    if op in (0x12, 0x13):      # ldc / ldc_w
        return _cp_int(cf, insn.arg)
    return None


def _insn_long_const(cf, insn) -> int | None:
    op = insn.op
    if op == 0x09:              # lconst_0
        return 0
    if op == 0x0A:              # lconst_1
        return 1
    if op == 0x14:              # ldc2_w
        return _cp_long(cf, insn.arg)
    return None


def _lstore_slot(insn) -> int | None:
    if insn.op == 0x37 and insn.arg is not None:
        return insn.arg
    if 0x3F <= insn.op <= 0x42:
        return insn.op - 0x3F
    return None


def _decompress_raw_lzma2(
    data: bytes,
    dict_size: int,
    max_bytes: int = _JNIC_MAX_CONTAINER_BYTES,
) -> bytes | None:
    if dict_size < 4096 or dict_size > 128 * 1024 * 1024:
        return None
    try:
        dec = lzma.LZMADecompressor(
            lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dict_size}],
        )
    except (lzma.LZMAError, ValueError):
        return None
    out = bytearray()
    pos = 0
    total = len(data)
    while pos < total and not dec.eof:
        room = max_bytes - len(out)
        if room <= 0:
            return None
        chunk = data[pos:pos + 65536]
        pos += len(chunk)
        try:
            piece = dec.decompress(chunk, max_length=room)
        except lzma.LZMAError:
            return None
        out.extend(piece)
        while not dec.needs_input and not dec.eof:
            room = max_bytes - len(out)
            if room <= 0:
                return None
            try:
                piece = dec.decompress(b"", max_length=room)
            except lzma.LZMAError:
                return None
            if not piece:
                break
            out.extend(piece)
    return bytes(out) if out and (dec.eof or pos == total) else None


def _inspect_jnic_loader(cf, dat_map: dict[str, str]) -> tuple[list[str], list[int], list[tuple[int, int]]]:
    """Return referenced ``.dat`` container entries, dict sizes, and slice offsets."""
    from . import bytecode as BC
    if cf.super_name != "java/io/InputStream":
        return ([], [], [])
    init_m = None
    clinit_m = None
    for m in cf.methods:
        mname = cf.utf8(m.name_index)
        mdesc = cf.utf8(m.descriptor_index)
        if mname == "<init>" and mdesc == "(Ljava/io/InputStream;)V":
            init_m = m
        elif mname == "<clinit>" and mdesc == "()V":
            clinit_m = m
    if init_m is None or clinit_m is None:
        return ([], [], [])

    dat_entries: list[str] = []
    seen_dat: set[str] = set()
    for s in _cp_strings(cf):
        key = s.lstrip("/")
        if key in dat_map and dat_map[key] not in seen_dat:
            seen_dat.add(dat_map[key])
            dat_entries.append(dat_map[key])
    if not dat_entries:
        return ([], [], [])

    dict_sizes: list[int] = []
    init_code = BC.method_code(cf, init_m)
    if init_code:
        for insn in init_code.insns:
            val = _insn_int_const(cf, insn)
            if val is not None and 4096 <= val <= _JNIC_MAX_CONTAINER_BYTES:
                if val not in dict_sizes:
                    dict_sizes.append(val)

    raw_slices: list[tuple[int, int]] = []
    clinit_code = BC.method_code(cf, clinit_m)
    if clinit_code:
        insns = clinit_code.insns
        lstore_assigns: list[tuple[int, int, int]] = []  # (idx, slot, val)
        all_longs: list[int] = []
        for idx, insn in enumerate(insns):
            lval = _insn_long_const(cf, insn)
            if lval is None or lval < 0 or lval > _JNIC_MAX_CONTAINER_BYTES:
                continue
            all_longs.append(lval)
            if idx + 1 < len(insns):
                slot = _lstore_slot(insns[idx + 1])
                if slot is not None:
                    lstore_assigns.append((idx, slot, lval))
        for k in range(len(lstore_assigns) - 1):
            i1, s1, v1 = lstore_assigns[k]
            i2, s2, v2 = lstore_assigns[k + 1]
            if (
                s1 != s2
                and (i2 - i1) <= 4
                and not any(
                    insns[j].is_branch or insns[j].is_terminator
                    for j in range(i1 + 1, i2)
                )
                and 0 <= v1 < v2
                and (v2 - v1) >= 52
            ):
                pair = (v1, v2)
                if pair not in raw_slices:
                    raw_slices.append(pair)
        if not raw_slices:
            for k in range(0, len(all_longs) - 1, 2):
                v1, v2 = all_longs[k], all_longs[k + 1]
                if 0 <= v1 < v2 and (v2 - v1) >= 52:
                    pair = (v1, v2)
                    if pair not in raw_slices:
                        raw_slices.append(pair)
    return (dat_entries, dict_sizes, raw_slices)


def _dedup_rel_path(rel: str, used: set[str]) -> str:
    stem, suffix = os.path.splitext(rel)
    candidate, n = rel, 2
    while candidate.lower() in used:
        candidate = f"{stem}~{n}{suffix}"
        n += 1
    used.add(candidate.lower())
    return candidate


def _iter_jnic_lzma2_blobs(zf: zipfile.ZipFile, names: list[str]):
    """Yield ``(virtual_name, blob)`` slices carved statically from JNIC ``.dat`` containers."""
    dat_map = {n.lstrip("/"): n for n in names if n.lower().endswith(".dat")}
    if not dat_map:
        return
    from . import classfile as CF

    extracted_dats: set[str] = set()
    for cname in names:
        if not cname.endswith(".class"):
            continue
        raw_cls = zf.read(cname)
        if b"java/io/InputStream" not in raw_cls:
            continue
        if b".dat" not in raw_cls and b"getResourceAsStream" not in raw_cls:
            continue
        try:
            cf = CF.parse(raw_cls)
        except Exception:
            continue
        dat_entries, dict_sizes, raw_slices = _inspect_jnic_loader(cf, dat_map)
        if not dat_entries:
            continue

        cand_dicts = list(dict.fromkeys([*dict_sizes, 1 << 23, 1 << 24, 1 << 20, 1 << 16]))
        for dat_entry in dat_entries:
            if dat_entry in extracted_dats:
                continue
            comp = zf.read(dat_entry)
            unpacked: bytes | None = None
            valid_slices: list[tuple[int, int, str]] = []
            for ds in cand_dicts:
                candidate_bytes = _decompress_raw_lzma2(comp, ds)
                if not candidate_bytes:
                    continue
                found: list[tuple[int, int, str]] = []
                for start, end in raw_slices:
                    if 0 <= start < end <= len(candidate_bytes):
                        fmt = _validated_native_format(candidate_bytes[start:end])
                        if fmt in _NATIVE_FMT_EXTS:
                            found.append((start, end, fmt))
                if not found and not raw_slices:
                    fmt = _validated_native_format(candidate_bytes)
                    if fmt in _NATIVE_FMT_EXTS:
                        found.append((0, len(candidate_bytes), fmt))
                if found:
                    unpacked = candidate_bytes
                    valid_slices = found
                    break
            if unpacked is None:
                continue
            extracted_dats.add(dat_entry)
            base_stem = dat_entry.rsplit(".", 1)[0]
            for idx, (start, end, fmt) in enumerate(valid_slices):
                ext = _NATIVE_FMT_EXTS[fmt]
                yield (f"{base_stem}_slice{idx}_{start}_{end}{ext}", unpacked[start:end])


def iter_jnic_container_libs(jar: Path) -> list[tuple[str, bytes]]:
    """Return in-memory ``(virtual_name, raw_bytes)`` slices packed in JNIC LZMA2 containers."""
    try:
        with zipfile.ZipFile(jar) as zf:
            names = zf.namelist()
            if not any(n.lower().endswith(".dat") for n in names):
                return []
            return list(_iter_jnic_lzma2_blobs(zf, names))
    except (OSError, zipfile.BadZipFile):
        return []


def _extract_jnic_lzma2_libs(
    zf: zipfile.ZipFile,
    names: list[str],
    out_dir: Path,
    used: set[str],
):
    """Statically unpack JNIC-style LZMA2 ``.dat`` containers referencing native slices."""
    for virtual_name, blob in _iter_jnic_lzma2_blobs(zf, names):
        rel = _dedup_rel_path(_safe_member_name(virtual_name), used)
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
        yield (virtual_name, blob, rel)


def _iter_extracted_libs(jar: Path, out_dir: Path):
    """Stream native libraries one entry at a time, yielding (jar entry, bytes, on-disk rel).

    The on-disk name is de-duplicated case-insensitively: a jar that ships the
    same basename for several architectures used to overwrite all but the last
    file, so the report described one library and the extraction kept another.
    """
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


def scan_reverse_jni_c(c_text: str, func_name: str = "") -> list[dict]:
    """Scan decompiled C text for calls to JNIEnv APIs interacting with JVM."""
    out = []
    for m in _RX_JNI_CLS.finditer(c_text):
        out.append({"type": "FindClass", "class": m.group(1), "function": func_name})
    for m in _RX_JNI_MID.finditer(c_text):
        out.append({"type": "GetMethodID", "method": m.group(1), "sig": m.group(2), "function": func_name})
    for m in _RX_JNI_FID.finditer(c_text):
        out.append({"type": "GetFieldID", "field": m.group(1), "sig": m.group(2), "function": func_name})
    for m in _RX_JNI_CALL.finditer(c_text):
        out.append({"type": "CallMethod", "mid_var": m.group(1), "function": func_name})
    return out


def scan_register_natives_c(c_text: str, func_name: str = "") -> list[dict]:
    """Extract JNINativeMethod registrations from decompiled C code."""
    out = []
    for m in _RX_REG_STRUCT.finditer(c_text):
        name = m.group(1)
        sig = m.group(2)
        raw_fn = m.group(3).strip()
        clean_fn = raw_fn
        if clean_fn.startswith("(") and ")" in clean_fn:
            clean_fn = clean_fn.split(")", 1)[1].strip()
        clean_fn = clean_fn.lstrip("&").strip()
        if "(" in sig and ")" in sig:
            out.append({"name": name, "sig": sig, "func": clean_fn or raw_fn, "source": func_name})
    return out


def scan_binary_jni_descriptors(data: bytes) -> list[dict]:
    """Scan raw binary for candidate JNI descriptor signatures."""
    out = []
    seen = set()
    for m in _RX_BINARY_JNI_DESC.finditer(data):
        raw = m.group(0)
        if len(raw) < 3 or raw in seen:
            continue
        seen.add(raw)
        sig = raw.decode("ascii", "replace")
        out.append({"sig": sig, "offset": m.start()})
    return out


def scan_binary_register_natives(data: bytes, fmt: str = "auto") -> list[dict]:
    """Extract JNINativeMethod tables (name, sig, fnPtr) directly from raw ELF/PE binary without Ghidra.

    Searches for consecutive struct JNINativeMethod { const char* name; const char* sig; void* fnPtr; }
    where sig matches JNI descriptor syntax and name is a valid Java identifier.
    """
    if len(data) < 64:
        return []
    if fmt == "auto":
        fmt = detect_format(data)

    segments: list[tuple[int, int, int]] = []
    is_64 = True
    endian = "<"

    if fmt == "ELF":
        if data[:4] != b"\x7fELF":
            return []
        is_64 = (data[4] == 2)
        endian = "<" if data[5] == 1 else ">"
        try:
            if is_64:
                e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
                e_phentsize = struct.unpack_from(endian + "H", data, 54)[0]
                e_phnum = struct.unpack_from(endian + "H", data, 56)[0]
            else:
                e_phoff = struct.unpack_from(endian + "I", data, 28)[0]
                e_phentsize = struct.unpack_from(endian + "H", data, 42)[0]
                e_phnum = struct.unpack_from(endian + "H", data, 44)[0]
            for i in range(e_phnum):
                p_off = e_phoff + i * e_phentsize
                if p_off + (56 if is_64 else 32) > len(data): break
                if is_64:
                    p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(endian + "IIQQQQ", data, p_off)[:6]
                else:
                    p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(endian + "IIIII", data, p_off)[:5]
                if p_type == 1:  # PT_LOAD
                    segments.append((p_vaddr, p_filesz, p_offset))
        except Exception:
            return []
    elif fmt == "PE":
        if data[:2] != b"MZ":
            return []
        try:
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe_off:pe_off + 4] != b"PE\x00\x00":
                return []
            coff = pe_off + 4
            nsec = struct.unpack_from("<H", data, coff + 2)[0]
            opt_size = struct.unpack_from("<H", data, coff + 16)[0]
            opt = coff + 20
            magic = struct.unpack_from("<H", data, opt)[0]
            is_64 = (magic == 0x20B)
            image_base = struct.unpack_from("<Q" if is_64 else "<I", data, opt + (24 if is_64 else 28))[0]
            sec_tab = opt + opt_size
            for i in range(nsec):
                s = sec_tab + i * 40
                vsz, va, rsz, raw = struct.unpack_from("<IIII", data, s + 8)
                segments.append((image_base + va, vsz, raw))
                segments.append((va, vsz, raw))  # Support relative RVA arrays
        except Exception:
            return []
    elif fmt == "Mach-O":
        slices = _macho_thin_slices(data)
        if not slices:
            return []
        sl = slices[0]
        spec = _MACHO_THIN_MAGICS.get(sl[:4])
        if spec is None:
            return []
        is_64, endian = spec
        _, segments = _parse_macho_thin(sl)
        data = sl
    else:
        return []

    if not segments:
        return []

    def va_to_off(va: int) -> int | None:
        for vaddr, fsz, off in segments:
            if vaddr <= va < vaddr + fsz and off < len(data):
                file_pos = va - vaddr + off
                if file_pos < len(data):
                    return file_pos
        return None

    def read_c_str(va: int) -> str | None:
        file_pos = va_to_off(va)
        if file_pos is None or file_pos >= len(data):
            return None
        null_pos = data.find(b"\x00", file_pos, min(len(data), file_pos + 256))
        if null_pos != -1:
            try:
                return data[file_pos:null_pos].decode("utf-8", errors="replace")
            except Exception:
                return None
        return None

    step = 8 if is_64 else 4
    struct_sz = 24 if is_64 else 12
    unpack_fmt = endian + ("QQQ" if is_64 else "III")

    results: list[dict] = []
    seen_methods: set[tuple[str, str]] = set()

    unique_ranges: list[tuple[int, int]] = []
    seen_ranges: set[tuple[int, int]] = set()
    for _, fsz, off in segments:
        rng = (off, fsz)
        if rng not in seen_ranges and off < len(data):
            seen_ranges.add(rng)
            unique_ranges.append(rng)

    for off, fsz in unique_ranges:
        seg_end = min(len(data), off + fsz)
        for p in range(off, seg_end - struct_sz + 1, step):
            name_ptr, sig_ptr, fn_ptr = struct.unpack_from(unpack_fmt, data, p)
            if not name_ptr or not sig_ptr or not fn_ptr:
                continue
            sig_str = read_c_str(sig_ptr)
            if sig_str and _RX_JNI_SIG.match(sig_str):
                name_str = read_c_str(name_ptr)
                if name_str and _RX_JNI_NAME.match(name_str):
                    key = (name_str, sig_str)
                    if key not in seen_methods:
                        seen_methods.add(key)
                        results.append({
                            "name": name_str,
                            "sig": sig_str,
                            "func": f"0x{fn_ptr:x}",
                            "source": "binary_JNINativeMethod",
                            "offset": p,
                        })
    return results


def triage_raw(path: Path, out_dir: Path) -> Triage:
    """Triage a single raw PE/ELF file (e.g. a DLL dumped by engines/frida)."""
    data = path.read_bytes()
    lib = _lib_from_bytes(
        path.name, data, "",
        unknown_error="PE / ELF 以外的格式仅提取不解析",
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / path.name).write_bytes(data)
    return Triage(libs=[lib])


def _lib_from_bytes(name: str, data: bytes, rel: str,
                    source: str = "",
                    unknown_error: str = "PE / ELF 以外的格式仅提取不解析（Mach-O 待补）") -> NativeLib:
    """Parse one extracted library into a NativeLib."""
    lib = NativeLib(name=Path(name).name, size=len(data),
                    format=detect_format(data), rel=rel)
    lib.source = source
    if lib.format == "PE":
        lib.exports = parse_pe_exports(data)
        lib.jni_exports = [s for s in lib.exports
                           if s.startswith("Java_") or s.startswith("JNI_On")]
    elif lib.format == "ELF":
        lib.exports = parse_elf_exports(data)
        lib.jni_exports = [s for s in lib.exports
                           if s.startswith("Java_") or s.startswith("JNI_On")]
    elif lib.format == "Mach-O":
        lib.exports = parse_macho_exports(data)
        lib.jni_exports = [s for s in lib.exports
                           if s.startswith("Java_") or s.startswith("JNI_On")]
    else:
        lib.error = unknown_error
    lib.strings = scan_strings(data)
    lib.dynamic_methods = (scan_binary_register_natives(data, lib.format)
                           + scan_binary_jni_descriptors(data))
    return lib


def _external_libs(paths: list[Path], out_dir: Path) -> list[NativeLib]:
    """Libraries shipped as separate artifacts (the Maven `natives` classifier).

    LWJGL, JNA and Netty all publish their natives as a second jar rather than
    inside the main one, so triaging only the input jar reports zero libraries
    for the most common real-world layout.
    """
    out: list[NativeLib] = []
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.name.lower().endswith(NATIVE_EXTS):
                    out.append(_lib_from_bytes(child.name, child.read_bytes(),
                                               child.name, source=path.name))
            continue
        if path.suffix.lower() in NATIVE_EXTS:
            out.append(_lib_from_bytes(path.name, path.read_bytes(),
                                       path.name, source=path.name))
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


def triage(jar: Path, out_dir: Path, collect_decl=True,
           extra_libs: list[Path] | None = None) -> Triage:
    from . import classfile as CF       # 延迟导入：仅 jar 路径才付出解析成本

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


def decompile_libs(tri: Triage, out_dir: Path, ghidra_home: Path,
                   mappings_tsv: Path | None = None) -> dict:
    """Run Ghidra Headless decompilation for each extracted library."""
    from . import ghidra_engine as GE

    results: dict[str, dict] = {}
    for lib in tri.libs:
        # `rel` is where extract_libs actually wrote it; two libs can share a
        # basename (x86/x64 builds), in which case `name` alone picks the wrong
        # file or none at all.
        lib_path = out_dir / (lib.rel or lib.name)
        if not lib_path.is_file():
            continue
        lib_out = out_dir / (lib_path.stem + "_decompiled")
        # 地址表只对包含该函数地址的库有意义:全库逐个尝试,mappings 引用
        # 的地址若不在库内,Ghidra 建不出函数,自然落空
        res = GE.decompile_library(ghidra_home, lib_path, lib_out,
                                   mappings_tsv=mappings_tsv)
        results[lib.name] = res

        # Scan decompiled C sources for reverse JNI calls and RegisterNatives
        src_dir = lib_out / "src"
        if src_dir.is_dir():
            for c_file in sorted(src_dir.glob("*.c")):
                try:
                    c_txt = c_file.read_text(encoding="utf-8", errors="replace")
                    rev = scan_reverse_jni_c(c_txt, c_file.name)
                    lib.reverse_jni.extend(rev)
                    dyn = scan_register_natives_c(c_txt, c_file.name)
                    lib.dynamic_methods.extend(dyn)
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
        if _jni_mangle(c, m) not in static
        and (d is None or _jni_mangle(c, m, d) not in static)
    ]
    lines = [f"# native-library triage — {jar_name}", ""]
    lines += [f"- shipped libraries: {len(tri.libs)}",
              f"- java-side native declarations: {len(tri.native_decl)} "
              f"(in {len({c for c, _ in tri.native_decl})} classes)",
              f"- statically exported JNI symbols matched: {len(static)}",
              f"- dynamic-registration suspects (no Java_ export): {len(dynamic_only)}"]
    if tri.unreadable_classes:
        lines += [f"- **unreadable classes**: {tri.unreadable_classes} "
                  f"(native declarations inside them are unknown)"]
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
            lines += [
                f"| `{jl['class']}` | `{jl['loader_symbol']}` | "
                f"`{jl['lib'] or '-'}` | `{targets or '-'}` |"
            ]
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
        lines += [f"- exports: {len(lib.exports)} total, "
                  f"{len(lib.jni_exports)} JNI-related",
                  f"- strings ≥5 chars: {len(lib.strings)}"]
        if lib.jni_exports:
            show = ", ".join(lib.jni_exports[:12])
            lines += [f"- JNI symbols (first 12): `{show}`"]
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
                lines += ["| Function Name | Entry Point | Source File |",
                          "| :--- | :--- | :--- |"]
                for fn in funcs:
                    fname = fn.get("name", "unknown")
                    entry = fn.get("entry", "-")
                    fpath = fn.get("file", "-")
                    lines += [f"| `{fname}` | `{entry}` | `{fpath}` |"]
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
    interesting = [s for lib in tri.libs for s in lib.strings
                   if any(k in s.lower() for k in
                          ("http", ".com", ".cn", "token", "hwid", "license",
                           "auth", "discord", "api"))]
    if interesting:
        lines += ["4. suspicious strings inside the libraries (verify in disassembly):"]
        seen = set()
        for s in interesting[:40]:
            if s not in seen:
                seen.add(s)
                lines += [f"   - `{s}`"]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
