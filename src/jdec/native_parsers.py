"""Binary executable parsers (PE, ELF, Mach-O) and raw JNI table/string scanners."""

from __future__ import annotations

import os
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

NATIVE_EXTS = (".dll", ".so", ".dylib", ".jnilib")

# Characters Windows refuses in a path component; none of them are legal in a
# library filename anyway, so replacing them cannot collide with a real entry.
_UNSAFE_SEG = re.compile(r'[<>:"|?*\x00-\x1f]')

_ASCII_RUN_CACHE: dict[int, re.Pattern[bytes]] = {}
_JNI_WS = r"[ \t\r\n]*"
_JNI_STR = r"""["']([^"']+)["']"""
_RX_JNI_CLS = re.compile("FindClass" + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + ")?" + _JNI_STR + _JNI_WS + r"[)]")
_RX_JNI_MID = re.compile(
    r"(?:GetMethodID|GetStaticMethodID)" + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + r"){1,2}"
    + _JNI_STR + _JNI_WS + "," + _JNI_WS + _JNI_STR + _JNI_WS + r"[)]"
)
_RX_JNI_FID = re.compile(
    r"(?:GetFieldID|GetStaticFieldID)" + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + r"){1,2}"
    + _JNI_STR + _JNI_WS + "," + _JNI_WS + _JNI_STR + _JNI_WS + r"[)]"
)
_RX_JNI_CALL = re.compile(
    r"Call(?:Static)?(?:Object|Boolean|Byte|Char|Short|Int|Long|Float|Double|Void)Method"
    + _JNI_WS + r"[(](?:[^,]+," + _JNI_WS + r"){1,2}([A-Za-z0-9_]+)"
)
_RX_REG_STRUCT = re.compile(
    r"[{]" + _JNI_WS + _JNI_STR + _JNI_WS + "," + _JNI_WS + _JNI_STR + _JNI_WS + "," + _JNI_WS + r"([^,}]+)[}]"
)
_RX_BINARY_JNI_DESC = re.compile(rb"[(][A-Za-z0-9_$/;[]*[)][A-Za-z0-9_$/;[]+")
_RX_JNI_SIG = re.compile(r"^\([A-Za-z0-9_$/;\[]*\)[A-Za-z0-9_$/;\[]+$")
_RX_JNI_NAME = re.compile(r"^[a-zA-Z_$][a-zA-Z0-9_$]*$|^(?:<init>|<clinit>)$")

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


def _dedup_rel_path(rel: str, used: set[str]) -> str:
    """Ensure extracted relative paths remain unique on case-insensitive filesystems."""
    stem, suffix = os.path.splitext(rel)
    candidate, n = rel, 2
    while candidate.lower() in used:
        candidate = f"{stem}~{n}{suffix}"
        n += 1
    used.add(candidate.lower())
    return candidate


def _rva_to_offset(sections: list[tuple[int, int, int]], rva: int) -> int | None:
    """Map an RVA to a file offset. sections: (virtual_address, size, raw_ptr)."""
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
        export_rva, _export_sz = struct.unpack_from("<II", data, dd_base)
        if not export_rva:
            return []
        sec_tab = opt + opt_size
        sections = []
        for i in range(nsec):
            s = sec_tab + i * 40
            vsz, va, _rsz, raw = (
                struct.unpack_from("<I", data, s + 8)[0],
                struct.unpack_from("<I", data, s + 12)[0],
                struct.unpack_from("<I", data, s + 16)[0],
                struct.unpack_from("<I", data, s + 20)[0],
            )
            sections.append((va, vsz, raw))
        exp = _rva_to_offset(sections, export_rva)
        if exp is None:
            return []
        (_n_funcs, n_names, _addr_funcs, addr_names_rva) = struct.unpack_from("<IIII", data, exp + 20)[0:4]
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
    """Fallback ELF symbol parser reading PT_DYNAMIC and PT_LOAD program headers."""
    try:
        if is_64:
            if len(data) < 64:
                return []
            e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 54)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 56)[0]
        else:
            if len(data) < 52:
                return []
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
                p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz = struct.unpack_from(
                    endian + "IIQQQQQ", data, p_off
                )[:7]
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz = struct.unpack_from(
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
            if tag == 0:
                break
            elif tag == 6:
                dt_symtab = val
            elif tag == 5:
                dt_strtab = val
            elif tag == 10:
                dt_strsz = val
            elif tag == 11:
                dt_syment = val
            elif tag == 4:
                dt_hash = val
            elif tag == 0x6FFFFEF5:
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
                _nbucket, nchain = struct.unpack_from(endian + "II", data, h_off)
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
                            if chain_val & 1:
                                break
                        n_syms = cur_idx

        sym_ent = dt_syment or (24 if is_64 else 16)
        if n_syms == 0:
            n_syms = (str_off - sym_off) // sym_ent if (dt_strsz and str_off > sym_off) else 1024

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

        if e_shoff and e_shentsize and e_shnum:
            sections = []
            for i in range(e_shnum):
                s_off = e_shoff + i * e_shentsize
                if s_off + (64 if is_64 else 40) > len(data):
                    break
                if is_64:
                    _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link = struct.unpack_from(
                        endian + "IIQQQQI", data, s_off
                    )[:7]
                    sh_entsize = struct.unpack_from(endian + "Q", data, s_off + 56)[0]
                else:
                    _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link = struct.unpack_from(
                        endian + "IIIIIII", data, s_off
                    )[:7]
                    sh_entsize = struct.unpack_from(endian + "I", data, s_off + 36)[0]
                sections.append({
                    "type": sh_type, "offset": sh_offset, "size": sh_size,
                    "link": sh_link, "entsize": sh_entsize,
                })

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

        return _parse_elf_dynamic_segment(data, is_64, endian)
    except Exception:
        return []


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
        if cmd == 0x01 and not is_64 and cmdsize >= 40:
            vmaddr, _vmsz, fileoff, filesize = struct.unpack_from(endian + "IIII", data, pos + 24)
            if filesize > 0:
                segments.append((vmaddr, filesize, fileoff))
        elif cmd == 0x19 and is_64 and cmdsize >= 56:
            vmaddr, _vmsz, fileoff, filesize = struct.unpack_from(endian + "QQQQ", data, pos + 24)
            if filesize > 0:
                segments.append((vmaddr, filesize, fileoff))
        elif cmd in (0x22, 0x80000022) and cmdsize >= 48:
            exp_off, exp_sz = struct.unpack_from(endian + "II", data, pos + 40)
            if exp_off and exp_sz and exp_off + exp_sz <= len(data):
                for s in _walk_macho_export_trie(data[exp_off:exp_off + exp_sz]):
                    _add_sym(s)
        elif cmd == 0x80000033 and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(endian + "II", data, pos + 8)
            if dataoff and datasize and dataoff + datasize <= len(data):
                for s in _walk_macho_export_trie(data[dataoff:dataoff + datasize]):
                    _add_sym(s)
        elif cmd == 0x02 and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", data, pos + 8)
            nlist_fmt = endian + ("IBBHQ" if is_64 else "IBBHI")
            nlist_sz = 16 if is_64 else 12
            str_limit = min(len(data), stroff + strsize)
            for i in range(min(nsyms, 65536)):
                s_off = symoff + i * nlist_sz
                if s_off + nlist_sz > len(data):
                    break
                n_strx, n_type, _n_sect, _n_desc, _n_value = struct.unpack_from(nlist_fmt, data, s_off)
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
    """Extract JNINativeMethod tables directly from raw ELF/PE/Mach-O binaries."""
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
                if p_off + (56 if is_64 else 32) > len(data):
                    break
                if is_64:
                    p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
                        endian + "IIQQQQ", data, p_off
                    )[:6]
                else:
                    p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
                        endian + "IIIII", data, p_off
                    )[:5]
                if p_type == 1:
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
                vsz, va, _rsz, raw = struct.unpack_from("<IIII", data, s + 8)
                segments.append((image_base + va, vsz, raw))
                segments.append((va, vsz, raw))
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


def _lib_from_bytes(
    name: str,
    data: bytes,
    rel: str,
    source: str = "",
    unknown_error: str = "PE / ELF 以外的格式仅提取不解析（Mach-O 待补）",
) -> NativeLib:
    """Parse one extracted library into a NativeLib."""
    lib = NativeLib(name=Path(name).name, size=len(data), format=detect_format(data), rel=rel)
    lib.source = source
    if lib.format == "PE":
        lib.exports = parse_pe_exports(data)
        lib.jni_exports = [s for s in lib.exports if s.startswith("Java_") or s.startswith("JNI_On")]
    elif lib.format == "ELF":
        lib.exports = parse_elf_exports(data)
        lib.jni_exports = [s for s in lib.exports if s.startswith("Java_") or s.startswith("JNI_On")]
    elif lib.format == "Mach-O":
        lib.exports = parse_macho_exports(data)
        lib.jni_exports = [s for s in lib.exports if s.startswith("Java_") or s.startswith("JNI_On")]
    else:
        lib.error = unknown_error
    lib.strings = scan_strings(data)
    lib.dynamic_methods = scan_binary_register_natives(data, lib.format) + scan_binary_jni_descriptors(data)
    return lib
