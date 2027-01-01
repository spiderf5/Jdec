"""Static JNIC-style LZMA2 ``.dat`` container inspection and slice extraction."""

from __future__ import annotations

import lzma
import struct
import zipfile
from pathlib import Path

from .native_parsers import (
    _dedup_rel_path,
    _safe_member_name,
    _validated_native_format,
)

_JNIC_MAX_CONTAINER_BYTES = 64 * 1024 * 1024
_NATIVE_FMT_EXTS = {"PE": ".dll", "ELF": ".so", "Mach-O": ".dylib"}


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
    """Bounded raw LZMA2 decompression for packed native container resources."""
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
        lstore_assigns: list[tuple[int, int, int]] = []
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
                and not any(insns[j].is_branch or insns[j].is_terminator for j in range(i1 + 1, i2))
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
