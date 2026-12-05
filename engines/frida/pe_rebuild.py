"""Rebuild a runtime-state PE from a memory dump (Scylla-style).

The on-disk PE is a packed image whose raw sections overlap, so per-section
backfilling corrupts earlier data. Instead we emit the *memory image* itself
as the file body (file[RVA] == mem[RVA]) and only patch the section table:
PointerToRawData := VirtualAddress, SizeOfRawData := VirtualSize, and the
flags get UNINITIALIZED cleared so Ghidra disassembles normally.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path


def rebuild_pe(mem: bytes) -> bytes:
    """Fix section headers on an in-memory PE image dump so file offsets equal RVAs."""
    if len(mem) < 0x40 or mem[:2] != b"MZ":
        raise ValueError("input is not a valid MZ/PE image")
    e_lfanew = int.from_bytes(mem[0x3C:0x40], "little")
    if e_lfanew < 0x40 or e_lfanew + 24 > len(mem) or mem[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature at e_lfanew")
    num_sections = int.from_bytes(mem[e_lfanew + 6:e_lfanew + 8], "little")
    opt_size = int.from_bytes(mem[e_lfanew + 20:e_lfanew + 22], "little")
    opt_off = e_lfanew + 24
    if opt_off + max(64, opt_size) > len(mem):
        raise ValueError("truncated PE optional header")
    size_image = int.from_bytes(mem[opt_off + 56:opt_off + 60], "little")
    size_headers = int.from_bytes(mem[opt_off + 60:opt_off + 64], "little")
    sect_off = opt_off + opt_size
    if sect_off + num_sections * 40 > len(mem):
        raise ValueError("truncated PE section table")

    effective_size = min(size_image, len(mem)) if size_image else len(mem)
    out = bytearray(mem[:effective_size])   # whole mapped image becomes the file
    print(f"image: {size_image:#x} bytes, headers {size_headers:#x}, "
          f"{num_sections} sections")

    for i in range(num_sections):
        s = sect_off + i * 40
        name = mem[s:s + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr = struct.unpack("<II", out[s + 8:s + 16])
        charac = int.from_bytes(out[s + 36:s + 40], "little")
        # normalize flags: clear UNINITIALIZED / IDATA on executable sections
        if charac & 0x20000000:
            charac = (charac | 0x20) & ~0x80 & ~0xC00000
        else:
            charac &= ~0x80
        out[s + 36:s + 40] = struct.pack("<I", charac)
        # memory-layout mapping: file offset == RVA
        out[s + 16:s + 20] = struct.pack("<I", vsize)
        out[s + 20:s + 24] = struct.pack("<I", vaddr)
        state = "ok" if vaddr + vsize <= effective_size else "TRUNCATED"
        print(f"  {name:8s} va={vaddr:#x} vsize={vsize:#x} flags={charac:#010x} {state}")

    return bytes(out)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) < 3:
        print("usage: pe_rebuild.py <mem_dump> <disk_pe> <out_pe>", file=sys.stderr)
        return 2
    mem_path, _disk_path, out_path = Path(args[0]), Path(args[1]), Path(args[2])
    mem = mem_path.read_bytes()
    rebuilt = rebuild_pe(mem)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(rebuilt)
    print(f"written: {out_path} ({len(rebuilt)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
