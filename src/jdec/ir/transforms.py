"""Rewrites that change the code array's length.

`deflat`'s original passes patch raw bytes in place and fill the holes with
`nop`. That keeps every offset where it was — which is why the original
StackMapTable usually survives — but it also means a method never gets shorter,
and a decompiler reading it walks through a corridor of `nop`s.

The passes here work on the instruction list instead: a folded expression is
*deleted*, a dead block is *removed*, and `assemble()` re-lays the method out.
The price is that every offset moves, so frames must be recomputed — that is
`rewrite_method`'s job, and anything it cannot do it reverts instead of
shipping a method it cannot prove loadable.

The rewrite rules are the same ones `deflat` applies, because a migration that
quietly does less is not a migration:

    [iconst a][iconst b][iadd]        -> [iconst a+b]
    [const v][ifeq L]                 -> [goto L]   or   (nothing)
    [iconst a][iconst b][if_icmp..]   -> [goto L]   or   (nothing)
    [iload x][iload x][if_icmp..]     -> [goto L]   or   (nothing)
    [aload x][aload x][if_acmp..]     -> [goto L]   or   (nothing)
    [aconst_null][ifnull/ifnonnull]   -> [goto L]   or   (nothing)
    [goto L] where L is the next pc  -> (nothing)
    unreachable instructions         -> (nothing)

One deliberate difference from the byte passes: pattern 5 in the original had no
"is anything jumping into the middle of this sequence" check, so a branch into
the middle of `[aload][aload][if_acmp]` could be silently broken. Here deletion
is checked against every surviving branch, so that case is refused.
"""

from __future__ import annotations

import bisect

from .. import bytecode as BC
from .. import classfile as CF
from . import assemble as ASM
from . import attrs as AT
from . import assume as AS
from . import frames as FR
from .types import FrameError

MAX_ROUNDS = 4096

_ICONST = {0x02: -1, 0x03: 0, 0x04: 1, 0x05: 2, 0x06: 3, 0x07: 4, 0x08: 5}

def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _s64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v >= 0x8000000000000000 else v


def _jdiv(a: int, b: int, bits: int) -> int | None:
    if b == 0:
        return None
    if a == -(1 << (bits - 1)) and b == -1:
        return a
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _jrem(a: int, b: int, bits: int) -> int | None:
    if b == 0:
        return None
    if a == -(1 << (bits - 1)) and b == -1:
        return 0
    r = abs(a) % abs(b)
    return -r if a < 0 else r


_INT_BIN = {
    0x60: lambda a, b: _s32(a + b),                       # iadd
    0x64: lambda a, b: _s32(a - b),                       # isub
    0x68: lambda a, b: _s32(a * b),                       # imul
    0x6C: lambda a, b: _jdiv(_s32(a), _s32(b), 32),       # idiv
    0x70: lambda a, b: _jrem(_s32(a), _s32(b), 32),       # irem
    0x7E: lambda a, b: _s32(a & b),                       # iand
    0x80: lambda a, b: _s32(a | b),                       # ior
    0x82: lambda a, b: _s32(a ^ b),                       # ixor
    0x78: lambda a, b: _s32(a << (b & 0x1F)),             # ishl
    0x7A: lambda a, b: _s32(_s32(a) >> (b & 0x1F)),       # ishr
    0x7C: lambda a, b: _s32((a & 0xFFFFFFFF) >> (b & 0x1F)),  # iushr
}

_LONG_BIN = {
    0x61: lambda a, b: _s64(a + b),                       # ladd
    0x65: lambda a, b: _s64(a - b),                       # lsub
    0x69: lambda a, b: _s64(a * b),                       # lmul
    0x6D: lambda a, b: _jdiv(_s64(a), _s64(b), 64),       # ldiv
    0x71: lambda a, b: _jrem(_s64(a), _s64(b), 64),       # lrem
    0x7F: lambda a, b: _s64(a & b),                       # land
    0x81: lambda a, b: _s64(a | b),                       # lor
    0x83: lambda a, b: _s64(a ^ b),                       # lxor
}

_LONG_SHIFT = {
    0x79: lambda a, s: _s64(a << (s & 0x3F)),             # lshl
    0x7B: lambda a, s: _s64(_s64(a) >> (s & 0x3F)),       # lshr
    0x7D: lambda a, s: _s64((a & 0xFFFFFFFFFFFFFFFF) >> (s & 0x3F)),  # lushr
}

_INT_ID_OPS = {
    0x60: (0,), 0x64: (0,), 0x80: (0,), 0x82: (0,),
    0x78: (0,), 0x7A: (0,), 0x7C: (0,),
    0x7E: (-1,), 0x68: (1,), 0x6C: (1,),
}

_LONG_ID_OPS = {
    0x61: (0,), 0x65: (0,), 0x81: (0,), 0x83: (0,),
    0x69: (1,), 0x6D: (1,),
}

_LONG_SHIFT_ID_OPS = {0x79, 0x7B, 0x7D}

def _signed_byte(v: int) -> int:
    v &= 0xFF
    return v - 0x100 if v > 0x7F else v


def _signed_short(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v > 0x7FFF else v


_INT_UNARY = {
    0x74: lambda v: -v,                             # ineg
    0x91: _signed_byte,                             # i2b
    0x92: lambda v: v & 0xFFFF,                     # i2c
    0x93: _signed_short,                            # i2s
}

_IF_ICMP = {0x9F: lambda a, b: a == b, 0xA0: lambda a, b: a != b,
            0xA1: lambda a, b: a < b, 0xA2: lambda a, b: a >= b,
            0xA3: lambda a, b: a > b, 0xA4: lambda a, b: a <= b}
# if_icmp<cond> is always taken when the same local is compared to itself
_IF_ICMP_SELF = {0x9F, 0xA2, 0xA4}

_IF_UNARY = {0x99: lambda v: v == 0, 0x9A: lambda v: v != 0,
             0x9B: lambda v: v < 0, 0x9C: lambda v: v >= 0,
             0x9D: lambda v: v > 0, 0x9E: lambda v: v <= 0}

OP_GOTO = 0xA7
OP_GOTO_W = 0xC8


# --------------------------------------------------------------------------
# instruction helpers (the byte passes read a byte array; these read `Insn`)
# --------------------------------------------------------------------------

def int_const(insn, cf=None) -> int | None:
    """The int an instruction pushes, or None."""
    op = insn.op
    if op in _ICONST:
        return _ICONST[op]
    if op == 0x10 and insn.arg is not None:            # bipush
        return insn.arg - 0x100 if insn.arg > 0x7F else insn.arg
    if op == 0x11 and insn.arg is not None:            # sipush
        return insn.arg - 0x10000 if insn.arg > 0x7FFF else insn.arg
    if cf is not None and op in (0x12, 0x13) and insn.arg is not None:
        idx = insn.arg
        if 0 < idx < len(cf.cp):
            entry = cf.cp[idx]
            if entry and entry[0] == CF.C_INTEGER:
                raw = entry[1][0] if isinstance(entry[1], (list, tuple)) else entry[1]
                if isinstance(raw, bytes) and len(raw) == 4:
                    return int.from_bytes(raw, "big", signed=True)
    return None


def local_index(insn, op_lo: int, op_hi: int, wide_op: int) -> int | None:
    """Index of an `xload_n` / `xload n` instruction, or None."""
    op = insn.op
    if op_lo <= op <= op_hi:
        return op - op_lo
    if op == wide_op and insn.arg is not None:
        return insn.arg
    return None


def _iload(insn):
    return local_index(insn, 0x1A, 0x1D, 0x15)


def _lload(insn):
    return local_index(insn, 0x1E, 0x21, 0x16)


def _aload(insn):
    return local_index(insn, 0x2A, 0x2D, 0x19)


def long_const(insn, cf=None) -> int | None:
    """The long an instruction pushes, or None."""
    if insn.op == 0x09:
        return 0
    if insn.op == 0x0A:
        return 1
    if cf is not None and insn.op == 0x14 and insn.arg is not None:
        idx = insn.arg
        if 0 < idx < len(cf.cp):
            entry = cf.cp[idx]
            if entry and entry[0] == CF.C_LONG:
                raw = entry[1][0] if isinstance(entry[1], (list, tuple)) else entry[1]
                if isinstance(raw, bytes) and len(raw) == 8:
                    return int.from_bytes(raw, "big", signed=True)
    return None


def _find_cp_long(cf, value: int) -> int | None:
    if cf is None:
        return None
    raw = _s64(value).to_bytes(8, "big", signed=True)
    for idx, entry in enumerate(cf.cp):
        if entry and entry[0] == CF.C_LONG:
            eraw = entry[1][0] if isinstance(entry[1], (list, tuple)) else entry[1]
            if isinstance(eraw, bytes) and eraw == raw:
                return idx
    return None


def _long_const_insn(pc: int, value: int, cf=None):
    v = _s64(value)
    if v == 0:
        return BC.Insn(pc=pc, op=0x09, length=1)
    if v == 1:
        return BC.Insn(pc=pc, op=0x0A, length=1)
    idx = _find_cp_long(cf, v)
    if idx is not None and idx <= 0xFFFF:
        return BC.Insn(pc=pc, op=0x14, arg=idx, length=3)
    return None


def _const_insn(pc: int, value: int):
    """Smallest instruction that pushes `value` (int range only)."""
    if -1 <= value <= 5:
        return BC.Insn(pc=pc, op=0x03 + value, length=1)
    if -128 <= value <= 127:
        return BC.Insn(pc=pc, op=0x10, arg=value & 0xFF, length=2)
    if -32768 <= value <= 32767:
        return BC.Insn(pc=pc, op=0x11, arg=value & 0xFFFF, length=3)
    raise FrameError(f"{value} needs a constant pool entry")


def _goto(pc: int, target: int):
    """A jump to `target`, wide when the original distance would not fit s16.

    Deletion only ever removes bytes, so a distance measured in the input
    coordinate system is an upper bound for the output one.
    """
    rel = target - pc
    if -32768 <= rel <= 32767:
        return BC.Insn(pc=pc, op=OP_GOTO, arg=rel, length=3)
    return BC.Insn(pc=pc, op=OP_GOTO_W, arg=rel, length=5)


# --------------------------------------------------------------------------
# the passes
# --------------------------------------------------------------------------

def _refused(fn, *args) -> bool:
    """True when the edit was refused (a branch still needs the instruction).

    A refusal is a fact about this candidate, not about the method: the caller
    moves on to the next one. Letting it escape would abandon a whole method
    because one of a hundred predicates happened to be a branch target.
    """
    try:
        fn(*args)
    except FrameError:
        return True
    return False


def _iter_rounds(prog, apply):
    """Run `apply` to a fixpoint, re-decoding after every successful edit.

    Positions are identity keys during a round, so a pass must not look at
    instruction identity after it edited something — it restarts instead.
    """
    total = 0
    for _ in range(MAX_ROUNDS):
        if not apply(prog):
            return total
        total += 1
    return total


def fold_constants(prog, cf=None) -> int:
    """Fold constant int/long binary, unary, narrowing, shift, and lcmp ops."""
    def one(p) -> bool:
        insns = p.insns
        for i in range(len(insns) - 1):
            a, op = insns[i], insns[i + 1]
            u_calc = _INT_UNARY.get(op.op)
            if u_calc is not None:
                v = int_const(a, cf)
                if v is not None:
                    value = _s32(u_calc(v))
                    if -32768 <= value <= 32767:
                        folded = _const_insn(op.pc, value)
                        p.note("fold", left=v, op=op.op, result=value)
                        if not _refused(p.remove, {a.pc}):
                            p.replace(op.pc, [folded])
                            return True
            if op.op == 0x85:  # i2l
                v = int_const(a, cf)
                if v is not None:
                    folded = _long_const_insn(op.pc, v, cf)
                    if folded is not None:
                        p.note("fold_long", left=v, op=op.op, result=_s64(v))
                        if not _refused(p.remove, {a.pc}):
                            p.replace(op.pc, [folded])
                            return True
            if op.op == 0x88:  # l2i
                lv = long_const(a, cf)
                if lv is not None:
                    value = _s32(lv)
                    if -32768 <= value <= 32767:
                        folded = _const_insn(op.pc, value)
                        p.note("fold_long", left=lv, op=op.op, result=value)
                        if not _refused(p.remove, {a.pc}):
                            p.replace(op.pc, [folded])
                            return True
            if op.op == 0x75:  # lneg
                lv = long_const(a, cf)
                if lv is not None:
                    res = _s64(-lv)
                    folded = _long_const_insn(op.pc, res, cf)
                    if folded is not None:
                        p.note("fold_long", left=lv, op=op.op, result=res)
                        if not _refused(p.remove, {a.pc}):
                            p.replace(op.pc, [folded])
                            return True
        for i in range(len(insns) - 2):
            a, b, op = insns[i], insns[i + 1], insns[i + 2]
            calc = _INT_BIN.get(op.op)
            if calc is not None:
                v1, v2 = int_const(a, cf), int_const(b, cf)
                if v1 is not None and v2 is not None:
                    value = calc(v1, v2)
                    if value is not None and -32768 <= value <= 32767:
                        folded = _const_insn(op.pc, value)
                        p.note("fold", left=v1, right=v2, op=op.op, result=value)
                        if not _refused(p.remove, {a.pc, b.pc}):
                            p.replace(op.pc, [folded])
                            return True
                continue
            lcalc = _LONG_BIN.get(op.op)
            if lcalc is not None:
                lv1, lv2 = long_const(a, cf), long_const(b, cf)
                if lv1 is not None and lv2 is not None:
                    res = lcalc(lv1, lv2)
                    if res is not None:
                        folded = _long_const_insn(op.pc, res, cf)
                        if folded is not None:
                            p.note("fold_long", left=lv1, right=lv2, op=op.op, result=res)
                            if not _refused(p.remove, {a.pc, b.pc}):
                                p.replace(op.pc, [folded])
                                return True
                continue
            scalc = _LONG_SHIFT.get(op.op)
            if scalc is not None:
                lv1, sh = long_const(a, cf), int_const(b, cf)
                if lv1 is not None and sh is not None:
                    res = scalc(lv1, sh)
                    folded = _long_const_insn(op.pc, res, cf)
                    if folded is not None:
                        p.note("fold_long", left=lv1, right=sh, op=op.op, result=res)
                        if not _refused(p.remove, {a.pc, b.pc}):
                            p.replace(op.pc, [folded])
                            return True
                continue
            if op.op == 0x94:  # lcmp
                lv1, lv2 = long_const(a, cf), long_const(b, cf)
                if lv1 is not None and lv2 is not None:
                    res = (lv1 > lv2) - (lv1 < lv2)
                    folded = _const_insn(op.pc, res)
                    p.note("fold_long", left=lv1, right=lv2, op=op.op, result=res)
                    if not _refused(p.remove, {a.pc, b.pc}):
                        p.replace(op.pc, [folded])
                        return True
        return False
    return _iter_rounds(prog, one)


def simplify_algebraic(prog, cf=None) -> int:
    """Eliminate algebraic identities, double negations, and self-canceling local ops."""
    def one(p) -> bool:
        insns = p.insns
        n = len(insns)
        # Double negation: [ineg][ineg] or [lneg][lneg]
        for i in range(n - 1):
            a, b = insns[i], insns[i + 1]
            if a.op == b.op and a.op in (0x74, 0x75):
                p.note("algebraic", rule="double_neg", op=a.op)
                if not _refused(p.remove, {a.pc, b.pc}):
                    return True
        # Trailing neutral-element identities: [const id][op] -> (nothing)
        for i in range(n - 1):
            c, op = insns[i], insns[i + 1]
            if op.op in _INT_ID_OPS:
                cv = int_const(c, cf)
                if cv is not None and cv in _INT_ID_OPS[op.op]:
                    p.note("algebraic", rule="identity_int", op=op.op, value=cv)
                    if not _refused(p.remove, {c.pc, op.pc}):
                        return True
            elif op.op in _LONG_ID_OPS:
                lv = long_const(c, cf)
                if lv is not None and lv in _LONG_ID_OPS[op.op]:
                    p.note("algebraic", rule="identity_long", op=op.op, value=lv)
                    if not _refused(p.remove, {c.pc, op.pc}):
                        return True
            elif op.op in _LONG_SHIFT_ID_OPS:
                cv = int_const(c, cf)
                if cv == 0:
                    p.note("algebraic", rule="identity_lshift", op=op.op, value=0)
                    if not _refused(p.remove, {c.pc, op.pc}):
                        return True
        # Same-local self-canceling ops: [xload x][xload x][op]
        for i in range(n - 2):
            a, b, op = insns[i], insns[i + 1], insns[i + 2]
            xi, xj = _iload(a), _iload(b)
            if xi is not None and xi == xj:
                if op.op in (0x82, 0x64):  # ixor / isub -> 0
                    p.note("algebraic", rule="self_zero_int", slot=xi, op=op.op)
                    if not _refused(p.remove, {a.pc, b.pc}):
                        p.replace(op.pc, [_const_insn(op.pc, 0)])
                        return True
                if op.op in (0x7E, 0x80):  # iand / ior -> keep first load
                    p.note("algebraic", rule="self_idem_int", slot=xi, op=op.op)
                    if not _refused(p.remove, {b.pc, op.pc}):
                        return True
            li, lj = _lload(a), _lload(b)
            if li is not None and li == lj:
                if op.op in (0x83, 0x65):  # lxor / lsub -> 0L
                    p.note("algebraic", rule="self_zero_long", slot=li, op=op.op)
                    if not _refused(p.remove, {a.pc, b.pc}):
                        p.replace(op.pc, [BC.Insn(pc=op.pc, op=0x09, length=1)])
                        return True
                if op.op in (0x7F, 0x81):  # land / lor -> keep first load
                    p.note("algebraic", rule="self_idem_long", slot=li, op=op.op)
                    if not _refused(p.remove, {b.pc, op.pc}):
                        return True
        return False
    return _iter_rounds(prog, one)


def fold_constant_switches(prog, cf=None) -> int:
    """Turn ``[const v][tableswitch/lookupswitch]`` into an unconditional goto."""
    def one(p) -> bool:
        insns = p.insns
        for i in range(len(insns) - 1):
            c, sw = insns[i], insns[i + 1]
            if sw.op not in (0xAA, 0xAB) or not sw.targets:
                continue
            v = int_const(c, cf)
            if v is None:
                continue
            cases = _case_map(sw)
            target = cases.get(v, sw.targets[0])
            p.note("switch_fold", value=v, target=target)
            if _refused(p.remove, {c.pc}):
                continue
            p.replace(sw.pc, [_goto(sw.pc, target)])
            return True
        return False
    return _iter_rounds(prog, one)


def _replace_pair(p, first, branch, target: int, taken: bool) -> bool:
    """Shared tail of every predicate rule: jump, or fall through."""
    p.note("predicate", taken=taken, target=target)
    if not taken:
        return not _refused(p.remove, {i.pc for i in first} | {branch.pc})
    if _refused(p.remove, {i.pc for i in first}):
        return False
    p.replace(branch.pc, [_goto(branch.pc, target)])
    return True


def prune_predicates(prog, cf=None) -> int:
    """Constant and identity predicates guarding a branch that never varies."""
    def one(p) -> bool:
        insns = p.insns
        n = len(insns)

        # [const v][ifeq..ifle]
        for i in range(n - 1):
            a, br = insns[i], insns[i + 1]
            test = _IF_UNARY.get(br.op)
            if test is None or br.arg is None:
                continue
            v = int_const(a, cf)
            if v is None:
                continue
            if _replace_pair(p, [a], br, br.pc + br.arg, test(v)):
                return True

        # [const a][const b][if_icmp*]
        for i in range(n - 2):
            a, b, br = insns[i], insns[i + 1], insns[i + 2]
            test = _IF_ICMP.get(br.op)
            if test is None or br.arg is None:
                continue
            v1, v2 = int_const(a, cf), int_const(b, cf)
            if v1 is None or v2 is None:
                continue
            if _replace_pair(p, [a, b], br, br.pc + br.arg, test(v1, v2)):
                return True

        # [iload x][iload x][if_icmp*]
        for i in range(n - 2):
            a, b, br = insns[i], insns[i + 1], insns[i + 2]
            test = _IF_ICMP.get(br.op)
            if test is None or br.arg is None:
                continue
            x1, x2 = _iload(a), _iload(b)
            if x1 is None or x1 != x2:
                continue
            if _replace_pair(p, [a, b], br, br.pc + br.arg, br.op in _IF_ICMP_SELF):
                return True

        # [aload x][aload x][if_acmp*]
        for i in range(n - 2):
            a, b, br = insns[i], insns[i + 1], insns[i + 2]
            if br.op not in (0xA5, 0xA6) or br.arg is None:
                continue
            x1, x2 = _aload(a), _aload(b)
            if x1 is None or x1 != x2:
                continue
            if _replace_pair(p, [a, b], br, br.pc + br.arg, br.op == 0xA5):
                return True

        # [aconst_null][ifnull / ifnonnull]
        for i in range(n - 1):
            a, br = insns[i], insns[i + 1]
            if a.op != 0x01 or br.op not in (0xC6, 0xC7) or br.arg is None:
                continue
            if _replace_pair(p, [a], br, br.pc + br.arg, br.op == 0xC6):
                return True

        return False
    return _iter_rounds(prog, one)


def drop_redundant_goto(prog) -> int:
    """[goto L] where L is the next surviving instruction."""
    def one(p) -> bool:
        insns = p.insns
        for i, ins in enumerate(insns[:-1]):
            if ins.op not in (OP_GOTO, OP_GOTO_W) or ins.arg is None:
                continue
            if ins.pc + ins.arg == insns[i + 1].pc:
                p.note("goto", target=ins.pc + ins.arg)
                if not _refused(p.remove, {ins.pc}):
                    return True
                continue
        return False
    return _iter_rounds(prog, one)


def reachable_pcs(insns, handlers, code_len: int = 0) -> set[int]:
    """Every instruction the verifier would reach: entry, branches, handlers.

    Adjacency is by *list order*, not by `pc + length`: once an instruction has
    been deleted the old pcs no longer tile the array, and arithmetic on them
    silently reports the rest of the method as unreachable.
    """
    index = {ins.pc: i for i, ins in enumerate(insns)}
    if not insns:
        return set()
    seen: set[int] = set()
    # entry is the first surviving instruction, which is not pc 0 any more
    # once an earlier one has been deleted
    work = [insns[0].pc] + [h.handler_pc for h in handlers]
    while work:
        pc = work.pop()
        while pc in index and pc not in seen:
            seen.add(pc)
            i = index[pc]
            ins = insns[i]
            if ins.is_branch or ins.targets:
                work.extend(ins.jump_targets())
            # `Insn.is_terminator` covers return/athrow/ret only. A goto and a
            # switch also have no fall-through, and treating them as if they did
            # keeps a whole dead region alive — measured: it left a `goto` after
            # a `goto` in place, and HotSpot demands a frame for that block
            # start, which no analysis can produce for dead code.
            if (ins.is_terminator or ins.is_goto
                    or ins.op in (0xAA, 0xAB) or i + 1 >= len(insns)):
                break
            pc = insns[i + 1].pc
    return seen


def thread_jumps(prog) -> int:
    """Bypass chains of `[goto A] -> [goto B]` on gotos and conditional branches.

    Only intermediate `goto` hops are bypassed, and a jump never alters the
    operand stack, so target frames remain valid. Cycles are left alone, and
    conditional branches are only retargeted when the new offset fits s16.
    """
    by_pc = {ins.pc: ins for ins in prog.insns}
    changed = 0
    for ins in prog.insns:
        is_goto = ins.op in (OP_GOTO, OP_GOTO_W)
        is_cond = (0x99 <= ins.op <= 0xA6) or ins.op in (0xC6, 0xC7)
        if not (is_goto or is_cond) or ins.arg is None:
            continue
        target = ins.pc + ins.arg
        seen = {ins.pc, target}
        chain = [ins.pc, target]
        for _ in range(8):
            nxt = by_pc.get(target)
            if nxt is None or nxt.op not in (OP_GOTO, OP_GOTO_W) or nxt.arg is None:
                break
            hop = nxt.pc + nxt.arg
            if hop in seen:
                break
            seen.add(hop)
            chain.append(hop)
            target = hop
        if target == ins.pc + ins.arg:
            continue
        if is_cond and not -32768 <= (target - ins.pc) <= 32767:
            continue
        prog.retarget(ins.pc, target, kind="thread",
                      chain=chain, target=target)
        changed += 1
    return changed


def _istore(insn):
    return local_index(insn, 0x3B, 0x3E, 0x36)


def _case_map(switch) -> dict:
    """key -> target for a decoded tableswitch / lookupswitch."""
    if switch.op == 0xAA:                       # tableswitch
        low = switch.switch_low
        if low is None:
            return {}
        return {low + i: t for i, t in enumerate(switch.targets[1:])}
    return {k: t for k, t in zip(switch.switch_keys, switch.targets[1:])}


def _string_hashcode_switch(prog, cf) -> bool:
    """True when this method contains a ``String.hashCode()`` dispatch.

    javac lowers ``switch (s)`` into ``s.hashCode()`` + lookupswitch + a state
    variable + a second switch. That second switch has the same shape as an
    obfuscator dispatcher, so without this check every such method was counted
    as "unflattened" on ordinary jars (87/87 on HMCL).
    """
    if cf is None:
        return False
    for ins in prog.insns:
        if ins.op != 0xB6:                      # invokevirtual
            continue
        idx = ins.arg
        if idx is None or not 0 < idx < len(cf.cp):
            continue
        entry = cf.cp[idx]
        if not entry or entry[0] not in (CF.C_METHODREF, CF.C_INTERFACE_METHODREF):
            continue
        cls_idx, nat_idx = entry[1]
        nat = cf.cp[nat_idx]
        cls = cf.cp[cls_idx]
        if not nat or not cls:
            continue
        if (cf.utf8(nat[1][0]) == "hashCode"
                and cf.utf8(cls[1][0]) == "java/lang/String"):
            return True
    return False


def unflatten_dispatchers(prog, cf=None) -> int:
    """Retarget `[const s][istore state][goto top]` straight at the case body.

    This is the pass that actually does something on an obfuscated jar: the
    switch near the top is a state machine, and every transition can jump
    directly to the block that handles the state it just stored. Once they all
    do, the dispatcher has no predecessors and `drop_dead_code` deletes it —
    which is the whole point, and something the NOP-filling version could only
    approximate.
    """
    # A javac switch(String) lowering is a compiler artifact, not obfuscation.
    kind = "switch" if _string_hashcode_switch(prog, cf) else "unflatten"
    total = 0
    for _ in range(8):
        found = 0
        insns = prog.insns
        for idx, sw in enumerate(insns):
            if sw.op not in (0xAA, 0xAB) or len(sw.targets) < 3:
                continue
            cases = _case_map(sw)
            if len(cases) < 3:
                continue
            dispatcher = sw.pc
            state_var = -1
            if idx > 0:
                v = _iload(insns[idx - 1])
                if v is not None:
                    state_var = v
                    dispatcher = insns[idx - 1].pc
            for i in range(len(insns) - 2):
                c, st, jump = insns[i], insns[i + 1], insns[i + 2]
                if jump.op not in (OP_GOTO, OP_GOTO_W) or jump.arg is None:
                    continue
                dest = jump.pc + jump.arg
                if dest != dispatcher and dest != sw.pc:
                    continue
                slot = _istore(st)
                if slot is None:
                    continue
                if state_var != -1 and slot != state_var:
                    continue
                value = int_const(c, cf)
                if value is None:
                    continue
                target = cases.get(value)
                if target is None or target == dest:
                    continue
                prog.retarget(jump.pc, target, kind=kind,
                              switch_pc=sw.pc, state_slot=slot, value=value,
                              case_target=target, dispatcher=dispatcher,
                              const_pc=c.pc, store_pc=st.pc, target=target)
                found += 1
        total += found
        if not found:
            break
    return total


def _linear(insns) -> bool:
    """True when control can only fall through from first to last.

    No early terminator, branch, switch or subroutine call means every
    instruction is reachable by fall-through, so there is no dead code and
    no handler range can lose its live instruction.
    """
    for ins in insns[:-1]:
        if (ins.is_terminator or ins.is_goto or ins.is_branch
                or ins.targets or ins.op in (0xA8, 0xA9)):
            return False
    return True


def drop_dead_code(prog, code_len: int = 0, handlers=None) -> int:
    """Remove instructions nothing can reach, then handlers with no live range.

    A block that touches an exception-table boundary is kept whole: shortening
    a protected range would need the table rewritten, and a half-shrunk range is
    worse than an unreachable instruction.
    """
    if not prog.insns:
        return 0
    if _linear(prog.insns):
        return 0
    live = reachable_pcs(prog.insns, prog.handlers)
    pcs = sorted(i.pc for i in prog.insns)
    kept = []
    for h in prog.handlers:
        if h.handler_pc not in pcs:
            continue
        # any live instruction inside [start, end) keeps the handler alive;
        # advance start_pc past unreachable prefix instructions (e.g. a dead
        # goto trapped at start_pc triggers HotSpot VerifyError: Expecting a
        # stack map frame even though the verifier cannot fall into it).
        lo = bisect.bisect_left(pcs, h.start_pc)
        hi = bisect.bisect_left(pcs, h.end_pc)
        first_live = next((pcs[k] for k in range(lo, hi) if pcs[k] in live), None)
        if first_live is not None:
            if first_live != h.start_pc:
                kept.append(BC.Handler(first_live, h.end_pc, h.handler_pc, h.catch_type))
            else:
                kept.append(h)
    if kept != prog.handlers:
        prog.set_handlers(kept, kind="dead_handlers", live=sorted(live))
        live = reachable_pcs(prog.insns, kept)

    # `end_pc` is exclusive, so the instruction sitting on it is not protected:
    # deleting it only shortens a range over code that never ran. `start_pc` and
    # `handler_pc` are entries — those stay.
    fenced: set[int] = set()
    for h in prog.handlers:
        fenced.update((h.start_pc, h.handler_pc))
    doomed = set()
    for ins in prog.insns:
        if ins.pc in live or ins.pc in fenced:
            continue
        if set(range(ins.pc, ins.pc + ins.length)) & fenced:
            continue
        doomed.add(ins.pc)
    if not doomed:
        return 0
    prog.note("dead", doomed=sorted(doomed), live=sorted(live))
    try:
        prog.remove(doomed)
    except FrameError:
        return 0
    return 1


def optimize(prog, cf=None) -> dict:
    """Run the whole pipeline. Returns per-pass rewrite counts."""
    counts = {"unflattened": 0, "switch": 0, "folded": 0, "algebraic": 0,
              "predicates": 0, "switch_folded": 0, "gotos": 0,
              "threaded": 0, "dead": 0}
    for _ in range(8):                    # passes feed each other
        before = sum(counts.values())
        start = len(prog.journal)
        unflatten_dispatchers(prog, cf)
        for edit in prog.journal[start:]:
            counts["switch" if edit.kind == "switch" else "unflattened"] += 1
        counts["folded"] += fold_constants(prog, cf)
        counts["algebraic"] += simplify_algebraic(prog, cf)
        counts["predicates"] += prune_predicates(prog, cf)
        counts["switch_folded"] += fold_constant_switches(prog, cf)
        counts["gotos"] += drop_redundant_goto(prog)
        counts["threaded"] += thread_jumps(prog)
        counts["dead"] += drop_dead_code(prog)
        if sum(counts.values()) == before:
            break
    counts["total"] = sum(counts.values())
    return counts


# --------------------------------------------------------------------------
# driver: rewrite one method, or leave it alone
# --------------------------------------------------------------------------

def rewrite_method(cf, member, hier=None, *, check_reasons=True) -> int:
    """Optimise one method in place; returns the number of rewrites.

    Raises `FrameError` if the result cannot be shown loadable — the caller
    restores the original `attrs_blob`. Every failure mode ends in "keep the
    original", never in "ship something unverified".

    `check_reasons` replays the edit journal independently before anything is
    written: an optimization whose precondition cannot be re-derived from the
    original bytes is refused, and the method keeps its original body.
    """
    ci = BC.method_code(cf, member, decode_insns=False)
    if ci is None or not ci.code:
        return 0
    prog = ASM.Program.parse(ci.code, ci.handlers)
    counts = optimize(prog, cf)
    if not counts["total"]:
        return 0

    code, handlers = prog.assemble()
    if len(code) > 0xFFFF:
        raise FrameError(f"rewritten method is {len(code)} bytes")
    if not code:
        raise FrameError("rewrite emptied the method")

    if check_reasons:
        from . import reasons as RS      # local: reasons reads transforms lazily
        bad = RS.replay(prog.original_code, prog.original_handlers,
                        prog.journal, code, handlers, cf=cf)
        if bad:
            raise FrameError("unjustified rewrite: "
                             + "; ".join(v.describe() for v in bad[:3]))

    states = AS.compute_frames(cf, member, code, handlers,
                               ci.max_stack, ci.max_locals, hier)
    need = FR.needed_pcs(BC.decode(code), handlers)
    missing = {p for p in need if p not in states}
    if missing:
        raise FrameError(f"no frame for branch target(s) {sorted(missing)[:4]}")

    AT.replace_code(cf, member, code, handlers, ci.max_stack, ci.max_locals)
    AT.remap_debug(cf, member, prog.last_pc_map, len(ci.code), len(code))
    AT.set_code_subattr(cf, member, "StackMapTable",
                        FR.encode(cf, states, need, member, ci.max_locals))
    return counts["total"]
