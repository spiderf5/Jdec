"""Deep hardening tests: long/algebraic/switch IR passes, independent proof controls, and hard process cancellation."""

from __future__ import annotations

import struct
import sys
import threading
import time

from harness import check


def _make_cp_long(val: int) -> tuple:
    from jdec import classfile as CF
    return (CF.C_LONG, (struct.pack(">q", val),))


def _make_cp_int(val: int) -> tuple:
    from jdec import classfile as CF
    return (CF.C_INTEGER, (struct.pack(">i", val),))


def _fake_cf(entries: list) -> object:
    from types import SimpleNamespace
    return SimpleNamespace(cp=[None] + entries)


def test_ir_long_fold_algebraic_and_switch_fold() -> None:
    """Every new IR pass is JVM-exact, independently verified by reasons.replay(), and rejects tampered journals."""
    print("ir: long/idiv/lcmp folding, algebraic identities, switch folding, and proof negative controls")
    from jdec import bytecode as BC
    from jdec.ir import assemble as ASM
    from jdec.ir import reasons as RS
    from jdec.ir import transforms as TR

    # 1. Java-style truncating idiv/irem and division-by-zero refusal
    check("_jdiv truncates toward zero (-7/2 == -3)", TR._jdiv(-7, 2, 32) == -3)
    check("_jrem keeps dividend sign (-7%2 == -1)", TR._jrem(-7, 2, 32) == -1)
    check("_jdiv MIN_INT/-1 wraps to MIN_INT", TR._jdiv(-2147483648, -1, 32) == -2147483648)
    check("_jrem MIN_INT/-1 == 0", TR._jrem(-2147483648, -1, 32) == 0)
    check("_jdiv refuses div-by-zero", TR._jdiv(5, 0, 32) is None)
    check("_jrem refuses mod-by-zero", TR._jrem(5, 0, 64) is None)

    # Fold [-7][2][idiv][ireturn] -> [-3][ireturn]
    code_div = bytes([0x10, 0xF9, 0x05, 0x6C, 0xAC])  # bipush -7; iconst_2; idiv; ireturn
    prog = ASM.Program.parse(code_div, [])
    counts = TR.optimize(prog, _fake_cf([]))
    out, handlers = prog.assemble()
    bad = RS.replay(prog.original_code, prog.original_handlers, prog.journal, out, handlers, cf=_fake_cf([]))
    check("idiv folded cleanly", counts["folded"] == 1 and not bad, f"counts={counts} bad={bad}")
    check("idiv output is bipush -3; ireturn", out == bytes([0x10, 0xFD, 0xAC]), f"got {out.hex()}")

    # Division by zero must stay untouched
    code_div0 = bytes([0x06, 0x03, 0x6C, 0xAC])  # iconst_3; iconst_0; idiv; ireturn
    prog0 = ASM.Program.parse(code_div0, [])
    c0 = TR.optimize(prog0, _fake_cf([]))
    check("idiv by zero is NOT folded", c0["folded"] == 0)

    # 2. Long folding + lcmp + i2l + l2i + lneg
    cf = _fake_cf([_make_cp_long(10), None, _make_cp_long(3), None, _make_cp_long(13), None, _make_cp_long(-10), None])
    # ldc2_w #1 (10L); ldc2_w #3 (3L); ladd; ldc2_w #5 (13L); lcmp; ireturn
    code_long = bytes([0x14, 0x00, 0x01, 0x14, 0x00, 0x03, 0x61, 0x14, 0x00, 0x05, 0x94, 0xAC])
    pl = ASM.Program.parse(code_long, [])
    cl = TR.optimize(pl, cf)
    out_l, hl = pl.assemble()
    bad_l = RS.replay(pl.original_code, pl.original_handlers, pl.journal, out_l, hl, cf=cf)
    check("long ladd + lcmp folds to iconst_0; ireturn", out_l == bytes([0x03, 0xAC]), f"got {out_l.hex()} counts={cl}")
    check("long fold journal verified by reasons.replay", not bad_l, f"bad={bad_l}")

    # lneg + l2i: ldc2_w #1 (10L); lneg; l2i; ireturn -> bipush -10; ireturn
    code_lneg = bytes([0x14, 0x00, 0x01, 0x75, 0x88, 0xAC])
    pn = ASM.Program.parse(code_lneg, [])
    cn = TR.optimize(pn, cf)
    out_n, hn = pn.assemble()
    bad_n = RS.replay(pn.original_code, pn.original_handlers, pn.journal, out_n, hn, cf=cf)
    check("lneg + l2i folds cleanly", cn["folded"] >= 2 and out_n == bytes([0x10, 0xF6, 0xAC]) and not bad_n, f"got {out_n.hex()} bad={bad_n}")

    # 3. Algebraic identities & double negation & self-canceling locals
    # iload_0; iconst_0; iadd; iconst_m1; iand; ineg; ineg; ireturn -> iload_0; ireturn
    code_alg = bytes([0x1A, 0x03, 0x60, 0x02, 0x7E, 0x74, 0x74, 0xAC])
    pa = ASM.Program.parse(code_alg, [])
    ca = TR.optimize(pa, _fake_cf([]))
    out_a, ha = pa.assemble()
    bad_a = RS.replay(pa.original_code, pa.original_handlers, pa.journal, out_a, ha, cf=_fake_cf([]))
    check("algebraic + double_neg collapses to iload_0; ireturn", out_a == bytes([0x1A, 0xAC]), f"got {out_a.hex()} counts={ca}")
    check("algebraic journal verified", not bad_a, f"bad={bad_a}")

    # iload_1; iload_1; ixor; ireturn -> iconst_0; ireturn
    code_xor = bytes([0x1B, 0x1B, 0x82, 0xAC])
    px = ASM.Program.parse(code_xor, [])
    TR.optimize(px, _fake_cf([]))
    out_x, hx = px.assemble()
    bad_x = RS.replay(px.original_code, px.original_handlers, px.journal, out_x, hx, cf=_fake_cf([]))
    check("iload_1 ^ iload_1 -> iconst_0; ireturn", out_x == bytes([0x03, 0xAC]) and not bad_x, f"got {out_x.hex()} bad={bad_x}")

    # lload_0; lload_0; land; lreturn -> lload_0; lreturn
    code_land = bytes([0x1E, 0x1E, 0x7F, 0xAD])
    pla = ASM.Program.parse(code_land, [])
    TR.optimize(pla, _fake_cf([]))
    out_la, hla = pla.assemble()
    bad_la = RS.replay(pla.original_code, pla.original_handlers, pla.journal, out_la, hla, cf=_fake_cf([]))
    check("lload_0 & lload_0 -> lload_0; lreturn", out_la == bytes([0x1E, 0xAD]) and not bad_la, f"got {out_la.hex()} bad={bad_la}")

    # 4. Constant tableswitch folding (matches case 1 -> return 2, drops dead cases)
    # 0: iconst_1
    # 1: tableswitch pad=2 default=+27(pc28) low=0 high=1 case0=+23(pc24) case1=+25(pc26)
    # 24: iconst_1; 25: ireturn
    # 26: iconst_2; 27: ireturn
    # 28: iconst_0; 29: ireturn
    code_sw = bytes([0x04, 0xAA, 0x00, 0x00]) + struct.pack(">iiiii", 27, 0, 1, 23, 25) + bytes([0x04, 0xAC, 0x05, 0xAC, 0x03, 0xAC])
    psw = ASM.Program.parse(code_sw, [])
    csw = TR.optimize(psw, _fake_cf([]))
    out_sw, hsw = psw.assemble()
    bad_sw = RS.replay(psw.original_code, psw.original_handlers, psw.journal, out_sw, hsw, cf=_fake_cf([]))
    check("constant tableswitch folded and dead cases pruned", csw["switch_folded"] == 1 and out_sw == bytes([0x05, 0xAC]), f"got {out_sw.hex()} counts={csw} bad={bad_sw}")

    # 5. Negative controls on reasons.replay (tampered evidence must be rejected!)
    import dataclasses
    tampered_journal = [
        dataclasses.replace(e, evidence={**e.evidence, "result": 999}) if e.kind == "fold" else e
        for e in prog.journal
    ]
    bad_tamp = RS.replay(prog.original_code, prog.original_handlers, tampered_journal, out, handlers, cf=_fake_cf([]))
    check("reasons.replay rejects tampered fold result", bool(bad_tamp))

    # Mismatched local slots in algebraic self_zero_int must be rejected
    bad_xor_src = bytes([0x1A, 0x1B, 0x82, 0xAC])  # iload_0; iload_1; ixor; ireturn
    px_bad = ASM.Program.parse(bad_xor_src, [])
    px_bad.note("algebraic", rule="self_zero_int", slot=0, op=0x82)
    px_bad.remove({0, 1})
    px_bad.replace(2, [BC.Insn(pc=2, op=0x03, length=1)])
    out_xb, hxb = px_bad.assemble()
    bad_alg_chk = RS.replay(px_bad.original_code, px_bad.original_handlers, px_bad.journal, out_xb, hxb, cf=_fake_cf([]))
    check("reasons.replay rejects forged self_zero_int on distinct locals", bool(bad_alg_chk))


def test_hard_subprocess_tree_cancellation() -> None:
    """TaskManager.cancel() kills a live child subprocess tree immediately instead of waiting for timeout."""
    print("desktop: hard subprocess tree cancellation via proc_registry")
    from jdec import proc_registry as PR
    from jdec import web_tasks as WT

    tm = WT.TaskManager()
    entered = threading.Event()

    def sleep_dispatch(kind: str, params: dict) -> tuple[int, str | None]:
        entered.set()
        PR.run_managed([sys.executable, "-c", "import time; time.sleep(30)"], timeout=35)
        return 0, None

    orig = tm._dispatch
    tm._dispatch = sleep_dispatch
    try:
        t0 = time.monotonic()
        j = tm.start("sleep_sub", {"target": "dummy.jar"})
        check("worker entered dispatch", entered.wait(timeout=2.0))
        # Give Popen a moment to register the child process
        deadline_reg = time.monotonic() + 2.0
        while time.monotonic() < deadline_reg:
            h = tm._active_cancel
            if h is not None and h._procs:
                break
            time.sleep(0.02)

        c_res = tm.cancel(j["id"])
        check("cancel killed active subprocess", c_res.get("killed_processes", 0) >= 1, f"got {c_res}")

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if tm.snapshot()["status"] != "running":
                break
            time.sleep(0.05)

        elapsed = time.monotonic() - t0
        snap = tm.snapshot()
        check("cancelled subprocess exited quickly (<5s)", elapsed < 5.0, f"elapsed={elapsed:.2f}s")
        check("final task status is cancelled / exit 130", snap["status"] == "cancelled" and snap["exit_code"] == 130, f"got {snap}")
    finally:
        tm._dispatch = orig

    # Verify CancelHandle propagates cleanly into child worker threads
    import concurrent.futures as cf
    parent = PR.CancelHandle()
    seen_inside: list[bool] = []
    with PR.bind_cancel_handle(parent):
        captured = PR.current_handle()
        def _worker():
            with PR.bind_cancel_handle(captured):
                seen_inside.append(PR.current_handle() is parent)
        with cf.ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(_worker).result()
    check("CancelHandle binds cleanly across worker threads", seen_inside == [True])


def test_hmcl_discovered_ir_and_interp_fixes() -> None:
    """Regressions for real bugs discovered on HMCL (0-revert handlers, LVT dedup, Opaque stream, models)."""
    print("hardening: dead handler start_pc trim, LVT dedup, and real HMCL interp model fixes")
    from types import SimpleNamespace
    from jdec import bytecode as BC
    from jdec import classfile as CF
    from jdec.interp.models import Models
    from jdec.interp.values import Heap, Obj, Opaque, Unsupported
    from jdec.ir import assemble as ASM
    from jdec.ir import attrs as AT
    from jdec.ir import reasons as RS
    from jdec.ir import transforms as TR

    # 1. Dead goto trapped at ExceptionTable.start_pc must trim start_pc & pass reasons.replay()
    code_h = bytes([0x03, 0xAC, 0xA7, 0xFF, 0xFE, 0x04, 0xAC, 0xBF])
    handlers = [BC.Handler(start_pc=2, end_pc=7, handler_pc=7, catch_type=0)]
    ph = ASM.Program.parse(code_h, handlers)
    TR.optimize(ph, _fake_cf([]))
    out_h, hh = ph.assemble()
    bad_h = RS.replay(ph.original_code, ph.original_handlers, ph.journal, out_h, hh, cf=_fake_cf([]))
    check("dead handler range trimmed/pruned without proof violation", not bad_h, f"bad={bad_h}")

    # 2. LVT deduplication & zero-length pruning
    lvt_entries = [
        (0, 4, 1, 2, 1),   # maps to (0, 4)
        (1, 3, 1, 2, 1),   # also maps to (0, 4) -> duplicate, dropped!
        (2, 1, 1, 2, 2),   # collapses to length 0 -> dropped!
    ]
    lvt_body = struct.pack(">H", len(lvt_entries)) + b"".join(struct.pack(">HHHHH", *e) for e in lvt_entries)
    code_body = struct.pack(">HHIH", 1, 3, 4, 0) + b"\x03\xAC\x00\x00"
    code_attr_body = code_body + struct.pack(">H", 1) + struct.pack(">HI", 3, len(lvt_body)) + lvt_body
    member_blob = struct.pack(">HHI", 1, 4, len(code_attr_body)) + code_attr_body
    cf_lvt = SimpleNamespace(cp=[
        None,
        (CF.C_UTF8, b"pageSize"),
        (CF.C_UTF8, b"I"),
        (CF.C_UTF8, b"LocalVariableTable"),
        (CF.C_UTF8, b"Code"),
    ], utf8=lambda idx: cf_lvt.cp[idx][1].decode("utf-8"))
    mem = SimpleNamespace(attrs_blob=member_blob)
    AT.remap_debug(cf_lvt, mem, {0: 0, 2: 0, 3: 0, 4: 4}, old_len=4, new_len=4)
    _c_cnt, _c_ni, _c_ln = struct.unpack_from(">HHI", mem.attrs_blob, 0)
    c_data = mem.attrs_blob[8:8 + _c_ln]
    _prefix, sub_entries = AT._split_code(c_data)
    lvt_out = next(b for ni, b in sub_entries if cf_lvt.utf8(ni) == "LocalVariableTable")
    rem_cnt = struct.unpack_from(">H", lvt_out, 0)[0]
    check("remap_debug deduplicates collapsed LVT entries", rem_cnt == 1, f"got {rem_cnt}")

    # 3. Interp fixes: Opaque stream guard, List.add(int,E), trimToSize, Semaphore, Boolean.getBoolean, Path.toRealPath
    m = Models()
    h = Heap()
    eng = SimpleNamespace(heap=h)

    try:
        m.invoke(eng, "java/util/stream/Stream", "map", "()Ljava/util/stream/Stream;", Opaque("ext", 0), [])
        check("Opaque stream receiver raises Unsupported instead of AttributeError", False)
    except Unsupported:
        check("Opaque stream receiver raises Unsupported instead of AttributeError", True)

    lst = Obj("java/util/ArrayList", {"items": ["a", "c"]})
    m.invoke(eng, "java/util/ArrayList", "add", "(ILjava/lang/Object;)V", lst, [1, "b"])
    check("ArrayList.add(int, E) inserts at index", lst.fields["items"] == ["a", "b", "c"], f"got {lst.fields['items']}")
    check("ArrayList.trimToSize succeeds", m.invoke(eng, "java/util/ArrayList", "trimToSize", "()V", lst, []) == (True, None))
    check("ArrayList.indexOf works", m.invoke(eng, "java/util/ArrayList", "indexOf", "(Ljava/lang/Object;)I", lst, ["b"]) == (True, 1))

    ok, li = m.invoke(eng, "java/util/ArrayList", "listIterator", "(I)Ljava/util/ListIterator;", lst, [2])
    check("listIterator.hasPrevious true", ok and m.invoke(eng, "java/util/ListIterator", "hasPrevious", "()Z", li, []) == (True, 1))
    check("listIterator.previous returns b", m.invoke(eng, "java/util/ListIterator", "previous", "()Ljava/lang/Object;", li, []) == (True, "b"))

    sem = Obj("java/util/concurrent/Semaphore", {"permits": 1})
    check("Semaphore.acquireUninterruptibly consumes permit", m.invoke(eng, "java/util/concurrent/Semaphore", "acquireUninterruptibly", "()V", sem, []) == (True, None) and sem.fields["permits"] == 0)
    m.invoke(eng, "java/util/concurrent/Semaphore", "release", "()V", sem, [])
    check("Semaphore.availablePermits restored", m.invoke(eng, "java/util/concurrent/Semaphore", "availablePermits", "()I", sem, []) == (True, 1))

    m.invoke(eng, "java/lang/System", "setProperty", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", None, ["jdec.flag", "true"])
    check("Boolean.getBoolean reads per-heap System property", m.invoke(eng, "java/lang/Boolean", "getBoolean", "(Ljava/lang/String;)Z", None, ["jdec.flag"]) == (True, 1))

    ok, st_of = m.invoke(eng, "java/util/stream/Stream", "of", "(Ljava/lang/Object;)Ljava/util/stream/Stream;", None, ["x"])
    check("Stream.of static factory works", ok and st_of.fields["items"] == ["x"])

    ok, rp = m.invoke(eng, "java/nio/file/Path", "toRealPath", "([Ljava/nio/file/LinkOption;)Ljava/nio/file/Path;", Obj("java/nio/file/Path", {"path": "/a/b/../c"}), [])
    check("Path.toRealPath normalizes virtual path", ok and rp.fields["path"] == "/a/c")

    check("CharSequence.length works on str", m.invoke(eng, "java/lang/CharSequence", "length", "()I", "abcd", []) == (True, 4))
    try:
        m.invoke(eng, "java/lang/Math", "floor", "(D)D", None, [Opaque("ext", 1)])
        check("Math.floor(Opaque) raises Unsupported instead of TypeError", False)
    except Unsupported:
        check("Math.floor(Opaque) raises Unsupported instead of TypeError", True)

    # Set and Deque must NOT expose listIterator (List-only in Java)
    for non_list in ("java/util/HashSet", "java/util/ArrayDeque"):
        try:
            m.invoke(eng, non_list, "listIterator", "()Ljava/util/ListIterator;", Obj(non_list, {"items": []}), [])
            check(f"{non_list} rejects listIterator", False)
        except Unsupported:
            check(f"{non_list} rejects listIterator", True)

    # _expand_cp splits joined pathsep strings and preserves existing literal paths
    import os
    from jdec.cli_verify import _expand_cp
    joined = f"alpha.jar{os.pathsep}beta.jar"
    check("_expand_cp splits joined pathsep entries", _expand_cp([joined, "gamma.jar"]) == ["alpha.jar", "beta.jar", "gamma.jar"])
