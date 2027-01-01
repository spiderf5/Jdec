"""Tests for desktop queue/cancel/single-instance, BSM switch/custom/condy, and interp models."""

from __future__ import annotations

import os
import struct
import threading
import time
import urllib.error
import urllib.request
from types import SimpleNamespace

from harness import Path, SAMPLE, check, json, tempfile


def test_task_manager_queue_and_cancel() -> None:
    """TaskManager queues concurrent starts FIFO and supports cancelling queued or running jobs."""
    print("desktop: TaskManager queue, FIFO drain, and cancel")
    from jdec import web_tasks as WT
    from jdec import web as WB

    tm = WT.TaskManager()
    started = threading.Event()
    release = threading.Event()
    ran_order: list[str] = []

    def fake_dispatch(kind: str, params: dict) -> tuple[int, str | None]:
        ran_order.append(kind)
        if kind == "slow":
            started.set()
            release.wait(timeout=5.0)
        return 0, params.get("out")

    orig_dispatch = tm._dispatch
    tm._dispatch = fake_dispatch
    try:
        s1 = tm.start("slow", {"target": "a.jar", "out": "a_out"})
        check("first task runs immediately", s1["status"] == "running" and s1["kind"] == "slow")
        check("slow task entered dispatch", started.wait(timeout=2.0))

        s2 = tm.start("drop_me", {"target": "b.jar", "out": "b_out"})
        check("second task queues instead of raising", s2.get("queued") is True and s2["queue_len"] == 1)

        s3 = tm.start("queued_ok", {"target": "c.jar", "out": "c_out"})
        check("third task appends behind second", s3["queue_len"] == 2 and s3["enqueued_position"] == 2)

        c2 = tm.cancel(s2["enqueued_id"])
        check("queued task cancelled cleanly", c2["cancelled"] is True and c2["cancelled_scope"] == "queued")
        check("queue shrinks to 1", c2["queue_len"] == 1)

        c1 = tm.cancel(s1["id"])
        check("running task cancel sets flag", c1["cancelled"] is True and c1["cancelled_scope"] == "running")
        check("cancel_requested exposed in snapshot", c1["cancel_requested"] is True)
        release.set()

        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            snap = tm.snapshot()
            if snap["status"] != "running" and snap["queue_len"] == 0 and "queued_ok" in ran_order:
                break
            time.sleep(0.05)

        final_snap = tm.snapshot()
        check("FIFO drained queued_ok after slow finished", ran_order == ["slow", "queued_ok"], f"got {ran_order}")
        check("dropped task never executed", "drop_me" not in ran_order)
        check("drained task completed cleanly", final_snap["status"] == "done" and final_snap["kind"] == "queued_ok")

        # Cooperative cancel on standalone job transitions final status to cancelled / exit 130
        started2 = threading.Event()
        release2 = threading.Event()
        def slow2(kind: str, params: dict) -> tuple[int, str | None]:
            started2.set()
            release2.wait(timeout=5.0)
            return 0, None
        tm._dispatch = slow2
        j = tm.start("cancel_me", {"target": "z.jar"})
        check("cancel_me started", started2.wait(timeout=2.0))
        tm.cancel(j["id"])
        release2.set()
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            st = tm.snapshot()
            if st["status"] != "running":
                break
            time.sleep(0.05)
        st = tm.snapshot()
        check("cooperative cancel marks status=cancelled exit=130", st["status"] == "cancelled" and st["exit_code"] == 130, f"got {st}")
    finally:
        tm._dispatch = orig_dispatch

    # HTTP /api/task/cancel rejects non-integer IDs cleanly
    server, _session, base = WB.start_session_server(work_dir=None, port=0)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        bad_req = urllib.request.Request(
            base + "/api/task/cancel",
            data=json.dumps({"id": "not-an-int"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(bad_req, timeout=5)
            check("invalid task id rejected with 400", False)
        except urllib.error.HTTPError as e:
            check("invalid task id rejected with 400", e.code == 400)

        ok_req = urllib.request.Request(
            base + "/api/task/cancel",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(ok_req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        check("idle cancel returns ok=True cancelled=False", body.get("ok") is True and body["task"]["cancelled"] is False)
    finally:
        server.shutdown()
        server.server_close()


def test_desktop_single_instance_forwarding() -> None:
    """Single-instance forwarding authenticates with token, updates workspace_seq, and cleans stale records."""
    print("desktop: single-instance forwarding, token auth, and tray opt-out")
    from jdec import desktop as DT
    from jdec import desktop_tray as TRAY
    from jdec import web as WB

    with tempfile.TemporaryDirectory(prefix="jdec_inst_") as tmp:
        old_home = os.environ.get("JDEC_HOME")
        old_tray = os.environ.get("JDEC_NO_TRAY")
        os.environ["JDEC_HOME"] = tmp
        os.environ["JDEC_NO_TRAY"] = "1"
        server = None
        try:
            check("DesktopTray honors JDEC_NO_TRAY=1", TRAY.DesktopTray.supported() is False)
            server, session, base = WB.start_session_server(work_dir=None, port=0)
            token = "test-secret-token-123"
            session.instance_token = token
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            port = int(server.server_address[1])
            DT._write_instance_record(base, port, token)

            # Reject missing or wrong token
            for bad_tok in ("", "wrong"):
                req = urllib.request.Request(
                    base + "/api/instance/open",
                    data=json.dumps({"path": str(SAMPLE)}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-Jdec-Instance-Token": bad_tok},
                    method="POST",
                )
                try:
                    urllib.request.urlopen(req, timeout=5)
                    check(f"instance/open rejects bad token {bad_tok!r}", False)
                except urllib.error.HTTPError as e:
                    check(f"instance/open rejects bad token {bad_tok!r}", e.code == 403)

            # Forward valid target
            seq0 = session.workspace_seq
            fwd = DT.try_forward_to_existing_instance(SAMPLE)
            check("forwarding hits existing instance URL", fwd == base, f"got {fwd}")
            check("forwarding switches work_dir to sample jar", session.work_dir == SAMPLE.resolve())
            check("forwarding increments workspace_seq", session.workspace_seq == seq0 + 1)

            # Wrong token must not remove another instance's record
            DT._clear_instance_record("wrong-token")
            check("wrong token keeps instance record intact", DT.instance_file().is_file())
            DT._clear_instance_record(token)
            check("matching token removes instance record", not DT.instance_file().is_file())

            # Stale instance record is cleaned up and returns None
            DT._write_instance_record("http://127.0.0.1:1", 1, "stale")
            check("stale instance returns None", DT.try_forward_to_existing_instance(SAMPLE) is None)
            check("stale instance file removed", not DT.instance_file().is_file())
        finally:
            if server is not None:
                server.shutdown()
                server.server_close()
            if old_home is None:
                os.environ.pop("JDEC_HOME", None)
            else:
                os.environ["JDEC_HOME"] = old_home
            if old_tray is None:
                os.environ.pop("JDEC_NO_TRAY", None)
            else:
                os.environ["JDEC_NO_TRAY"] = old_tray


def test_bsm_switch_custom_and_condy() -> None:
    """BSM inspection decodes float/double/condy constants, SwitchBootstraps labels, and custom BSM owners."""
    print("bsm: SwitchBootstraps labels, custom BSM triage, and C_DYNAMIC/float/double")
    from jdec import bsm as BM
    from jdec import classfile as CF

    res = BM.scan_jar(SAMPLE, limit=20)
    st = res["stats"]
    check(
        "M3 partition identity preserved on sample.jar",
        st["resolved_targets"] + st["resolved_concat"] + st["resolved_record"] + st["unresolved_sites"] == st["sites"],
        f"stats={st}",
    )
    check("SwitchBootstraps site counted separately", st.get("resolved_switch", 0) == 1, f"stats={st}")
    check("sample.jar has zero custom obfuscator BSMs", st.get("custom_bsm_sites", -1) == 0, f"stats={st}")

    switch_sites = [
        s for _cls, sites in res["sample"] for s in sites
        if s.bsm and s.bsm.owner == BM.SWITCH_OWNER
    ]
    check("found SwitchBootstraps site in sample.jar", len(switch_sites) == 1)
    sw_info = BM.resolve_switch(switch_sites[0])
    check("resolve_switch recovers class labels", sw_info is not None and len(sw_info["labels"]) >= 2, f"got {sw_info}")

    custom_site = BM.IndySite(
        cls="obf/Main",
        method="a",
        name="k",
        desc="(Ljava/lang/String;J)Ljava/lang/String;",
        bsm=BM.BsmEntry(index=0, kind=6, owner="obf/StrDecrypt", name="bsm", desc="()V"),
    )
    check("is_custom_bsm flags non-JDK bootstrap owner", BM.is_custom_bsm(custom_site) is True)
    check("is_custom_bsm clears JDK SwitchBootstraps", BM.is_custom_bsm(switch_sites[0]) is False)

    # Direct _const checks for C_FLOAT, C_DOUBLE, C_DYNAMIC
    fake_cp = [
        None,
        (CF.C_FLOAT, (struct.pack(">f", 1.5),)),
        (CF.C_DOUBLE, (struct.pack(">d", 3.25),)),
        (CF.C_UTF8, b"dynVal"),
        (CF.C_UTF8, b"I"),
        (CF.C_NAME_AND_TYPE, (3, 4)),
        (CF.C_DYNAMIC, (2, 5)),
    ]
    fake_cf = SimpleNamespace(cp=fake_cp)
    check("_const decodes C_FLOAT", BM._const(fake_cf, 1) == ("lit", 1.5))
    check("_const decodes C_DOUBLE", BM._const(fake_cf, 2) == ("lit", 3.25))
    check(
        "_const decodes C_DYNAMIC",
        BM._const(fake_cf, 6) == ("condy", {"bsm_index": 2, "name": "dynVal", "desc": "I"}),
    )


def test_interp_optional_objects_deque_and_range_closed() -> None:
    """Pure JVM model fixes: Optional.orElseGet SAM call, Objects helpers, ArrayDeque pop/last ops, rangeClosed."""
    print("interp: Optional.orElseGet/filter/flatMap, Objects, ArrayDeque, IntStream.rangeClosed")
    from jdec.interp.models import Models
    from jdec.interp.values import JavaThrow, Obj

    class _FakeEngine:
        def __init__(self) -> None:
            self.heap = SimpleNamespace(opaque=lambda tag: ("OPAQUE", tag))
            self.calls: list[tuple] = []

        def _call(self, cls, name, desc, receiver, args, exact=False):
            self.calls.append((cls, name, args))
            if name == "getFallback":
                return "computed"
            if name == "isBig":
                return 1 if len(str(args[0])) > 3 else 0
            if name == "wrap":
                return Obj("java/util/Optional", {"value": f"[{args[0]}]"})
            if name == "mkErr":
                return Obj("java/lang/IllegalStateException", {})
            return None

    m = Models()
    eng = _FakeEngine()

    def _sam(method: str) -> Obj:
        return Obj("java/util/function/Supplier", {
            "_jdec_kind": 6, "_jdec_cls": "T", "_jdec_method": method,
            "_jdec_desc": "()Ljava/lang/Object;", "_jdec_captured": [],
        })

    empty_opt = Obj("java/util/Optional", {"value": None})
    full_opt = Obj("java/util/Optional", {"value": "hello"})

    ok, val = m.invoke(eng, "java/util/Optional", "orElseGet", "()Ljava/lang/Object;", empty_opt, [_sam("getFallback")])
    check("Optional.orElseGet invokes supplier on empty", ok and val == "computed", f"got {val!r}")

    ok, val = m.invoke(eng, "java/util/Optional", "filter", "()Ljava/util/Optional;", full_opt, [_sam("isBig")])
    check("Optional.filter keeps matching value", ok and val is full_opt)

    ok, val = m.invoke(eng, "java/util/Optional", "flatMap", "()Ljava/util/Optional;", full_opt, [_sam("wrap")])
    check("Optional.flatMap unwraps nested Optional", ok and val.fields.get("value") == "[hello]")

    try:
        m.invoke(eng, "java/util/Optional", "orElseThrow", "()Ljava/lang/Object;", empty_opt, [_sam("mkErr")])
        check("Optional.orElseThrow raises supplier exception", False)
    except JavaThrow as jt:
        check("Optional.orElseThrow raises supplier exception", jt.cls == "java/lang/IllegalStateException")

    ok, eq = m.invoke(eng, "java/util/Optional", "equals", "(Ljava/lang/Object;)Z",
                      full_opt, [Obj("java/util/Optional", {"value": "hello"})])
    check("Optional.equals compares inner value", ok and eq == 1)

    ok, rc = m.invoke(eng, "java/util/stream/IntStream", "rangeClosed", "(II)Ljava/util/stream/IntStream;", None, [1, 4])
    check("IntStream.rangeClosed includes upper bound", ok and rc.fields["items"] == [1, 2, 3, 4])

    check("Objects.isNull true", m.invoke(eng, "java/util/Objects", "isNull", "(Ljava/lang/Object;)Z", None, [None]) == (True, 1))
    check("Objects.nonNull true", m.invoke(eng, "java/util/Objects", "nonNull", "(Ljava/lang/Object;)Z", None, ["x"]) == (True, 1))
    check("Objects.requireNonNullElse fallback", m.invoke(eng, "java/util/Objects", "requireNonNullElse", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", None, [None, "fb"]) == (True, "fb"))
    check("Objects.toString default", m.invoke(eng, "java/util/Objects", "toString", "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/String;", None, [None, "def"]) == (True, "def"))

    dq = Obj("java/util/ArrayDeque", {"items": []})
    try:
        m.invoke(eng, "java/util/ArrayDeque", "pop", "()Ljava/lang/Object;", dq, [])
        check("ArrayDeque.pop throws on empty", False)
    except JavaThrow as jt:
        check("ArrayDeque.pop throws on empty", jt.cls == "java/util/NoSuchElementException")
    check("ArrayDeque.pollFirst returns None on empty", m.invoke(eng, "java/util/ArrayDeque", "pollFirst", "()Ljava/lang/Object;", dq, []) == (True, None))
    m.invoke(eng, "java/util/ArrayDeque", "addLast", "(Ljava/lang/Object;)Z", dq, ["a"])
    m.invoke(eng, "java/util/ArrayDeque", "addLast", "(Ljava/lang/Object;)Z", dq, ["b"])
    m.invoke(eng, "java/util/ArrayDeque", "addFirst", "(Ljava/lang/Object;)V", dq, ["z"])
    check("ArrayDeque.peekLast", m.invoke(eng, "java/util/ArrayDeque", "peekLast", "()Ljava/lang/Object;", dq, []) == (True, "b"))
    check("ArrayDeque.contains", m.invoke(eng, "java/util/ArrayDeque", "contains", "(Ljava/lang/Object;)Z", dq, ["a"]) == (True, 1))
    check("ArrayDeque.pollLast", m.invoke(eng, "java/util/ArrayDeque", "pollLast", "()Ljava/lang/Object;", dq, []) == (True, "b"))
    check("ArrayDeque.remove item", m.invoke(eng, "java/util/ArrayDeque", "remove", "(Ljava/lang/Object;)Z", dq, ["a"]) == (True, 1))
    ok, arr = m.invoke(eng, "java/util/ArrayDeque", "toArray", "()[Ljava/lang/Object;", dq, [])
    check("ArrayDeque.toArray remaining", ok and arr.items == ["z"])
    m.invoke(eng, "java/util/ArrayDeque", "clear", "()V", dq, [])
    check("ArrayDeque.clear empties deque", m.invoke(eng, "java/util/ArrayDeque", "isEmpty", "()Z", dq, []) == (True, 1))


def test_offline_frida_to_ghidra_and_recover_chain() -> None:
    """Offline chain connects dump_mappings -> ghidra normalize -> recover rewrite -> ghidra_annotate."""
    print("frida->ghidra: offline regnatives TSV -> normalize -> recover -> annotate")
    import sys
    from jdec import ghidra_engine as GE
    from jdec import native_scan as NS
    from jdec import recover as REC

    frida_dir = str(Path(__file__).resolve().parents[3] / "engines" / "frida")
    if frida_dir not in sys.path:
        sys.path.insert(0, frida_dir)
    import dump_mappings as DM  # noqa: E402

    with tempfile.TemporaryDirectory(prefix="jdec_frida_chain_") as tmp:
        td = Path(tmp)
        safe = DM._memdump_path(str(td / "mappings.tsv"), "../../evil/payload.dll")
        check("dump_mappings _memdump_path strips traversal", safe.parent == td.resolve() and safe.name == "memdump_payload.dll")

        reg_tsv = td / "regnatives.tsv"
        reg_tsv.write_text(
            "com/example/Protect\tnativeAuth\t(Ljava/lang/String;)Z\t0x7ff0001020\t0x7ff0000000\tprotect.dll\n",
            encoding="utf-8",
        )
        norm_out = td / "normalized.tsv"
        count = GE.normalize_mappings_file(reg_tsv, norm_out)
        check("ghidra_engine normalizes 6-col regnatives TSV", count == 1 and "0x7ff0001020\t0x7ff0000000" in norm_out.read_text(encoding="utf-8"))

        jni_tsv = td / "jnitrace.tsv"
        jni_tsv.write_text("OK\tcom/example/Protect\ta\tcipher1\t42\tDECRYPTED_SECRET\n", encoding="utf-8")
        src_dir = td / "src"
        src_dir.mkdir()
        jf = src_dir / "Main.java"
        jf.write_text('class Main { String s = Protect.a("k", "cipher1", 42); }\n', encoding="utf-8")
        stats = REC.rewrite_sources(src_dir, from_frida=jni_tsv)
        check("recover rewrites source from Frida TSV", stats["replaced"] == 1 and '"DECRYPTED_SECRET"' in jf.read_text(encoding="utf-8"))

        triage = NS.Triage(libs=[])
        ann = td / "nested" / "ghidra_annotate.py"
        NS.write_ghidra_annotation_script(triage, ann)
        check("write_ghidra_annotation_script creates parent dirs", ann.is_file() and "JNIC_TRAMPOLINES" in ann.read_text(encoding="utf-8"))
