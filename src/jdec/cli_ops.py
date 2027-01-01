"""Deobfuscation transform, string/pool recovery, project export, and UI CLI subcommands."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
import zipfile
from pathlib import Path

from . import bsm as BM
from . import classfile as CF
from . import container as CT
from . import pool as PL
from . import scorecard as SC
from . import strings as ST
from .cli_verify import _print_verify, _write_rewritten
from .recover import recover as do_recover
from .recover import rewrite_sources as do_rewrite_sources


def cmd_ops_pool(args: argparse.Namespace) -> int:
    """Decrypt PhantomShield-family string pools statically (no JVM)."""
    from . import ops_pool as OP

    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file: {raw}")
        return 2
    out_path = Path(args.output) if args.output else raw.parent / (raw.stem + "_ops_pool.tsv")
    results = OP.scan_jar(str(raw))
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("class\tstrings\n")
        for cls, strings, _entry in results:
            f.write(f"{cls}\t" + "\t".join(strings) + "\n")
    total = sum(len(s) for _c, s, _e in results)
    print(f"classes with OPS pools: {len(results)}  strings: {total}")
    print(f"output: {out_path}")
    return 0 if results else 1


def cmd_strings(args: argparse.Namespace) -> int:
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file: {raw}")
        return 2
    out_dir = Path(args.output) if args.output else raw.parent / (raw.stem + "_strings")
    d = ST.dump_strings(raw, limit=args.limit, min_len=args.min_len)
    scanned, total = d.classes_scanned, d.total
    if args.suspicious:
        d = d.only_suspicious()
    if args.grep:
        d = d.grep(args.grep)
    tsv = ST.write_tsv(d, out_dir / "strings.tsv")
    js = ST.write_json(d, out_dir / "strings.json")
    print(f"scanned    : {scanned} classes ({d.unreadable} unreadable)")
    print(f"strings    : {total} total, {d.total} written")
    tagged = sum(1 for r in d.rows if r[2])
    if tagged:
        counts = d.tag_counts()
        summary = ", ".join(f"{k}: {v}" for k, v in list(counts.items())[:6])
        print(f"tagged     : {tagged} literal(s) ({summary})")
    print(f"tsv        : {tsv}")
    print(f"json       : {js}")
    return 0


def cmd_indy(args: argparse.Namespace) -> int:
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file: {raw}")
        return 2
    result = BM.scan_jar(raw, limit=args.sample)
    st = result["stats"]
    print(f"classes            : {st['classes']}")
    print(f"with BootstrapMethods: {st['classes_with_bsm']} ({st['bsm_total']} bootstrap entries)")
    print(f"with indy sites    : {st['classes_with_sites']}")
    print(f"indy sites         : {st['sites']}")
    if getattr(args, "resolve", False):
        print(f"lambda targets     : {st.get('resolved_targets', 0)} of {st['sites']} site(s)")
        print(f"concat templates   : {st.get('resolved_concat', 0)} (StringConcatFactory recipe)")
        print(f"record components  : {st.get('resolved_record', 0)} (ObjectMethods component list)")
        print(f"switch labels      : {st.get('resolved_switch', 0)} (SwitchBootstraps static case labels)")
        print(f"custom BSM sites   : {st.get('custom_bsm_sites', 0)}")
        print(f"payload recovered  : {st.get('payload_sites', 0)} of {st['sites']} site(s)")
        print(f"unresolved         : {st.get('unresolved_sites', 0)} (bootstrap carries no readable constant)")
        histogram = ";".join(
            f"{k}={v}" for k, v in sorted(result["per_owner"].items(), key=lambda kv: (-kv[1], kv[0]))
        )
        print(f"owners             : {histogram}")
    if result["per_owner"]:
        print("bootstrap owners (top):")
        for owner, n in sorted(result["per_owner"].items(), key=lambda kv: -kv[1])[:8]:
            print(f"  {n:6d}  {owner}")
    if result["per_name"]:
        names = ", ".join(
            f"{k!r}x{n}" for k, n in sorted(result["per_name"].items(), key=lambda kv: -kv[1])[:14]
        )
        print(f"site names: {names}")
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "stats": st,
            "per_owner": result["per_owner"],
            "per_name": result["per_name"],
            "custom_owners": result.get("custom_owners", {}),
            "sample": [
                {
                    "cls": c,
                    "sites": [
                        {
                            "method": s.method,
                            "name": s.name,
                            "desc": s.desc,
                            "bsm": ({"owner": s.bsm.owner, "name": s.bsm.name, "kind": s.bsm.kind} if s.bsm else None),
                            "custom_bsm": BM.is_custom_bsm(s),
                            "target": BM.resolve_target(s),
                            "payload": BM.resolve_site(s),
                            "switch": BM.resolve_switch(s),
                            "dynargs": repr(s.dynargs),
                        }
                        for s in sites
                    ],
                }
                for c, sites in result["sample"]
            ],
        }
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"details  : {out}")
    return 0


def cmd_recover(args: argparse.Namespace) -> int:
    raw = Path(args.input)
    from_frida = Path(args.from_frida) if getattr(args, "from_frida", None) else None
    if not raw.exists():
        if from_frida and args.rewrite_src:
            st = do_rewrite_sources(Path(args.rewrite_src), from_frida=from_frida)
            print(f"rewrite   : {st['replaced']} call(s) replaced in {st['files']} "
                  f"file(s), {st['missed']} missed, {st['residual']} residual, "
                  f"map={st['map_size']} conflicts={st['conflicts']}")
            print(f"rewritten : {args.rewrite_src}")
            return 0
        print(f"no such file: {raw}")
        return 2
    out_dir = Path(args.output) if args.output else raw.parent / (raw.stem + "_recovered")
    rc = do_recover(
        raw, out_dir, cp=args.cp, java=args.java, limit=args.limit,
        stop_on_error=args.stop_on_error, cp_file=args.cp_file, timeout=args.timeout,
        with_stubs=getattr(args, "with_stubs", True), from_frida=from_frida,
        allow_exec=getattr(args, "execute", False), sandbox=not getattr(args, "no_sandbox", False),
    )
    tsv = out_dir / "recovered.tsv"
    if args.rewrite_src:
        if not Path(args.rewrite_src).is_dir():
            print(f"rewrite-src: no such dir: {args.rewrite_src}")
            return 2
        if not tsv.exists() and not from_frida:
            print("rewrite-src: no recovered.tsv produced; nothing to rewrite")
            return 1
        st = do_rewrite_sources(Path(args.rewrite_src), tsv, from_frida=from_frida)
        print(f"rewrite   : {st['replaced']} call(s) replaced in {st['files']} "
              f"file(s), {st['missed']} missed, {st['residual']} residual, "
              f"map={st['map_size']} conflicts={st['conflicts']}")
        print(f"rewritten : {args.rewrite_src}")
    return rc


def cmd_pool(args: argparse.Namespace) -> int:
    a = args.action
    if a == "scan":
        src = Path(args.input)
        if not src.is_dir():
            print(f"no such dir: {src}")
            return 2
        out = Path(args.output) if args.output else src.parent / "pool_work" / "pool_spec.tsv"
        st = PL.scan_spec(src, out)
        print(f"scanned   : {st['files']} files, {st['pool_classes']} pool "
              f"classes, {st['accessors']} accessor(s), {st['sig_bad']} shape-mismatch candidate(s)")
        extra = f", {st['overload_skipped']} overload-mismatch skipped" if st["overload_skipped"] else ""
        print(f"call sites: {st['sites']} ({st['unique']} unique, in {st['files_with_sites']} files{extra})")
        if st["ambiguous_simple_names"]:
            print(f"ambiguous : {', '.join(st['ambiguous_simple_names'])} "
                  "(same simple name in several packages - qualified sites skipped)")
        print(f"spec      : {out}")
        return 0 if st["unique"] else 1
    if a == "harvest":
        spec = Path(args.input)
        if not spec.is_file():
            print(f"no such file: {spec}")
            return 2
        if not getattr(args, "execute", False):
            print("NOTICE    : pool harvest runs the replay JVM, which EXECUTES code from the target jar.")
            print("            Default is refused (no sandbox). Pass --execute to run it anyway.")
            return 3
        out_tsv = Path(args.output) if args.output else spec.parent / "pool_harvest.tsv"
        try:
            st = PL.harvest(
                spec, out_tsv, spec.parent, cp=args.cp, cp_file=args.cp_file,
                java=args.java, timeout=args.timeout, with_stubs=getattr(args, "with_stubs", True),
                allow_exec=True, sandbox=not getattr(args, "no_sandbox", False),
            )
        except Exception as exc:  # noqa: BLE001 - reported, not retried
            print(str(exc))
            return 1
        if st["timed_out"]:
            print(f"WARNING   : driver killed at {args.timeout}s timeout (partial output kept; rerun with --timeout N)")
        print(f"harvest   : {st['ok']} ok, {st['err']} err -> {out_tsv}")
        if st["buckets"]:
            print("fail triage: " + " ".join(
                f"{b.key}={len(b.entries)}" for b in st["buckets"])
                + (f" -> {st['triage'].name}" if st["triage"] else ""))
        return 0 if st["ok"] else 1
    src = Path(args.input)
    if not src.is_dir():
        print(f"no such dir: {src}")
        return 2
    from_frida = Path(args.from_frida) if getattr(args, "from_frida", None) else None
    if not args.harvest and not from_frida:
        print("apply needs --harvest <pool_harvest.tsv> or --from-frida <tsv>")
        return 2
    hv = Path(args.harvest) if args.harvest else None
    if hv and not hv.is_file():
        print(f"no such file: {hv}")
        return 2
    out = Path(args.output) if args.output else src.parent / (src.name + "_pool")
    st = PL.apply(src, hv, out, from_frida=from_frida)
    print(f"rewrite   : {st['replaced']} call(s) replaced "
          f"({st['repl_q']} qualified + {st['repl_bare']} bare), "
          f"{st['missed']} missed, {st['unique_plain']} unique plaintexts")
    print(f"verify    : residual={st['residual']} (decodable sites left)")
    if st["buckets"]:
        print("fail triage: " + " ".join(
            f"{b.key}={len(b.entries)}" for b in st["buckets"])
            + (f" -> {st['triage'].name}" if st["triage"] else ""))
    print(f"rewritten : {out}")
    return 0 if st["replaced"] else 1


def cmd_scorecard(args: argparse.Namespace) -> int:
    jars = SC.collect_jars(args.input)
    if not jars:
        print("no jars found in input(s)")
        return 2
    flags = {"analyze": args.analyze, "decompile": args.decompile}
    rows = []
    for j in jars:
        print(f"scoring: {j.name} ...")
        rows.append(SC.score_jar(
            j, do_analyze=args.analyze, do_decompile=args.decompile,
            engines_dir=Path(args.engines_dir), timeout=args.timeout,
        ))
        r = rows[-1]
        print(f"  classes={r['classes']} obf={r['obfuscation']} "
              f"strings={r['strings']} susp={r['strings_suspicious']} ({r['elapsed_s']}s)")
    out = Path(args.output) if args.output else Path("scorecard.json")
    compare = Path(args.compare) if args.compare else None
    jp, deltas = SC.write_scorecard(rows, out, flags, compare)
    md = jp.with_suffix(".md")
    md.write_text(SC.render_markdown(rows, deltas, flags), encoding="utf-8")
    print(f"scorecard : {jp}")
    print(f"markdown  : {md}")
    if deltas:
        changed = sum(1 for d in deltas if d["status"] in ("changed", "new"))
        print(f"compare   : {changed}/{len(deltas)} row(s) changed/new vs {compare.name}")
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    from . import desktop, web
    p: Path | None = None
    if getattr(args, "input", None):
        p = Path(args.input)
        if not p.exists():
            print(f"no such file or directory: {p}")
            return 2
    if getattr(args, "app", False):
        return desktop.launch_desktop(target=p, port=args.port, open_browser=not args.no_browser)
    web.start_server(p, port=args.port, open_browser=not args.no_browser)
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    from . import desktop
    p: Path | None = None
    if getattr(args, "input", None):
        p = Path(args.input)
        if not p.exists():
            print(f"no such file or directory: {p}")
            return 2
    return desktop.launch_desktop(
        target=p, port=args.port, open_browser=not args.no_browser,
        force_browser=getattr(args, "browser", False),
    )


def cmd_rename(args: argparse.Namespace) -> int:
    from . import rename
    p = Path(args.input)
    if not p.exists():
        print(f"no such file: {p}")
        return 2
    candidates = rename.scan_source_tree(p) if p.is_dir() else rename.scan_source_file(p)
    print(f"scanned   : {len(candidates)} candidate obfuscated member(s)")
    if getattr(args, "prompt_out", None):
        prompt = rename.export_llm_prompt(candidates, limit=args.limit)
        Path(args.prompt_out).write_text(prompt, encoding="utf-8")
        print(f"prompt    : exported LLM prompt to {args.prompt_out}")
    if args.output:
        n = rename.write_proguard_mapping(candidates, Path(args.output))
        print(f"mapping   : {n} heuristic rule(s) written to {args.output}")
    return 0


def cmd_deflat(args: argparse.Namespace) -> int:
    from . import deflat
    from .cli_verify import _expand_cp
    p = Path(args.input)
    if not p.is_file():
        print(f"no such file: {p}")
        return 2
    out = Path(args.output) if args.output else p.with_name(p.stem + "_deflat" + p.suffix)
    ir = not (args.byte_patch or args.strip_frames)
    stats = deflat.deflat_jar(
        p, out, verify_output=not args.no_verify,
        strip_frames=args.strip_frames, recompute_frames=args.recompute_frames,
        ir_rewrite=ir, classpath=_expand_cp(args.cp), check_reasons=not args.no_reasons,
        jobs=getattr(args, "jobs", 1) or 0,
    )
    if stats.get("frames_rebuilt"):
        print(f"frames    : {stats['frames_rebuilt']} rewritten method(s) got a recomputed StackMapTable")
    print(f"deflat    : {stats['methods_unflattened']} method(s) rewritten across {stats['classes']} class(es)"
          + (f" ({stats['methods_reverted']} kept original)" if stats.get("methods_reverted") else ""))
    if args.no_reasons:
        print("reasons   : skipped (--no-reasons); the rewrites are not justified")
    else:
        refused = stats.get("reason_refused") or []
        if refused:
            print(f"reasons   : {len(refused)} method(s) kept original; first: "
                  f"{refused[0][0]}.{refused[0][1]} — {refused[0][3].split(': ', 1)[-1]}")
        else:
            print("reasons   : every accepted rewrite has a replayable derivation")
    print(f"output    : {out}")
    if getattr(args, "rewritten", None):
        _write_rewritten(args.rewritten, stats.get("rewritten") or [])
        print(f"rewritten : {len(stats.get('rewritten') or [])} method(s) -> {args.rewritten}")
    v = stats.get("verify")
    _print_verify(v)
    missing = stats.get("unresolved_types") or []
    if missing and stats["methods_unflattened"]:
        sample = ", ".join(missing[:4]) + (f" (+{len(missing) - 4} more)" if len(missing) > 4 else "")
        print(f"warning   : {len(missing)} type(s) referenced by the target are not on the classpath "
              f"({sample}); frames that merge them widen to java/lang/Object, so \"0 rejected\" is "
              "conditional. Re-run with --cp <deps> and verify again.")
    if v and v.get("unjudged_rewritten"):
        print(f"warning   : {v['unjudged_rewritten']} rewritten method(s) live in a class the verifier "
              "could not load, so they were never judged. Pass --cp with the jar's dependencies; "
              "without them \"0 rejected\" is conditional.")
    if stats["methods_unflattened"]:
        if ir:
            print("note      : instruction-level rewrite: folded expressions and dead blocks are deleted, "
                  "not NOP-filled, so the code array gets shorter. Methods whose frames could not be "
                  "recomputed kept their original body.")
        elif args.strip_frames:
            print("note      : frames stripped on purpose (decompiler input). A rewritten method that still "
                  "has branches is reverted, because the split verifier needs a frame at every branch target.")
        elif args.recompute_frames:
            print("note      : StackMapTables were recomputed (full_frame) and keep every offset javac "
                  "required. This path still reverts more classes than the default.")
        else:
            print("note      : StackMapTables kept as they were. These rewrites are length-preserving, so "
                  "the frames still describe the right offsets; the verifier above loaded every class.")
    if stats.get("signatures_removed"):
        print(f"note      : removed {stats['signatures_removed']} jar signature file(s); rewritten "
              "entries no longer match the original signature")
    failed = stats.get("failed_classes") or []
    if failed:
        print(f"warning   : {len(failed)} class(es) could not be parsed or rewritten and were written back "
              f"unchanged; first: {failed[0]}")
    return 1 if ((v and v.get("reverted")) or failed) else 0


def cmd_devirt(args: argparse.Namespace) -> int:
    from . import devirt as DV
    p = Path(args.input)
    if not p.exists():
        print(f"no such file: {p}")
        return 2

    out = Path(args.output) if args.output else p.with_name(p.stem + "_devirt" + p.suffix)
    frame_notes: list[str] = []
    code_pool: dict[int, DV.VMMethod] = {}
    if getattr(args, "pool", None):
        pool_p = Path(args.pool)
        if pool_p.exists():
            code_pool = DV.Devirtualizer.load_code_pool(pool_p)
        else:
            print(f"pool file not found: {pool_p}")
            return 2

    if CT.is_zip(p):
        res = DV.Devirtualizer.devirtualize_jar(
            p, out, code_pool, verify_output=not getattr(args, "no_verify", False),
            classpath=getattr(args, "cp", None) or (),
        )
        print(f"devirt     : {res['devirtualized_methods']} method(s) in {res['devirtualized_classes']} class(es) devirtualized")
        print(f"output     : {out}")
        _print_verify(res.get("verify"))
        missing = res.get("unresolved_types") or []
        if missing and res.get("devirtualized_methods"):
            sample = ", ".join(missing[:4]) + (f" (+{len(missing) - 4} more)" if len(missing) > 4 else "")
            print(f"warning   : {len(missing)} type(s) referenced by the target are not on the classpath "
                  f"({sample}); rebuilt frames that merge them widen to java/lang/Object, so \"0 rejected\" "
                  "is conditional. Re-run with --cp <deps> and verify again.")
        if res.get("frame_notes"):
            print(f"frames     : {len(res['frame_notes'])} rebuilt method(s) could not be given a StackMapTable; "
                  "the classes were kept only because the verifier accepts them, and the gate reverted the rest")
        return 1 if (res.get("verify") or {}).get("reverted") else 0
    if p.suffix.lower() == ".class":
        cf = CF.parse(p.read_bytes())
        cf, count = DV.Devirtualizer.devirtualize_class_file(cf, code_pool, notes=frame_notes)
        out.write_bytes(cf.serialize())
        print(f"devirt     : {count} method(s) devirtualized -> {out}")
        if count:
            print(f"frames     : {len(frame_notes)} method(s) without a StackMapTable"
                  if frame_notes else "frames     : every rebuilt method got a StackMapTable")
        return 0
    print(f"unsupported format: {p.suffix}")
    return 2


cmd_bvm = cmd_devirt


def cmd_reach(args: argparse.Namespace) -> int:
    from . import callgraph
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file or directory: {raw}")
        return 2

    custom_eps = [e.strip() for e in args.entrypoints.split(",")] if getattr(args, "entrypoints", None) else None
    print(f"analyzing call graph: {raw.name} ...")
    try:
        cg = callgraph.build_callgraph(raw, custom_entrypoints=custom_eps)
    except (CT.ContainerError, zipfile.BadZipFile, OSError) as exc:
        print(f"cannot read {raw}: {exc}")
        return 2
    rep = callgraph.compute_reachability(cg)
    if rep.total_classes == 0:
        print(f"no classes in {raw} ({CT.describe(raw)})")
        return 2

    print(f"classes      : {rep.total_classes} total -> {len(rep.reachable_classes)} reachable ({rep.reachability_pct}%), {len(rep.dead_classes)} suspected unused ({rep.dead_classes_pct}%)")
    print(f"methods      : {rep.total_methods} declared -> {len(rep.reachable_methods)} reachable, {len(rep.dead_methods)} dead")
    print(f"entrypoints  : {len(rep.entrypoints)} discovered")
    for ep in rep.entrypoints[:6]:
        print(f"  [{ep.kind}] {ep.method.display_name} - {ep.description}")
    if len(rep.entrypoints) > 6:
        print(f"  ... and {len(rep.entrypoints) - 6} more")

    target = getattr(args, "target", None)
    if target:
        path_edges = callgraph.find_path(rep, target)
        print(f"\ntrigger path to '{target}':")
        if path_edges:
            for i, edge in enumerate(path_edges, 1):
                print(f"  {i}. {edge.caller.display_name} --({edge.opcode})--> {edge.callee.display_name}")
        else:
            print(f"  ! Target '{target}' is unreachable from any discovered entrypoint.")

    prune_out = getattr(args, "prune", None)
    if prune_out and raw.is_file():
        if not rep.entrypoints:
            print("\nprune       : REFUSED - no entrypoints discovered "
                  "(no mod metadata, manifest main, or user -e list).")
            print("  Reachability cannot distinguish dead code from unknown entry paths; "
                  "pruning is disabled. The report above is the output.")
        else:
            keep_conservative, keep_counts = callgraph.conservative_keepset(raw)
            held_back = keep_conservative - rep.reachable_classes
            prune_set = rep.reachable_classes | keep_conservative
            p_out = Path(prune_out)
            kept, dropped, saved = callgraph.prune_jar(raw, p_out, prune_set)
            print(f"\npruned jar   : {p_out}")
            print(f"  kept {kept} class(es) ({len(rep.reachable_classes)} reachable + "
                  f"{len(held_back)} conservatively held back), dropped {dropped} suspected-unused class(es), saved {saved // 1024} KB")
            if held_back:
                print(f"  hold-back reasons: bootstrap/indy={keep_counts['bsm']}, "
                      f"method-handle targets={keep_counts['handle']}, reflection-by-name={keep_counts['reflect']}")
            if keep_counts.get("unreadable"):
                print(f"  unreadable      : {keep_counts['unreadable']} class(es) kept as-is (parse failure is not proof of being unused)")
            print("  WARNING: this is a 'suspected unused classes' cut, NOT a verified slim jar - "
                  "lambda/reflection/behaviour equivalence is not guaranteed. Prefer the reachability report for decisions.")

    if getattr(args, "dot", None):
        d_out = Path(args.dot)
        d_out.parent.mkdir(parents=True, exist_ok=True)
        d_out.write_text(callgraph.export_dot(cg, rep.reachable_methods), encoding="utf-8")
        print(f"graphviz dot : {d_out}")
    if getattr(args, "json", None):
        j_out = Path(args.json)
        j_out.parent.mkdir(parents=True, exist_ok=True)
        j_out.write_text(json.dumps(callgraph.export_json(rep), indent=2), encoding="utf-8")
        print(f"json export  : {j_out}")
    if args.output:
        md_out = Path(args.output)
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(callgraph.render_markdown(rep, target_path=target), encoding="utf-8")
        print(f"report       : {md_out}")
    return 0


def cmd_project(args: argparse.Namespace) -> int:
    raw = Path(args.input)
    if not raw.exists():
        print(f"no such file or directory: {raw}")
        return 2

    out_dir = Path(args.output) if args.output else raw.parent / (raw.stem + "_project")
    src_dir = Path(args.src) if getattr(args, "src", None) else None
    tmp_decomp: Path | None = None

    if src_dir is None:
        cand1 = raw.parent / (raw.stem + "_out") / "src"
        cand2 = raw.parent / (raw.stem + "_auto") / "src"
        cand3 = raw.parent / "src"
        if cand1.is_dir():
            src_dir = cand1
        elif cand2.is_dir():
            src_dir = cand2
        elif cand3.is_dir():
            src_dir = cand3
        else:
            print("note: source directory not specified; running multi-engine decompilation first ...")
            from . import decompile as DC
            tmp_decomp = Path(tempfile.mkdtemp(prefix="jdec_decomp_for_proj_"))
            rep = DC.decompile(raw, tmp_decomp, engines_dir=Path(args.engines_dir))
            DC.write_report(rep, tmp_decomp)
            src_dir = tmp_decomp / "src"

    try:
        _do_project_export(args, raw, out_dir, src_dir)
    finally:
        if tmp_decomp is not None:
            shutil.rmtree(tmp_decomp, ignore_errors=True)
    return 0


def _run_evidence(args: argparse.Namespace, raw: Path, out_dir: Path, rep, mode: str) -> None:
    """Optional measured evidence-ladder upgrade after a successful compile."""
    from . import behave as BH
    from . import verify as VF

    lines = [
        "# jdec Export Evidence",
        "",
        f"- target: `{raw.name}`",
        f"- requested: `--evidence {mode}`",
        "- ladder: readable < compilable < JVM-verified < behaviour-parity",
        "",
    ]
    level = "partial"
    reasons: list[str] = []
    classes = getattr(rep, "classes_dir", None)
    timeout = max(1, int(getattr(args, "evidence_timeout", 900)))
    authorized = mode != "behave" or bool(getattr(args, "execute", False))
    if not authorized:
        reasons.append("--evidence behave requires --execute (it EXECUTES code from the target jar)")

    class_files = sorted(classes.rglob("*.class")) if (classes is not None and classes.is_dir()) else []

    if not rep.success:
        reasons.append("javac compilation did not succeed")
    elif not authorized:
        pass
    elif not class_files:
        reasons.append("no compiled classes were retained")
    else:
        libs_cp = sorted((out_dir / "libs").glob("*.jar"))
        verify_cp = [raw] + libs_cp
        try:
            vd = VF.verify(classes, classpath=verify_cp, timeout=timeout).to_dict()
            lines += [
                "## JVM verification (`-Xverify:all`)", "",
                f"- verdict: `{vd.get('verdict')}`",
                f"- checked: {vd.get('checked', 0)}",
                f"- invalid: {len(vd.get('invalid', []))}",
                f"- unresolved: {len(vd.get('unresolved', []))}", "",
            ]
            if vd.get("verdict") == "PASS":
                level = "JVM-verified"
            else:
                reasons.append("JVM verification did not return PASS")
        except Exception as exc:  # noqa: BLE001
            reasons.append(f"JVM verification failed: {exc}")

        if mode == "behave":
            spec = getattr(args, "evidence_from", None)
            sandbox = not getattr(args, "no_sandbox", False)
            if not spec or not Path(spec).is_file():
                reasons.append("--evidence behave needs --evidence-from <spec>")
            else:
                try:
                    cases = BH.parse_spec(Path(spec).read_text(encoding="utf-8"))
                    if not cases:
                        reasons.append("behave spec contains no cases")
                    else:
                        jar_path = out_dir / "evidence" / "recompiled.jar"
                        jar_path.parent.mkdir(parents=True, exist_ok=True)
                        with zipfile.ZipFile(jar_path, "w", zipfile.ZIP_DEFLATED) as zf:
                            for cls in class_files:
                                zf.write(cls, cls.relative_to(classes).as_posix())
                        bd = BH.compare(
                            raw, jar_path, cases, classpath=libs_cp, timeout=timeout, sandbox=sandbox,
                        ).to_dict()
                        lines += [
                            "## Behaviour parity", "",
                            f"- sandbox: {'on' if sandbox else 'off'}",
                            f"- verdict: `{bd.get('verdict')}`",
                            f"- cases: {len(cases)}",
                            f"- diffs: {len(bd.get('diffs', []))}", "",
                        ]
                        if bd.get("verdict") == "PASS" and not bd.get("diffs"):
                            level = "behaviour-parity"
                        else:
                            reasons.append("behaviour comparison did not return PASS with 0 diffs")
                except Exception as exc:  # noqa: BLE001
                    reasons.append(f"behaviour comparison failed: {exc}")

    lines += [f"- evidence_level: **{level}**", ""]
    if reasons:
        lines += ["## Why not higher", ""] + [f"- {r}" for r in reasons] + [""]
    lines += [
        "> A compiling project is not proven to behave like the original target.",
        "> This file records a measurement, not a product guarantee.", "",
    ]
    report = "\n".join(lines)
    try:
        (out_dir / "evidence.md").write_text(report, encoding="utf-8")
    except OSError as exc:
        print(f"  ! could not write evidence.md: {exc}")
        return

    marker = "> Measured evidence level:"
    log = out_dir / "repair-log.md"
    try:
        if log.is_file():
            head = log.read_text(encoding="utf-8").split(marker)[0].rstrip("\n")
            log.write_text(head + f"\n\n{marker} **{level}** (see `evidence.md`).\n", encoding="utf-8")
    except OSError as exc:
        print(f"  ! could not update repair-log.md: {exc}")
    print(f"  evidence      : {level}" + (f" ({'; '.join(reasons)})" if reasons else ""))


def _do_project_export(args: argparse.Namespace, raw: Path, out_dir: Path, src_dir: Path) -> None:
    from . import project
    print(f"project export: {raw.name} -> {out_dir}")
    stats = project.export_project(
        source_jar=raw, out_dir=out_dir, src_dir=src_dir,
        mc_version=getattr(args, "mc_version", None),
        with_stubs=not getattr(args, "no_stubs", False),
        intermediary_jar=getattr(args, "intermediary_jar", None),
    )
    print(f"  java sources   : {stats['java_files']} file(s) ({stats['files_repaired']} repaired for recompilation)")
    print(f"  resources      : {stats['resources_copied']} file(s) extracted")
    if stats.get("resources_skipped"):
        print(f"  resources      : {stats['resources_skipped']} unsafe entr(y/ies) skipped")
    if stats.get("resource_failures"):
        print(f"  resources      : {stats['resource_failures']} entr(y/ies) failed to extract")
    print(f"  stubs bundled  : {stats['stubs_bundled']} mock library(ies)")
    if stats.get("stubs_sources_only"):
        print("  stubs bundled  : sources only (javac unavailable) - vanilla symbols will not resolve")
    print("  scaffold       : build.gradle, settings.gradle, gradle.properties, README.md")

    if getattr(args, "compile", False):
        print("\nrunning javac verification loop ...")
        mode = getattr(args, "evidence", "none") or "none"
        classes_out = (out_dir / "evidence" / "classes") if mode != "none" else None
        rep = project.verify_compilation(
            out_dir, intermediary_jar=getattr(args, "intermediary_jar", None), classes_out=classes_out,
        )
        print(rep.summary())
        if not rep.success and rep.issues:
            print(f"  remaining compilation issues ({len(rep.issues)}):")
            for iss in rep.issues[:5]:
                print(f"    - {iss.file_path.name}:{iss.line_number}: {iss.message}")
        if mode != "none":
            _run_evidence(args, raw, out_dir, rep, mode)

    print(f"\nProject is ready! Open with IntelliJ IDEA: File -> Open -> {out_dir / 'build.gradle'}")


def cmd_nativedb(a: argparse.Namespace) -> int:
    """Dispatch the native analysis bundle subcommand to its own CLI."""
    from . import nativedb
    return nativedb.main(
        [a.input]
        + (["--build", a.build] if a.build else [])
        + (["--search", a.search] if a.search else [])
        + (["--strings"] if a.strings else [])
    )
