"""Verification, probe, IR roundtrip, JVM verifier, and differential behaviour subcommands."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from . import classfile as CF
from . import container as CT
from .probe import profile_jar


def _expand_cp(raw_cp) -> list[str]:
    """Expand repeatable ``--cp`` args, splitting on ``os.pathsep`` when needed.

    Preserves a literal entry if it exists on disk (e.g. a filename containing
    ``;`` on POSIX), while allowing ``--cp "a.jar;b.jar"`` to work cleanly.
    """
    if not raw_cp:
        return []
    out: list[str] = []
    for entry in raw_cp:
        s = str(entry).strip()
        if not s:
            continue
        if Path(s).exists() or os.pathsep not in s:
            out.append(s)
        else:
            out.extend(part.strip() for part in s.split(os.pathsep) if part.strip())
    return out


def _dir_to_jar(src: Path, dest: Path) -> Path:
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(src).as_posix())
    return dest


def _write_rewritten(path, rows) -> None:
    """`class<TAB>method<TAB>descriptor` — what `behave --from` reads back."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text("".join(f"{c}\t{n}\t{d}\n" for c, n, d in rows), encoding="utf-8")


def _read_rewritten(path) -> list[tuple[str, str, str]]:
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            raise ValueError(f"bad rewritten line: {line!r} (want class<TAB>name<TAB>desc)")
        rows.append((parts[0], parts[1], parts[2]))
    return rows


def _print_verify(v) -> None:
    """One line for a `verify` report; nothing at all when there is none."""
    if not v:
        return
    if v.get("skipped"):
        print(f"verify    : skipped ({v['skipped']})")
        return
    line = f"verify    : {v.get('verified', 0)} class(es) pass -Xverify:all"
    if v.get("reverted"):
        line += f", {len(v['reverted'])} reverted (their rewrite did not load)"
    if v.get("still_invalid"):
        line += f", {len(v['still_invalid'])} were already invalid in the input"
    if v.get("unresolved"):
        line += f", {v['unresolved']} not judged (missing deps)"
    print(line)


def cmd_probe(args: argparse.Namespace) -> int:
    p = Path(args.input)
    if not p.exists():
        print(f"no such file: {p}")
        return 2
    tmp_root: Path | None = None
    if p.is_dir():
        tmp_root = Path(tempfile.mkdtemp(prefix="jdec_probe_"))
        p = _dir_to_jar(p, tmp_root / "packed.jar")
    try:
        prof = profile_jar(p)
    finally:
        if tmp_root is not None:
            shutil.rmtree(tmp_root, ignore_errors=True)
    print(prof.summary())
    return 0


def cmd_reasons(args: argparse.Namespace) -> int:
    """Audit the rewrite journal: every accepted edit must replay."""
    from . import bytecode as BC
    from .ir import reasons as RS

    original = Path(args.original)
    rewritten = Path(args.rewritten) if args.rewritten else None
    for path in (original, rewritten):
        if path is not None and not path.exists():
            print(f"no such file: {path}")
            return 2
    rw_names: set[str] = set()
    rw_bytes: dict[str, bytes] = {}
    if rewritten is not None:
        with zipfile.ZipFile(rewritten) as z:
            for info in z.infolist():
                if info.filename.endswith(".class") and not info.filename.startswith("META-INF/"):
                    rw_names.add(info.filename)
                    rw_bytes[info.filename] = z.read(info.filename)

    audits: list = []
    with zipfile.ZipFile(original) as z:
        names = [
            i.filename for i in z.infolist()
            if i.filename.endswith(".class") and not i.filename.startswith("META-INF/")
        ]
        for name in sorted(names):
            try:
                cf = CF.parse(z.read(name))
            except Exception:
                continue
            for member in cf.methods:
                try:
                    audits.append(RS.audit_method(cf, member))
                except Exception as exc:  # noqa: BLE001 - reported, not fatal
                    audits.append(RS.MethodAudit(cf.name, cf.utf8(member.name_index), cf.utf8(member.descriptor_index)))
                    audits[-1].violations.append(RS.Violation("audit", f"could not audit: {exc}"))
    candidates = [a for a in audits if a.edits]
    bad = [a for a in audits if a.violations]
    mismatched = []
    if rewritten is not None:
        for a in candidates:
            if a.violations or a.after_code is None:
                continue
            entry = a.cls + ".class"
            if entry not in rw_names:
                mismatched.append(f"{a.cls}: missing from the rewritten jar")
                continue
            rw_cf = CF.parse(rw_bytes[entry])
            rw_method = next(
                (m for m in rw_cf.methods
                 if rw_cf.utf8(m.name_index) == a.method and rw_cf.utf8(m.descriptor_index) == a.descriptor),
                None,
            )
            if rw_method is None:
                mismatched.append(f"{a.cls}.{a.method}: missing in the rewrite")
                continue
            ci = BC.method_code(rw_cf, rw_method, decode_insns=False)
            code = ci.code if ci else b""
            if code != a.after_code:
                mismatched.append(f"{a.cls}.{a.method}: rewritten bytes are not the audited derivation")
    print(f"audited   : {len(audits)} method(s), {len(candidates)} with edits")
    print(f"justified : {len(candidates) - len(bad)} of {len(candidates)} candidate(s) replay cleanly")
    if bad:
        print(f"violations: {len(bad)}")
        for a in bad[:args.limit]:
            print(f"  {a.describe()}")
        if len(bad) > args.limit:
            print(f"  ... and {len(bad) - args.limit} more")
    if rewritten is not None:
        print(f"pair      : {len(mismatched)} rewritten method(s) not explained by the journal")
        for line in mismatched[:args.limit]:
            print(f"  {line}")
        if len(mismatched) > args.limit:
            print(f"  ... and {len(mismatched) - args.limit} more")
    if args.json:
        payload = {
            "audited": len(audits),
            "candidates": len(candidates),
            "violations": [v.describe() for a in bad for v in a.violations],
            "unexplained": mismatched,
        }
        Path(args.json).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"json      : {args.json}")
    if not audits:
        print("exit 2: nothing was audited")
        return 2
    return 0 if not bad and not mismatched else 1


def cmd_ircheck(args: argparse.Namespace) -> int:
    """Gate for the IR layer: parse -> re-assemble -> compare bytes."""
    from . import ir as IR

    p = Path(args.input)
    if not p.exists():
        print(f"no such file: {p}")
        return 2
    try:
        rep = IR.audit_path(p)
    except (zipfile.BadZipFile, OSError) as exc:
        print(f"cannot read {p}: {exc}")
        return 2
    except CT.ContainerError as exc:
        print(f"cannot read {p}: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 - a gate must not end in a traceback
        print(f"audit aborted: {type(exc).__name__}: {exc}")
        return 2
    print(rep.summary())
    limit = args.limit or 10
    shown = 0
    for name in rep.class_mismatch[:limit]:
        print(f"  class  {name}")
        shown += 1
    for mm in rep.mismatches[:max(0, limit - shown)]:
        print(f"  method {mm.describe()}")
    extra = (len(rep.class_mismatch) + len(rep.mismatches)) - limit
    if extra > 0:
        print(f"  ... and {extra} more (--limit to see more, --json for all)")
    if rep.undecodable:
        print(f"  note: {len(rep.undecodable)} method(s) not covered, first: {rep.undecodable[0]}")
    if args.json:
        rep.write_json(Path(args.json))
        print(f"json      : {args.json}")
    if rep.classes == 0:
        print("exit 2: nothing was checked")
        return 2
    if not rep.ok:
        return 1
    if not rep.full_coverage and not getattr(args, "allow_undecodable", False):
        parts = []
        if rep.classes_unreadable:
            parts.append(f"{rep.classes_unreadable} unreadable class(es)")
        if rep.methods_undecodable:
            parts.append(f"{rep.methods_undecodable} undecodable method(s)")
        print("exit 3: never checked: " + ", ".join(parts) + " (pass --allow-undecodable to accept that)")
        return 3
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """JVM gate: does every class load under -Xverify:all?"""
    from . import verify as VF

    p = Path(args.input)
    if not p.exists():
        print(f"no such file: {p}")
        return 2
    cp = _expand_cp(args.cp)
    if getattr(args, "siblings", False):
        for sib in sorted(p.parent.glob("*.jar")):
            if sib.resolve() != p.resolve() and str(sib) not in cp:
                cp.append(str(sib))
    try:
        rep = VF.verify(
            p, classpath=cp, limit=args.limit,
            java=getattr(args, "java", None), timeout=getattr(args, "timeout", None) or 900,
        )
    except Exception as exc:  # noqa: BLE001 - reported, not retried
        print(str(exc))
        return 2
    print(rep.summary())
    limit = args.show or 10
    if getattr(args, "focus", None):
        try:
            rows = _read_rewritten(args.focus)
        except (OSError, ValueError) as exc:
            print(f"cannot read rewritten list: {exc}")
            return 2
        bad = VF.unjudged_rewritten(rep, rows)
        print(f"rewritten : {len(rows)} method(s); {len(bad)} in a class that was not judged")
        for line in bad[:limit]:
            print(f"  UNJUDGED {line}")
        if len(bad) > limit:
            print(f"  ... and {len(bad) - limit} more")
    for group in (rep.invalid, rep.unresolved, rep.skipped, rep.errors):
        for issue in group[:limit]:
            print(f"  {issue.describe()}")
        if len(group) > limit:
            print(f"  ... and {len(group) - limit} more")
    if rep.driver_output.strip() and not rep.verified:
        print(f"  driver: {rep.driver_output.strip()[-400:]}")
    if args.json:
        rep.write_json(Path(args.json))
        print(f"json      : {args.json}")
    if not rep.checked:
        print("exit 2: no class was checked")
        return 2
    if rep.invalid:
        return 1
    if rep.unresolved and not args.allow_unresolved:
        print(f"note: {len(rep.unresolved)} class(es) were never judged "
              "(missing dependencies); pass --allow-unresolved to accept that")
        return 1
    if rep.skipped and not getattr(args, "allow_skipped", False):
        print(f"note: {len(rep.skipped)} class(es) are newer than this JVM and "
              "were never read; pass --allow-skipped to accept that, or use a newer JDK")
        return 1
    if rep.errors:
        return 1
    return 0


def cmd_behave(args: argparse.Namespace) -> int:
    """Differential behaviour: same cases, two jars, same answers."""
    from . import behave as BH

    orig, rewritten = Path(args.original), Path(args.rewritten)
    for p in (orig, rewritten):
        if not p.exists():
            print(f"no such file: {p}")
            return 2
    if not args.execute:
        print("refusing to run: this invokes methods from the target jars, which "
              "executes their code (static initialisers included). Pass --execute to allow it.")
        return 3
    engine = getattr(args, "engine", "jvm") or "jvm"
    sandbox = not getattr(args, "no_sandbox", False)
    cases: list = []
    if args.spec:
        try:
            cases = BH.parse_spec(Path(args.spec).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"cannot read spec: {exc}")
            return 2
        if not cases:
            print("spec contains no cases")
            return 2

    rows = None
    der = None
    if args.derive:
        from . import cases as CS
        if args.from_file:
            try:
                rows = _read_rewritten(args.from_file)
            except (OSError, ValueError) as exc:
                print(f"cannot read rewritten list: {exc}")
                return 2
        der = CS.derive(orig, rows, per_param=args.per_param, sandbox=sandbox)
        note = " [sandbox: confined IO/network methods are included]" if sandbox else ""
        print(f"derive    : {der.summary()}{note}")
        for ex in der.examples:
            print(f"  - {ex}")
        cases = cases + der.cases
        cp_list = _expand_cp(args.cp)
        if args.stable and cases:
            repeat = max(2, int(getattr(args, "repeat", 2) or 2))
            try:
                kept, why = CS.stabilise(cases, orig, classpath=cp_list, sandbox=sandbox, repeat=repeat)
            except Exception as exc:  # noqa: BLE001 - reported, not retried
                print(str(exc))
                return 2
            print(f"stable    : {why['kept']} kept ({why['kept'] - why['throws']} returned a value, "
                  f"{why['throws']} threw consistently across {repeat} runs), "
                  f"{why['unstable']} dropped (the original disagreed with itself)")
            cases = kept
        if not cases and engine != "interp":
            print("no case survived derivation: nothing was compared, so there is no verdict on behaviour")
            return 4

    diffs: list[str] = []
    gate_failed = False
    rep = None
    cp_list = _expand_cp(args.cp)
    if engine in ("jvm", "both"):
        try:
            rep = BH.compare(orig, rewritten, cases, classpath=cp_list, sandbox=sandbox)
        except Exception as exc:  # noqa: BLE001 - reported, not retried
            print(str(exc))
            return 2
        print(rep.summary())
        diffs += [d.describe() for d in rep.diffs]
        if args.derive:
            cov = CS.coverage(rows, rep.outcomes, der, kept=cases if args.stable else None)
            line = (f"coverage  : {cov['judged']}/{cov['total']} method(s) judged "
                    f"({cov['value']} returned a value, {cov['throw']} threw the same exception)")
            if cov["total"]:
                line += f" -> {100.0 * cov['judged'] / cov['total']:.1f}%"
            print(line)
            if cov["missing"]:
                import collections as _c
                hist = _c.Counter(why for _cls, _n, why in cov["missing"])
                print(f"uncovered : {len(cov['missing'])} method(s), by reason:")
                for why, n in hist.most_common(12):
                    print(f"  {n:4d}  {why}")
                if len(hist) > 12:
                    print(f"  ... and {len(hist) - 12} more reason(s)")
                for cls, name, why in cov["missing"][:args.show]:
                    print(f"  UNCOVERED {cls}.{name}: {why}")
            if args.gate is not None:
                base = der.eligible or 0
                pct = (100.0 * cov["judged"] / base) if base else 0.0
                print(f"gate      : {cov['judged']}/{base} invokable method(s) = "
                      f"{pct:.1f}% (threshold {args.gate:.0f}%)")
                gate_failed = gate_failed or pct + 1e-9 < args.gate
        for d in rep.diffs[:args.show]:
            print(f"  DIFF {d.describe()}")
        if len(rep.diffs) > args.show:
            print(f"  ... and {len(rep.diffs) - args.show} more")
        if rep.unusable:
            for u in rep.unusable[:args.show]:
                print(f"  SKIP {u.describe()}")
            if len(rep.unusable) > args.show:
                print(f"  ... and {len(rep.unusable) - args.show} more")

    interp_rep = None
    if engine in ("interp", "both"):
        from .interp import diff as ID
        if not rows:
            print("interp    : needs --from (the rewritten-method list); there is nothing to execute")
            return 2
        interp_rep = ID.compare_rows(orig, rewritten, rows, trials=args.trials, classpath=cp_list)
        print(interp_rep.summary())
        diffs += [d.describe() for d in interp_rep.diff]
        cov_i = CS.coverage(rows, ID.outcomes(interp_rep))
        line = (f"interp    : {cov_i['judged']}/{cov_i['total']} method(s) judged "
                f"({cov_i['value']} returned a value, {cov_i['throw']} threw the same exception) -> "
                f"{100.0 * cov_i['judged'] / cov_i['total']:.1f}%"
                if cov_i["total"] else "interp    : nothing to compare")
        print(line)
        if cov_i["missing"]:
            import collections as _c
            hist = _c.Counter(why for _cls, _n, why in cov_i["missing"])
            print(f"inconcl.  : {len(cov_i['missing'])} method(s), by reason:")
            for why, n in hist.most_common(12):
                print(f"  {n:4d}  {why}")
            if len(hist) > 12:
                print(f"  ... and {len(hist) - 12} more reason(s)")
        if args.interp_gate is not None and cov_i["total"]:
            pct = 100.0 * cov_i["judged"] / cov_i["total"]
            print(f"interp gate: {cov_i['judged']}/{cov_i['total']} method(s) = {pct:.1f}% (threshold {args.interp_gate:.0f}%)")
            gate_failed = gate_failed or pct + 1e-9 < args.interp_gate
        for d in interp_rep.diff[:args.show]:
            print(f"  DIFF {d.describe()}")
        if len(interp_rep.diff) > args.show:
            print(f"  ... and {len(interp_rep.diff) - args.show} more")

    union_failed = value_failed = nodeny_failed = False
    if rep is not None and interp_rep is not None:
        jvm = CS.evidence_sets(rep.outcomes)
        interp = CS.evidence_sets(ID.outcomes(interp_rep))
        jvm_keys = jvm["judged"]
        interp_keys = interp["judged"]
        total = len({(r.row[0], r.row[1]) for r in interp_rep.rows}) if rows else len(jvm_keys | interp_keys)
        union = len(jvm_keys | interp_keys)
        nodeny = len((jvm["value"] | jvm["throw"]) | interp["judged"])
        value_union = len(jvm["value"] | interp["value"])
        denied_any = jvm["denied"]
        denied_only = denied_any - (jvm["value"] | jvm["throw"])
        pct = pct_n = pct_v = 0.0
        if total:
            pct = 100.0 * union / total
            pct_n = 100.0 * nodeny / total
            pct_v = 100.0 * value_union / total
        print(f"union        : {union}/{total} judged by either engine (value+throw) -> {pct:.1f}%")
        print(f"union nodeny : {nodeny}/{total} without sandbox-denied-only methods -> {pct_n:.1f}%")
        print(f"union value  : {value_union}/{total} with a returned value -> {pct_v:.1f}%")
        if denied_any:
            print(f"denied       : {len(denied_any)} method(s) hit the sandbox at least once ({len(denied_only)} denied-only)")
        if args.union_gate is not None and total:
            print(f"union gate  : {union}/{total} = {pct:.1f}% (threshold {args.union_gate:.0f}%)")
            union_failed = pct + 1e-9 < args.union_gate
        if args.nodeny_gate is not None and total:
            print(f"nodeny gate : {nodeny}/{total} = {pct_n:.1f}% (threshold {args.nodeny_gate:.0f}%)")
            nodeny_failed = pct_n + 1e-9 < args.nodeny_gate
        if args.value_gate is not None and total:
            print(f"value gate  : {value_union}/{total} = {pct_v:.1f}% (threshold {args.value_gate:.0f}%)")
            value_failed = pct_v + 1e-9 < args.value_gate

    if args.json and rep is not None:
        rep.write_json(Path(args.json))
        print(f"json      : {args.json}")
    if diffs:
        return 1
    if rep is not None and rep.verdict in ("PARTIAL", "NO VERDICT"):
        return 4
    judged_any = (rep is not None and rep.compared) or (interp_rep is not None and interp_rep.judged)
    if not judged_any:
        return 4
    return 5 if (gate_failed or union_failed or nodeny_failed or value_failed) else 0
