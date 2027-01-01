"""The zero-dependency web workbench."""

from __future__ import annotations

from harness import (  # noqa: F401
    Path, SAMPLE, check, json, tempfile, urllib,
)


def test_web_callgraph_error_semantics() -> None:
    """BUG round negative: /api/callgraph used to synthesize reachable:null
    plus empty lists when the callgraph could not be built - masking
    failures as normal-looking empty data."""
    print("web: /api/callgraph returns structured error instead of fake data")
    import urllib.request
    import urllib.error
    import threading
    from jdec import web as WB

    def fetch(url: str):
        try:
            with urllib.request.urlopen(url) as res:
                return res.status, json.loads(res.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    # scenario 1: empty work dir -> no analysis target at all
    with tempfile.TemporaryDirectory() as td:
        handler = lambda *a, **k: WB.WorkbenchHandler(*a, work_dir=Path(td), **k)
        server = WB.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            status, body = fetch(
                f"http://127.0.0.1:{server.server_address[1]}"
                f"/api/callgraph?class=demo/X")
            check("no-target -> structured error (4xx/5xx)", status >= 400,
                  f"status={status}")
            check("no-target error mentions missing target",
                  "error" in body and "target" in body["error"], str(body))
            check("no synthesized reachable key", "reachable" not in body)
        finally:
            server.shutdown()

    # scenario 2: target resolves but build fails (not a real jar)
    with tempfile.TemporaryDirectory() as td:
        fake_jar = Path(td) / "fake.jar"
        fake_jar.write_bytes(b"this is not a zip archive")
        handler = lambda *a, **k: WB.WorkbenchHandler(*a, work_dir=fake_jar, **k)
        server = WB.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            status, body = fetch(
                f"http://127.0.0.1:{server.server_address[1]}"
                f"/api/callgraph?class=demo/X")
            check("build-failure -> structured error (4xx/5xx)", status >= 400,
                  f"status={status}")
            check("build-failure error mentions build failure",
                  "error" in body and "build failed" in body["error"], str(body))
            check("no synthesized reachable key on failure",
                  "reachable" not in body)
        finally:
            server.shutdown()


def test_web_workbench_features() -> None:
    print("web: interactive workbench with diff, annotations and LLM assist")
    import re
    from jdec import web as WB
    import urllib.request
    import threading

    with tempfile.TemporaryDirectory() as td:
        work_dir = Path(td)
        src_dir = work_dir / "src" / "demo" / "obf"
        src_dir.mkdir(parents=True, exist_ok=True)
        java_file = src_dir / "a.java"
        java_file.write_text(
            'package demo.obf;\n\n'
            'public class a {\n'
            '    public int x = 1;\n'
            '    public void b() {\n'
            '        System.out.println("Connecting to C2 host");\n'
            '    }\n'
            '}\n',
            encoding="utf-8"
        )

        # case-twin class: the on-disk stem is percent-encoded
        (work_dir / "src" / "demo" / "obf" / "%41.java").write_text(
            "package demo.obf;\n\npublic class A {}\n", encoding="utf-8")

        cfr_dir = work_dir / "engines" / "cfr" / "demo" / "obf"
        cfr_dir.mkdir(parents=True, exist_ok=True)
        (cfr_dir / "a.java").write_text(
            'package demo.obf;\n\n'
            'public class a {\n'
            '    public int x = 1;\n'
            '    public int y = 2;\n'
            '    public void b() {\n'
            '        System.out.println("Connecting to C2 host");\n'
            '    }\n'
            '}\n',
            encoding="utf-8"
        )

        (work_dir / "report.json").write_text(json.dumps({
            "target": "sample.jar",
            "outcomes": {
                "demo/obf/a": {
                    "engine": "vineflower",
                    "rel": "demo/obf/a.java",
                    "quality": {"score": 96.5},
                    "attempts": ["cfr", "vineflower"],
                    "status": "ok"
                }
            }
        }), encoding="utf-8")

        (work_dir / "strings.json").write_text(json.dumps({
            "strings": {
                "demo/obf/a": [
                    {"string": "Connecting to C2 host", "tags": ["c2-staging", "url"]}
                ]
            }
        }), encoding="utf-8")

        (work_dir / "pipeline_summary.md").write_text("# Pipeline Summary\nAutomated deobf successful.", encoding="utf-8")

        handler = lambda *args, **kwargs: WB.WorkbenchHandler(*args, work_dir=work_dir, **kwargs)
        server = WB.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        try:
            base_url = f"http://127.0.0.1:{port}"

            # 1. Test GET /
            with urllib.request.urlopen(f"{base_url}/") as res:
                html_body = res.read().decode("utf-8")
                check("workbench home page returns 200", res.status == 200)
                check("workbench HTML has interactive tabs", "Engine Diff" in html_body and "AI Semantic Rename" in html_body)
                check("workbench HTML has clean benign tag", '<option value="benign">benign</option>' in html_body)
                check("workbench HTML has zero emojis", not bool(re.search(r'[\U00010000-\U0010ffff\u2600-\u27bf\u2300-\u23ff\u2b50-\u2b55\u200d\ufe0f]', html_body)))
                check("workbench renders the decoded tree label",
                      "currentData.names[cls] || cls" in html_body)

            # 2. Test GET /api/tree
            with urllib.request.urlopen(f"{base_url}/api/tree") as res:
                tree_data = json.loads(res.read().decode("utf-8"))
                check("tree contains demo/obf/a", "demo/obf/a" in tree_data.get("classes", []))
                check("tree keeps the on-disk stem as the key",
                      "demo/obf/%41" in tree_data.get("classes", []),
                      str(tree_data.get("classes")))
                check("tree sends a decoded display name",
                      tree_data.get("names", {}).get("demo/obf/%41") == "demo/obf/A",
                      str(tree_data.get("names")))

            # 3. Test GET /api/source
            with urllib.request.urlopen(f"{base_url}/api/source?class=demo/obf/a") as res:
                source_code = res.read().decode("utf-8")
                check("source endpoint returns code", "Connecting to C2" in source_code)

            # 4. Test GET /api/class_info
            with urllib.request.urlopen(f"{base_url}/api/class_info?class=demo/obf/a") as res:
                cinfo = json.loads(res.read().decode("utf-8"))
                check("class info has engine", cinfo.get("engine") == "vineflower")
                check("class info has strings", len(cinfo.get("strings", [])) >= 1)

            # 5. Test GET /api/report
            with urllib.request.urlopen(f"{base_url}/api/report") as res:
                rep_text = res.read().decode("utf-8")
                check("report returns pipeline summary", "Pipeline Summary" in rep_text)

            # 6. Test GET & POST /api/annotations
            with urllib.request.urlopen(f"{base_url}/api/annotations") as res:
                empty_anns = json.loads(res.read().decode("utf-8"))
                check("initial annotations are empty", len(empty_anns) == 0)

            post_data = json.dumps({
                "class": "demo/obf/a",
                "tag": "threat",
                "note": "Suspicious C2 beacon string"
            }).encode("utf-8")
            req = urllib.request.Request(f"{base_url}/api/annotations", data=post_data, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req) as res:
                post_res = json.loads(res.read().decode("utf-8"))
                check("annotation save succeeded", post_res.get("ok") is True)
                check("annotation returned has tag", post_res.get("annotations", {}).get("demo/obf/a", {}).get("tag") == "threat")

            notes_file = work_dir / "audit_notes.json"
            check("audit_notes.json written to disk", notes_file.is_file())
            saved_notes = json.loads(notes_file.read_text(encoding="utf-8"))
            check("saved notes contains tag and note", saved_notes.get("demo/obf/a", {}).get("note") == "Suspicious C2 beacon string")

            # 7. Test GET /api/diff (Final vs CFR)
            with urllib.request.urlopen(f"{base_url}/api/diff?class=demo/obf/a&e1=final&e2=cfr") as res:
                diff_data = json.loads(res.read().decode("utf-8"))
                check("diff is not identical", diff_data.get("identical") is False)
                check("diff has added/removed stats", diff_data.get("stats", {}).get("added", 0) > 0)
                check("diff text contains unified diff marker", "+++" in diff_data.get("diff", ""))

            with urllib.request.urlopen(f"{base_url}/api/diff?class=demo/obf/a&e1=final&e2=final") as res:
                diff_same = json.loads(res.read().decode("utf-8"))
                check("diff between same engine is identical", diff_same.get("identical") is True)

            # 8. Test GET /api/llm_prompt
            with urllib.request.urlopen(f"{base_url}/api/llm_prompt?class=demo/obf/a") as res:
                prompt_data = json.loads(res.read().decode("utf-8"))
                prompt_text = prompt_data.get("prompt", "")
                check("LLM prompt contains class", "demo.obf.a" in prompt_text)
                check("LLM prompt contains candidate member", "b(" in prompt_text or "x" in prompt_text)
                check("LLM prompt requests ProGuard format", "```proguard" in prompt_text)

            # 9. Test GET /api/callgraph
            with urllib.request.urlopen(f"{base_url}/api/callgraph?class=demo/obf/a") as res:
                cg_api_data = json.loads(res.read().decode("utf-8"))
                check("callgraph endpoint responds", "callers" in cg_api_data and "callees" in cg_api_data)

            # 10. Test Path traversal defense on /api/source and /api/llm_prompt
            with urllib.request.urlopen(f"{base_url}/api/source?class=../../secret") as res:
                trav_source = res.read().decode("utf-8")
                check("path traversal on /api/source blocked", "Source not found" in trav_source)

            with urllib.request.urlopen(f"{base_url}/api/llm_prompt?class=../../secret") as res:
                trav_prompt = json.loads(res.read().decode("utf-8"))
                check("path traversal on /api/llm_prompt handled safely", "prompt" in trav_prompt)

        finally:
            server.shutdown()
            server.server_close()


def test_web_source_path_containment() -> None:
    """Engine labels and report rels are joined into paths: keep them inside."""
    print("web: source lookup refuses engine labels and rels that escape")
    from jdec import web as WB

    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        (wd / "src" / "demo").mkdir(parents=True)
        (wd / "src" / "demo" / "A.java").write_text("class A {}\n", encoding="utf-8")
        (wd / "secret.java").write_text("SECRET\n", encoding="utf-8")
        (wd / "report.json").write_text(json.dumps({"classes": {
            "demo/A": {"engine": "cfr", "rel": "../secret.java"}}}),
            encoding="utf-8")

        check("a known engine label maps to its key", WB._engine_key("cfr") == "cfr")
        check("an unknown engine label has no key",
              WB._engine_key("../../../") is None)
        got = WB._get_source_for_engine(wd, "demo/A", "../../../")
        check("an unknown engine label is not used as a path",
              got.startswith("// Unknown engine"), got[:80])
        got = WB._get_source_for_engine(wd, "demo/A", "final")
        check("a report rel that escapes src/ is refused",
              "SECRET" not in got, got[:80])


def test_web_bytecode_endpoint() -> None:
    """The Bytecode tab is backed by javap on the recorded input jar."""
    print("web: /api/bytecode disassembles a class from the input jar")
    import threading
    from jdec import web as WB
    handler = lambda *a, **k: WB.WorkbenchHandler(*a, work_dir=SAMPLE, **k)
    server = WB.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(base + "/api/tree", timeout=20) as res:
            tree = json.loads(res.read().decode("utf-8"))
        name = next(c for c in tree["classes"] if c.endswith("/Showcase"))
        with urllib.request.urlopen(base + "/api/bytecode?class=" + name, timeout=30) as res:
            data = json.loads(res.read().decode("utf-8"))
        check("bytecode endpoint succeeds", data.get("ok") is True, str(data.get("error")))
        check("bytecode contains disassembly",
              "Code:" in data.get("bytecode", "") or "Compiled from" in data.get("bytecode", ""))
        with urllib.request.urlopen(base + "/api/bytecode?class=../escape", timeout=20) as res:
            bad = json.loads(res.read().decode("utf-8"))
        check("bytecode endpoint rejects a bad class name", bad.get("ok") is False)
        with urllib.request.urlopen(base + "/api/bytecode?class=-version", timeout=20) as res:
            flag_bad = json.loads(res.read().decode("utf-8"))
        check("bytecode endpoint rejects leading dash option flag", flag_bad.get("ok") is False)
        check("bytecode class safety allows digit-leading obfuscated class names",
              __import__("jdec.classfile", fromlist=["is_safe_internal_name"]).is_safe_internal_name("0/a"))
    finally:
        server.shutdown()


def test_web_class_tags() -> None:
    """The class tree gets failed/partial/native badges from report.json."""
    print("web: class tree tags carry quality, native count and engine")
    from jdec import web as WB
    tags = WB._class_tags({"classes": {
        "a/Broken": {"status": "failed", "rel": "a/Broken.java",
                     "engine": "cfr", "score": 0.0},
        "a/Part": {"status": "partial", "rel": "a/Part.java",
                   "engine": "vineflower", "score": 52.5},
        "a/Native": {"status": "ok", "rel": "a/Native.java",
                     "native_methods": 2},
        "a/Clean": {"status": "ok", "rel": "a/Clean.java",
                    "engine": "cfr"},
        "a/NoRel": {"status": "failed"},
    }})
    check("failed class is tagged", tags.get("a/Broken", {}).get("status") == "failed")
    check("partial keeps its winning engine",
          tags.get("a/Part", {}).get("engine") == "vineflower")
    check("native class is tagged even when status is ok",
          tags.get("a/Native", {}).get("native") == 2)
    check("clean class pays no badge payload", "a/Clean" not in tags)
    check("missing rel falls back to the class name",
          tags.get("a/NoRel", {}).get("status") == "failed")
    check("empty report has no tags", WB._class_tags({}) == {})


def test_web_package_dot_java_and_on_demand_match() -> None:
    """/api/tree preserves '.java' in package segments and on-demand prefers exact match."""
    print("web: /api/tree stem slicing and on-demand exact class lookup")
    import threading
    import urllib.request
    import zipfile
    from unittest.mock import patch
    from jdec import engines as EN
    from jdec import web as WB

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        # Package segment literally ending in '.java' must not be corrupted
        sample = root / "src" / "com" / "dot.java" / "Sample.java"
        sample.parent.mkdir(parents=True)
        sample.write_text("package com.dot.java;\npublic class Sample {}\n", encoding="utf-8")

        # Input jar with a decoy class before the exact package match
        jar = root / "app.jar"
        with zipfile.ZipFile(jar, "w") as z:
            z.writestr("decoy/Target.class", b"\xca\xfe\xba\xbeDECOY")
            z.writestr("real/Target.class", b"\xca\xfe\xba\xbeEXACT")
        (root / "report.json").write_text(
            json.dumps({"input": jar.name, "classes": {}}), encoding="utf-8")

        handler = lambda *a, **k: WB.WorkbenchHandler(*a, work_dir=root, **k)
        server = WB.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/tree", timeout=20) as res:
                tree = json.loads(res.read().decode("utf-8"))
            check("/api/tree only trims trailing .java",
                  "com/dot.java/Sample" in tree.get("classes", []),
                  str(tree.get("classes")))
        finally:
            server.shutdown()

        seen_bytes: list[bytes] = []

        def fake_run(eng, engines_dir, input_path, out_dir, **kw):
            cls_file = Path(input_path) / "real" / "Target.class"
            if cls_file.is_file():
                seen_bytes.append(cls_file.read_bytes())
            dest = Path(out_dir) / "real" / "Target.java"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text("package real;\npublic class Target {}\n", encoding="utf-8")
            return EN.RunResult("cfr", "default", True, {"real/Target.java": dest})

        with patch.object(EN.Engine, "available", return_value=True), \
             patch.object(EN, "run_engine", side_effect=fake_run):
            got = WB._get_source_for_engine(root, "real/Target", "cfr")
        check("on-demand decompile picks exact package class over decoy",
              seen_bytes == [b"\xca\xfe\xba\xbeEXACT"], str(seen_bytes))
        check("on-demand decompile returns produced source",
              "public class Target" in got, got[:120])


def test_web_jar_mode_and_ui_fixes() -> None:
    """Live .jar workbench resolves cache/engines/export cleanly and escapes modal/tags."""
    print("web: live .jar source/export handling and UI modal/XSS fixes")
    import os
    import shutil
    import threading
    import urllib.request
    from unittest.mock import patch
    from jdec import engines as EN
    from jdec import web as WB

    with tempfile.TemporaryDirectory() as td:
        work_root = Path(td)
        jar_copy = work_root / "app.jar"
        shutil.copy2(SAMPLE, jar_copy)

        cache_root = WB._web_cache_root(jar_copy)
        check(".jar web cache root stays beside archive, not inside it",
              cache_root == work_root / ".jdec_cache_app", str(cache_root))

        custom_eng = work_root / "custom_engines"
        custom_eng.mkdir()
        with patch.dict(os.environ, {"JDEC_ENGINES_DIR": str(custom_eng)}):
            check("_resolve_engines_dir honors JDEC_ENGINES_DIR",
                  WB._resolve_engines_dir(jar_copy) == custom_eng)

        handler = lambda *a, **k: WB.WorkbenchHandler(*a, work_dir=jar_copy, **k)
        server = WB.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{port}"
            with urllib.request.urlopen(base + "/", timeout=20) as res:
                html_body = res.read().decode("utf-8")
            check("modal close buttons render &times; instead of ?",
                  'id="btn-llm-close">&times;</button>' in html_body
                  and 'id="btn-help-close">&times;</button>' in html_body)
            check("palette tags escape tag.status",
                  "esc(tag.status)" in html_body)
            check("llm modal closes on backdrop click",
                  '$("llm-modal").addEventListener("click"' in html_body)

            with urllib.request.urlopen(base + "/api/tree", timeout=20) as res:
                tree = json.loads(res.read().decode("utf-8"))
            target_cls = next(c for c in tree["classes"] if c.endswith("/Showcase"))

            def fake_run(eng, engines_dir, input_path, out_dir, **kw):
                dest = Path(out_dir) / (target_cls + ".java")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text("package demo;\npublic class Showcase { int ok = 1; }\n",
                                encoding="utf-8")
                return EN.RunResult(eng.key, "default", True, {target_cls + ".java": dest})

            with patch.object(EN.Engine, "available", autospec=True,
                              side_effect=lambda self, d: self.key == "cfr"), \
                 patch.object(EN, "run_engine", side_effect=fake_run):
                with urllib.request.urlopen(
                    base + "/api/source?class=" + urllib.parse.quote(target_cls), timeout=20
                ) as res:
                    src_text = res.read().decode("utf-8")
            check("/api/source decompiles on demand when serving a .jar directly",
                  "public class Showcase" in src_text, src_text[:120])
            with urllib.request.urlopen(
                base + "/api/llm_prompt?class=" + urllib.parse.quote(target_cls), timeout=20
            ) as res:
                llm_data = json.loads(res.read().decode("utf-8"))
            check("/api/llm_prompt includes on-demand decompiled source in raw .jar mode",
                  "public class Showcase" in llm_data.get("prompt", ""), str(llm_data)[:160])

            req = urllib.request.Request(base + "/api/export_project", data=b"{}", method="POST")
            with patch.object(EN.Engine, "available", return_value=False), \
                 urllib.request.urlopen(req, timeout=30) as res:
                exp_res = json.loads(res.read().decode("utf-8"))
            check("/api/export_project exports beside .jar without failing",
                  exp_res.get("ok") is True and Path(exp_res.get("project_dir", "")).is_dir(),
                  str(exp_res))

            # Raw .jar mode computes Audit endpoints cleanly on demand
            with urllib.request.urlopen(base + "/api/natives", timeout=20) as res:
                nat_text = res.read().decode("utf-8")
            check("/api/natives serves generated native triage in raw .jar mode",
                  nat_text.startswith("# native-library triage"), nat_text[:120])
            with urllib.request.urlopen(base + "/api/report", timeout=20) as res:
                rep_text = res.read().decode("utf-8")
            check("/api/report serves analysis report in raw .jar mode",
                  len(rep_text) > 20 and not rep_text.startswith("# No report"), rep_text[:120])
        finally:
            server.shutdown()
            server.server_close()


def test_desktop_session_settings_tasks_and_diagnostics() -> None:
    """Desktop hub session, cross-site guards, upload/open, task runner, settings, bundled JDK."""
    print("desktop: session hub, upload, task runner, settings, diagnostics zip, bundled JDK")
    import os
    import time
    import threading
    import urllib.error
    import urllib.request
    import zipfile
    from unittest.mock import patch
    from jdec import cli_args as CA
    from jdec import config as CFG
    from jdec import engines as EN
    from jdec import web as WB

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        fake_home = root / "jdec_home"
        fake_jdk_bin = root / "fake_desktop" / "runtime" / "jdk" / "bin"
        fake_jdk_bin.mkdir(parents=True)
        suffix = ".exe" if os.name == "nt" else ""
        (fake_jdk_bin / f"java{suffix}").write_bytes(b"")
        (fake_jdk_bin / f"javac{suffix}").write_bytes(b"")

        with patch.dict(os.environ, {"JDEC_HOME": str(fake_home)}), \
             patch.object(CFG, "bundled_jdk_dir", return_value=fake_jdk_bin.parent):
            with patch.dict(os.environ, {"JAVA_HOME": ""}):
                check("EN.find_java finds bundled runtime/jdk when JAVA_HOME is empty",
                      EN.find_java() == str(fake_jdk_bin / f"java{suffix}"),
                      str(EN.find_java()))

            # CLI parser supports bare `jdec web`, `jdec web --app`, and `jdec gui`
            p_web = CA.build_parser().parse_args(["web", "--app"])
            p_gui = CA.build_parser().parse_args(["gui", str(SAMPLE)])
            check("jdec web allows no-arg launch with --app",
                  p_web.input is None and p_web.app is True)
            check("jdec gui parses optional target", Path(p_gui.input) == SAMPLE)

            server, session, base = WB.start_session_server(work_dir=None, port=0)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Empty welcome session
                with urllib.request.urlopen(base + "/api/session", timeout=15) as res:
                    sess = json.loads(res.read().decode("utf-8"))
                check("initial session without target reports mode=empty",
                      sess.get("has_target") is False and sess.get("mode") == "empty", str(sess))

                with urllib.request.urlopen(base + "/api/tree", timeout=15) as res:
                    empty_tree = json.loads(res.read().decode("utf-8"))
                check("/api/tree in empty mode returns clean empty classes",
                      empty_tree.get("classes") == [] and empty_tree.get("mode") == "empty")

                # 2. Cross-site defense blocks mutating / sensitive desktop routes
                for route in ("/api/pick?mode=file", "/api/diagnostics/export"):
                    req = urllib.request.Request(
                        base + route, headers={"Sec-Fetch-Site": "cross-site"}
                    )
                    code = 0
                    try:
                        urllib.request.urlopen(req, timeout=10)
                    except urllib.error.HTTPError as exc:
                        code = exc.code
                    check(f"cross-site GET refused on {route}", code == 403, f"code={code}")

                # 3. Settings persist & read cleanly
                s_req = urllib.request.Request(
                    base + "/api/settings",
                    data=json.dumps({"jobs": 3, "memory": "4g"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(s_req, timeout=15) as res:
                    s_res = json.loads(res.read().decode("utf-8"))
                check("POST /api/settings persists settings",
                      s_res.get("ok") is True and s_res["settings"]["jobs"] == 3)

                # 4. Upload JAR dynamically switches session target
                up_req = urllib.request.Request(
                    base + "/api/upload_jar",
                    data=SAMPLE.read_bytes(),
                    headers={"X-Filename": "sample_drop.jar"},
                    method="POST",
                )
                with urllib.request.urlopen(up_req, timeout=20) as res:
                    up_res = json.loads(res.read().decode("utf-8"))
                check("POST /api/upload_jar accepts archive and activates session target",
                      up_res.get("ok") is True and Path(up_res["path"]).is_file(), str(up_res))

                with urllib.request.urlopen(base + "/api/tree", timeout=15) as res:
                    tree = json.loads(res.read().decode("utf-8"))
                check("/api/tree reflects uploaded JAR immediately",
                      any(c.endswith("/Showcase") for c in tree.get("classes", [])))

                # 5. Task runner executes `probe` and streams log cleanly
                t_req = urllib.request.Request(
                    base + "/api/task/start",
                    data=json.dumps({"kind": "probe"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(t_req, timeout=15) as res:
                    t_res = json.loads(res.read().decode("utf-8"))
                check("POST /api/task/start launches task", t_res.get("ok") is True)

                snap = {}
                for _ in range(40):
                    with urllib.request.urlopen(base + "/api/task/status?offset=0", timeout=15) as res:
                        snap = json.loads(res.read().decode("utf-8"))
                    if snap.get("status") != "running":
                        break
                    time.sleep(0.1)
                check("probe task finishes cleanly with stdout log",
                      snap.get("status") == "done" and snap.get("exit_code") == 0
                      and any("sample_drop.jar" in line for line in snap.get("log_lines", [])),
                      str(snap))

                flow_jar = SAMPLE.with_name("flow.jar")
                if flow_jar.is_file():
                    from jdec import decompile as DC
                    cfr_ready = EN.ENGINES["cfr"].available(CA.DEFAULT_ENGINES_DIR)
                    base_kinds = ("ircheck", "verify", "natives", "analyze", "deflat", "devirt")
                    kinds_to_check = (*base_kinds, "decompile") if cfr_ready else base_kinds
                    for kind_name in kinds_to_check:
                        payload = {"kind": kind_name, "target": str(flow_jar)}
                        if kind_name == "decompile":
                            payload["output"] = str(root / "web_dec_out")
                        elif kind_name == "natives":
                            payload["output"] = str(root / "flow_natives")
                        elif kind_name == "analyze":
                            payload["output"] = str(root / "flow_analysis")
                        elif kind_name == "deflat":
                            payload["output"] = str(root / "flow_deflat.jar")
                        elif kind_name == "devirt":
                            payload["output"] = str(root / "flow_devirt.jar")
                        kt_req = urllib.request.Request(
                            base + "/api/task/start",
                            data=json.dumps(payload).encode("utf-8"),
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with urllib.request.urlopen(kt_req, timeout=15) as res:
                            assert json.loads(res.read().decode("utf-8"))["ok"]
                        kt_snap = {}
                        for _ in range(80):
                            with urllib.request.urlopen(base + "/api/task/status?offset=0", timeout=15) as res:
                                kt_snap = json.loads(res.read().decode("utf-8"))
                            if kt_snap.get("status") != "running":
                                break
                            time.sleep(0.1)
                        check(f"{kind_name} task completes cleanly on flow.jar",
                              kt_snap.get("status") == "done" and kt_snap.get("exit_code") == 0,
                              str(kt_snap))
                    check("deflat switched session to cleaned jar",
                          (root / "flow_deflat.jar").is_file() and (root / "flow_devirt.jar").is_file())

                    # recover task without allow_replay safely refuses code execution
                    rec_req = urllib.request.Request(
                        base + "/api/task/start",
                        data=json.dumps({
                            "kind": "recover",
                            "target": str(flow_jar),
                            "output": str(root / "flow_rec_out"),
                            "allow_replay": False,
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(rec_req, timeout=15) as res:
                        assert json.loads(res.read().decode("utf-8"))["ok"]
                    rec_snap = {}
                    for _ in range(60):
                        with urllib.request.urlopen(base + "/api/task/status?offset=0", timeout=15) as res:
                            rec_snap = json.loads(res.read().decode("utf-8"))
                        if rec_snap.get("status") != "running":
                            break
                        time.sleep(0.1)
                    check("recover task without allow_replay refuses execution",
                          rec_snap.get("exit_code") in (1, 2, 3), str(rec_snap))

                    # opspool task handles clean jar without traceback (exit 1 = 0 pools)
                    ops_req = urllib.request.Request(
                        base + "/api/task/start",
                        data=json.dumps({
                            "kind": "opspool",
                            "target": str(flow_jar),
                            "output": str(root / "flow_ops.tsv"),
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(ops_req, timeout=15) as res:
                        assert json.loads(res.read().decode("utf-8"))["ok"]
                    ops_snap = {}
                    for _ in range(60):
                        with urllib.request.urlopen(base + "/api/task/status?offset=0", timeout=15) as res:
                            ops_snap = json.loads(res.read().decode("utf-8"))
                        if ops_snap.get("status") != "running":
                            break
                        time.sleep(0.1)
                    check("opspool task exits cleanly without pools",
                          ops_snap.get("exit_code") in (0, 1) and (root / "flow_ops.tsv").is_file(),
                          str(ops_snap))
                    _ = DC

                # 5c. /api/open_folder enforces cross-site defense and opens folder cleanly
                x_of = urllib.request.Request(
                    base + "/api/open_folder", data=b"{}",
                    headers={"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
                    method="POST",
                )
                of_x_code = 0
                try:
                    urllib.request.urlopen(x_of, timeout=10)
                except urllib.error.HTTPError as exc:
                    of_x_code = exc.code
                check("cross-site POST /api/open_folder rejected with 403", of_x_code == 403)
                with patch.dict(os.environ, {"JDEC_NO_OS_OPEN": "1"}):
                    of_req = urllib.request.Request(
                        base + "/api/open_folder",
                        data=json.dumps({"path": str(root)}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(of_req, timeout=10) as res:
                        of_res = json.loads(res.read().decode("utf-8"))
                check("POST /api/open_folder resolves existing folder cleanly",
                      of_res.get("ok") is True and Path(of_res.get("folder", "")) == root.resolve(),
                      str(of_res))

                # 5d. Modular facade compatibility & /api/tree summary metadata
                from jdec import cli_commands as CM_FAC, native_scan as NS_FAC
                check("modularized facades re-export public symbols cleanly",
                      callable(getattr(CM_FAC, "cmd_deflat", None))
                      and callable(getattr(CM_FAC, "cmd_behave", None))
                      and callable(getattr(CM_FAC, "collect_doctor_report", None))
                      and callable(getattr(NS_FAC, "parse_pe_exports", None))
                      and callable(getattr(NS_FAC, "iter_jnic_container_libs", None))
                      and hasattr(WB, "HTML_TEMPLATE")
                      and callable(getattr(WB, "_on_demand_source", None)))
                with urllib.request.urlopen(base + "/api/tree", timeout=15) as res:
                    cur_tree = json.loads(res.read().decode("utf-8"))
                check("/api/tree exposes work_dir and summary dict",
                      "work_dir" in cur_tree and isinstance(cur_tree.get("summary"), dict),
                      str(cur_tree)[:160])

                # 5b. Global search API: JAR string literals + workspace source + error checks + no GET /api/shutdown
                with urllib.request.urlopen(base + "/api/search?q=class", timeout=15) as res:
                    js_data = json.loads(res.read().decode("utf-8"))
                check("GET /api/search scans workspace or jar cleanly",
                      js_data.get("ok") is True and len(js_data.get("matches", [])) >= 1,
                      str(js_data))

                try:
                    urllib.request.urlopen(base + "/api/search?q=[unclosed&regex=1", timeout=10)
                    bad_rx_code = 200
                except urllib.error.HTTPError as exc:
                    bad_rx_code = exc.code
                check("GET /api/search rejects invalid regex with HTTP 400",
                      bad_rx_code == 400, f"code={bad_rx_code}")

                try:
                    urllib.request.urlopen(base + "/api/shutdown", timeout=10)
                    get_sd_code = 200
                except urllib.error.HTTPError as exc:
                    get_sd_code = exc.code
                check("GET /api/shutdown returns 404 (not duplicated POST route)",
                      get_sd_code == 404 and not session.shutdown_event.is_set(),
                      f"code={get_sd_code}")

                # 6. Licenses & Diagnostics ZIP export
                with urllib.request.urlopen(base + "/api/licenses", timeout=15) as res:
                    lic = json.loads(res.read().decode("utf-8"))
                check("/api/licenses exposes third-party notice text",
                      "MIT" in lic.get("text", ""), str(lic)[:120])

                with urllib.request.urlopen(base + "/api/diagnostics/export", timeout=20) as res:
                    zblob = res.read()
                zf = zipfile.ZipFile(io_bytes := __import__("io").BytesIO(zblob))
                znames = set(zf.namelist())
                _ = io_bytes
                check("/api/diagnostics/export yields zip with doctor/settings/task log",
                      {"doctor.json", "settings.json", "last_task.log"} <= znames,
                      str(znames))

                # 7. Graceful /api/shutdown triggers event
                sd_req = urllib.request.Request(base + "/api/shutdown", data=b"{}", method="POST")
                with urllib.request.urlopen(sd_req, timeout=10) as res:
                    sd_res = json.loads(res.read().decode("utf-8"))
                check("/api/shutdown sets session shutdown event",
                      sd_res.get("ok") is True and session.shutdown_event.is_set())
            finally:
                server.shutdown()
                server.server_close()
                CFG.close_logger()

