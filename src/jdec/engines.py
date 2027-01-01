"""Decompiler engine registry and invocation.

Three engines are wired up, each with a distinct failure profile:

* CFR 0.152       - best overall accuracy, most modern-syntax coverage
* Vineflower 1.11 - Fernflower successor, strong on generics/annotations
* Procyon 0.6.0   - weak on Java 14+, but often the one that gets through
                    obfuscated Java 6-8 bytecode (older Minecraft)

Engines are driven as subprocesses over a directory tree of .class files.
That keeps JVM startups proportional to *chunks*, not to class count.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MAVEN = "https://repo1.maven.org/maven2"


def maven_base() -> str:
    """Base URL for engine downloads; JDEC_MAVEN_MIRROR allows an internal mirror."""
    return (os.environ.get("JDEC_MAVEN_MIRROR") or MAVEN).rstrip("/")

# Verified upstream release digests (pinned against verified Maven Central
# engine artifacts). A download - and every cached copy, forever - is held to
# these SHA-256 values, so a truncated or silently swapped jar can never be
# adopted as an engine.
_SHA256: dict[str, str] = {
    "cfr-0.152.jar": "f686e8f3ded377d7bc87d216a90e9e9512df4156e75b06c655a16648ae8765b2",
    "vineflower-1.11.1.jar": "a615d07ddbbcd489369674f40e42df639c32be95410890b38f173d5c1e2ea39c",
    "procyon-compilertools-0.6.0.jar": "5b5b40d4bae758a823210c5c1513f2027bd7fe2e9421cd2b004c5d91b0676956",
    "procyon-core-0.6.0.jar": "e52096fde7ce4c84db7a943298ae6cad4ea9e33824fe6ccb99c308a7ad7e594c",
}


def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    """Digest a jar in 1 MiB chunks instead of materialising all 5.9 MB."""
    import hashlib
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _intact(path: Path, want_hash: str | None) -> bool:
    """A cached jar is usable only if its size and pinned sha256 still match."""
    try:
        if not path.is_file() or path.stat().st_size <= 10_000:
            return False
        return not want_hash or _sha256_file(path) == want_hash
    except OSError:
        return False


def verify_bundle(engines_dir: Path) -> dict:
    """Verify a pre-staged offline bundle. Purely local, never touches the net.

    Returns {"ok": bool, "files": {name: ok|missing|mismatch|corrupt}}.
    `available()` deliberately only checks size and the zip directory, so this
    sha256 check is the thing that makes an offline bundle trustworthy.
    """
    files: dict[str, str] = {}
    for fname, want in _SHA256.items():
        jar = Path(engines_dir) / fname
        if not jar.is_file():
            files[fname] = "missing"
            continue
        try:
            if jar.stat().st_size <= 10_000 or _sha256_file(jar) != want:
                files[fname] = "mismatch"
                continue
            with zipfile.ZipFile(jar) as z:
                z.namelist()
            files[fname] = "ok"
        except (OSError, zipfile.BadZipFile):
            files[fname] = "corrupt"
    return {"ok": all(v == "ok" for v in files.values()), "files": files}


def cp_sep() -> str:
    """Classpath separator for the platform the JVM runs on.

    Windows java wants ';', POSIX java wants ':'.  Hardcoding ';' made the
    Procyon bridge classpath (and CFR/Vineflower extra classpaths) a single
    invalid path on Linux/macOS.
    """
    return ";" if os.name == "nt" else ":"

# engine key -> (file name, path relative to maven_base()), so a mirror can be
# selected at call time instead of being frozen into an f-string at import.
_ARTIFACTS: dict[str, list[tuple[str, str]]] = {
    "cfr": [("cfr-0.152.jar", "org/benf/cfr/0.152/cfr-0.152.jar")],
    "vineflower": [
        ("vineflower-1.11.1.jar",
         "org/vineflower/vineflower/1.11.1/vineflower-1.11.1.jar")
    ],
    "procyon": [
        ("procyon-compilertools-0.6.0.jar",
         "org/bitbucket/mstrobel/procyon-compilertools/0.6.0/procyon-compilertools-0.6.0.jar"),
        ("procyon-core-0.6.0.jar",
         "org/bitbucket/mstrobel/procyon-core/0.6.0/procyon-core-0.6.0.jar"),
    ],
}


def _find_jdk_bin(tool: str) -> str | None:
    """Locate *tool* (``java`` / ``javac``) honoring env, settings, and bundled JDK."""
    from . import config as CFG
    suffix = ".exe" if os.name == "nt" else ""
    homes: list[Path] = []
    jh = os.environ.get("JAVA_HOME")
    if jh:
        homes.append(Path(jh))
    cfg_jh = CFG.load_settings().get("java_home")
    if cfg_jh:
        homes.append(Path(cfg_jh))
    bundled = CFG.bundled_jdk_dir()
    if bundled is not None:
        homes.append(bundled)
    for home in homes:
        cand = home / "bin" / f"{tool}{suffix}"
        if cand.is_file():
            return str(cand)
    exe = shutil.which(tool)
    if exe:
        return exe
    if tool == "javac":
        j = find_java()
        if j:
            cand = Path(j).with_name(f"javac{suffix}")
            if cand.is_file():
                return str(cand)
    for root in (
        r"C:\Program Files\Java\jdk-21",
        r"C:\Program Files\Zulu\zulu-21",
        r"C:\Program Files\Eclipse Adoptium\jdk-21",
        r"C:\Program Files\Java\jdk-17",
        r"C:\Program Files\Zulu\zulu-17",
        r"C:\Program Files\Eclipse Adoptium\jdk-17",
    ):
        cand = Path(root) / "bin" / f"{tool}{suffix}"
        if cand.exists():
            return str(cand)
    return None


def find_java() -> str | None:
    return _find_jdk_bin("java")


def find_javac() -> str | None:
    return _find_jdk_bin("javac")



@dataclass
class Engine:
    key: str
    label: str
    jars: list[str]
    priority: int
    needs_jar_input: bool = False
    main_class: str | None = None
    bridge_dir: str | None = None
    # variant name -> extra CLI args appended for that variant
    variants: dict[str, list[str]] = field(default_factory=dict)

    def classpath(self, engines_dir: Path) -> str:
        parts = []
        if self.bridge_dir:
            parts.append(str(engines_dir / self.bridge_dir))
        parts += [str(engines_dir / j) for j in self.jars]
        return cp_sep().join(parts)

    def available(self, engines_dir: Path) -> bool:
        for j in self.jars:
            p = engines_dir / j
            if not p.exists() or p.stat().st_size <= 10_000:
                return False
            try:
                with zipfile.ZipFile(p) as z:
                    z.namelist()          # reads the central directory
            except Exception:
                return False
        return not self.bridge_dir or (engines_dir / self.bridge_dir / "ProcyonBridge.class").exists()


ENGINES: dict[str, Engine] = {
    "cfr": Engine(
        key="cfr",
        label="CFR 0.152",
        jars=["cfr-0.152.jar"],
        priority=3,
        variants={
            "default": ["--comments", "false", "--silent", "true", "--hideutf", "false"],
            # more permissive: pushes harder through damaged / obfuscated flow,
            # at the cost of occasionally producing less idiomatic code
            "lenient": [
                "--comments", "false", "--silent", "true", "--hideutf", "false",
                "--recover", "true", "--recovertypeclash", "true",
                "--recovertypehints", "true", "--forcetopsort", "true",
                "--aggressivesizethreshold", "30000",
                "--removebadgenerics", "true", "--ignoreexceptions", "true",
            ],
        },
    ),
    "vineflower": Engine(
        key="vineflower",
        label="Vineflower 1.11.1",
        jars=["vineflower-1.11.1.jar"],
        priority=2,
        variants={
            "default": ["-log=ERROR", "-dgs=1"],
            "lenient": ["-log=ERROR", "-dgs=1", "-rsy=1", "-iec=1", "-iib=1"],
        },
    ),
    "procyon": Engine(
        key="procyon",
        label="Procyon 0.6.0",
        jars=["procyon-compilertools-0.6.0.jar", "procyon-core-0.6.0.jar"],
        priority=1,
        needs_jar_input=True,
        main_class="ProcyonBridge",
        bridge_dir="bridge",
        variants={"default": ["1"], "lenient": ["1"]},
    ),
}


def ensure_procyon_bridge(engines_dir: Path, quiet: bool = False) -> bool:
    """Compile ProcyonBridge.java when the .class is missing.

    The .java ships with the repo but the .class is gitignored, so without this
    step the Procyon engine never becomes available() on a fresh checkout - it
    silently drops out of the engine order.
    """

    candidates = [
        Path(__file__).resolve().parent / "engines_src" / "ProcyonBridge.java",
        engines_dir / "ProcyonBridge.java",
    ]
    src = next((p for p in candidates if p.is_file()), candidates[0])
    # The build below writes to bridge/ and available() reads from bridge/;
    # checking engines_dir/ProcyonBridge.class meant this never short-circuited
    # and every ensure_engines() call re-ran javac.
    cls = engines_dir / "bridge" / "ProcyonBridge.class"
    if not src.is_file():
        return cls.is_file()
    if cls.is_file():
        return True

    javac = find_javac()
    if not javac:
        if not quiet:
            print("  ! javac not found: cannot build ProcyonBridge")
        return False
    out_dir = engines_dir / "bridge"
    out_dir.mkdir(parents=True, exist_ok=True)
    jars = [j for j in (
        "procyon-core-0.6.0.jar", "procyon-compilertools-0.6.0.jar")
        if (engines_dir / j).is_file()]
    cp = cp_sep().join(str(engines_dir / j) for j in jars)
    from . import toolchain as TC
    try:
        r = TC.run_javac(["-nowarn", "-cp", cp, "-d", str(out_dir), str(src)],
                         exe=javac, purpose="building the Procyon bridge")
    except TC.ToolchainError as exc:
        if not quiet:
            print(f"  ! ProcyonBridge build failed: {exc}")
        return False
    if r.returncode != 0 or not (out_dir / "ProcyonBridge.class").is_file():
        if not quiet:
            print("  ! ProcyonBridge build failed:\n"
                  + (r.stderr or r.stdout or "")[-800:])
        return False
    if not quiet:
        print("  built bridge/ProcyonBridge.class")
    return True


def _obtain_offline(fname: str, want_hash: str | None,
                    src: Path | None) -> tuple[Path | None, str]:
    """A verified copy from the bundle, or the reason there is none."""
    candidate = (src / fname) if src else None
    if candidate and _intact(candidate, want_hash):
        return candidate, ""
    return None, "no verified offline copy"


def _obtain_online(fname: str, rel: str,
                   want_hash: str | None) -> tuple[bytes | None, str]:
    """Download and verify a jar, or return the reason it was rejected."""
    try:
        import urllib.request
        with urllib.request.urlopen(f"{maven_base()}/{rel}", timeout=180) as r:
            data = r.read()
    except Exception as exc:  # noqa: BLE001 - network, TLS, HTTP status
        return None, str(exc)
    if want_hash and _sha256(data) != want_hash:
        return None, "sha256 mismatch - refusing to install"
    return data, ""


def _install_atomic(dest: Path, copy_from: Path | None,
                    data: bytes | None) -> str:
    """Write a sibling file, then os.replace. Returns an error string."""
    tmp = dest.with_name(dest.name + ".jdec-tmp")
    try:
        if copy_from is not None:
            shutil.copy2(copy_from, tmp)
        elif data is not None:
            tmp.write_bytes(data)
        else:
            return "nothing to install"
        os.replace(tmp, dest)
        return ""
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        return str(exc)


def _ensure_one(dest: Path, rel: str, want_hash: str | None, *,
                offline: bool, src: Path | None, quiet: bool) -> bool:
    """Install one jar when needed. True means it is usable afterwards."""
    name = dest.name
    if _intact(dest, want_hash):
        return True
    if dest.exists() and not quiet:
        print(f"  ! {name} failed verification, replacing ...")
    if offline:
        source, reason = _obtain_offline(name, want_hash, src)
        data = None
    else:
        if not quiet:
            print(f"  downloading {name} ...")
        source = None
        data, reason = _obtain_online(name, rel, want_hash)
    if reason:
        if not quiet:
            print(f"  ! {name}: {reason}")
            if dest.exists():
                print(f"  ! {name}: existing file left untouched")
        return False
    error = _install_atomic(dest, source, data)
    if error:
        if not quiet:
            print(f"  ! {name}: cannot install replacement: {error}")
        return False
    if not quiet and source is not None:
        print(f"  installed {name} from {src}")
    return True


def ensure_engines(engines_dir: Path, want: list[str] | None = None,
                   quiet: bool = False, *, offline: bool = False,
                   source_dir: Path | None = None) -> list[str]:
    """Make engine jars available. Returns the list of unavailable engines.

    With ``offline=True`` no network request is made (``urllib`` is not even
    imported): jars already in ``engines_dir`` are kept, otherwise they are
    copied from ``source_dir`` and anything still absent is reported missing.
    ``JDEC_OFFLINE=1`` enables this for callers with no CLI flag (decompile,
    pipeline, scorecard).

    A replacement is fully obtained and verified BEFORE the existing jar is
    touched, and installed with an atomic ``os.replace``. Losing the download
    or the offline source therefore leaves the previous jar in place instead
    of silently deleting a usable one.
    """
    offline = offline or os.environ.get("JDEC_OFFLINE") == "1"
    src = Path(source_dir) if source_dir else None
    engines_dir.mkdir(parents=True, exist_ok=True)
    missing: list[str] = []
    for key in want or list(ENGINES):
        for fname, rel in _ARTIFACTS.get(key, []):
            if not _ensure_one(engines_dir / fname, rel, _SHA256.get(fname),
                               offline=offline, src=src, quiet=quiet):
                missing.append(key)
                break
    ensure_procyon_bridge(engines_dir, quiet=quiet)
    return sorted(set(missing))


@dataclass
class RunResult:
    engine: str
    variant: str
    ok: bool
    files: dict[str, Path]  # relative path (a/b/C.java) -> absolute path
    stdout: str = ""
    stderr: str = ""
    error: str = ""
    seconds: float = 0.0


def _collect(out_dir: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    if not out_dir.exists():
        return files
    for p in out_dir.rglob("*.java"):
        try:
            rel = p.relative_to(out_dir).as_posix()
        except ValueError:
            continue
        if p.stat().st_size == 0:
            continue
        files[rel] = p
    return files


def _pack_jar(src_dir: Path, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src_dir.rglob("*.class")):
            z.write(p, p.relative_to(src_dir).as_posix())
    return dest


def run_engine(
    engine: Engine,
    engines_dir: Path,
    input_path: Path,
    out_dir: Path,
    variant: str = "default",
    timeout: int = 1800,
    memory: str = "4g",
    extra_cp: list[str] | None = None,
    verbose: bool = False,
) -> RunResult:
    """Run one engine over `input_path` (a jar or a directory of classes)."""
    import time

    # the JVM runs with cwd=engines_dir, so every path must be absolute
    engines_dir = Path(engines_dir).resolve()
    input_path = Path(input_path).resolve()
    out_dir = Path(out_dir).resolve()

    java = find_java()
    if java is None:
        return RunResult(engine.key, variant, False, {}, error="java not found on PATH")

    out_dir.mkdir(parents=True, exist_ok=True)
    extra = list(engine.variants.get(variant, engine.variants.get("default", [])))

    target = input_path
    tmp_jar: Path | None = None
    if engine.needs_jar_input and input_path.is_dir():
        tmp_jar = out_dir.parent / f"_procyon_in_{out_dir.name}.jar"
        target = _pack_jar(input_path, tmp_jar)

    if engine.main_class:
        cmd = [java, f"-Xmx{memory}", "-cp", engine.classpath(engines_dir), engine.main_class,
               str(target), str(out_dir)] + extra
    elif engine.key == "vineflower":
        cmd = [java, f"-Xmx{memory}", "-jar", str(engines_dir / engine.jars[0])] + extra + [
            str(target), str(out_dir)]
    else:  # cfr
        cmd = [java, f"-Xmx{memory}", "-jar", str(engines_dir / engine.jars[0]), str(target),
               "--outputdir", str(out_dir)] + extra

    if extra_cp:
        if engine.key == "cfr":
            cmd += ["--extraclasspath", cp_sep().join(extra_cp)]
        elif engine.key == "vineflower":
            cmd = cmd[:-2] + [f"-e={cp_sep().join(extra_cp)}"] + cmd[-2:]

    t0 = time.time()
    if verbose:
        print("      $ " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
    try:
        from . import proc_registry as PR
        proc = PR.run_managed(
            cmd, timeout=timeout, cwd=str(engines_dir), text=True, errors="replace",
        )
        out, err, rc = proc.stdout, proc.stderr, proc.returncode
    except InterruptedError:
        return RunResult(engine.key, variant, False, _collect(out_dir),
                         error="cancelled", seconds=time.time() - t0)
    except subprocess.TimeoutExpired:
        return RunResult(engine.key, variant, False, _collect(out_dir),
                         error=f"timeout after {timeout}s", seconds=time.time() - t0)
    except Exception as exc:  # noqa: BLE001
        return RunResult(engine.key, variant, False, {}, error=str(exc), seconds=time.time() - t0)
    finally:
        if tmp_jar and tmp_jar.exists():
            try:
                tmp_jar.unlink()
            except OSError:
                pass

    files = _collect(out_dir)
    ok = bool(files) and rc == 0
    return RunResult(engine.key, variant, ok, files, out[:4000], err[:4000],
                     "" if ok else f"exit={rc}", time.time() - t0)
