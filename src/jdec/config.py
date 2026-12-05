"""User configuration, bundled desktop runtime discovery, recent history, and logging."""

from __future__ import annotations

import datetime
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import sys
import tempfile
from pathlib import Path

_APP_NAME = "jdec"
_LOG_NAME = "jdec.desktop"


def app_data_dir() -> Path:
    """Writable per-user application data directory for config, logs, and recent list."""
    override = os.environ.get("JDEC_HOME") or os.environ.get("JDEC_USER_DATA")
    if override:
        return Path(override)
    try:
        home = Path.home()
    except RuntimeError:
        home = Path(tempfile.gettempdir())
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA")
                    or (home / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME")
                    or (home / ".local" / "share"))
    return base / _APP_NAME


def logs_dir() -> Path:
    return app_data_dir() / "logs"


def uploads_dir() -> Path:
    return app_data_dir() / "uploads"


def config_file() -> Path:
    return app_data_dir() / "config.json"


def recent_file() -> Path:
    return app_data_dir() / "recent.json"


def bundled_root() -> Path | None:
    """Root directory holding bundled ``runtime/jdk`` and ``engines`` beside Jdec.exe."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    pkg_repo = Path(__file__).resolve().parents[2]
    if (pkg_repo / "runtime" / "jdk").is_dir():
        return pkg_repo
    return None


def bundled_jdk_dir() -> Path | None:
    """Bundled portable JDK directory when distributed as a standalone desktop bundle."""
    root = bundled_root()
    if root is None:
        return None
    suffix = ".exe" if os.name == "nt" else ""
    for cand in (root / "runtime" / "jdk", root / "jdk"):
        if (cand / "bin" / f"java{suffix}").is_file():
            return cand
    return None


def bundled_engines_dir() -> Path | None:
    """Bundled engines directory shipped beside a frozen desktop build."""
    root = bundled_root()
    if root is None or not getattr(sys, "frozen", False):
        return None
    cand = root / "engines"
    if cand.is_dir() and any(cand.glob("*.jar")):
        return cand
    return None


def load_settings() -> dict:
    """Read persisted desktop/user settings cleanly, returning safe defaults."""
    defaults = {
        "java_home": "",
        "engines_dir": "",
        "jobs": 0,
        "memory": "2g",
    }
    p = config_file()
    if not p.is_file():
        return defaults
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return defaults
    except Exception:
        return defaults
    out = dict(defaults)
    if isinstance(raw.get("java_home"), str):
        out["java_home"] = raw["java_home"].strip()
    if isinstance(raw.get("engines_dir"), str):
        out["engines_dir"] = raw["engines_dir"].strip()
    if isinstance(raw.get("jobs"), int) and raw["jobs"] >= 0:
        out["jobs"] = raw["jobs"]
    if isinstance(raw.get("memory"), str) and raw["memory"].strip():
        out["memory"] = raw["memory"].strip()
    return out


def save_settings(updates: dict) -> dict:
    """Persist validated user settings to ``config.json``."""
    cur = load_settings()
    if "java_home" in updates and isinstance(updates["java_home"], str):
        cur["java_home"] = updates["java_home"].strip()
    if "engines_dir" in updates and isinstance(updates["engines_dir"], str):
        cur["engines_dir"] = updates["engines_dir"].strip()
    if "jobs" in updates:
        try:
            j = int(updates["jobs"])
            if j >= 0:
                cur["jobs"] = j
        except (TypeError, ValueError):
            pass
    if "memory" in updates and isinstance(updates["memory"], str):
        mem = updates["memory"].strip()
        if mem:
            cur["memory"] = mem
    p = config_file()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(cur, indent=2, ensure_ascii=False))
    return cur


def load_recent(limit: int = 12) -> list[dict]:
    """Return recent workspaces/archives that still exist on disk."""
    p = recent_file()
    if not p.is_file():
        return []
    try:
        items = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            return []
    except Exception:
        return []
    kept: list[dict] = []
    seen: set[str] = set()
    for row in items:
        if not isinstance(row, dict):
            continue
        raw_path = row.get("path")
        if not isinstance(raw_path, str) or raw_path in seen:
            continue
        if Path(raw_path).exists():
            seen.add(raw_path)
            kept.append(row)
        if len(kept) >= limit:
            break
    return kept


def add_recent(path: Path | str, kind: str | None = None, limit: int = 12) -> list[dict]:
    """Record a target path at the front of ``recent.json``."""
    resolved = str(Path(path).resolve())
    p_obj = Path(resolved)
    inferred = kind or ("dir" if p_obj.is_dir() else "jar")
    entry = {
        "path": resolved,
        "name": p_obj.name,
        "kind": inferred,
        "opened_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    items = [r for r in load_recent(limit=limit) if r.get("path") != resolved]
    items.insert(0, entry)
    items = items[:limit]
    rf = recent_file()
    rf.parent.mkdir(parents=True, exist_ok=True)
    with rf.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(items, indent=2, ensure_ascii=False))
    return items


_ACTIVE_LOG_DIR: Path | None = None


def close_logger() -> None:
    """Close open file handlers on the desktop logger cleanly."""
    global _ACTIVE_LOG_DIR
    logger = logging.getLogger(_LOG_NAME)
    for h in list(logger.handlers):
        try:
            h.close()
        except Exception:
            pass
        logger.removeHandler(h)
    _ACTIVE_LOG_DIR = None


def get_logger() -> logging.Logger:
    """Return a UTF-8 rotating logger under the current user's logs directory."""
    global _ACTIVE_LOG_DIR
    logger = logging.getLogger(_LOG_NAME)
    ld = logs_dir()
    if logger.handlers and _ACTIVE_LOG_DIR == ld:
        return logger
    close_logger()
    logger.setLevel(logging.INFO)
    try:
        ld.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            ld / "desktop.log",
            maxBytes=1_000_000,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(handler)
        _ACTIVE_LOG_DIR = ld
    except OSError:
        pass
    return logger


def tail_log(max_lines: int = 400) -> str:
    """Return trailing lines from the desktop log if available."""
    lp = logs_dir() / "desktop.log"
    if not lp.is_file():
        return ""
    try:
        lines = lp.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])
    except OSError:
        return ""
