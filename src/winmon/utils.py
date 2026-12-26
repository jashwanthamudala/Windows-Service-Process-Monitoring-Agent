"""Shared utility helpers for timestamps, paths, hashing, and safe JSON I/O."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Matches leading quoted path or unquoted executable path ending in .exe/.dll/.sys
_QUOTED_EXE_RE = re.compile(r'^\s*"([^"]+)"')
_UNQUOTED_EXE_RE = re.compile(r'^\s*([^\s"]+\.(?:exe|dll|sys|com|scr|bat|cmd|ps1))', re.IGNORECASE)
_ENV_VAR_PREFIX_RE = re.compile(r"^\\systemroot\\", re.IGNORECASE)
_SYSTEM32_PREFIX_RE = re.compile(r"^system32\\", re.IGNORECASE)
_EXTENDED_PREFIX_RE = re.compile(r"^\\\?\?\\")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def epoch_to_iso(ts: float | None) -> str | None:
    """Convert POSIX epoch seconds to UTC ISO-8601 string, or None."""
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return None


def get_host_summary() -> dict[str, Any]:
    """Return minimal, non-sensitive local platform metadata."""
    return {
        "os": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
    }


def normalize_path(path: str | None) -> str:
    """Normalize a Windows path for case-insensitive comparison without touching disk."""
    if not path:
        return ""
    cleaned = path.strip().strip('"')
    cleaned = _EXTENDED_PREFIX_RE.sub("", cleaned)
    cleaned = os.path.expandvars(cleaned)
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    cleaned = _ENV_VAR_PREFIX_RE.sub(lambda _: sys_root.rstrip("\\") + "\\", cleaned)
    if _SYSTEM32_PREFIX_RE.match(cleaned):
        cleaned = os.path.join(sys_root, cleaned)
    normalized = cleaned.replace("/", "\\").lower()
    if normalized.startswith("\\\\"):
        return "\\\\" + re.sub(r"\\{2,}", r"\\", normalized[2:])
    return re.sub(r"\\{2,}", r"\\", normalized)


def extract_executable_path(binary_path: str | None) -> str | None:
    """Extract the executable path from a Windows service ImagePath command line."""
    if not binary_path or not binary_path.strip():
        return None
    raw = binary_path.strip()
    match = _QUOTED_EXE_RE.match(raw)
    if match:
        return match.group(1).strip()
    match = _UNQUOTED_EXE_RE.match(raw)
    if match:
        return match.group(1).strip()
    # Fallback: split on first whitespace if it looks like a path
    token = raw.split(" ", 1)[0].strip('"')
    if "\\" in token or "/" in token or token.lower().endswith(".exe"):
        return token
    return None


def path_matches_any_prefix(path: str | None, prefixes: list[str]) -> str | None:
    """Return the first matching raw prefix if normalized path starts with it."""
    norm = normalize_path(path)
    if not norm:
        return None
    for prefix in prefixes:
        norm_prefix = normalize_path(prefix)
        if not norm_prefix:
            continue
        if norm == norm_prefix or norm.startswith(norm_prefix):
            return prefix
        # Ensure folder prefixes match boundary when trailing slash omitted
        if not norm_prefix.endswith("\\") and norm.startswith(norm_prefix + "\\"):
            return prefix
    return None


def compute_canonical_sha256(data: Any) -> str:
    """Compute a deterministic SHA-256 hex digest of JSON-serializable data."""
    payload = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_json_file(path: Path) -> Any:
    """Load and parse JSON from disk with explicit encoding and clear errors."""
    if not path.exists():
        raise FileNotFoundError(f"JSON file not found: {path}")
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON in {path}: {exc}") from exc


def write_json_atomic(path: Path, data: Any, indent: int = 2) -> None:
    """Atomically write JSON to disk using a sibling temp file in the target folder."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=indent, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def append_jsonl_line(path: Path, record: dict[str, Any]) -> None:
    """Append a single JSON object as one line to a JSONL file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False))
        fh.write("\n")


def find_project_root(start: Path | None = None) -> Path:
    """Locate project root containing `config/agent_config.json` or fallback to cwd."""
    candidates = []
    if start is not None:
        candidates.append(start.resolve())
    candidates.append(Path.cwd().resolve())
    candidates.append(Path(__file__).resolve().parents[2])
    for candidate in candidates:
        if (candidate / "config" / "agent_config.json").exists():
            return candidate
    return Path.cwd().resolve()


def resolve_project_path(base_dir: Path, target: str | Path) -> Path:
    """Resolve a relative path against the project root or keep an absolute path."""
    p = Path(target)
    return p if p.is_absolute() else (base_dir / p).resolve()
