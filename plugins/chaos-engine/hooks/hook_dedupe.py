"""Per-session and burst-window hook emission ledger. Fails open."""

from __future__ import annotations

import contextlib
import hashlib
import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

_T = TypeVar("_T")


def _ce_loader_mod():
    try:
        from hooks import _part_loader
        return _part_loader
    except ImportError:
        _r = str(Path(__file__).resolve().parents[1])
        if _r not in sys.path:
            sys.path.insert(0, _r)
        try:
            from hooks import _part_loader
            return _part_loader
        except ImportError:
            _h = str(Path(__file__).resolve().parent)
            if _h not in sys.path:
                sys.path.insert(0, _h)
            import _part_loader
            return _part_loader


def _ce_load_module(module_name: str, path, *, cache: bool = True, check_mtime: bool = True):
    return _ce_loader_mod().load_module(module_name, path, cache=cache, check_mtime=check_mtime)


_TTL_S = 600.0
_CAP = 64
_TOOL_EVENTS = frozenset({"PreToolUse", "PostToolUse"})
_START_EVENTS = frozenset({"SessionStart", "SubagentStart", "UserPromptSubmit"})


def _dedupe_path(project: Path) -> Path:
    helper = Path(__file__).resolve().parents[1] / "runtime" / "user_paths.py"
    if helper.is_file():
        module = _ce_load_module("ce_user_paths_hook_dedupe", helper)
        return module.workspace_state_dir(Path(project)) / "hook-dedupe.json"
    return Path(project) / ".chaos-engine-state" / "hook-dedupe.json"


def _atomic_io():
    helper = Path(__file__).resolve().parents[1] / "runtime" / "atomic_io.py"
    return _ce_load_module("ce_atomic_io_hook_dedupe", helper)


def _write(path: Path, payload: dict) -> None:
    text = json.dumps(payload, indent=None, sort_keys=True) + "\n"
    _atomic_io().atomic_write_text(path, text, fsync=False)


def _state_lock(path: Path):
    """Acquire cross-process advisory file lock via atomic_io.file_lock()."""
    return _atomic_io().file_lock(path)


def _update_rows(path: Path, mutator: Callable[[list[dict]], tuple[bool, list[dict], _T]]) -> _T:
    """Serialized read-modify-write helper for the hook-dedupe cache."""
    with _state_lock(path):
        rows: list[dict] = []
        if path.is_file():
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("rows"), list):
                rows = [row for row in loaded["rows"] if isinstance(row, dict)]
        changed, updated_rows, result = mutator(rows)
        if changed:
            _write(path, {"rows": updated_rows[-_CAP:]})
        return result


def _key(host: str, event_name: str, session_id: str | None, tool_call_id: str | None, digest: str, window_s: float) -> str:
    if event_name in _TOOL_EVENTS and tool_call_id:
        return f"{host}|{event_name}|{tool_call_id}"
    if event_name in _START_EVENTS and session_id:
        return f"{host}|{event_name}|{session_id}|{digest}"
    bucket = int(time.time() // window_s) if window_s else 0
    return f"{host}|{event_name}|{bucket}|{digest}"


def already_emitted(
    project: Path,
    *,
    host: str,
    event_name: str,
    session_id: str | None,
    tool_call_id: str | None,
    content_digest: str,
    window_s: float = 5.0,
    layer: str | None = None,
) -> bool:
    """Return True when this key was already emitted. Record it otherwise.

    ``layer`` records project and user separately. Project rows are not
    suppressed. A user row is suppressed only when the project row for the
    same key is already present, including a project SessionStart that had
    no session id.
    """
    if event_name in _TOOL_EVENTS and not tool_call_id:
        return False
    if event_name not in _TOOL_EVENTS and event_name not in _START_EVENTS:
        return False
    path = _dedupe_path(Path(project))
    now = time.time()
    key = _key(host, event_name, session_id or "", tool_call_id or "", content_digest, window_s)
    record_key = f"{layer}|{key}" if layer in {"user", "project"} else key

    def _mutate(rows: list[dict]) -> tuple[bool, list[dict], bool]:
        fresh = [row for row in rows if now - float(row.get("t") or 0) <= _TTL_S]
        seen = any(row.get("k") == record_key for row in fresh)
        project_seen = any(row.get("k") == f"project|{key}" for row in fresh)
        changed = False
        if not seen:
            fresh.append({"k": record_key, "t": now})
            changed = True
        if layer == "user":
            return changed, fresh, project_seen
        if layer == "project":
            return changed, fresh, False
        return changed, fresh, seen

    try:
        return _update_rows(path, _mutate)
    except (OSError, ValueError, TypeError):
        return False


def digest_of(payload: object) -> str:
    text = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
