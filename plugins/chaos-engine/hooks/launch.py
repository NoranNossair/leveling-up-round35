#!/usr/bin/env python3
"""
Host hook launcher (#7667).

Host hook entries point here so a block returns only its reason, not an 11KB
inline polyglot. Finds guard.py by walking parents (and CLAUDE_PROJECT_DIR /
payload cwd), then runs it.
"""

from __future__ import annotations

import atexit
import errno
import json
import os
import pathlib
import re
import sys
import time

def _ce_loader_mod():
    try:
        from hooks import _part_loader
        return _part_loader
    except ImportError:
        _r = str(pathlib.Path(__file__).resolve().parents[1])
        if _r not in sys.path:
            sys.path.insert(0, _r)
        try:
            from hooks import _part_loader
            return _part_loader
        except ImportError:
            _h = str(pathlib.Path(__file__).resolve().parent)
            if _h not in sys.path:
                sys.path.insert(0, _h)
            import _part_loader
            return _part_loader


def _ce_load_module(module_name: str, path, *, cache: bool = False, check_mtime: bool = False):
    try:
        return _ce_loader_mod().load_module(module_name, path, cache=cache, check_mtime=check_mtime)
    except ImportError:
        import importlib.util

        resolved = pathlib.Path(path).resolve()
        spec = importlib.util.spec_from_file_location(module_name, resolved)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {resolved}")
        mod = importlib.util.module_from_spec(spec)
        _had = spec.name in sys.modules
        _prev = sys.modules.get(spec.name)
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            if _had:
                sys.modules[spec.name] = _prev
            else:
                sys.modules.pop(spec.name, None)
            raise
        return mod


HOOK_PAYLOAD_ENV = "CHAOS_ENGINE_HOOK_PAYLOAD"
HOOK_PYTHON_POINTER = ".chaos-engine-state/hook-python"
HOOK_PYTHON_FLOOR = (3, 14)

_CWD_UNAVAILABLE_PREFIX = "repository working directory unavailable"
CWD_UNAVAILABLE = (
    "repository working directory unavailable; restore the original mount or checkout, then retry"
)
GUARD_UNAVAILABLE = (
    "ChaosEngine guard unavailable; repair the original installation, then retry"
)
GUARD_TEMPORARILY_UNAVAILABLE = (
    "ChaosEngine guard temporarily unavailable while install rewrites the harness; "
    "retry shortly; do not repair from this child"
)
GUARD_SYMLINK = "ChaosEngine guard is a symlink; refuse to avoid escape"
PYTHON_UNAVAILABLE = "Python 3.14+ required for ChaosEngine hooks"

_CANDS = (
    ".chaos-engine/hooks/guard.py",
    "plugins/chaos-engine/hooks/guard.py",
    "chaos-engine/hooks/guard.py",
    "harness/hooks/guard.py",
)
_E_CODES = {
    errno.ENOENT,
    getattr(errno, "ESTALE", 116),
    getattr(errno, "ENOTCONN", 107),
}


_STOP_EVENT_NAMES = frozenset({"stop", "subagentstop", "agentstop", "afteragent"})
_CWD_WARN_EXIT0_EVENTS = _STOP_EVENT_NAMES | frozenset({
    "sessionstart",
    "posttooluse",
    "posttoolusefailure",
    "aftertool",
    "precompact",
    "postcompact",
    "notification",
    "instructionsloaded",
    "postinvocation",
})


def _is_cwd_unavailable(message: str) -> bool:
    return str(message or "").startswith(_CWD_UNAVAILABLE_PREFIX)


def _format_cwd_unavailable(cwd_hint: str = "", reason: str = "", project_dir: str = "") -> str:
    if not (cwd_hint or reason or project_dir):
        return CWD_UNAVAILABLE
    cwd_label = cwd_hint or "<getcwd failed>"
    reason_label = reason or "unavailable"
    proj_label = project_dir or "<unset>"
    return f"{CWD_UNAVAILABLE} (cwd={cwd_label!r}, reason={reason_label}, project_dir={proj_label!r})"


def _antigravity_deny_payload(message: str, event: str | None) -> dict[str, object]:
    ev = str(event or "").strip().casefold()
    if event == "PreInvocation":
        return {
            "injectSteps": [{"errorMessage": {"userMessage": message}}],
            "terminationBehavior": "terminate",
        }
    if ev in _STOP_EVENT_NAMES:
        if _is_cwd_unavailable(message):
            return {}
        return {"decision": "continue", "reason": message} if ev == "stop" else {"decision": "deny", "reason": message}
    if event in {"PostToolUse", "SessionStart", "PostInvocation"}:
        return {}
    return {"decision": "deny", "reason": message}


def _payload_event_name(data: str | None) -> str:
    try:
        parsed = json.loads(data or "{}")
    except (ValueError, TypeError):
        return ""
    if not isinstance(parsed, dict):
        return ""
    for key in ("hook_event_name", "hookEventName", "event_name", "event"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def deny(message: str, *, host: str | None = None, event: str | None = None) -> None:
    resolved_host = (host or os.environ.get("CHAOS_ENGINE_HOST", "")).strip().lower()
    resolved_event = event if event is not None else os.environ.get("CHAOS_ENGINE_HOOK_EVENT") or None
    ev_fold = str(resolved_event or "").strip().casefold()
    if _is_cwd_unavailable(message) and ev_fold in _CWD_WARN_EXIT0_EVENTS:
        print(message, file=sys.stderr)
        if resolved_host == "antigravity" or ev_fold in _STOP_EVENT_NAMES:
            print(json.dumps({}))
        else:
            print(json.dumps({"systemMessage": message}))
        raise SystemExit(0)
    if resolved_host == "antigravity":
        print(json.dumps(_antigravity_deny_payload(message, resolved_event)))
        raise SystemExit(0)
    # Codex treats exit 2 with empty stderr as a failed hook and runs the tool.
    print(message, file=sys.stderr)
    print(json.dumps({"decision": "block", "reason": message}))
    raise SystemExit(2)


def _self_host_checkout(root: pathlib.Path) -> pathlib.Path | None:
    """Return ``root/harness/hooks/guard.py`` when `root` is a top-level chaosengine-harness checkout (#906)."""
    try:
        guard = root / "harness" / "hooks" / "guard.py"
        if (root / "VERSION").is_file() and (root / "harness" / "tool.py").is_file() and guard.is_file():
            return guard
    except OSError:
        return None
    return None


def locate(start: pathlib.Path):
    for root in (start, *start.parents):
        if (self_guard := _self_host_checkout(root)) is not None:
            return root, self_guard
        for rel in _CANDS:
            if (root / rel).is_file():
                return root, root / rel
    return None


def _errno_label(err: OSError) -> str:
    code = getattr(err, "errno", None)
    if code is None:
        return type(err).__name__
    return errno.errorcode.get(code, f"errno {code}")


def _safe_probe_dir(candidate: pathlib.Path) -> tuple[bool, str]:
    try:
        if not candidate.exists():
            return False, "ENOENT"
        if not candidate.is_dir():
            return False, "ENOTDIR"
        return True, ""
    except OSError as error:
        if error.errno in _E_CODES or error.errno == getattr(errno, "ENOTDIR", 20):
            return False, _errno_label(error)
        raise


def _cwd_fallback_candidates(data: str | None) -> list[str]:
    candidates: list[str] = []
    for env_key in ("CLAUDE_PROJECT_DIR", "GEMINI_PROJECT_DIR"):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidates.append(val)
    if data:
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = {}
        if isinstance(parsed, dict):
            raw_cwd = parsed.get("cwd")
            if isinstance(raw_cwd, str) and raw_cwd.strip():
                candidates.append(raw_cwd.strip())
            workspaces = parsed.get("workspacePaths")
            if isinstance(workspaces, list):
                for ws in workspaces:
                    if isinstance(ws, str) and ws.strip():
                        candidates.append(ws.strip())
    return candidates


def usable_cwd(
    data: str | None = None,
    *,
    host: str | None = None,
    event: str | None = None,
) -> pathlib.Path:
    cwd_hint = ""
    cwd_reason = ""
    try:
        start = pathlib.Path.cwd()
    except OSError as error:
        if error.errno in _E_CODES:
            cwd_reason = _errno_label(error)
            start = None
        else:
            raise
    if start is not None:
        ok, reason = _safe_probe_dir(start)
        if ok:
            return start
        cwd_hint = str(start)
        cwd_reason = reason
    for raw_candidate in _cwd_fallback_candidates(data):
        candidate = pathlib.Path(raw_candidate)
        ok, reason = _safe_probe_dir(candidate)
        if ok:
            return candidate
        if not cwd_hint:
            cwd_hint = raw_candidate
        if not cwd_reason:
            cwd_reason = reason
    proj_hint = (
        os.environ.get("CLAUDE_PROJECT_DIR", "").strip()
        or os.environ.get("GEMINI_PROJECT_DIR", "").strip()
    )
    deny(
        _format_cwd_unavailable(cwd_hint=cwd_hint, reason=cwd_reason, project_dir=proj_hint),
        host=host,
        event=event,
    )
    raise AssertionError("unreachable")


def read_payload(event: str | None) -> str | None:
    data = None
    src = os.environ.pop(HOOK_PAYLOAD_ENV, "")
    if src:
        try:
            data = pathlib.Path(src).read_bytes().decode("utf-8", "replace").lstrip(chr(65279))
        except OSError:
            data = None  # payload path unreadable; fall through to stdin
    if event is not None and data is None:
        try:
            data = sys.stdin.buffer.read().decode("utf-8", "replace").lstrip(chr(65279))
        except OSError:
            data = ""  # stdin unavailable; treat as empty payload
    return data


def find_guard(data: str | None, *, host: str | None = None, event: str | None = None):
    try:
        found = locate(usable_cwd(data, host=host, event=event))
    except OSError as error:
        if error.errno in _E_CODES:
            deny(_format_cwd_unavailable(reason=_errno_label(error)), host=host, event=event)
        raise
    if found is not None:
        base, path = found
        try:
            if path.is_symlink():
                deny(GUARD_SYMLINK)
        except OSError:
            pass
        return found, data
    hints = [os.environ.get("CLAUDE_PROJECT_DIR", "")]
    try:
        if data is None:
            data = sys.stdin.buffer.read().decode("utf-8", "replace").lstrip(chr(65279))
        parsed = json.loads(data or "{}")
        if isinstance(parsed, dict):
            hints.append(str(parsed.get("cwd") or ""))
            workspaces = parsed.get("workspacePaths")
            if isinstance(workspaces, list):
                for ws in workspaces:
                    if isinstance(ws, str) and ws.strip():
                        hints.append(ws)
            ti = parsed.get("tool_input") or parsed.get("toolInput")
            if isinstance(ti, dict):
                for key in ("file_path", "path", "TargetFile", "AbsolutePath", "target_directory"):
                    val = ti.get(key)
                    if isinstance(val, str) and val.strip():
                        hints.append(val.strip())
    except (OSError, ValueError, AttributeError):
        pass  # bad/missing payload cwd hint; keep walking CLAUDE_PROJECT_DIR only
    for hint in filter(None, hints):
        try:
            found = locate(pathlib.Path(hint))
        except OSError:
            found = None  # unreadable hint path; try the next hint
        if found is not None:
            _base, path = found
            try:
                if path.is_symlink():
                    deny(GUARD_SYMLINK)
            except OSError:
                pass
            return found, data
    return None, data


def installing(start: pathlib.Path) -> bool:
    for root in (start, *start.parents):
        try:
            if (root / ".chaos-engine.transaction.json").is_file():
                return True
            if (root / ".chaos-engine.backup.next").exists():
                return True
            if next(root.glob(".chaos-engine-stage-*"), None) is not None:
                return True
        except OSError:
            pass  # transient FS errors while probing install markers
    return False


def wait_budget_s() -> float:
    raw = os.environ.get("CHAOS_ENGINE_GUARD_WAIT_MS", "60000")
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = 60000.0
    if value != value:
        value = 60000.0
    return max(0.0, min(value, 600000.0)) / 1000.0


def wait_for_guard(data: str | None, *, host: str | None = None, event: str | None = None):
    start = usable_cwd(data, host=host, event=event)
    if not installing(start):
        return None, data
    deadline = time.monotonic() + wait_budget_s()
    found = None
    while found is None and time.monotonic() < deadline:
        time.sleep(0.2)
        try:
            found = locate(usable_cwd(data, host=host, event=event))
        except OSError as error:
            if error.errno in _E_CODES:
                deny(_format_cwd_unavailable(reason=_errno_label(error)), host=host, event=event)
            raise
        if found is not None:
            base, path = found
            try:
                if path.is_symlink():
                    deny(GUARD_SYMLINK)
            except OSError:
                pass
        if found is None:
            for hint in filter(
                None,
                [os.environ.get("CLAUDE_PROJECT_DIR", ""), os.environ.get("GEMINI_PROJECT_DIR", "")],
            ):
                try:
                    found = locate(pathlib.Path(hint))
                except OSError:
                    found = None  # unreadable env hint during wait
                if found is not None:
                    break
    return found, data


def _payload_tool_name(ev: dict) -> str:
    tool = ev.get("tool_name") or ev.get("toolName")
    if not tool and isinstance(ev.get("toolCall"), dict):
        tool = ev["toolCall"].get("name")
    return str(tool or "")


def _payload_session_id(payload: dict) -> str:
    value = (
        payload.get("session_id")
        or payload.get("sessionId")
        or payload.get("conversation_id")
        or payload.get("conversationId")
        or ""
    )
    return str(value)


def _payload_tool_call_id(payload: dict) -> str:
    value = (
        payload.get("tool_use_id")
        or payload.get("toolUseId")
        or payload.get("tool_call_id")
        or ""
    )
    if not value and isinstance(payload.get("toolCall"), dict):
        value = payload["toolCall"].get("id") or ""
    return str(value)


_REGEX_META = frozenset(".^$*+?{}[]\\|()")

def _tool_matches_policy(entries: list[str], tool: str) -> bool:
    folded = tool.casefold()
    regex_parts: list[str] = []
    for item in entries:
        if not any(ch in _REGEX_META for ch in item):
            if folded == item.casefold():
                return True
        else:
            regex_parts.append(item)
    if not regex_parts:
        return False
    return bool(re.fullmatch("(?:" + "|".join(regex_parts) + ")", tool, re.I))

def apply_matchers(
    path: pathlib.Path,
    data: str | None,
    event: str | None,
    parsed_ev: dict | None = None,
) -> str | None:
    if parsed_ev is not None:
        ev = parsed_ev
    else:
        try:
            ev = json.loads(data or "{}")
        except ValueError:
            return data
    if not isinstance(ev, dict):
        return data
    if event is not None and not ev.get("hook_event_name") and not ev.get("hookEventName"):
        ev["hook_event_name"] = event
        data = json.dumps(ev)
    name = str(ev.get("hook_event_name") or ev.get("hookEventName") or "")
    tool = _payload_tool_name(ev)
    key = (
        "preventive"
        if name in ("PreToolUse", "preToolUse", "BeforeTool")
        else "observational"
        if name
        in (
            "PostToolUse",
            "postToolUse",
            "PostToolUseFailure",
            "postToolUseFailure",
            "AfterTool",
        )
        else ""
    )
    if not key:
        return data
    try:
        pol = json.loads((path.parent / "matchers.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pol = None  # matchers.json missing or invalid; do not filter tools
    if pol and isinstance(pol.get(key), list) and not _tool_matches_policy(pol[key], tool):
        if key == "preventive":
            _preventive_allow()
        print("{}")
        raise SystemExit(0)
    return data


def _preventive_allow() -> None:
    """Same allow JSON an unmatched PreToolUse already prints."""
    if os.environ.get("CHAOS_ENGINE_HOST", "").strip().lower() == "antigravity":
        print(json.dumps({"decision": "allow"}))
    else:
        print("{}")
    raise SystemExit(0)


def _fast_budget_note(data: str, cwd: pathlib.Path) -> str | None:
    """None when the read budget or a missing module says not to fast-allow.

    A string is the PostToolUse warning to print with the allow. Counting
    happens here because a fast Read does not start the guard.
    """
    budget_path = pathlib.Path(__file__).resolve().parents[1] / "runtime" / "context_budget.py"
    if not budget_path.is_file():
        return ""
    import importlib.util

    try:
        module = _ce_load_module("ce_fast_read_budget", budget_path)
        payload = json.loads(data)
    except (OSError, json.JSONDecodeError, UnicodeError, ImportError, SyntaxError):
        return ""
    if not isinstance(payload, dict):
        return None
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool_input = payload.get("tool_input") or payload.get("toolInput") or {}
    session = str(payload.get("session_id") or payload.get("sessionId") or "")
    raw_cwd = payload.get("cwd")
    project_dir = pathlib.Path(str(raw_cwd)) if isinstance(raw_cwd, str) and raw_cwd.strip() else cwd
    if module.product_read_block_reason(session, tool_name, tool_input, root=project_dir):
        return None
    return module.product_read_post_note(session, tool_name, tool_input, root=project_dir)


def _fast_handled(data: str | None, cwd: pathlib.Path) -> bool:
    """True when fast_path allows this Read before guard parts load (#554)."""
    if not data:
        return False
    path = pathlib.Path(__file__).resolve().with_name("fast_path.py")
    if not path.is_file():
        return False
    import importlib.util

    try:
        mod = _ce_load_module("_ce_launch_fast_path", path)
    except (OSError, SyntaxError, ImportError):
        return False
    handled = getattr(mod, "handled", None)
    if not (callable(handled) and handled(data, cwd)):
        return False
    note = _fast_budget_note(data, cwd)
    if note is None:
        return False
    _fast_handled.note = note
    return True


_HOOK_NOTE = {"done": False, "event": "", "started": 0.0}


def note_hook_time() -> None:
    """Append one content-free timing line. A write error does not change the decision."""
    # User layer must not stamp a project checkout (coexistence: project wins).
    if os.environ.get("CHAOS_ENGINE_HOOK_LAYER") == "user":
        return
    if _HOOK_NOTE["done"]:
        return
    _HOOK_NOTE["done"] = True
    started = _HOOK_NOTE["started"]
    if not started:
        return
    try:
        root = _project_root(pathlib.Path.cwd(), None)
    except OSError:
        return
    if root is None:
        return
    record_hook_time(root, _HOOK_NOTE["event"] or "unknown", (time.perf_counter() - started) * 1000.0)


_USER_PATHS_LAUNCH_MOD = None


def _user_paths_launch():
    global _USER_PATHS_LAUNCH_MOD
    if _USER_PATHS_LAUNCH_MOD is not None:
        return _USER_PATHS_LAUNCH_MOD
    here = pathlib.Path(__file__).resolve()
    candidates = [
        here.parents[1] / "runtime" / "user_paths.py",
        here.parents[2] / "harness" / "runtime" / "user_paths.py" if len(here.parents) > 2 else None,
        _user_data_dir() / "current" / "runtime" / "user_paths.py",
    ]
    for cand in candidates:
        if cand is not None and cand.is_file():
            try:
                mod = _ce_load_module("_ce_user_paths_launch", cand, cache=True)
                _USER_PATHS_LAUNCH_MOD = mod
                return mod
            except Exception:
                continue
    return None


def _workspace_state_dir(root: pathlib.Path) -> pathlib.Path:
    base = root if isinstance(root, pathlib.Path) else pathlib.Path(root)
    if (base / ".chaos-engine").is_dir() or (base / "harness" / "tool.py").is_file() or (base / ".chaos-engine-state").is_dir():
        return base / ".chaos-engine-state"
    mod = _user_paths_launch()
    if mod is not None and hasattr(mod, "workspace_state_dir"):
        try:
            return mod.workspace_state_dir(base)
        except Exception:
            pass
    return base / ".chaos-engine-state"


def record_hook_time(root: pathlib.Path, event: str, elapsed_ms: float) -> None:
    path = _workspace_state_dir(root) / "hook-time.jsonl"
    line = json.dumps(
        {"event": event or "unknown", "ms": round(float(elapsed_ms), 3)},
        separators=(",", ":"),
    )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        return


def read_hook_time(root: pathlib.Path) -> dict[str, object]:
    """Sum the session hook counter. Missing file is zero, not an error."""
    path = _workspace_state_dir(root) / "hook-time.jsonl"
    total_ms = 0.0
    count = 0
    by_event: dict[str, dict[str, float]] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        event = str(item.get("event") or "unknown")
        try:
            elapsed = float(item.get("ms") or 0.0)
        except (TypeError, ValueError):
            continue
        total_ms += elapsed
        count += 1
        bucket = by_event.setdefault(event, {"invocations": 0, "milliseconds": 0.0})
        bucket["invocations"] += 1
        bucket["milliseconds"] += elapsed
    return {"invocations": count, "milliseconds": total_ms, "by_event": by_event}


def _overlay_roots(path: pathlib.Path) -> list[str]:
    resolved = path.resolve()
    overlay = resolved.parents[1]
    roots = [str(overlay)]
    if not (overlay / "runtime").is_dir() and len(resolved.parents) > 2:
        harness_dir = resolved.parents[2] / "harness"
        if (harness_dir / "runtime").is_dir():
            roots.append(str(harness_dir))
    return roots


def _windows_hook_exit(argv: list[str], payload: bytes | None) -> int:
    """Windows cannot os.execv: the parent returns 0 and drops hook stdout."""
    import importlib.util

    sibling = pathlib.Path(__file__).resolve().with_name("win_hook.py")
    module = _ce_load_module("ce_win_hook", sibling)
    return int(module.run(argv, payload))


def _is_windows_store_python_stub(candidate: str) -> bool:
    return "\\microsoft\\windowsapps\\" in candidate.replace("/", "\\").lower()


def _safe_home() -> pathlib.Path | None:
    try:
        home = _ce_loader_mod().safe_home()
        return pathlib.Path(home) if home is not None else None
    except ImportError:
        for key in ("CHAOS_ENGINE_USER_HOME", "HOME", "USERPROFILE"):
            val = os.environ.get(key, "").strip()
            if val:
                return pathlib.Path(val)
        if os.name == "nt":
            drive = os.environ.get("HOMEDRIVE", "").strip()
            hpath = os.environ.get("HOMEPATH", "").strip()
            if drive and hpath:
                return pathlib.Path(drive + hpath)
        return None


def _python_pointer_paths(base: pathlib.Path | None) -> list[pathlib.Path]:
    home = _safe_home()
    state_env = os.environ.get("CHAOS_ENGINE_STATE_DIR", "").strip()
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    ptrs: list[pathlib.Path] = ([_workspace_state_dir(base) / "hook-python"] if base is not None else [])
    if state_env:
        ptrs.append(pathlib.Path(state_env) / "hook-python")
    if xdg_state:
        ptrs.append(pathlib.Path(xdg_state) / "chaos-engine" / "hook-python")
    if home is not None:
        ptrs.append(home / ".local" / "state" / "chaos-engine" / "hook-python")
        if sys.platform == "darwin":
            ptrs.append(home / "Library" / "Application Support" / "chaos-engine" / "state" / "hook-python")
    if local_app:
        ptrs.append(pathlib.Path(local_app) / "chaos-engine" / "state" / "hook-python")
    return ptrs


def _candidate_pythons(base: pathlib.Path | None = None) -> list[str]:
    """Candidate Python 3.14+ interpreters across pointers and managed roots (#720)."""
    import shutil

    found: list[str] = []
    seen: set[str] = set()
    for ptr in _python_pointer_paths(base):
        try:
            raw = ptr.read_text(encoding="utf-8").strip() if ptr.is_file() and not ptr.is_symlink() else ""
        except OSError:
            raw = ""
        if raw and raw not in seen and not _is_windows_store_python_stub(raw) and pathlib.Path(raw).is_file():
            seen.add(raw); found.append(raw)
    home = _safe_home()
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    share = pathlib.Path(xdg_data) if xdg_data else (home / ".local" / "share" if home is not None else None)
    bdirs = ([share / "chaos-engine" / "bin"] if share else []) + ([home / ".local" / "bin"] if home else [])
    roots = [share / "chaos-engine" / "python"] if share else []
    if uv_py := os.environ.get("UV_PYTHON_INSTALL_DIR", "").strip():
        roots.insert(0, pathlib.Path(uv_py))
    if local_app:
        bdirs.extend([pathlib.Path(local_app) / "chaos-engine" / "bin", pathlib.Path(local_app) / "ce" / "bin"])
        roots.extend([pathlib.Path(local_app) / "chaos-engine" / "python", pathlib.Path(local_app) / "ce" / "py"])
    if sys.platform == "darwin":
        bdirs.extend([pathlib.Path("/opt/homebrew/bin"), pathlib.Path("/usr/local/bin")])
    exes = ("python3.14", "python3", "python", "python.exe")
    cands = [b / e for b in bdirs for e in exes] + [m for rd in roots if rd.is_dir() for e in ("python.exe", "python3", "python") for pat in (e, f"*/{e}", f"*/*/{e}") for m in sorted(rd.glob(pat))]
    for raw in [str(c) for c in cands] + [w for cmd in ("python3.14", "python3", "python") if (w := shutil.which(cmd))]:
        if raw not in seen and not _is_windows_store_python_stub(raw) and pathlib.Path(raw).is_file():
            seen.add(raw); found.append(raw)
    return found


def _usable_python_314(executable: str) -> bool:
    if not executable or _is_windows_store_python_stub(executable):
        return False
    try:
        if os.path.realpath(executable) == os.path.realpath(sys.executable):
            return sys.version_info >= HOOK_PYTHON_FLOOR
        return os.spawnv(os.P_WAIT, executable, [executable, "-c", "import sys;p=sys.executable.lower().replace('/','\\\\');raise SystemExit(1 if ('\\\\microsoft\\\\windowsapps\\\\' in p or sys.version_info<(3,14)) else 0)"]) == 0  # nosec B603
    except OSError:
        return False


def _find_python_314(base: pathlib.Path | None = None) -> str | None:
    return next((c for c in _candidate_pythons(base) if _usable_python_314(c)), None)


def _reexec_with_python(py: str, argv: list[str], data: str | None = None, extra_pythonpath: list[str] | tuple[str, ...] = ()) -> None:
    import tempfile

    if extra_pythonpath:
        parts = [i for i in os.environ.get("PYTHONPATH", "").split(os.pathsep) if i]
        for r in reversed(extra_pythonpath):
            if r not in parts:
                parts.insert(0, r)
        os.environ["PYTHONPATH"] = os.pathsep.join(parts)
    os.environ["CHAOS_ENGINE_REEXEC_PY"] = os.path.realpath(py)
    note_hook_time()
    if os.name == "nt":
        raise SystemExit(_windows_hook_exit([py, *argv], data.encode("utf-8") if data is not None else None))
    if data is not None:
        tmp = tempfile.TemporaryFile(); tmp.write(data.encode("utf-8")); tmp.flush(); tmp.seek(0); os.dup2(tmp.fileno(), 0)
    os.execv(py, [py, *argv])  # nosec B606 - resolved managed python + fixed entrypoint


def _safe_cwd() -> pathlib.Path | None:
    try:
        return pathlib.Path.cwd()
    except OSError:
        return None


def run_guard(base: pathlib.Path, path: pathlib.Path, data: str | None, *, cwd: pathlib.Path | None = None) -> None:
    if os.environ.get("CE_HOOK_DAEMON") == "1" and data:
        daemon_path = path.with_name("hook_daemon.py")
        if daemon_path.is_file():
            try:
                import importlib.util as _ilu

                dmod = _ce_load_module("_ce_hook_daemon_launch", daemon_path)
                res = dmod.dispatch_via_daemon(
                    data,
                    cwd=cwd or _safe_cwd() or base,
                    host=os.environ.get("CHAOS_ENGINE_HOST", ""),
                    event=os.environ.get("CHAOS_ENGINE_HOOK_EVENT", ""),
                )
                if res is not None:
                    code, out, err = res
                    if out:
                        sys.stdout.write(out)
                    if err:
                        sys.stderr.write(err)
                    raise SystemExit(code)
            except SystemExit:
                raise
            except Exception:
                pass
    overlay_roots = _overlay_roots(path)
    ptr = _workspace_state_dir(base) / "hook-python"
    if not ptr.is_file():
        ptr = base / HOOK_PYTHON_POINTER
    try:
        py = ptr.read_text(encoding="utf-8").strip() if ptr.is_file() else ""
        if (not py or not os.path.isfile(py) or _is_windows_store_python_stub(py)) and sys.version_info < HOOK_PYTHON_FLOOR:
            py = _find_python_314(base) or ""
        # Already the pointer target: a second execv is another interpreter start (#550).
        if py and os.path.isfile(py) and os.path.realpath(py) != os.path.realpath(sys.executable):
            _reexec_with_python(py, [str(path)], data=data, extra_pythonpath=overlay_roots)
    except OSError as error:
        if error.errno in _E_CODES:
            deny(_format_cwd_unavailable(reason=_errno_label(error)))
        raise
    for r in reversed(overlay_roots):
        if r not in sys.path:
            sys.path.insert(0, r)
    if data is not None:
        import io

        sys.stdin = io.StringIO(data)
    try:
        main_globals = {"__name__": "__main__", "__file__": str(path), "__package__": None}
        exec(compile(path.read_bytes(), str(path), "exec"), main_globals)  # noqa: S102 - guard entry, not a part shim
    except OSError as error:
        if error.errno in _E_CODES:
            deny(_format_cwd_unavailable(reason=_errno_label(error)))
        raise


def _overlay_module():
    import importlib.util

    here = pathlib.Path(__file__).resolve()
    overlay = here.parent.parent
    candidates = [
        overlay / "runtime" / "worktree_overlay.py",
        overlay / "worktree_overlay.py",
    ]
    try:
        start = pathlib.Path.cwd()
    except OSError:
        start = here.parent
    for root in (start, *list(start.parents)[:8]):
        candidates.append(root / "chaos-engine" / "runtime" / "worktree_overlay.py")
        candidates.append(root / "chaos-engine" / "worktree_overlay.py")
        candidates.append(root / "runtime" / "worktree_overlay.py")
        if (root / ".git").exists():
            break
    seen: set[str] = set()
    for path in candidates:
        key = str(path)
        if key in seen or not path.is_file():
            seen.add(key)
            continue
        seen.add(key)
        module = _ce_load_module("chaos_engine_worktree_overlay_launch", path)
        return module
    return None


def seed_delegate_hooks_if_guard_missing(start: pathlib.Path) -> None:
    """Copy the primary guard when this checkout has none beside the launcher.

    A fresh linked worktree has no ``.chaos-engine/hooks``. Never write a stub.
    """
    try:
        origin = pathlib.Path(start).resolve()
    except OSError:
        return
    session = origin
    for root in (origin, *origin.parents):
        if any(
            (root / rel).is_file() and not (root / rel).is_symlink()
            for rel in (".chaos-engine/hooks/guard.py", "harness/hooks/guard.py")
        ):
            return
        if (root / ".git").exists():
            session = root
            break
    else:
        return
    module = _overlay_module()
    if module is None:
        return
    session = module.checkout_root(session)
    if any(
        (session / rel).is_file() and not (session / rel).is_symlink()
        for rel in (".chaos-engine/hooks/guard.py", "harness/hooks/guard.py")
    ):
        return
    primary = module.primary_checkout(session)
    if primary is None:
        return
    try:
        module.ensure_delegate_hooks(primary, session)
    except (OSError, RuntimeError):
        return


_RUNTIME_MOD_CACHE: dict[str, object] = {}


def _load_runtime_helper(module_name: str):
    if module_name in _RUNTIME_MOD_CACHE:
        return _RUNTIME_MOD_CACHE[module_name]
    import importlib.util

    here = pathlib.Path(__file__).resolve()
    candidates: list[pathlib.Path] = [here.parents[1] / "runtime" / f"{module_name}.py"]
    raw_payload = os.environ.get("CHAOS_ENGINE_USER_PAYLOAD", "").strip()
    if raw_payload:
        candidates.append(pathlib.Path(raw_payload) / "runtime" / f"{module_name}.py")
    data_root = _user_data_dir()
    receipt_path = data_root / "user-receipt.json"
    if receipt_path.is_file() and not receipt_path.is_symlink():
        try:
            rec = json.loads(receipt_path.read_text(encoding="utf-8"))
            commit = str((rec if isinstance(rec, dict) else {}).get("commit") or "").strip()
            if commit:
                candidates.append(data_root / "payload" / commit / "runtime" / f"{module_name}.py")
        except (OSError, ValueError):
            pass
    try:
        cwd = pathlib.Path.cwd()
        candidates.append(cwd / "harness" / "runtime" / f"{module_name}.py")
        candidates.append(cwd / ".chaos-engine" / "runtime" / f"{module_name}.py")
    except OSError:
        pass
    for cand in candidates:
        try:
            if cand.is_file() and not cand.is_symlink():
                mod = _ce_load_module(f"_ce_launch_{module_name}", cand)
                _RUNTIME_MOD_CACHE[module_name] = mod
                return mod
        except Exception:
            continue
    _RUNTIME_MOD_CACHE[module_name] = None
    return None


def _hooks_kill_switched(host: str) -> str:
    if os.environ.get("CE_HOOKS_DISABLED", "").strip().lower() in {"1", "true", "yes", "on"}:
        return "env.CE_HOOKS_DISABLED"
    env_flag = os.environ.get("CHAOS_ENGINE_HOOKS", "").strip().lower()
    if env_flag in {"off", "0", "false"}:
        return "env.CHAOS_ENGINE_HOOKS"
    data_root = _user_data_dir()
    if (data_root / "hooks.disabled").is_file():
        return "sentinel.hooks.disabled"
    norm = _HOST_ALIASES.get(host, host).strip().lower()
    if norm and (data_root / f"hooks.disabled.{norm}").is_file():
        return f"sentinel.hooks.disabled.{norm}"
    return ""


def _resolve_and_export_identity(host: str, data: str | None, layer: str | None):
    si = _load_runtime_helper("session_identity")
    if si is None:
        return None
    try:
        payload = json.loads(data or "{}")
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    state_root = si.default_state_dir(os.environ)
    res = si.resolve_identity(payload, host=host, env=os.environ, state_root=state_root)
    os.environ["CHAOS_ENGINE_RESOLVED_IDENTITY"] = res.encoded
    audit = _load_runtime_helper("identity_audit")
    if audit is not None:
        contracts = si.load_host_identity_contracts()
        rel = str((contracts.get(host) or {}).get("reliability") or "") or None
        policy = audit.effective_identity_policy(
            host=host,
            layer=layer or "project",
            state_root=state_root,
            data_root=_user_data_dir(),
            env=os.environ,
            reliability=rel,
        )
        os.environ["CHAOS_ENGINE_EFFECTIVE_IDENTITY_POLICY"] = policy
    return res


def append_hook_trace(host: str, data: str | None, event: str | None, resolved=None) -> None:
    """Append one content-free line when CE_HOOK_TRACE is a file path.

    The line is host, native event, session id, tool-call id, pid, tier, and source.
    Prompt text and tool arguments are never written. A write error is ignored.
    """
    path = os.environ.get("CE_HOOK_TRACE", "").strip()
    if not path:
        return
    try:
        payload = json.loads(data or "{}")
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    session = _payload_session_id(payload)
    tool_call = _payload_tool_call_id(payload)
    native = payload.get("hook_event_name") or payload.get("hookEventName") or event or ""
    tier = getattr(resolved, "tier", "") or ("T0" if session else "none")
    source = getattr(resolved, "source", "") or ("payload" if session else "none")
    line = f"{host}\t{native}\t{session}\t{tool_call}\t{os.getpid()}\t{tier}\t{source}\n"
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        return


_HOST_ALIASES = {"agy": "antigravity"}


def _launch_options(argv: list[str]) -> tuple[str, str | None, str | None]:
    if len(argv) < 2 or not re.fullmatch(r"[a-z0-9-]+", argv[1] or ""):
        deny("ChaosEngine launch.py requires host name (e.g. claude)")
    host = _HOST_ALIASES.get(argv[1], argv[1])
    event = None
    layer = None
    index = 2
    while index < len(argv):
        item = argv[index]
        if item == "--layer" and index + 1 < len(argv):
            layer = argv[index + 1]
            index += 2
            continue
        if event is None:
            if not re.fullmatch(r"[A-Za-z]+", item):
                deny("ChaosEngine launch.py event must be alphanumeric")
            event = item
        index += 1
    if layer is None:
        layer = os.environ.get("CHAOS_ENGINE_HOOK_LAYER", "project")
    return host, event, layer


_HOST_HOOK_FILES = {
    "grok": pathlib.Path(".grok/hooks/lifecycle.json"),
    "claude": pathlib.Path(".claude/settings.json"),
    "codex": pathlib.Path(".codex/hooks.json"),
    "cursor": pathlib.Path(".cursor/hooks.json"),
    "copilot": pathlib.Path(".github/hooks/chaos-engine.json"),
    "gemini": pathlib.Path(".gemini/settings.json"),
    "opencode": pathlib.Path(".opencode/plugins"),
    "antigravity": pathlib.Path(".agents/hooks.json"),
}


def _host_hook_roots(start: pathlib.Path, data: str | None) -> list[pathlib.Path]:
    """Candidate workspace roots for the user layer: payload cwd, workspaces, env hints, cwd."""
    roots: list[pathlib.Path] = list(_payload_cwd_roots(start, data))
    for hint in (
        os.environ.get("CLAUDE_PROJECT_DIR", ""),
        os.environ.get("GEMINI_PROJECT_DIR", ""),
    ):
        if hint and hint.strip():
            roots.append(pathlib.Path(hint))
    unique: list[pathlib.Path] = []
    for root in roots:
        if root not in unique:
            unique.append(root)
    return unique


def _project_owns_host_hook(
    cwd: pathlib.Path,
    host: str,
    roots: list[pathlib.Path] | None = None,
) -> bool:
    """True when this tree already has a project launcher and that host's hook file."""
    relative = _HOST_HOOK_FILES.get(host)
    if relative is None:
        return False
    candidates = [cwd] if not roots else [*roots, cwd]
    for root in candidates:
        try:
            chain = (root, *root.parents)
        except OSError:
            continue
        for candidate in chain:
            try:
                if not (candidate / ".chaos-engine" / "hooks" / "launch.py").is_file():
                    continue
                owned = candidate / relative
                if owned.is_file() or owned.is_dir():
                    return True
            except OSError:
                continue
    return False


def _session_id(data: str | None) -> str:
    try:
        payload = json.loads(data or "{}")
    except ValueError:
        return ""
    if not isinstance(payload, dict):
        return ""
    session = _payload_session_id(payload)
    if isinstance(session, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", session):
        return session
    return ""


def _payload_cwd_roots(start: pathlib.Path, data: str | None) -> list[pathlib.Path]:
    roots: list[pathlib.Path] = [start]
    try:
        payload = json.loads(data or "{}")
    except ValueError:
        payload = {}
    if isinstance(payload, dict):
        raw_cwd = payload.get("cwd")
        if isinstance(raw_cwd, str) and raw_cwd.strip():
            roots.append(pathlib.Path(raw_cwd))
        workspaces = payload.get("workspacePaths")
        if isinstance(workspaces, list):
            for ws in workspaces:
                if isinstance(ws, str) and ws.strip():
                    roots.append(pathlib.Path(ws))
    return roots


def _project_root(start: pathlib.Path, data: str | None = None) -> pathlib.Path | None:
    for origin in _payload_cwd_roots(start, data):
        try:
            candidates = (origin, *origin.parents)
        except OSError:
            continue
        for candidate in candidates:
            try:
                if (candidate / ".chaos-engine" / "install.py").is_file():
                    return candidate
            except OSError:
                continue
    return None


def _note_project_layer(start: pathlib.Path, data: str | None) -> None:
    session = _session_id(data)
    root = _project_root(start, data)
    if not session or root is None:
        return
    path = _workspace_state_dir(root) / "sessions" / f"{session}.layer"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        path.write_text("project\n", encoding="utf-8")


def _user_should_defer(start: pathlib.Path, data: str | None) -> bool:
    session = _session_id(data)
    root = _project_root(start, data)
    if not session or root is None:
        return False
    return (_workspace_state_dir(root) / "sessions" / f"{session}.layer").is_file()


def _early_exit_ok(host: str, event: str | None) -> None:
    """Antigravity requires a JSON object on stdout (and decision on PreToolUse)."""
    if host == "antigravity":
        if event == "PreToolUse":
            print(json.dumps({"decision": "allow"}))
        else:
            print("{}")
    raise SystemExit(0)


def _defer_host_hook(host: str, event: str | None) -> None:
    """Project owns this host's hook: the user layer defers before any guard work."""
    if host == "antigravity" and event == "PreToolUse":
        print(json.dumps({"decision": "allow"}))
    else:
        sys.stdout.write("{}\n")
    raise SystemExit(0)


def _detect_invoking_host(env: dict[str, str] | None = None, payload: object = None) -> str:
    """Detect the host CLI running this hook from process env.

    Precedence 1-7 check host-specific session/event env vars. Never inspect
    CLAUDE_PROJECT_DIR (a guard-lookup path hint, not a host identity signal),
    ANTIGRAVITY_*, GEMINI_API_KEY, or CODEX_HOME.
    """
    del payload
    source = os.environ if env is None else env
    if source.get("GROK_HOOK_EVENT"):
        return "grok"
    if source.get("COPILOT_CLI") or any(
        key.startswith("GITHUB_COPILOT_") and source.get(key) for key in source
    ):
        return "copilot"
    if source.get("CODEX_THREAD_ID") or source.get("CODEX_SANDBOX"):
        return "codex"
    if source.get("CURSOR_TRACE_ID"):
        return "cursor"
    if source.get("CLAUDE_CODE_ENTRYPOINT"):
        return "claude"
    if source.get("OPENCODE_SESSION_ID") or source.get("OPENCODE_CLIENT"):
        return "opencode"
    if source.get("GEMINI_PROJECT_DIR"):
        return "gemini"
    return ""


def _foreign_host_guard(
    adapter: str,
    env: dict[str, str] | None = None,
    payload: object = None,
) -> bool:
    inferred = _detect_invoking_host(env, payload)
    normalized = _HOST_ALIASES.get(adapter, adapter)
    return bool(inferred) and inferred != normalized


def _foreign_user_host(adapter: str) -> bool:
    return _foreign_host_guard(adapter)


def _home_dir() -> pathlib.Path:
    home = _safe_home()
    if home is not None:
        return home
    temp_base = (
        os.environ.get("TMPDIR")
        or os.environ.get("TEMP")
        or os.environ.get("TMP")
        or ("C:\\Windows\\Temp" if os.name == "nt" else "/tmp")
    )
    return pathlib.Path(temp_base) / "chaos-engine-home"


def _user_data_dir() -> pathlib.Path:
    override = os.environ.get("CHAOS_ENGINE_USER_DIR", "").strip()
    if override:
        return pathlib.Path(override)
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA", "").strip()
        return (pathlib.Path(local) if local else _home_dir() / "AppData" / "Local") / "chaos-engine"
    if sys.platform == "darwin":
        return _home_dir() / "Library" / "Application Support" / "chaos-engine"
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    return (pathlib.Path(xdg) if xdg else _home_dir() / ".local" / "share") / "chaos-engine"


def _user_payload_guard():
    raw = os.environ.get("CHAOS_ENGINE_USER_PAYLOAD", "").strip()
    if raw:
        root = pathlib.Path(raw)
        guard = root / "hooks" / "guard.py"
        try:
            if guard.is_file():
                return root, guard
        except OSError as error:
            if error.errno in _E_CODES:
                deny(CWD_UNAVAILABLE)
    receipt_path = _user_data_dir() / "user-receipt.json"
    try:
        has_receipt = receipt_path.is_file() and not receipt_path.is_symlink()
    except OSError as error:
        if error.errno in _E_CODES:
            deny(CWD_UNAVAILABLE)
        has_receipt = False
    if has_receipt:
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            receipt = {}
        commit = str((receipt if isinstance(receipt, dict) else {}).get("commit") or "").strip()
        if commit:
            root = _user_data_dir() / "payload" / commit
            guard = root / "hooks" / "guard.py"
            try:
                if guard.is_file():
                    return root, guard
            except OSError as error:
                if error.errno in _E_CODES:
                    deny(CWD_UNAVAILABLE)
    return None


def _user_link_guard(start: pathlib.Path, data: str | None):
    """Resolve optional non-symlink `.chaos-engine-state/user-link.json` pointer (#655)."""
    for origin in _payload_cwd_roots(start, data):
        for candidate in (origin, *origin.parents):
            link = candidate / ".chaos-engine-state" / "user-link.json"
            try:
                if link.is_symlink():
                    deny(GUARD_SYMLINK)
                if not link.is_file():
                    continue
                doc = json.loads(link.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(doc, dict) and doc.get("scope") == "user":
                custom = str(doc.get("payload") or "").strip()
                if custom:
                    root = pathlib.Path(custom)
                    guard = root / "hooks" / "guard.py"
                    if guard.is_file() and not guard.is_symlink():
                        return root, guard
                return _user_payload_guard()
    return None


def _prepend_macos_path_if_needed() -> None:
    if sys.platform != "darwin":
        return
    existing = {p for p in os.environ.get("PATH", "").split(os.pathsep) if p}
    to_prepend = []
    for directory in ("/opt/homebrew/bin", str(pathlib.Path("~/.local/bin").expanduser())):
        if pathlib.Path(directory).is_dir() and directory not in existing:
            to_prepend.append(directory)
    if to_prepend:
        current = os.environ.get("PATH", "")
        os.environ["PATH"] = os.pathsep.join(to_prepend) + (os.pathsep + current if current else "")


def main(argv: list[str]) -> None:
    host, event, layer = _launch_options(argv)
    _HOOK_NOTE["done"] = False
    _HOOK_NOTE["event"] = event or ""
    _HOOK_NOTE["started"] = time.perf_counter()
    if not _HOOK_NOTE.get("registered"):
        atexit.register(note_hook_time)
        _HOOK_NOTE["registered"] = True
    os.environ["CHAOS_ENGINE_HOST"] = host
    os.environ["CHAOS_ENGINE_HOOK_LAYER"] = layer or "project"
    if event is not None:
        os.environ["CHAOS_ENGINE_HOOK_EVENT"] = event
    _prepend_macos_path_if_needed()
    data = read_payload(event)
    if sys.version_info < HOOK_PYTHON_FLOOR:
        try:
            probe_base = usable_cwd(data, host=host, event=event)
        except SystemExit:
            probe_base = None
        py314 = _find_python_314(probe_base)
        if py314 and os.path.realpath(py314) != os.path.realpath(sys.executable) and os.environ.get("CHAOS_ENGINE_REEXEC_PY") != os.path.realpath(py314):
            if data is None:
                try:
                    data = sys.stdin.buffer.read().decode("utf-8", "replace").lstrip(chr(65279))
                except OSError:
                    data = ""
            _reexec_with_python(py314, [str(pathlib.Path(__file__).resolve()), *argv[1:]], data=data)
        deny(PYTHON_UNAVAILABLE, host=host, event=event)
    if data is None:
        try:
            data = sys.stdin.buffer.read().decode("utf-8", "replace").lstrip(chr(65279))
        except OSError:
            data = ""
    if not event:
        inferred_event = _payload_event_name(data)
        if inferred_event:
            event = inferred_event
            os.environ["CHAOS_ENGINE_HOOK_EVENT"] = event
    trace_on = bool(os.environ.get("CE_HOOK_TRACE", "").strip())
    resolved_identity = _resolve_and_export_identity(host, data, layer) if trace_on else None
    if trace_on:
        append_hook_trace(host, data, event, resolved=resolved_identity)
    kill_reason = _hooks_kill_switched(host)
    if kill_reason:
        if resolved_identity is None:
            resolved_identity = _resolve_and_export_identity(host, data, layer)
        audit = _load_runtime_helper("identity_audit")
        si = _load_runtime_helper("session_identity")
        if audit is not None and si is not None:
            audit.append_health_event(
                state_root=si.default_state_dir(os.environ),
                host=host,
                event=event or "",
                tier=getattr(resolved_identity, "tier", "none"),
                source=kill_reason,
                policy=os.environ.get("CHAOS_ENGINE_EFFECTIVE_IDENTITY_POLICY", "degrade"),
                decision="allow",
                code="CE_HOOKS_DISABLED",
                raw_fields=getattr(resolved_identity, "raw_fields", ()),
                env_markers=getattr(resolved_identity, "env_markers", ()),
            )
        _early_exit_ok(host, event)
    if _foreign_host_guard(host, os.environ, data):
        _early_exit_ok(host, event)
    start = usable_cwd(data, host=host, event=event)
    if layer == "user" and _project_owns_host_hook(start, host, _host_hook_roots(start, data)):
        _defer_host_hook(host, event)
    if layer == "user" and _user_should_defer(start, data):
        _early_exit_ok(host, event)
    if layer != "user":
        _note_project_layer(start, data)
    try:
        has_local_guard = (start / ".chaos-engine" / "hooks" / "guard.py").is_file() or (start / "harness" / "hooks" / "guard.py").is_file()
    except OSError as error:
        if error.errno in _E_CODES:
            deny(_format_cwd_unavailable(cwd_hint=str(start), reason=_errno_label(error)), host=host, event=event)
        raise
    if not has_local_guard and not installing(start):
        try:
            seed_delegate_hooks_if_guard_missing(start)
        except (OSError, RuntimeError):
            pass  # seed refusal must not replace the guard deny below
    found, data = find_guard(data, host=host, event=event)
    if found is None:
        found, data = wait_for_guard(data, host=host, event=event)
    if found is None and layer == "user":
        found = _user_payload_guard()
    if found is None:
        found = _user_link_guard(start, data)
    if found is None and layer == "user":
        # Loaded in every workspace. No project guard and no user payload
        # means this directory is outside ChaosEngine, so do not deny.
        _early_exit_ok(host, event)
    if found is None:
        start = usable_cwd(data, host=host, event=event)
        deny(
            GUARD_TEMPORARILY_UNAVAILABLE if installing(start) else GUARD_UNAVAILABLE,
            host=host,
            event=event,
        )
    base, path = found
    data = apply_matchers(path, data, event)
    if _fast_handled(data, start):
        note = getattr(_fast_handled, "note", "")
        if note:
            print(json.dumps({"additionalContext": note}))
            raise SystemExit(0)
        _preventive_allow()
    if resolved_identity is None:
        _resolve_and_export_identity(host, data, layer)
    run_guard(base, path, data, cwd=start)


if __name__ == "__main__":
    main(sys.argv)
