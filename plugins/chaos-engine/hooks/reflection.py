#!/usr/bin/env python3
"""Portable task-scoped reflection state in the existing session ledger."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re

class _LazyPattern:
    """Compile this pattern on first use so other rule groups stay unbuilt."""

    __slots__ = ("_pattern", "_flags", "_compiled")

    def __init__(self, pattern, flags=0):
        self._pattern = pattern
        self._flags = flags
        self._compiled = None

    def _get(self):
        compiled = self._compiled
        if compiled is None:
            compiled = re.compile(self._pattern, self._flags)
            self._compiled = compiled
        return compiled

    def __getattr__(self, name):
        return getattr(self._get(), name)


import secrets
import shlex
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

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


def _ce_load_module(module_name: str, path, *, cache: bool = False, check_mtime: bool = False):
    return _ce_loader_mod().load_module(module_name, path, cache=cache, check_mtime=check_mtime)



SCHEMA_VERSION = 1
TRIGGERS = frozenset(
    {
        "second-failure",
        "repeated-fingerprint",
        "third-fix",
        "platform-disagreement",
        "review-repeat",
        "user-correction",
        "guard-repeat",
        "safety-incident",
        "scope-expansion",
        "premise-invalidated",
        "long-session-completion",
    }
)
DISPOSITIONS = frozenset(
    {"guidance-fixed", "issue-filed", "knowledge-recorded", "nothing-durable", "degraded"}
)
NON_ATTEMPT_REASONS = frozenset({"setup-error", "syntax-error", "capability-probe"})
_SAFE_TEXT = _LazyPattern(r"^[^\r\n\x00]{1,240}$")
# Machine-local filesystem paths only. "POST /upload/policies" is an HTTP
# route, and "user: the owner" is prose. Neither is a home directory.
_ABSOLUTE_PATH = _LazyPattern(
    r"(?i)(?:"
    r"[a-z]:[\\/][^\s]+"
    r"|\\\\[^\s\\/]+[\\/][^\s]+"
    r"|(?:^|[\s`\"'(=])/(?:home|users|tmp|var|media|mnt|private|root|opt|workspace)(?:[\\/]|\s|$)"
    r"|(?:^|[\s`\"'(=])~[\\/]"
    r"|\b(?:home|users|workspace)[\\/][^\s]+"
    r")"
)
_SECRET = _LazyPattern(
    r"(?i)(?:(?:password|secret|access[_-]?token|token|credential|api[_-]?key|"
    r"authorization)\s*(?:=|:)\s*\S+|bearer\s+\S+)"
)
_GITHUB_ISSUE_URL = _LazyPattern(r"https://github\.com/[^/]+/[^/]+/issues/[1-9]\d*")
# Distinct-fingerprint failures only count toward a third-fix checkpoint when
# they are recent. A long goal session collects unrelated failures over hours;
# they are not a stuck fix loop. Repeated fingerprints and explicit triggers
# still count for the whole window since the last receipt.
RECENT_FAILURE_WINDOW_SECONDS = 1800


def scope_session_id(session_id: str, agent_id: object = None) -> str:
    """Return root session identity or an isolated, non-reversible agent scope."""
    root = str(session_id or "").strip()
    if not root:
        return ""
    agent = str(agent_id or "").strip()
    if not agent:
        return root
    digest = hashlib.sha256(agent.encode("utf-8")).hexdigest()[:24]
    return f"{root}:agent:{digest}"


def ledger_location(session_id: str) -> tuple[Path, str]:
    """Resolve the external, session-hashed ledger path and its base-dir source."""
    key = hashlib.sha256(session_id.strip().encode("utf-8")).hexdigest()[:32]
    base = ""
    source = ""
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        candidate = os.environ.get(env_key, "")
        if candidate and os.path.isabs(candidate):
            base = candidate
            source = f"env:{env_key}"
            break
    if not base:
        if os.name == "nt":
            local = os.environ.get("LOCALAPPDATA", "").strip()
            if local:
                base = str(Path(local) / "Temp")
                source = "env:LOCALAPPDATA"
            else:
                base = str(Path.cwd())
                source = "cwd"
        else:
            # Avoid importing tempfile on hot hook allow path (#552: tempfile imports shutil).
            base = str(Path("/", "tmp"))
            source = "default:/tmp"
    return Path(base, "agent-session-ledger", f"{key}.json"), source


def ledger_path(session_id: str) -> Path:
    """Resolve the same external, session-hashed ledger used by guard.py."""
    return ledger_location(session_id)[0]


def append_entry(session_id: str, entry: dict) -> bool:
    if not isinstance(session_id, str) or not session_id.strip():
        return False
    path = ledger_path(session_id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n")
    except (OSError, TypeError, ValueError):
        return False
    return True


def _token_path(session_id: str) -> Path:
    return ledger_path(session_id).with_suffix(".token")


def _read_session_token(session_id: str) -> str | None:
    try:
        token = _token_path(session_id).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return token if len(token) >= 24 else None


def _ensure_session_token(session_id: str) -> str | None:
    if not isinstance(session_id, str) or not session_id.strip():
        return None
    existing = _read_session_token(session_id)
    if existing:
        return existing
    path = _token_path(session_id)
    token = secrets.token_urlsafe(24)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(token)
    except FileExistsError:
        return _read_session_token(session_id)
    except OSError:
        return None
    return token


def _session_hash(session_id: str) -> str:
    return hashlib.sha256(session_id.strip().encode("utf-8")).hexdigest()[:24]


def _checkpoint_digest(active: list[dict]) -> str:
    bindings = [
        {
            "kind": item.get("kind"),
            "failureId": item.get("failureId"),
            "fingerprint": item.get("fingerprint"),
            "trigger": item.get("trigger"),
        }
        for item in active
    ]
    return hashlib.sha256(
        json.dumps(bindings, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]


def _receipt_hash(session_id: str, entry: dict) -> str | None:
    token = _read_session_token(session_id)
    if token is None:
        return None
    payload = {key: value for key, value in entry.items() if key != "receiptHash"}
    return hmac.new(
        token.encode("utf-8"),
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _receipt_clears_active(session_id: str, entry: dict, active: list[dict]) -> bool:
    supplied_hash = entry.get("receiptHash")
    return bool(
        isinstance(supplied_hash, str)
        and hmac.compare_digest(supplied_hash, _receipt_hash(session_id, entry) or "")
        and entry.get("sessionHash") == _session_hash(session_id)
        and entry.get("checkpointDigest") == _checkpoint_digest(active)
    )


def entries(session_id: str) -> list[dict]:
    if not isinstance(session_id, str) or not session_id.strip():
        return []
    path = ledger_path(session_id)
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    found: list[dict] = []
    decoder = json.JSONDecoder()
    for line in lines:
        position = 0
        text = line.strip()
        while position < len(text):
            try:
                item, position = decoder.raw_decode(text, position)
            except ValueError:
                break
            if isinstance(item, dict):
                found.append(item)
            while position < len(text) and text[position] in " \t,":
                position += 1
    return found


def record_session_start(
    session_id: str, observed_at: str | None = None, *, estimated: bool = False
) -> str | None:
    token = _ensure_session_token(session_id)
    if token is None:
        return None
    if any(item.get("kind") == "session-start" for item in entries(session_id)):
        return token
    recorded = append_entry(
        session_id,
        {
            "schemaVersion": SCHEMA_VERSION,
            "kind": "session-start",
            "observedAt": observed_at or datetime.now(UTC).isoformat(),
            **({"estimated": True} if estimated else {}),
        },
    )
    return token if recorded else None


def _bounded_token(value: object, fallback: str = "unknown") -> str:
    raw = str(value or "").casefold()
    if _ABSOLUTE_PATH.search(raw) or _SECRET.search(raw):
        return "digest-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    rendered = re.sub(r"[^a-z0-9_.:-]+", "-", raw).strip("-")
    return rendered[:80] or fallback


_MISSING_TOOL_LINE = _LazyPattern(
    r"(?i)(?:^|\s)(?P<tool>[A-Za-z0-9_.+-]{1,64}): (?:command not found|not found)\s*$"
)
_ENOENT_QUOTED = _LazyPattern(
    r"(?i)No such file or directory: ['\"](?P<tool>[^'\"]+)['\"]"
)


def _command_tool(command: str) -> str:
    raw = str(command or "").strip()
    if not raw:
        return "tool"
    try:
        parts = shlex.split(raw, posix=True)
    except ValueError:
        parts = raw.split()
    index = 0
    while index < len(parts) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", parts[index] or ""):
        index += 1
    if index >= len(parts):
        return "tool"
    base = parts[index].replace("\\", "/").rstrip("/").split("/")[-1]
    return base or "tool"


def classify_env_unavailable(
    *,
    exit_code: object = None,
    stderr: object = "",
    errno_name: object = "",
    command: object = "",
) -> str | None:
    """Return the missing tool/mount cause when execution environment is unavailable.

    Exit 1 and exit 139 stay real attempts unless ENOTCONN/ESTALE mount
    disconnection is detected. Exit 127, ENOENT, ENOTCONN, ESTALE, and a short
    named missing-tool line are env-unavailable.
    """
    import errno as _errno

    text = str(stderr or "").strip()
    errno_str = str(errno_name or "").strip().upper()
    mount_codes = {
        "ENOTCONN",
        "ESTALE",
        "57",
        "70",
        "107",
        "116",
        str(getattr(_errno, "ENOTCONN", 107)),
        str(getattr(_errno, "ESTALE", 116)),
    }
    mount_disconnect = (
        errno_str in mount_codes
        or "transport endpoint is not connected" in text.casefold()
        or "stale file handle" in text.casefold()
    )
    if mount_disconnect:
        return _command_tool(str(command)) if str(command or "").strip() else "mount"
    if exit_code in {1, 139}:
        return None
    short = text if len(text) <= 200 and text.count("\n") <= 2 else ""
    named = None
    if short:
        match = None
        for line in short.splitlines():
            match = _MISSING_TOOL_LINE.search(line.strip())
            if match:
                break
        if match:
            named = match.group("tool")
        else:
            quoted = _ENOENT_QUOTED.search(short)
            if quoted:
                named = quoted.group("tool").replace("\\", "/").rstrip("/").split("/")[-1]
            elif re.search(r"(?i)command not found|no such file or directory", short) and len(short) <= 120:
                named = _command_tool(str(command))
    enoent = errno_str in {"ENOENT", "2"}
    if exit_code == 127 or enoent or named:
        tool = named or _command_tool(str(command))
        return tool.split("/")[-1] or "tool"
    return None


# A killed monitor is failureClass interrupted. A hook deny is hook-deny.
# gh pr checks, a baseline origin/main test, and ce-watch are not fix attempts.
_IGNORED_FIX_CLASSES = frozenset({"interrupted", "hook-deny", "diagnostic"})


def _non_product_command(command: str) -> bool:
    """True when a non-zero exit is diagnostic, a killed monitor, or a hook deny."""
    text = str(command or "").casefold()
    if not text:
        return False
    if re.search(r"\bgh\s+pr\s+checks\b", text):
        return True
    if "hook deny" in text or "hook-deny" in text or "permissiondecision=deny" in text:
        return True
    if "ce-watch" in text or "killed monitor" in text:
        return True
    if re.search(r"\b(pytest|unittest)\b", text) and (
        "origin/main" in text or re.search(r"\bbaseline\b", text)
    ):
        return True
    return False


def _command_label(command: str) -> str:
    """Ledger label. Absolute paths and secrets stay out of the session file."""
    text = re.sub(r"\s+", " ", str(command or "")).strip()
    text = _ABSOLUTE_PATH.sub(" path", text)
    text = _SECRET.sub("secret", text)
    return text[:240] or "command"


def _counts_as_fix_attempt(item: dict) -> bool:
    if item.get("kind") != "task-failure" or item.get("attempted") is False:
        return False
    if str(item.get("failureClass") or "") in _IGNORED_FIX_CLASSES:
        return False
    if _non_product_command(str(item.get("command") or "")):
        return False
    return True


def _counted_commands(active: list[dict]) -> list[str]:
    labels: list[str] = []
    for item in active:
        if item.get("kind") != "task-failure":
            continue
        label = str(item.get("command") or "").strip()
        if label:
            labels.append(label)
    return labels


def _counted_command_text(checkpoint: dict) -> str:
    labels = [str(item) for item in checkpoint.get("countedCommands") or [] if str(item).strip()]
    if not labels:
        return ""
    return " Counted commands: " + ", ".join(labels) + "."


def attempted_failure_count(session_id: str) -> int:
    """Attempted task failures that still count toward third-fix and repeated-fingerprint."""
    return sum(1 for item in active_entries(session_id) if item.get("kind") == "task-failure")


def unchecked_report(session_id: str) -> str:
    """Gate lines for env-unavailable tools. pre-done must list these and not treat them as pass."""
    lines = []
    for item in entries(session_id):
        if item.get("kind") != "task-failure" or item.get("failureClass") != "env-unavailable":
            continue
        tool = str(item.get("missingTool") or "tool")
        lines.append(f"unchecked: {tool}")
    return "\n".join(lines)


def env_unavailable_owner_note(session_id: str, tool: str) -> str:
    """After three misses of one tool, tell the owner instead of retrying."""
    count = sum(
        1
        for item in entries(session_id)
        if item.get("kind") == "task-failure"
        and item.get("failureClass") == "env-unavailable"
        and item.get("missingTool") == tool
    )
    if count < 3:
        return ""
    return (
        f"Note to the owner: {tool} is unchecked: {tool} (env-unavailable). "
        "Do not retry this tool."
    )


def record_failure(
    session_id: str,
    *,
    phase: object,
    target: object,
    failure_class: object,
    platform: object = "unknown",
    invariant: object = "command-outcome",
    head: object = "unknown",
    attempted: bool = True,
    observation_id: object = None,
    missing_tool: object = None,
    command: object = None,
) -> dict | None:
    _ensure_session_token(session_id)
    observation = None
    if observation_id:
        observation = hashlib.sha256(str(observation_id).encode("utf-8")).hexdigest()[:24]
        duplicate = next(
            (
                item
                for item in entries(session_id)
                if item.get("kind") == "task-failure"
                and item.get("observationId") == observation
            ),
            None,
        )
        if duplicate is not None:
            return duplicate
    failure_token = _bounded_token(failure_class)
    raw_command = str(command or "")
    if failure_token in {"env-unavailable", *_IGNORED_FIX_CLASSES} or _non_product_command(raw_command):
        attempted = False
    causal_fields = {
        "phase": _bounded_token(phase),
        "target": _bounded_token(target),
        "failureClass": failure_token,
        "platform": _bounded_token(platform),
        "invariant": _bounded_token(invariant),
    }
    fields = {**causal_fields, "head": _bounded_token(head)}
    causal_signature = hashlib.sha256(
        json.dumps(causal_fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]
    fingerprint = hashlib.sha256(
        json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]
    entry = {
        "schemaVersion": SCHEMA_VERSION,
        "kind": "task-failure",
        "failureId": "failure-" + (observation or secrets.token_hex(12)),
        "fingerprint": fingerprint,
        "causalSignature": causal_signature,
        "attempted": bool(attempted),
        "observedAt": datetime.now(UTC).isoformat(),
        **fields,
    }
    if observation:
        entry["observationId"] = observation
    if missing_tool:
        entry["missingTool"] = _bounded_token(missing_tool)
    if raw_command and attempted:
        entry["command"] = _command_label(raw_command)
    return entry if append_entry(session_id, entry) else None


def _causal_integrity_mod():
    return _ce_load_module(
        "ce_causal_integrity",
        Path(__file__).resolve().parent / "_causal_integrity.py",
        cache=True,
        check_mtime=True,
    )


FAULT_SIDES = (
    "prompt-or-skill",
    "hook-or-guard",
    "tool-or-cli",
    "memory-or-brain",
    "subagent-handoff",
    "grader-or-test",
    "environment",
)
CLAUSE_STATUSES = frozenset({"supported", "contradicted", "unknown"})


def derive_clause_verdict(assessments: object) -> bool | None:
    return _causal_integrity_mod().derive_clause_verdict(assessments)


def _normalize_clause_assessments(raw: object) -> dict[str, str] | list[object]:
    return _causal_integrity_mod().normalize_clause_assessments(raw, _safe_text)


def check_self_patch_integrity(
    diff_text: str,
    pre_existing_tests: object = (),
) -> dict[str, object]:
    return _causal_integrity_mod().check_self_patch_integrity(diff_text, pre_existing_tests)


def mark_non_attempt(session_id: str, failure_id: str, reason: str) -> bool:
    if reason not in NON_ATTEMPT_REASONS:
        raise ValueError("reason is not a supported non-attempt enum value")
    failures = {
        item.get("failureId")
        for item in entries(session_id)
        if item.get("kind") == "task-failure"
    }
    if failure_id not in failures:
        raise ValueError("failureId does not exist in this session")
    if any(
        item.get("kind") == "failure-disposition" and item.get("failureId") == failure_id
        for item in entries(session_id)
    ):
        return True
    return append_entry(
        session_id,
        {
            "schemaVersion": SCHEMA_VERSION,
            "kind": "failure-disposition",
            "failureId": failure_id,
            "disposition": "non-attempt",
            "reason": reason,
            "observedAt": datetime.now(UTC).isoformat(),
        },
    )


def record_trigger(session_id: str, trigger: str, fingerprint: str = "manual") -> bool:
    if trigger not in TRIGGERS or trigger == "long-session-completion":
        raise ValueError("trigger is not an actionable checkpoint enum value")
    return append_entry(
        session_id,
        {
            "schemaVersion": SCHEMA_VERSION,
            "kind": "reflection-trigger",
            "trigger": trigger,
            "fingerprint": _bounded_token(fingerprint, "manual"),
            "observedAt": datetime.now(UTC).isoformat(),
        },
    )


def record_platform_outcome(
    session_id: str, *, target: str, platform: str, outcome: str
) -> bool:
    if outcome not in {"passed", "failed"}:
        raise ValueError("platform outcome must be passed or failed")
    recorded = append_entry(
        session_id,
        {
            "schemaVersion": SCHEMA_VERSION,
            "kind": "platform-outcome",
            "target": _bounded_token(target),
            "platform": _bounded_token(platform),
            "outcome": outcome,
            "observedAt": datetime.now(UTC).isoformat(),
        },
    )
    if not recorded:
        return False
    outcomes = [
        item
        for item in entries(session_id)
        if item.get("kind") == "platform-outcome" and item.get("target") == _bounded_token(target)
    ]
    disagreements = 0
    for index, left in enumerate(outcomes):
        if any(
            right.get("platform") != left.get("platform")
            and right.get("outcome") != left.get("outcome")
            for right in outcomes[index + 1 :]
        ):
            disagreements += 1
    if disagreements >= 2 and not any(
        item.get("kind") == "reflection-trigger" and item.get("trigger") == "platform-disagreement"
        for item in entries(session_id)
    ):
        record_trigger(session_id, "platform-disagreement", _bounded_token(target))
    return True


def record_activity(session_id: str, activity: str) -> bool:
    return append_entry(
        session_id,
        {
            "schemaVersion": SCHEMA_VERSION,
            "kind": "task-activity",
            "activity": _bounded_token(activity),
            "observedAt": datetime.now(UTC).isoformat(),
        },
    )


def record_plan_epoch(session_id: str, task: str = "", observed_at: str | None = None) -> bool:
    """Record a plan-boundary epoch so a new plan starts with clean failure/elapsed state."""
    return append_entry(
        session_id,
        {
            "schemaVersion": SCHEMA_VERSION,
            "kind": "plan-epoch",
            "task": _bounded_token(task or "plan", "plan"),
            "observedAt": observed_at or datetime.now(UTC).isoformat(),
        },
    )


def active_entries(session_id: str) -> list[dict]:
    """Return attempted outcomes/triggers after the last valid bound receipt or plan epoch."""
    active: list[dict] = []
    for item in entries(session_id):
        kind = item.get("kind")
        if kind == "plan-epoch":
            active = []
        elif kind == "reflection-receipt":
            if _receipt_clears_active(session_id, item, active):
                active = []
        elif _counts_as_fix_attempt(item):
            active.append(item)
        elif kind == "reflection-trigger":
            active.append(item)
        elif kind == "failure-disposition" and item.get("disposition") == "non-attempt":
            active = [
                candidate
                for candidate in active
                if candidate.get("failureId") != item.get("failureId")
            ]
    return active


def _receipt_commit_state(session_id: str) -> tuple[int, bool]:
    """Return (commit credit, whether a valid receipt has cleared a window)."""
    active: list[dict] = []
    credit = 0
    saw = False
    for item in entries(session_id):
        kind = item.get("kind")
        if kind == "plan-epoch":
            active = []
            credit = 0
        elif kind == "reflection-receipt":
            if _receipt_clears_active(session_id, item, active):
                active = []
                credit = 1
                saw = True
        elif _counts_as_fix_attempt(item):
            active.append(item)
        elif kind == "reflection-trigger":
            active.append(item)
        elif kind == "failure-disposition" and item.get("disposition") == "non-attempt":
            active = [
                candidate
                for candidate in active
                if candidate.get("failureId") != item.get("failureId")
            ]
        elif kind == "task-activity" and item.get("activity") == "fix-commit" and credit:
            credit = 0
    return credit, saw


def reflection_controller_drift(start: Path) -> str:
    """Report when the installed reflection controller and source copy differ."""
    project = None
    for candidate in (start, *start.parents):
        installed = candidate / ".chaos-engine" / "hooks" / "reflection.py"
        source = candidate / "chaos-engine" / "hooks" / "reflection.py"
        if installed.is_file() or source.is_file():
            project = candidate
            break
    if project is None:
        return ""
    installed = project / ".chaos-engine" / "hooks" / "reflection.py"
    source = project / "chaos-engine" / "hooks" / "reflection.py"
    if not installed.is_file() or not source.is_file():
        return ""
    try:
        left = installed.read_bytes()
        right = source.read_bytes()
    except OSError:
        return ""
    if left == right:
        return ""
    return (
        "Reflection controller drift: `.chaos-engine/hooks/reflection.py` and "
        "`chaos-engine/hooks/reflection.py` differ. Receipts must use the "
        "controller the gate executes."
    )


def _git_text(project: Path, args: list[str]) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            ["git", "-C", str(project), *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
    return completed.returncode, completed.stdout


def _git_bytes(project: Path, args: list[str]) -> tuple[int, bytes]:
    try:
        completed = subprocess.run(
            ["git", "-C", str(project), *args],
            capture_output=True,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 1, b""
    return completed.returncode, completed.stdout


def overlay_core_commit(project: Path) -> str:
    """Installed overlay coreCommit. Host receipt first, then the manifest pin."""
    root = Path(project)
    try:
        receipt = json.loads((root / ".chaos-engine-hosts.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        receipt = None
    if isinstance(receipt, dict):
        commit = str(receipt.get("coreCommit") or "").strip()
        if commit:
            return commit
    try:
        manifest = json.loads((root / ".chaos-engine" / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return ""
    source = manifest.get("source") if isinstance(manifest, dict) else None
    pinned = source.get("commit") if isinstance(source, dict) else ""
    return str(pinned or "").strip()


def _user_data_dir() -> Path:
    """Resolve user data directory matching ``runtime.user_paths.data_dir``."""
    up_path = Path(__file__).resolve().parents[1] / "runtime" / "user_paths.py"
    if up_path.is_file():
        import importlib.util

        try:
            mod = _ce_load_module("_ce_reflection_user_paths", up_path)
            data_fn = getattr(mod, "data_dir", None)
            if callable(data_fn):
                return data_fn()
        except (OSError, ImportError, AttributeError, RuntimeError, ValueError, TypeError):
            pass
    override = os.environ.get("CHAOS_ENGINE_USER_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override))
    home = _ce_loader_mod().safe_home()
    default_tmp = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp" if os.name == "nt" else Path("/tmp")
    fallback_home = home if home is not None else Path(
        os.environ.get("TMPDIR") or os.environ.get("TEMP") or os.environ.get("TMP") or str(default_tmp)
    )
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        root = Path(os.path.expanduser(base)) if base else fallback_home / "AppData" / "Local"
        return root / "chaos-engine"
    if sys.platform == "darwin":
        return fallback_home / "Library" / "Application Support" / "chaos-engine"
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    root = Path(os.path.expanduser(xdg)) if xdg else fallback_home / ".local" / "share"
    return root / "chaos-engine"


def user_receipt_commit(receipt_path: Path | None = None) -> str:
    """Installed user-scope receipt commit SHA, or '' when absent."""
    target = receipt_path if receipt_path is not None else (_user_data_dir() / "user-receipt.json")
    try:
        doc = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return ""
    return str(doc.get("commit") or "").strip() if isinstance(doc, dict) else ""


def _commit_drift_info(
    root: Path,
    origin: str,
    commit: str,
    *,
    label: str,
    remedy: str,
) -> dict[str, object] | None:
    if not commit or commit == origin:
        return None
    anc_code, _ = _git_text(root, ["merge-base", "--is-ancestor", commit, origin])
    if anc_code != 0:
        return {
            "commit": commit,
            "origin": origin,
            "behind": None,
            "ancestor": False,
            "detail": f"{label} {commit} is not an ancestor of origin/main {origin} ({remedy}).",
        }
    code, count_text = _git_text(root, ["rev-list", "--count", f"{commit}..{origin}"])
    if code != 0:
        return None
    try:
        count = int(count_text.strip() or "0")
    except ValueError:
        return None
    if count <= 0:
        return None
    return {
        "commit": commit,
        "origin": origin,
        "behind": count,
        "ancestor": True,
        "detail": f"{label} {commit} is {count} commits behind origin/main {origin}.",
    }


def user_origin_drift_info(project: Path, *, receipt_path: Path | None = None) -> dict[str, object] | None:
    """Structured drift info when user-receipt commit is behind origin/main in harness checkout."""
    root = Path(project)
    if not (root / "harness" / "tool.py").is_file():
        return None
    commit = user_receipt_commit(receipt_path)
    if not commit:
        return None
    code, origin = _git_text(root, ["rev-parse", "origin/main"])
    if code != 0:
        return None
    return _commit_drift_info(
        root,
        origin.strip(),
        commit,
        label="User-scope drift: installed user-receipt commit",
        remedy="re-run installer upgrade --scope user if history changed",
    )


def overlay_origin_drift(project: Path) -> str:
    """Warn when installed overlay coreCommit or harness user-receipt commit is behind origin/main.

    The warning names the gap: the commit count and both SHAs. No fetch.
    """
    root = Path(project)
    overlay_commit = overlay_core_commit(root)
    user_commit = user_receipt_commit() if (root / "harness" / "tool.py").is_file() else ""
    if not overlay_commit and not user_commit:
        return ""
    code, origin_raw = _git_text(root, ["rev-parse", "origin/main"])
    if code != 0:
        return ""
    origin = origin_raw.strip()
    warnings: list[str] = []
    overlay_info = _commit_drift_info(
        root,
        origin,
        overlay_commit,
        label="Overlay drift: installed coreCommit",
        remedy="re-run installer upgrade if history changed",
    )
    if overlay_info:
        warnings.append(str(overlay_info["detail"]))
    user_info = _commit_drift_info(
        root,
        origin,
        user_commit,
        label="User-scope drift: installed user-receipt commit",
        remedy="re-run installer upgrade --scope user if history changed",
    )
    if user_info:
        warnings.append(str(user_info["detail"]))
    return "\n".join(warnings)


def doctor_overlay_hook_files(project: Path) -> list[str]:
    """Doctor: hook files under .chaos-engine/hooks that differ from origin/main."""
    root = Path(project)
    overlay = root / ".chaos-engine" / "hooks"
    code, listing = _git_text(root, ["ls-tree", "-r", "--name-only", "origin/main", "harness/hooks"])
    origin_files: set[str] = set()
    if code == 0:
        for line in listing.splitlines():
            prefix = "harness/hooks/"
            if line.startswith(prefix):
                origin_files.add(line[len(prefix):])
    local_files: set[str] = set()
    if overlay.is_dir():
        for path in overlay.rglob("*"):
            if not path.is_file() or path.is_symlink() or "__pycache__" in path.parts:
                continue
            if path.suffix == ".pyc":
                continue
            local_files.add(path.relative_to(overlay).as_posix())
    drifted: list[str] = []
    for rel in sorted(local_files | origin_files):
        local = overlay / rel
        if rel not in origin_files or not local.is_file():
            drifted.append(rel)
            continue
        show_code, blob = _git_bytes(root, ["show", f"origin/main:harness/hooks/{rel}"])
        try:
            current = local.read_bytes()
        except OSError:
            drifted.append(rel)
            continue
        if show_code != 0 or blob != current:
            drifted.append(rel)
    return drifted


def preferred_stop_text(project: Path) -> str:
    """Stop text from the merged source tree. The installed overlay copy is stale."""
    root = Path(project)
    candidates = (
        root / "harness" / "hooks" / "stop_message.txt",
        root / ".chaos-engine" / "hooks" / "stop_message.txt",
    )
    for path in candidates:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            continue
        if text:
            return text
    return ""


def _recent(active: list[dict], now: datetime | None) -> list[dict]:
    current = (now or datetime.now(UTC)).astimezone(UTC)
    kept = []
    for item in active:
        try:
            seen = datetime.fromisoformat(str(item.get("observedAt")).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            kept.append(item)
            continue
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=UTC)
        if (current - seen.astimezone(UTC)).total_seconds() <= RECENT_FAILURE_WINDOW_SECONDS:
            kept.append(item)
    return kept


def _unchanged_turns_stall(same: bool) -> bool:
    """runtime/unchanged_turns.py. A disagreement must not replace the caller decision."""
    import importlib.util

    relative = "runtime/unchanged_turns.py"
    path = Path(__file__).resolve().parents[1] / relative
    module = _ce_load_module("ce_unchanged_turns", path)
    state: dict = {}
    before = "same" if same else "before"
    after = "same" if same else "after"
    try:
        module.check_turn(
            state,
            task_type="fix",
            delegate="reflection",
            before=before,
            after=after,
            completed=True,
        )
        module.check_turn(
            state,
            task_type="fix",
            delegate="reflection",
            before=before,
            after=after,
            completed=True,
        )
    except module.UnchangedTurnsError:
        return True
    return False


def pending_checkpoint(session_id: str, now: datetime | None = None) -> dict | None:
    """Open a receipt on the third attempted failure, then allow one commit."""
    active = active_entries(session_id)
    explicit = next((item for item in reversed(active) if item.get("kind") == "reflection-trigger"), None)
    if explicit is not None:
        return {
            "depth": "deep",
            "trigger": explicit["trigger"],
            "failureFingerprints": sorted(
                {str(item.get("fingerprint", "manual")) for item in active}
            ),
            "causalSignatures": sorted(
                {str(item.get("causalSignature") or item.get("fingerprint", "manual")) for item in active}
            ),
            "countedCommands": _counted_commands(active),
            "attemptCount": len(active),
            "sessionId": session_id,
        }
    # A receipt authorizes the next mutation. One later failure does not
    # reopen the checkpoint (#6309). Three new attempted failures still do.
    if len(active) < 3:
        return None
    fingerprints = [str(item.get("fingerprint", "manual")) for item in active]
    causal_sigs = [str(item.get("causalSignature") or item.get("fingerprint", "manual")) for item in active]
    same = len(set(fingerprints)) == 1
    if not same:
        counts: dict[str, int] = {}
        for value in fingerprints:
            counts[value] = counts.get(value, 0) + 1
        repeated = [value for value, count in counts.items() if count >= 3]
        if repeated:
            same = len(repeated) == 1
        else:
            c_counts: dict[str, int] = {}
            for value in causal_sigs:
                c_counts[value] = c_counts.get(value, 0) + 1
            repeated_causal = [value for value, count in c_counts.items() if count >= 3]
            if repeated_causal:
                same = len(repeated_causal) == 1
            elif len(_recent(active, now)) < 3:
                return None
    # Helper agreement leaves this decision unchanged.
    if _unchanged_turns_stall(same) != same:
        same = bool(same)
    return {
        "depth": "deep" if same else "task",
        "trigger": "repeated-fingerprint" if same else "third-fix",
        "failureFingerprints": sorted({str(item.get("fingerprint", "manual")) for item in active}),
        "causalSignatures": sorted(set(causal_sigs)),
        "countedCommands": _counted_commands(active),
        "attemptCount": len(active),
        "sessionId": session_id,
    }


def session_elapsed_seconds(
    session_id: str, now: datetime | None = None, *, plan_scoped: bool = False
) -> float | None:
    rows = entries(session_id)
    start = None
    if plan_scoped:
        start = next((item for item in reversed(rows) if item.get("kind") == "plan-epoch"), None)
    if start is None:
        start = next((item for item in rows if item.get("kind") == "session-start"), None)
    if not start:
        return None
    try:
        begun = datetime.fromisoformat(str(start["observedAt"]).replace("Z", "+00:00"))
        current = now or datetime.now(UTC)
        if begun.tzinfo is None:
            begun = begun.replace(tzinfo=UTC)
        return max(0.0, (current.astimezone(UTC) - begun.astimezone(UTC)).total_seconds())
    except (KeyError, TypeError, ValueError):
        return None


def plan_elapsed_seconds(session_id: str, now: datetime | None = None) -> float | None:
    """Elapsed seconds since the latest plan-epoch (or session-start if none)."""
    return session_elapsed_seconds(session_id, now, plan_scoped=True)


def has_valid_terminal_receipt(session_id: str) -> bool:
    """One accepted long-session receipt covers the rest of the session.

    Later tool activity and later failures do not demand another summary.
    The active-failure list still clears on that receipt, matching
    ``active_entries``, so the receipt's digest can validate.
    """
    active: list[dict] = []
    terminal = False
    for item in entries(session_id):
        kind = item.get("kind")
        if kind == "plan-epoch":
            active = []
        elif kind == "reflection-receipt" and _receipt_clears_active(session_id, item, active):
            active = []
            if item.get("trigger") == "long-session-completion":
                terminal = True
        elif _counts_as_fix_attempt(item):
            active.append(item)
        elif kind == "reflection-trigger":
            active.append(item)
        elif kind == "failure-disposition" and item.get("disposition") == "non-attempt":
            active = [
                candidate
                for candidate in active
                if candidate.get("failureId") != item.get("failureId")
            ]
    return terminal


def accept_terminal_reflection(session_id: str, *, durable_disposition: str = "nothing-durable") -> bool:
    """Record that this session's terminal reflection was accepted (#787)."""
    if has_valid_terminal_receipt(session_id):
        return True
    if not isinstance(session_id, str) or not session_id.strip():
        return False
    if _ensure_session_token(session_id) is None:
        return False
    active = active_entries(session_id)
    disp = durable_disposition if durable_disposition in {"persisted", "nothing-durable"} else "nothing-durable"
    entry = {
        "schemaVersion": SCHEMA_VERSION,
        "kind": "reflection-receipt",
        "sessionHash": _session_hash(session_id),
        "checkpointDigest": _checkpoint_digest(active),
        "taskId": "terminal-reflection",
        "trigger": "long-session-completion",
        "failureFingerprints": [],
        "failedAssumption": "none",
        "approachesCompared": ["repeat the same reflection", "record one acceptance"],
        "chosenExperiment": "record one acceptance",
        "changedApproach": "later stops skip this demand",
        "proofCommandOrCheck": "terminal reflection labels present",
        "proofOutcome": "accepted",
        "durableDisposition": disp,
        "noDeferredOrRiskWork": True,
        "observedAt": datetime.now(UTC).isoformat(),
    }
    entry["receiptHash"] = _receipt_hash(session_id, entry)
    if not isinstance(entry["receiptHash"], str):
        return False
    return append_entry(session_id, entry)


def _compact_controller_path(controller: object) -> str:
    raw = str(controller)
    try:
        rel = os.path.relpath(raw, str(Path.cwd())).replace("\\", "/")
    except ValueError:
        return raw
    if not rel.startswith("..") and len(rel) < len(raw):
        return rel
    return raw


def _tool_controller_for(controller: object) -> object:
    cpath = Path(str(controller))
    if cpath.name == "tool.py":
        return controller
    try:
        resolved = cpath.resolve()
    except OSError:
        resolved = cpath
    for base in (resolved.parent.parent, resolved.parent):
        cand = base / "tool.py"
        if cand.is_file() and not cand.is_symlink():
            return cand
    return controller


def recovery_command(controller: object, session_id: str, checkpoint: dict) -> str:
    """Copy-pasteable receipt command for the pending checkpoint (#6978, #677, #836)."""
    import shlex

    cmd_ctrl = _tool_controller_for(controller)
    compact = _compact_controller_path(cmd_ctrl)
    sub = ["reflection", "receipt"] if Path(str(cmd_ctrl)).name == "tool.py" else ["receipt"]
    return " ".join(
        [
            "python3",
            shlex.quote(compact),
            *sub,
            "--session-id",
            shlex.quote(session_id),
            "--assumption '<why>'",
            "--alternative '<alt>'",
            "--change '<fix>'",
            "--proof '<cmd>'",
            "--outcome '<res>'",
        ]
    )


def recovery_message(controller: object, session_id: str, checkpoint: dict) -> str:
    """Block text that leads with the compact command before host truncation (~240 chars)."""
    cmd = recovery_command(controller, session_id, checkpoint)
    count = checkpoint.get("attemptCount", len(checkpoint["failureFingerprints"]))
    trigger = checkpoint.get("trigger", "unknown")
    path, env_src = ledger_location(session_id)
    return (
        f"Reflection required ({checkpoint['depth']}, {trigger}, {count}): {cmd} ."
        f"{_counted_command_text(checkpoint)} "
        f"Sanitized fingerprints: {','.join(checkpoint['failureFingerprints'])}. "
        f"The gate executed `{controller}`. "
        f"Ledger: {path} ({env_src})."
    )


def quick_receipt(arguments: argparse.Namespace, session_id: str) -> dict:
    """Build a receipt for the pending checkpoint from short flags."""
    checkpoint = pending_checkpoint(session_id)
    if checkpoint is None:
        raise ValueError("no reflection checkpoint is pending; nothing to record")
    return {
        "schemaVersion": SCHEMA_VERSION,
        "taskId": arguments.task_id,
        "trigger": checkpoint["trigger"],
        "failureFingerprints": checkpoint["failureFingerprints"],
        "failedAssumption": arguments.assumption,
        "approachesCompared": [arguments.alternative, arguments.change],
        "chosenExperiment": arguments.proof,
        "changedApproach": arguments.change,
        "proofCommandOrCheck": arguments.proof,
        "proofOutcome": arguments.outcome,
        "durableDisposition": arguments.disposition,
    }


def _safe_text(name: str, value: object, *, allow_github_issue: bool = False) -> str:
    rendered = str(value or "").strip()
    if not _SAFE_TEXT.fullmatch(rendered):
        raise ValueError(f"{name} must be 1-240 characters on one line")
    issue_url = allow_github_issue and _GITHUB_ISSUE_URL.fullmatch(rendered)
    if (not issue_url and _ABSOLUTE_PATH.search(rendered)) or _SECRET.search(rendered):
        raise ValueError(f"{name} contains forbidden path or credential-shaped text")
    return rendered


def _validate_receipt_shape(receipt: dict) -> None:
    allowed_fields = {
        "schemaVersion", "taskId", "trigger", "failureFingerprints",
        "failedAssumption", "approachesCompared", "chosenExperiment",
        "changedApproach", "proofCommandOrCheck", "proofOutcome",
        "durableDisposition", "issue", "trackingIssues", "noDeferredOrRiskWork",
        "faultSide", "earliestUnrecoveredStep", "recoveryObserved", "clauseAssessments",
    }
    unknown = set(receipt) - allowed_fields
    if unknown:
        raise ValueError("receipt contains unknown fields: " + ", ".join(sorted(unknown)))
    if receipt.get("schemaVersion") != SCHEMA_VERSION:
        raise ValueError(f"schemaVersion must be {SCHEMA_VERSION}")


def _validate_receipt_context(session_id: str, receipt: dict) -> tuple[dict | None, str]:
    checkpoint = pending_checkpoint(session_id)
    trigger = str(receipt.get("trigger", ""))
    if trigger not in TRIGGERS:
        raise ValueError("trigger is not a supported enum value")
    if trigger != "long-session-completion" and checkpoint is None:
        raise ValueError("no reflection checkpoint is pending")
    if checkpoint is not None and trigger != checkpoint["trigger"]:
        raise ValueError("trigger does not match the pending checkpoint")
    if trigger == "long-session-completion":
        elapsed = session_elapsed_seconds(session_id)
        if elapsed is None or elapsed <= 3600:
            raise ValueError("long-session-completion requires elapsed time over one hour")
    return checkpoint, trigger


def _bridge_receipt_to_retro_ledger(
    session_id: str,
    entry: dict,
    *,
    project: Path | None = None,
) -> dict | None:
    """Bridge ephemeral /tmp reflection receipts into persistent workspace retro-ledger.json."""
    if os.environ.get("CHAOSENGINE_RETRO_MEMORY", "1").strip() == "0":
        return None
    if os.environ.get("CHAOSENGINE_REFLECTION_RETRO_BRIDGE", "1").strip() == "0":
        return None
    rl = Path(__file__).resolve().parents[1] / "runtime" / "retro_ledger.py"
    if not rl.is_file():
        return None
    target_project = project
    if target_project is None:
        env_root = os.environ.get("CHAOS_ENGINE_PROJECT_ROOT", "").strip()
        target_project = Path(env_root) if env_root else Path.cwd()
    what = f"Reflection checkpoint ({entry.get('trigger')}) on {entry.get('taskId')}: {entry.get('proofOutcome')}"
    why = f"Failed assumption: {entry.get('failedAssumption')}"
    keep = f"Verify with `{entry.get('proofCommandOrCheck')}` ({entry.get('proofOutcome')})"
    stop = f"Relying on unverified assumption: {entry.get('failedAssumption')}"
    start = str(entry.get("changedApproach") or entry.get("chosenExperiment") or "Apply verified approach")
    next_action = f"Apply `{entry.get('chosenExperiment')}` (disposition: {entry.get('durableDisposition')})"
    enh_lines: list[str] = []
    if entry.get("issue"):
        enh_lines.append(f"- tracked: {entry['issue']}")
    for url in entry.get("trackingIssues") or []:
        enh_lines.append(f"- tracked: {url}")
    if not enh_lines:
        enh_lines.append("- nothing actionable")
    retro_text = (
        f"What happened: {what}\n"
        f"Why: {why}\n"
        f"Keep: {keep}\n"
        f"Stop: {stop}\n"
        f"Start: {start}\n"
        f"Next action: {next_action}\n"
        "## Enhancements\n"
        + "\n".join(enh_lines)
        + "\n"
    )
    try:
        mod = _ce_load_module("ce_retro_ledger_refl", rl)
        return mod.ingest_retrospective(
            target_project,
            retro_text,
            session_id=session_id,
            failed_or_retried=True,
            stage_only=False,
        )
    except Exception:
        return None


def record_receipt(
    session_id: str,
    receipt: dict,
    session_token: str,
    *,
    project: Path | None = None,
) -> dict:
    expected_token = _read_session_token(session_id)
    if expected_token is None or not hmac.compare_digest(expected_token, session_token):
        raise ValueError("session token is missing or invalid")
    _validate_receipt_shape(receipt)
    checkpoint, trigger = _validate_receipt_context(session_id, receipt)
    disposition = str(receipt.get("durableDisposition", ""))
    if disposition not in DISPOSITIONS:
        raise ValueError("durableDisposition is not a supported enum value")
    compared = receipt.get("approachesCompared")
    if not isinstance(compared, list) or len(compared) < 2:
        raise ValueError("approachesCompared must contain at least two approaches")
    expected = [] if checkpoint is None else checkpoint["failureFingerprints"]
    supplied = receipt.get("failureFingerprints", expected)
    if sorted(supplied) != sorted(expected):
        raise ValueError("failureFingerprints do not match the pending checkpoint")
    active = active_entries(session_id)
    entry = {
        "schemaVersion": SCHEMA_VERSION,
        "kind": "reflection-receipt",
        "sessionHash": _session_hash(session_id),
        "checkpointDigest": _checkpoint_digest(active),
        "taskId": _safe_text("taskId", receipt.get("taskId")),
        "trigger": trigger,
        "failureFingerprints": supplied,
        "failedAssumption": _safe_text("failedAssumption", receipt.get("failedAssumption")),
        "approachesCompared": [_safe_text("approachesCompared", item) for item in compared],
        "chosenExperiment": _safe_text("chosenExperiment", receipt.get("chosenExperiment")),
        "changedApproach": _safe_text("changedApproach", receipt.get("changedApproach")),
        "proofCommandOrCheck": _safe_text("proofCommandOrCheck", receipt.get("proofCommandOrCheck")),
        "proofOutcome": _safe_text("proofOutcome", receipt.get("proofOutcome")),
        "durableDisposition": disposition,
        "observedAt": datetime.now(UTC).isoformat(),
    }
    if entry["proofOutcome"].casefold() in {"pending", "unknown", "not run"}:
        raise ValueError("proofOutcome must describe a completed proof")
    if receipt.get("issue"):
        issue = _safe_text("issue", receipt["issue"], allow_github_issue=True)
        if not _GITHUB_ISSUE_URL.fullmatch(issue):
            raise ValueError("issue must be a GitHub issue URL")
        entry["issue"] = issue
    no_deferred = receipt.get("noDeferredOrRiskWork")
    if no_deferred is not None and not isinstance(no_deferred, bool):
        raise ValueError("noDeferredOrRiskWork must be a boolean")
    tracking = receipt.get("trackingIssues", [])
    if tracking is None:
        tracking = []
    if not isinstance(tracking, list):
        raise ValueError("trackingIssues must be a list of GitHub issue URLs")
    cleaned_issues = []
    for item in tracking:
        url = _safe_text("trackingIssues", item, allow_github_issue=True)
        if not _GITHUB_ISSUE_URL.fullmatch(url):
            raise ValueError("trackingIssues must be GitHub issue URLs")
        cleaned_issues.append(url)
    if cleaned_issues:
        entry["trackingIssues"] = cleaned_issues
    if trigger == "long-session-completion":
        if no_deferred is True:
            entry["noDeferredOrRiskWork"] = True
        elif not cleaned_issues:
            raise ValueError(
                "long-session-completion requires trackingIssues GitHub URLs "
                "for leftover risks and out-of-scope work, or noDeferredOrRiskWork true"
            )
        else:
            entry["noDeferredOrRiskWork"] = False
    elif no_deferred is True:
        entry["noDeferredOrRiskWork"] = True
    fault_side = receipt.get("faultSide")
    if fault_side is not None:
        fs_tok = str(fault_side).strip().casefold()
        if fs_tok not in FAULT_SIDES:
            raise ValueError(f"faultSide must be one of {FAULT_SIDES}")
        entry["faultSide"] = fs_tok
    earliest_step = receipt.get("earliestUnrecoveredStep")
    if earliest_step is not None:
        if isinstance(earliest_step, bool) or not isinstance(earliest_step, int) or earliest_step < 0:
            raise ValueError("earliestUnrecoveredStep must be a non-negative integer")
        entry["earliestUnrecoveredStep"] = earliest_step
    recovery_obs = receipt.get("recoveryObserved")
    if recovery_obs is not None:
        if not isinstance(recovery_obs, bool):
            raise ValueError("recoveryObserved must be a boolean")
        entry["recoveryObserved"] = recovery_obs
    clause_assessments = receipt.get("clauseAssessments")
    if clause_assessments is not None:
        normalized_clauses = _normalize_clause_assessments(clause_assessments)
        entry["clauseVerdict"] = derive_clause_verdict(normalized_clauses)
        entry["clauseAssessments"] = normalized_clauses
    entry["receiptHash"] = _receipt_hash(session_id, entry)
    if not append_entry(session_id, entry):
        raise OSError("could not append reflection receipt")
    _bridge_receipt_to_retro_ledger(session_id, entry, project=project)
    return entry



def has_research_preflight(session_id: str) -> bool:
    """True when the session ledger already recorded research-preflight (#5583)."""
    if not isinstance(session_id, str) or not session_id.strip():
        return False
    path = ledger_path(session_id)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for line in lines:
        try:
            entry = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError):
            continue
        if isinstance(entry, dict) and entry.get("kind") == "research-preflight":
            return True
    return False


def record_research_preflight(session_id: str, note: str = "research-receipt") -> bool:
    """Append a minimal research-preflight marker (zero-LLM; #5583)."""
    if not isinstance(session_id, str) or not session_id.strip():
        return False
    return append_entry(
        session_id,
        {
            "kind": "research-preflight",
            "note": str(note)[:120],
            "schemaVersion": SCHEMA_VERSION,
        },
    )


def _bind_option_values(argv: list[str], flags: tuple[str, ...]) -> list[str]:
    """Join ``--flag value`` when value looks like an option.

    ``secrets.token_urlsafe`` can start with ``-``. Python 3.14 argparse then
    refuses the separate argv as ``expected one argument`` (#6556).
    """
    bound: list[str] = []
    index = 0
    while index < len(argv):
        item = argv[index]
        if (
            item in flags
            and index + 1 < len(argv)
            and not str(argv[index + 1]).startswith("--")
        ):
            bound.append(f"{item}={argv[index + 1]}")
            index += 2
            continue
        bound.append(item)
        index += 1
    return bound


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    receipt_command = commands.add_parser("receipt", help="append a bounded JSON receipt")
    receipt_command.add_argument("--session-id", required=True)
    receipt_command.add_argument("--agent-id")
    receipt_command.add_argument(
        "--session-token", help="defaults to this session's ledger token"
    )
    receipt_input = receipt_command.add_mutually_exclusive_group()
    receipt_input.add_argument("--json", dest="receipt_json")
    receipt_input.add_argument("--file", type=Path)
    for flag in ("--assumption", "--alternative", "--change", "--proof", "--outcome"):
        receipt_command.add_argument(flag)
    receipt_command.add_argument("--task-id", default="reflection-checkpoint")
    receipt_command.add_argument(
        "--disposition", default="nothing-durable", choices=sorted(DISPOSITIONS)
    )
    trigger_command = commands.add_parser("trigger", help="record an explicit semantic trigger")
    trigger_command.add_argument("--session-id", required=True)
    trigger_command.add_argument("--agent-id")
    trigger_command.add_argument("--trigger", required=True, choices=sorted(TRIGGERS - {"long-session-completion"}))
    trigger_command.add_argument("--fingerprint", default="manual")
    non_attempt = commands.add_parser("non-attempt", help="exclude one exact setup/probe failure")
    non_attempt.add_argument("--session-id", required=True)
    non_attempt.add_argument("--agent-id")
    non_attempt.add_argument("--failure-id", required=True)
    non_attempt.add_argument("--reason", required=True, choices=sorted(NON_ATTEMPT_REASONS))
    research = commands.add_parser(
        "research-preflight",
        help="record research-before-mutation preflight (CHAOS_ENGINE_ENFORCE_RESEARCH_RECEIPT)",
    )
    research.add_argument("--session-id", required=True)
    research.add_argument("--agent-id")
    research.add_argument("--note", default="research-receipt")
    status_command = commands.add_parser(
        "status",
        help="inspect pending reflection checkpoint and resolved external ledger path (#836)",
    )
    status_command.add_argument("--session-id", required=True)
    status_command.add_argument("--agent-id")
    source = sys.argv[1:] if argv is None else argv
    arguments = parser.parse_args(_bind_option_values(list(source), ("--session-token",)))
    session_id = scope_session_id(arguments.session_id, arguments.agent_id)
    resolved_ledger, env_source = ledger_location(session_id)
    ledger_meta = {
        "ledgerPath": str(resolved_ledger),
        "ledgerDir": str(resolved_ledger.parent),
        "envSource": env_source,
    }
    if arguments.operation == "status":
        print(
            json.dumps(
                {
                    "sessionId": session_id,
                    **ledger_meta,
                    "pendingCheckpoint": pending_checkpoint(session_id),
                    "hasResearchPreflight": has_research_preflight(session_id),
                },
                separators=(",", ":"),
                sort_keys=True,
            )
        )
        return 0
    if arguments.operation == "research-preflight":
        recorded = record_research_preflight(session_id, arguments.note)
        print(
            json.dumps(
                {"recorded": recorded, "kind": "research-preflight", **ledger_meta},
                separators=(",", ":"),
            )
        )
        return 0 if recorded else 1
    if arguments.operation == "trigger":
        try:
            recorded = record_trigger(session_id, arguments.trigger, arguments.fingerprint)
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps({"recorded": recorded, "trigger": arguments.trigger, **ledger_meta}, separators=(",", ":")))
        return 0
    if arguments.operation == "non-attempt":
        try:
            recorded = mark_non_attempt(session_id, arguments.failure_id, arguments.reason)
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps({"recorded": recorded, "failureId": arguments.failure_id, **ledger_meta}, separators=(",", ":")))
        return 0
    quick = ("assumption", "alternative", "change", "proof", "outcome")
    try:
        if arguments.receipt_json is not None or arguments.file is not None:
            rendered = (
                arguments.receipt_json
                if arguments.receipt_json is not None
                else arguments.file.read_text(encoding="utf-8")
            )
            payload = json.loads(rendered)
        else:
            missing = [f"--{name}" for name in quick if not getattr(arguments, name)]
            if missing:
                raise ValueError("provide --json/--file or all of: " + ", ".join(missing))
            payload = quick_receipt(arguments, session_id)
        token = arguments.session_token or _read_session_token(session_id) or ""
        recorded = record_receipt(session_id, payload, token)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
        parser.error(str(error))
    out = dict(recorded) if isinstance(recorded, dict) else {"recorded": recorded}
    out.update(ledger_meta)
    print(json.dumps(out, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
