#!/usr/bin/env python3
"""Scratch notes for one session and every subagent it starts.

SessionStart creates the folder once. The root session and its subagents append
notes there. Every SessionEnd writes a prevention report. Enhancement and
prevention notes are filed as GitHub issues only when the session exceeded one
hour. A note still missing from filed.txt is retried on a later SessionEnd.
A filed note is not filed twice.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence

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


import subprocess  # nosec B404 - fixed gh argv for the session-end filing.
import time
from datetime import UTC, datetime
from pathlib import Path
import sys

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


KINDS = frozenset({"thinking", "repetition", "issue", "enhancement", "highlight", "prevention"})
PREVENTION_QUESTION = (
    "what can we learn from what happened so far for our harness or memory modules to avoid such failures in the future?"
)
_FILED_KINDS = frozenset({"enhancement", "prevention"})
ONE_HOUR_SECONDS = 3600
FILE_BUDGET_SECONDS = 2.0
MAX_FILED = 8
MAX_TEXT = 400
MAX_NOTES = 200
_SECRET = _LazyPattern(
    r"(?i)(?:bearer\s+\S+|(?:password|secret|api[_-]?key|access[_-]?token|token|credential)\s*[:=]\s*\S+)"
)
_PATH = _LazyPattern(r"(?:[A-Za-z]:\\|/(?:home|Users|tmp|var|private|media)/)[^\s\"']+")
_ISSUE_URL = _LazyPattern(r"https://github\.com/\S+/issues/[1-9][0-9]*")
_REPO = _LazyPattern(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_KIND_LINE = _LazyPattern(
    r"(?i)^(thinking|repetition|issue|enhancement|highlight|prevention)\s*:\s*(.+)$"
)
_TRACKED_URL = _LazyPattern(
    r"(?:`tracked\s*:`|`tracked`\s*:|\*\*tracked\s*:\*\*|\*\*tracked\*\*\s*:|tracked\s*:)\s*(https://github\.com/\S+)",
    re.IGNORECASE,
)
_AWAITING_APPROVAL = _LazyPattern(
    r"-?\s*(?:`(?:awaiting approval|awaiting confirmation)\s*:`|`(?:awaiting approval|awaiting confirmation)`\s*:|\*\*(?:awaiting approval|awaiting confirmation)\s*:\*\*|\*\*(?:awaiting approval|awaiting confirmation)\*\*\s*:|(?:awaiting approval|awaiting confirmation)\s*:)\s*\S+",
    re.IGNORECASE,
)


def note_has_valid_close(message: str) -> bool:
    """Return True when the note has a valid close for Stop hook acceptance.

    A close is valid when the note carries a cited GitHub issue URL, an
    ``- awaiting approval: ...`` bullet, or the ``nothing actionable``
    attestation.  Empty or missing notes return False.
    """
    if not message or not message.strip():
        return False
    if _ISSUE_URL.search(message):
        return True
    if _AWAITING_APPROVAL.search(message):
        return True
    if "nothing actionable" in message.casefold():
        return True
    return False


def folder_key(session_id: str) -> str:
    import hashlib

    return hashlib.sha256(session_id.strip().encode("utf-8")).hexdigest()[:32]


def _user_paths_scratch():
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "runtime" / "user_paths.py"
    if not path.is_file():
        return None
    mod = _ce_load_module("ce_user_paths_scratch", path)
    return mod


def relative_folder(session_id: str) -> str:
    return f".chaos-engine-state/session-scratch/{folder_key(session_id)}"


def folder(project: Path, session_id: str) -> Path:
    up = _user_paths_scratch()
    state = up.workspace_state_dir(Path(project)) if up is not None else Path(project) / ".chaos-engine-state"
    return state / "session-scratch" / folder_key(session_id)


def scrub(value: object) -> str:
    text = " ".join(str(value or "").split())
    text = _SECRET.sub("[redacted]", text)
    text = _PATH.sub("[path]", text)
    return text[:MAX_TEXT].strip()


def _howto(session_id: str) -> str:
    relative = relative_folder(session_id)
    return (
        "# Session scratch\n\n"
        f"Append one JSON object per line to `{relative}/notes.jsonl`.\n\n"
        "Kinds: thinking, repetition, issue, enhancement, highlight, prevention.\n"
        'Example: {"kind":"enhancement","text":"what should change"}\n'
        'Example: {"kind":"prevention","text":"what would avoid the failure"}\n\n'
        "The root session and every subagent share this folder. "
        "Write the thinking, the repetition, the issue, the enhancement, "
        "the highlight, or the prevention when it happens. No secrets and no private paths.\n"
        "Every SessionEnd writes a report that asks the prevention question. "
        "Enhancement and prevention notes are staged into pending-triage.json for "
        "owner confirmation (tool.py retro triage / apply) rather than auto-filed.\n"
    )


def _rule(session_id: str) -> str:
    return _howto(session_id)


def ensure(project: Path, session_id: str, *, publish: bool = True) -> bool:
    """Create the shared folder once. Return True only on the creating call.

    ``publish`` writes `.grok/rules/session-scratch.md` under ``project``.
    A SubagentStart that did not ask for that file passes ``publish=False``.
    """
    if not str(session_id or "").strip() or project is None:
        return False
    target = folder(project, session_id)
    target.mkdir(parents=True, exist_ok=True)
    created = False
    marker = target / "session.json"
    payload = json.dumps({"createdAt": datetime.now(UTC).isoformat()}).encode("utf-8")
    try:
        descriptor = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        created = False
    else:
        try:
            os.write(descriptor, payload)
        finally:
            os.close(descriptor)
        created = True
    howto = target / "HOWTO.md"
    if not howto.is_file():
        howto.write_text(_howto(session_id), encoding="utf-8")
    if publish:
        up = _user_paths_scratch()
        if up is None or not up.is_user_scoped_workspace(Path(project)):
            _publish_rule(project, session_id)
    return created


def _publish_rule(project: Path, session_id: str) -> None:
    """Write the Grok rule under ``project`` only. No parent walk, no process cwd."""
    if project is None:
        return
    root = Path(project)
    rules = root / ".grok" / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "session-scratch.md").write_text(_rule(session_id), encoding="utf-8")


def append_note(project: Path, session_id: str, *, agent: str, kind: str, text: object) -> bool:
    cleaned = scrub(text)
    label = kind.strip().casefold()
    if not cleaned or label not in KINDS or not str(session_id or "").strip():
        return False
    target = folder(project, session_id)
    target.mkdir(parents=True, exist_ok=True)
    row = {
        "at": datetime.now(UTC).isoformat(),
        "agent": scrub(agent) or "root",
        "kind": label,
        "text": cleaned,
    }
    line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
    descriptor = os.open(target / "notes.jsonl", os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o644)
    try:
        os.write(descriptor, line.encode("utf-8"))
    finally:
        os.close(descriptor)
    return True


def _agents_path(project: Path, session_id: str) -> Path:
    return folder(project, session_id) / "agents.json"


def _with_agents(project: Path, session_id: str, change) -> None:
    target = folder(project, session_id)
    target.mkdir(parents=True, exist_ok=True)
    lock = target / ".lock"
    acquired = False
    for _ in range(30):
        try:
            descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            time.sleep(0.01)
            continue
        os.close(descriptor)
        acquired = True
        break
    if not acquired:
        return
    try:
        path = _agents_path(project, session_id)
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            current = {"open": []}
        open_ids = [str(item) for item in current.get("open", []) if str(item)]
        path.write_text(
            json.dumps({"open": change(open_ids)}, separators=(",", ":")),
            encoding="utf-8",
        )
    finally:
        lock.unlink(missing_ok=True)


def open_agent(project: Path, session_id: str, agent: str) -> None:
    name = scrub(agent)
    if not name:
        return

    def change(open_ids: list[str]) -> list[str]:
        if name not in open_ids:
            open_ids.append(name)
        return open_ids

    _with_agents(project, session_id, change)


def close_agent(project: Path, session_id: str, agent: str) -> None:
    name = scrub(agent)
    if not name:
        return

    def change(open_ids: list[str]) -> list[str]:
        return [item for item in open_ids if item != name]

    _with_agents(project, session_id, change)


def open_agents(project: Path, session_id: str) -> list[str]:
    try:
        payload = json.loads(_agents_path(project, session_id).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return []
    return [str(item) for item in payload.get("open", []) if str(item)]


def capture_message(project: Path, session_id: str, agent: str, event: dict) -> None:
    chunks: list[str] = []
    for key in ("thinking", "reasoning", "last_assistant_message", "lastAssistantMessage"):
        value = event.get(key)
        if isinstance(value, str) and value.strip():
            chunks.append(value.strip())
    if not chunks:
        return
    combined = "\n".join(chunks)
    append_note(project, session_id, agent=agent, kind="thinking", text=combined)
    for line in combined.splitlines():
        match = _KIND_LINE.match(line.strip())
        if match is None:
            continue
        append_note(
            project,
            session_id,
            agent=agent,
            kind=match.group(1).lower(),
            text=match.group(2),
        )


def load_notes(project: Path, session_id: str) -> list[dict]:
    path = folder(project, session_id) / "notes.jsonl"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return []
    notes: list[dict] = []
    for line in lines[-MAX_NOTES:]:
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        kind = str(row.get("kind") or "").casefold()
        text = scrub(row.get("text"))
        if kind not in KINDS or not text:
            continue
        notes.append({"kind": kind, "text": text, "agent": scrub(row.get("agent")) or "unknown"})
    return notes


def upstream_repo(project: Path) -> str:
    chosen = os.environ.get("CHAOS_ENGINE_UPSTREAM_REPO", "").strip()
    if _REPO.fullmatch(chosen):
        return chosen
    path = Path(project) / "scripts" / "ci" / "chaos-engine-upstream.txt"
    try:
        line = path.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    except (OSError, UnicodeError, IndexError):
        return ""
    return line if _REPO.fullmatch(line) else ""


def _default_run(deadline: float):
    def run(args: list[str]) -> tuple[int, str]:
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            return 124, ""
        try:
            proc = subprocess.run(  # nosec B603 - gh argv is built in this module.
                args,
                capture_output=True,
                text=True,
                timeout=remaining,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return 124, ""
        return proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or "")

    return run


def _titles(stdout: str) -> set[str]:
    start = stdout.find("[")
    end = stdout.rfind("]")
    if start < 0 or end < start:
        return set()
    try:
        rows = json.loads(stdout[start : end + 1])
    except json.JSONDecodeError:
        return set()
    if not isinstance(rows, list):
        return set()
    return {str(row.get("title") or "") for row in rows if isinstance(row, dict)}


def _issue_title(text: str, used: set[str], kind: str = "enhancement") -> str:
    """Keep two different notes that share a 72-character prefix as two issues."""
    import hashlib

    prefix = "Session prevention: " if kind == "prevention" else "Session enhancement: "
    base = prefix + text[:72]
    if base.casefold() not in used:
        return base
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]
    room = max(0, 72 - len(digest) - 1)
    return prefix + text[:room] + " " + digest


def _filing_identity(kind: str, text: str) -> str:
    folded = text.casefold()
    if kind == "prevention":
        return "prevention\t" + folded
    return folded


def _load_marker(target: Path, name: str) -> set[str]:
    try:
        return {ln for ln in (target / name).read_text(encoding="utf-8").splitlines() if ln}
    except (OSError, UnicodeError):
        return set()


def _mark_marker(target: Path, name: str, identity: str) -> None:
    fd = os.open(target / name, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o644)
    try:
        os.write(fd, (identity + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def _pending_for(target: Path, notes: list[dict], name: str) -> list[tuple[str, str, str]]:
    already, pending, seen = _load_marker(target, name), [], set()
    for note in notes:
        kind, text = str(note.get("kind") or ""), str(note.get("text") or "")
        identity = _filing_identity(kind, text)
        if kind in _FILED_KINDS and text and identity not in seen and identity not in already:
            seen.add(identity)
            pending.append((kind, text, identity))
    return pending


def _seal_done(done: Path) -> None:
    """Create the marker only after filing has returned with nothing left unfiled."""
    try:
        descriptor = os.open(done, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        return
    try:
        os.write(descriptor, (datetime.now(UTC).isoformat() + "\n").encode("utf-8"))
    finally:
        os.close(descriptor)


def file_enhancements(
    project: Path,
    session_id: str,
    notes: list[dict],
    run,
    *,
    confirmed: bool = False,
) -> tuple[list[str], list[str], dict[str, str]]:
    """File each distinct enhancement or prevention note once when explicitly confirmed.

    Unconfirmed calls never invoke `gh issue create` and leave notes staged.
    """
    target = folder(project, session_id)
    if not confirmed:
        return [], [t for _k, t, _i in _pending_for(target, notes, "filed.txt")], {}
    repo = upstream_repo(project)
    filed, skipped, prevention_tracked, titles = [], [], {}, set()
    for kind, text, identity in _pending_for(target, notes, "filed.txt"):
        title = _issue_title(text, titles, kind)
        titles.add(title.casefold())
        if len(filed) >= MAX_FILED:
            skipped.append(text)
            continue
        list_args = ["gh", "issue", "list", "--state", "open", "--limit", "20", "--search", title, "--json", "title"]
        if repo:
            list_args[3:3] = ["--repo", repo]
        code, stdout = run(list_args)
        if code != 0:
            skipped.append(text)
            continue
        if title in _titles(stdout):
            _mark_marker(target, "filed.txt", identity)
            continue
        body = target / "pending-issue.txt"
        body.write_text(text + "\n\nFiled by the session retrospective.\n", encoding="utf-8")
        create_args = ["gh", "issue", "create", "--title", title, "--body-file", str(body)]
        if repo:
            create_args[3:3] = ["--repo", repo]
        code, stdout = run(create_args)
        match = _ISSUE_URL.search(stdout)
        if code == 0 and match is not None:
            url = match.group(0).rstrip(").,")
            _mark_marker(target, "filed.txt", identity)
            filed.append(url)
            if kind == "prevention":
                prevention_tracked[text.casefold()] = url
        else:
            skipped.append(text)
    return filed, skipped, prevention_tracked


def prevention_section(notes: list[dict], tracked: dict[str, str] | None = None) -> str:
    """Prevention question plus stored notes. No note means one unanswered bullet."""
    urls = tracked or {}
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    for note in notes:
        if note.get("kind") != "prevention":
            continue
        text = str(note.get("text") or "")
        key = text.casefold()
        if not key or key in seen:
            continue
        seen.add(key)
        rows.append((key, text))
    lines = ["## Prevention", "", PREVENTION_QUESTION, ""]
    if not rows:
        lines.append("- unanswered")
    else:
        for key, text in rows:
            lines.append(f"- {text}")
            url = urls.get(key)
            if url:
                lines.append(f"- tracked: {url}")
    lines.append("")
    return "\n".join(lines)


def _latest_prevention_path(project: Path) -> Path:
    up = _user_paths_scratch()
    state = up.workspace_state_dir(Path(project)) if up is not None else Path(project) / ".chaos-engine-state"
    return state / "session-scratch" / "latest-prevention.md"


def _publish_latest_prevention(project: Path, section: str) -> None:
    path = _latest_prevention_path(project)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(section, encoding="utf-8")


def prevention_followup(project: Path) -> str:
    """Short lines from the latest sealed prevention section and pending retro queue, or empty."""
    bullets: list[str] = []
    try:
        text = _latest_prevention_path(project).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        text = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line == "- unanswered":
            bullets.append(line)
            continue
        match = _TRACKED_URL.search(line)
        if match is None:
            continue
        bullets.append("- tracked: " + match.group(1).rstrip(").,"))
    seen: set[str] = set()
    unique: list[str] = []
    for item in bullets:
        if item in seen:
            continue
        seen.add(item)
        unique.append(item)
    if any(item != "- unanswered" for item in unique):
        unique = [item for item in unique if item != "- unanswered"]
    if not unique:
        return ""
    return "## Prevention\n" + "\n".join(unique[:8])


def _short_prevention_report(notes: list[dict]) -> str:
    return (
        "# Session prevention\n\n"
        "SessionEnd wrote this prevention report and did not file GitHub issues.\n\n"
        + prevention_section(notes)
    )


def render_report(
    notes: list[dict],
    *,
    elapsed: float,
    filed: list[str],
    skipped: list[str],
    still_open: list[str],
    prevention_tracked: dict[str, str] | None = None,
) -> str:
    sections = ["thinking", "repetition", "issue", "enhancement", "highlight"]
    lines = [
        "# Session retrospective",
        "",
        "The session exceeded one hour. SessionEnd wrote this report and staged enhancement/prevention notes for owner confirmation.",
        "",
        f"Elapsed seconds: {int(elapsed)}.",
        "",
    ]
    if still_open:
        lines.append("Subagents still open at session end: " + ", ".join(still_open) + ".")
        lines.append("")
    for kind in sections:
        lines.append(f"## {kind.capitalize()}")
        rows = [note["text"] for note in notes if note["kind"] == kind]
        if rows:
            lines.extend(f"- {text}" for text in rows)
        else:
            lines.append("- none")
        lines.append("")
    lines.append("## Filed")
    if filed:
        lines.extend(f"- {url}" for url in filed)
    elif any(note["kind"] in _FILED_KINDS for note in notes):
        lines.append("- not filed")
    else:
        lines.append("- nothing actionable")
    if skipped:
        lines.append("")
        lines.append("Not filed in this pass:")
        lines.extend(f"- {text}" for text in skipped)
    lines.append("")
    lines.append(prevention_section(notes, prevention_tracked).rstrip("\n"))
    lines.append("")
    return "\n".join(lines)


_SOURCE_REPO = Path(__file__).resolve().parents[2]


def owner_learning_authorized(project: Path, session_id: str) -> bool:
    """True only when this session's owner pre-authorized filing."""
    if os.environ.get("CHAOS_ENGINE_LEARNING_PREAUTHORIZED", "").strip() == "1":
        return True
    return (folder(project, session_id) / "owner-authorized").is_file()


def run_learning_session(project: Path, session_id: str, text: str, run=None) -> Path:
    """Write one awaiting-approval draft and persist into pending-approvals.json (#787 BUG-05)."""
    target = folder(project, session_id)
    target.mkdir(parents=True, exist_ok=True)
    draft = target / "learning-draft.md"
    cleaned = str(text or "").strip()
    if cleaned and cleaned.casefold() != "lesson":
        if not draft.is_file():
            draft.write_text(f"- awaiting approval: {cleaned}\n", encoding="utf-8")
        try:
            rl = Path(__file__).resolve().parents[1] / "runtime" / "retro_ledger.py"
            if rl.is_file():
                mod_l = _ce_load_module("ce_retro_ledger_ss", rl)
                mod_l.enqueue_pending_approval(
                    project,
                    cleaned,
                    origin="learning_session",
                    kind="explicit-awaiting-approval",
                    portability="upstream-harness",
                    rationale=f"learning-session:{session_id}",
                    proof_anchor=str(session_id or ""),
                )
        except Exception:
            pass
    elif not draft.is_file():
        # Preserve file existence with actionable pending pointer rather than empty placeholder.
        draft.write_text("- nothing actionable\n", encoding="utf-8")
    if owner_learning_authorized(project, session_id) and run is not None:
        run(["gh", "issue", "create", "--title", cleaned[:80] or "harness-improvement", "--body-file", str(draft)])
        run(["gh", "pr", "create", "--title", cleaned[:80] or "harness-improvement", "--body-file", str(draft)])
    return draft


def stream_worktree_count(repo: Path) -> int:
    """Linked worktrees plus the main worktree. Zero when repo is not a checkout."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 0
    if completed.returncode != 0:
        return 0
    return sum(1 for line in completed.stdout.splitlines() if line.startswith("worktree "))


def _worktree_paths(repo: Path) -> list[Path]:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if completed.returncode != 0:
        return []
    found: list[Path] = []
    for line in completed.stdout.splitlines():
        if line.startswith("worktree "):
            found.append(Path(line.split(" ", 1)[1].strip()))
    return found


def _protected_worktree(path: Path) -> bool:
    """Never remove the source checkout. Unresolvable paths stay too."""
    try:
        resolved = path.resolve()
    except OSError:
        return True
    source = _SOURCE_REPO.resolve()
    return resolved == source or source in resolved.parents


def delivery_merge_cleanup(repo: Path, paths: list[Path]) -> int:
    """Remove session stream worktrees and return the count.

    Only paths this call names, and only when git lists them as linked
    worktrees. The main worktree and any protected checkout stay.
    """
    listed = _worktree_paths(repo)
    if not listed:
        return 0
    main = listed[0].resolve()
    known = {item.resolve() for item in listed}
    for path in paths:
        try:
            resolved = Path(path).resolve()
        except OSError:
            continue
        if resolved == main or resolved not in known or _protected_worktree(resolved):
            continue
        try:
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", "--force", str(resolved)],
                capture_output=True,
                text=True,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
    return stream_worktree_count(repo)


def _stage_session_notes(project: Path, session_id: str, notes: list[dict]) -> list[dict]:
    rt_path = Path(__file__).resolve().parents[1] / "runtime" / "retro_triage.py"
    if not rt_path.is_file():
        return []
    try:
        rt = _ce_load_module("ce_retro_triage_ss", rt_path)
        findings = rt.collect_session_findings(project, session_id)
        if not findings:
            findings = [
                {
                    "text": str(n.get("text") or ""),
                    "nature": "prevention" if n.get("kind") == "prevention" else "enhancement",
                    "source": "session_scratch",
                }
                for n in notes
                if n.get("kind") in _FILED_KINDS and str(n.get("text") or "").strip()
            ]
        if not findings:
            return []
        deadline = time.monotonic() + min(1.5, FILE_BUDGET_SECONDS)
        budget_runner = _default_run(deadline)

        def _bounded_gh(argv: list[str]):
            code, out = budget_runner(argv)
            return type("_GhRes", (), {"returncode": code, "stdout": out})()

        runner = None if os.environ.get("CHAOS_ENGINE_OFFLINE", "").strip() == "1" else _bounded_gh
        res = rt.stage_triage_batch(project, findings, session_id=session_id, gh_runner=runner)
        return [it for it in (res.get("items") or []) if isinstance(it, dict) and it.get("session_id") == session_id and it.get("status") == "pending"]
    except Exception:
        return []


def retrospective(project: Path, session_id: str, elapsed: float | None, *, run=None) -> str | None:
    """Return the session-end report, or None once sealed. Stages >1h notes without unconfirmed `gh issue create`."""
    if not str(session_id or "").strip():
        return None
    target = folder(project, session_id)
    if elapsed is None or elapsed <= ONE_HOUR_SECONDS:
        if (target / "prevention.done").is_file():
            return None
        target.mkdir(parents=True, exist_ok=True)
        notes = load_notes(project, session_id)
        report = _short_prevention_report(notes)
        (target / "report.md").write_text(report, encoding="utf-8")
        _publish_latest_prevention(project, prevention_section(notes))
        _seal_done(target / "prevention.done")
        return report
    if not target.is_dir():
        target.mkdir(parents=True, exist_ok=True)
    done = target / "retro.done"
    notes = load_notes(project, session_id)
    to_stage = _pending_for(target, notes, "staged.txt")
    if done.is_file() and not to_stage:
        return None
    staged_items = _stage_session_notes(project, session_id, notes)
    for _kind, _text, identity in to_stage:
        _mark_marker(target, "staged.txt", identity)
    staged_lines = [
        f"{it.get('id', 'TRI')}: {it.get('disposition', 'track-as-enhancement')} -> {it.get('sanitized_text') or it.get('text', '')}"
        for it in staged_items
    ] or [text for _k, text, _id in to_stage]
    report = render_report(
        notes,
        elapsed=float(elapsed),
        filed=[],
        skipped=staged_lines,
        still_open=open_agents(project, session_id),
        prevention_tracked={},
    )
    if staged_lines:
        confirm_block = "\n## Staged for Confirmation\n" + "\n".join(
            f"- awaiting confirmation: {ln}" for ln in staged_lines
        ) + "\n\nRun `retro triage` / `retro apply --approve-all` to confirm.\n"
        report = report.rstrip() + "\n" + confirm_block
    (target / "report.md").write_text(report, encoding="utf-8")
    _publish_latest_prevention(project, prevention_section(notes))
    _seal_done(done)
    return report


PDCA_VERDICTS = frozenset({"approved", "changes_requested", "fixed", "pass", "passed", "fail", "failed", "blocked"})
_ENHANCEMENTS_HDR = _LazyPattern(r"^\s*(?P<hashes>#{2,6})\s+enhancements?\b.*$", re.IGNORECASE)
_ANY_HEADING = _LazyPattern(r"^\s*(?P<hashes>#{1,6})\s+\S")
_FENCE_LINE = _LazyPattern(r"^\s*(?:```|~~~)")
_LIST_ITEM_PREFIX = _LazyPattern(r"^\s*(?:[-*+]|\d+[.)])\s+")


def extract_enhancements_from_text(text: str) -> list[str]:
    """Extract cleaned items from a ``## Enhancements`` markdown section in subagent output."""
    lines = str(text or "").splitlines()
    in_section = False
    section_level = 2
    in_fence = False
    found: list[str] = []
    for raw in lines:
        if _FENCE_LINE.match(raw):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        hdr = _ENHANCEMENTS_HDR.match(raw)
        if hdr:
            in_section = True
            section_level = len(hdr.group("hashes"))
            continue
        if in_section:
            other = _ANY_HEADING.match(raw)
            if other:
                if len(other.group("hashes")) <= section_level:
                    break
                continue
        if not in_section:
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        cleaned = _LIST_ITEM_PREFIX.sub("", stripped).strip()
        if not cleaned or cleaned.casefold() in {"none", "none.", "n/a", "nil", "-"}:
            continue
        if cleaned not in found:
            found.append(cleaned)
    return found


def pdca_rounds_path(project: Path, session_id: str) -> Path:
    """Return the JSONL log path for delegated multi-agent PDCA rounds."""
    return folder(project, session_id) / "pdca-rounds.jsonl"


def record_pdca_round(
    project: Path,
    session_id: str,
    *,
    round_id: str,
    role: str,
    verdict: str,
    agent_id: str = "",
    findings: Sequence[str] = (),
    head_sha: str = "",
    deliverable_root: str = "",
    enhancements: Sequence[str] | str = (),
    target_repo: str = "",
) -> Path:
    """Append one structured PDCA round handoff record for session-end learning aggregation."""
    sid = str(session_id or "").strip()
    rid = str(round_id or "").strip()
    role_clean = str(role or "").strip()
    verdict_clean = str(verdict or "").strip().casefold().replace("-", "_")
    if not sid:
        raise ValueError("session_id must not be blank")
    if not rid:
        raise ValueError("round_id must not be blank")
    if not role_clean:
        raise ValueError("role must not be blank")
    if verdict_clean not in PDCA_VERDICTS:
        raise ValueError(f"unsupported verdict {verdict!r}; expected one of {sorted(PDCA_VERDICTS)}")
    clean_findings = [str(item).strip() for item in findings if str(item or "").strip()]
    clean_enhancements: list[str] = []
    if isinstance(enhancements, str):
        extracted = extract_enhancements_from_text(enhancements)
        raw_items = extracted if extracted else [
            _LIST_ITEM_PREFIX.sub("", ln.strip()).strip()
            for ln in enhancements.splitlines()
            if ln.strip()
        ]
    else:
        raw_items = []
        for item in enhancements:
            text_item = str(item or "").strip()
            if not text_item:
                continue
            extracted = extract_enhancements_from_text(text_item)
            if extracted:
                raw_items.extend(extracted)
            else:
                raw_items.append(_LIST_ITEM_PREFIX.sub("", text_item).strip())
    for item in raw_items:
        cleaned = scrub(item)
        if cleaned and cleaned.casefold() not in {"none", "none.", "n/a", "nil", "-"} and cleaned not in clean_enhancements:
            clean_enhancements.append(cleaned)
    repo_clean = str(target_repo or "").strip()
    entry: dict[str, object] = {
        "roundId": rid,
        "role": role_clean,
        "verdict": verdict_clean,
        "agentId": str(agent_id or "").strip(),
        "findings": clean_findings,
        "headSha": str(head_sha or "").strip(),
        "deliverableRoot": str(deliverable_root or "").strip(),
        "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if repo_clean:
        entry["targetRepo"] = repo_clean
    if clean_enhancements:
        entry["enhancements"] = clean_enhancements
    path = pdca_rounds_path(project, sid)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    if clean_enhancements:
        agent_label = str(agent_id or role_clean).strip() or "subagent"
        for item in clean_enhancements:
            append_note(project, sid, agent=agent_label, kind="enhancement", text=item)
    return path


def read_pdca_rounds(project: Path, session_id: str) -> list[dict]:
    """Read structured PDCA round handoff records written during the session."""
    sid = str(session_id or "").strip()
    if not sid:
        return []
    path = pdca_rounds_path(project, sid)
    if not path.is_file():
        return []
    rounds: list[dict] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and item.get("roundId") and item.get("role"):
            rounds.append(item)
    return rounds
