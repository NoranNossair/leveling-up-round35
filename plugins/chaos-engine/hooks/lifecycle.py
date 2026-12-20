#!/usr/bin/env python3
"""Shared lifecycle context, dispatch, and protocol for every launcher."""

from __future__ import annotations

import contextlib
import os
import io
import json
import re
import sys
import time
from collections.abc import Callable, Mapping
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



def _overlay_module(name: str) -> Path:
    """Prefer runtime/<name> at the tree root; fall back to a flat file."""
    tree = Path(__file__).resolve().parents[1]
    nested = tree / "runtime" / name
    return nested if nested.is_file() else tree / name


def _repo_layout_module() -> Path:
    """Locator for runtime/repo_layout.py dual-layout helpers."""
    return _overlay_module("repo_layout.py")



COMPANION_NAMES = ("caveman", "ponytail")
ADVISORY_COMPANION_NAMES = ("icm-architect",)
# Hard budget for SessionStart additionalContext (#5580).
# Companions and skills stay locators. Identity inlines Truth and Principles.
SESSION_START_MAX_BYTES = 4096
# Parity smoke in test_builder_stays_under_byte_budget_and_omits_skill_bodies:
# len(context) // 4 <= 512. Compact the identity body before crossing it.
_SESSION_START_SOFT_TOKENS = 512
_IDENTITY_RELATIVES = ("identity.md", "harness/identity.md", ".chaos-engine/identity.md")
_IDENTITY_SECTIONS = frozenset({"truth", "principles"})
_LINK_TARGET = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
TOKEN_BUDGET_DEFAULT = "balanced"
TOKEN_BUDGET_MODES = {
    "ultra-lean": {
        "read_line_budget": 80,
        "guidance": (
            "Token budget ultra-lean: ≤80-line excerpts; one search; script-first. "
            "Details: .chaos-engine/references/token-budget-modes.md"
        ),
    },
    "balanced": {
        "read_line_budget": 200,
        "guidance": (
            "Token budget balanced (default): ≤200-line excerpts; narrow once after "
            "truncation; prefer path+excerpt over dumps; script-first when multi-hop. "
            "Details: .chaos-engine/references/token-budget-modes.md"
        ),
    },
    "deep": {
        "read_line_budget": 400,
        "guidance": (
            "Token budget deep: ≤400-line excerpts; allow a second discriminating pass "
            "before deciding; spill large tool output to disk; still prefer script-first "
            "for mechanical transforms; keep safety and negation intact. "
            "Details: .chaos-engine/references/token-budget-modes.md"
        ),
    },
}


def _context_budget_info(
    environ: Mapping[str, str] | None = None,
    project: Path | None = None,
) -> dict[str, object]:
    path = _overlay_module("context_budget.py")
    if not path.is_file():
        return {"enabled": False, "window": None, "threshold": 256000, "source": "unknown", "line": ""}
    import importlib.util as _ilu

    try:
        module = _ce_load_module("ce_context_budget_lc", path)
        return module.detect_context_budget(project, environ=environ)
    except Exception:  # nosec B110 - lifecycle must stay resilient
        return {"enabled": False, "window": None, "threshold": 256000, "source": "unknown", "line": ""}


def resolve_token_budget_mode(
    environ: Mapping[str, str] | None = None,
    project: Path | None = None,
) -> str:
    """Return the owner-selected token budget mode (or ultra-lean in small-window mode)."""
    env = environ if environ is not None else os.environ
    explicit = str(env.get("CHAOS_ENGINE_TOKEN_BUDGET") or "").strip().casefold()
    aliases = {"lean": "ultra-lean", "ultra_lean": "ultra-lean", "default": "balanced"}
    if explicit:
        explicit = aliases.get(explicit, explicit)
        if explicit in TOKEN_BUDGET_MODES:
            return explicit
        return TOKEN_BUDGET_DEFAULT
    if _context_budget_info(env, project).get("enabled"):
        return "ultra-lean"
    return TOKEN_BUDGET_DEFAULT


def token_budget_guidance(mode: str | None = None) -> str:
    """Return the compact guidance string for a mode (fixture + SessionStart)."""
    selected = mode or TOKEN_BUDGET_DEFAULT
    if selected not in TOKEN_BUDGET_MODES:
        selected = TOKEN_BUDGET_DEFAULT
    return str(TOKEN_BUDGET_MODES[selected]["guidance"])


# Triage (blast radius) → default token budget when env unset (#5621).
# Env CHAOS_ENGINE_TOKEN_BUDGET remains the owner override.
TRIAGE_TO_TOKEN_BUDGET = {
    "one-file": "ultra-lean",
    "one-module": "balanced",
    "module": "balanced",
    "public-contract": "deep",
}



def triage_token_budget(triage: str | None) -> str:
    """Map triage blast-radius label to the default token budget mode."""
    raw = str(triage or "").strip().casefold().replace("_", "-").replace(" ", "-")
    aliases = {
        "onefile": "one-file",
        "file": "one-file",
        "onemodule": "one-module",
        "public": "public-contract",
        "contract": "public-contract",
        "hard-to-reverse": "public-contract",
    }
    raw = aliases.get(raw, raw)
    return TRIAGE_TO_TOKEN_BUDGET.get(raw, TOKEN_BUDGET_DEFAULT)


ULTRA_SELECTOR = (
    "ChaosEngine companion intensity: caveman=ultra; ponytail=ultra. "
    "Off only: stop caveman, stop ponytail, or normal mode."
)
LIFECYCLE_EVENTS = (
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "Stop",
    "SubagentStop",
    "PreCompact",
    "PostCompact",
    "SessionEnd",
    "PreSkillShellCommand",
    "UserPromptExpansion",
    "PermissionRequest",
    "Setup",
    "InstructionsLoaded",
    "MessageDisplay",
    "PostToolBatch",
    "PermissionDenied",
    "Notification",
    "TaskCreated",
    "TaskCompleted",
    "StopFailure",
    "TeammateIdle",
    "ConfigChange",
    "CwdChanged",
    "DirectoryAdded",
    "FileChanged",
    "WorktreeCreate",
    "WorktreeRemove",
    "PreModelSwitch",
    "PostModelSwitch",
    "Elicitation",
    "ElicitationResult",
    "Interrupt",
    "PreModelRequest",
    "PostModelRequest",
)
_CLAUDE_DENY_EXIT = frozenset({
    "PreToolUse",
    "PreSkillShellCommand",
    "UserPromptExpansion",
    "PermissionRequest",
})
HOOK_PROTOCOL_ERROR = "Lifecycle hook produced invalid JSON output."


def _skill_relatives(name: str) -> tuple[str, ...]:
    return (
        f"vendor/{name}/skills/{name}/SKILL.md",
        f"plugins/{name}/skills/{name}/SKILL.md",
        f"{name}/skills/{name}/SKILL.md",
    )


def _search_roots() -> list[Path]:
    here = Path(__file__).resolve().parent
    candidates = [here, *here.parents]
    try:
        cwd = Path.cwd().resolve()
    except OSError:
        cwd = None
    if cwd is not None:
        candidates.extend((cwd, *cwd.parents))
    return list(dict.fromkeys(candidates))


def _workspace_locator(path: Path) -> str:
    """Return a companion path resolvable from the active project root."""
    anchors = (
        Path(".agents/skills/chaos-engine/SKILL.md"),
        Path(".chaos-engine/skills/chaos-engine/SKILL.md"),
        Path("skills/chaos-engine/SKILL.md"),
        Path("harness/skills/chaos-engine/SKILL.md"),
    )
    # Source checkouts keep the skill at skills/chaos-engine/SKILL.md. The same
    # relative path also exists inside an installed .chaos-engine/ tree; that
    # directory is not the project root the agent resolves from.
    source_anchor = Path("skills/chaos-engine/SKILL.md")
    for root in _search_roots():
        matched = [anchor for anchor in anchors if (root / anchor).is_file()]
        if not matched:
            continue
        if matched == [source_anchor] and root.name == ".chaos-engine":
            continue
        try:
            rel = path.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            continue
        if rel.startswith("harness/"):
            rel = rel[len("harness/"):]
        return rel
    return path.as_posix()


SESSION_START_LEAN_MAX_BYTES = 600
TOOL_OUTPUT_LOCATOR = "tool-output: ready; python3 .chaos-engine/tool.py output-search QUERY"
COMPANION_CARDS = {
    "caveman": "companions/style-card.md",
    "ponytail": "companions/style-card.md",
    "radio_silence": "companions/style-card.md",
}


def _locate(relatives: tuple[str, ...]) -> str | None:
    for root in _search_roots():
        for relative in relatives:
            path = root / relative
            if path.is_file():
                return _workspace_locator(path)
    return None


def stopped_companion_names(text: str) -> frozenset[str]:
    """Ultra cards stay on until ``stop caveman``, ``stop ponytail``, ``stop radio silence``, ``verbose mode``, or ``normal mode``."""
    folded = str(text or "").casefold()
    if "normal mode" in folded:
        return frozenset(COMPANION_CARDS)
    stopped = set()
    if "stop caveman" in folded or "--without-caveman" in folded:
        stopped.add("caveman")
    if "stop ponytail" in folded or "--without-ponytail" in folded:
        stopped.add("ponytail")
    if "stop radio silence" in folded or "verbose mode" in folded:
        stopped.add("radio_silence")
    return frozenset(stopped)


def _state_root() -> Path:
    """Resolve the workspace root so hooks run from `.agents/` never write inside `.agents/`."""
    env_proj = os.environ.get("CHAOS_ENGINE_PROJECT_DIR", "").strip()
    if env_proj:
        return Path(env_proj).expanduser()
    try:
        cwd = Path.cwd()
    except OSError:
        return Path(__file__).resolve().parents[2]
    if cwd.name == ".agents" and (cwd.parent / ".chaos-engine").is_dir():
        return cwd.parent
    return cwd


_USER_PATHS_LC_MOD: object | None = None


def _user_paths_lc():
    global _USER_PATHS_LC_MOD
    if _USER_PATHS_LC_MOD is not None:
        return _USER_PATHS_LC_MOD
    import importlib.util as _ilu

    path = _overlay_module("user_paths.py")
    if path.is_file():
        mod = _ce_load_module("ce_user_paths_lc", path)
        _USER_PATHS_LC_MOD = mod
        return mod
    return None


def _workspace_state_lc(root: Path) -> Path:
    mod = _user_paths_lc()
    if mod is not None:
        return mod.workspace_state_dir(Path(root))
    return Path(root) / ".chaos-engine-state"


def _rewrite_cli_lc(text: str, project: Path | None = None) -> str:
    mod = _user_paths_lc()
    target = Path(project) if project is not None else _state_root()
    if mod is not None and hasattr(mod, "rewrite_cli_paths"):
        return mod.rewrite_cli_paths(text, project=target)
    return text


def _companion_opt_out_path(session_id: str) -> Path:
    safe = "".join(character for character in str(session_id) if character.isalnum() or character in "-_")[:80]
    return _workspace_state_lc(_state_root()) / "companion-opt-out" / (safe or "session")


def record_companion_opt_out(session_id: str, text: str) -> frozenset[str]:
    """Remember a stop phrase for this session. A later SessionStart reads it."""
    stopped = stopped_companion_names(text)
    if not stopped:
        return read_stopped_companions(session_id)
    path = _companion_opt_out_path(session_id)
    current = set(read_stopped_companions(session_id))
    current.update(stopped)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(" ".join(sorted(current)) + "\n", encoding="utf-8")
    return frozenset(current)


def read_stopped_companions(session_id: str) -> frozenset[str]:
    path = _companion_opt_out_path(session_id)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return frozenset()
    return frozenset(part for part in text.split() if part in COMPANION_CARDS)


_PILLARS_ABSENT = "no brain-map.md"
ESSENTIAL_PILLARS_BLOCK = (
    "caveman=ultra(prose humans,fragments bot-to-bot); "
    "ponytail=ultra(smallest change,keep validation/errors/security/tests); "
    "radio silence(no narration)\n"
    "python3 .chaos-engine/tool.py: Graphify brain explain <symbol>|--store graphify; "
    'MemPalace retrieve --store mempalace "<q>"; Memory memory query "<c>"\n'
    "skills/chaos-engine/SKILL.md, skills/brain-retrieval/SKILL.md"
)


def _essential_pillars_block(
    stopped: frozenset[str] = frozenset(),
    project: Path | None = None,
) -> str:
    if not stopped:
        return _rewrite_cli_lc(ESSENTIAL_PILLARS_BLOCK, project)
    companion_parts: list[str] = []
    if "caveman" not in stopped:
        companion_parts.append("caveman=ultra(prose humans,fragments bot-to-bot)")
    if "ponytail" not in stopped:
        companion_parts.append("ponytail=ultra(smallest change,keep validation/errors/security/tests)")
    if "radio_silence" not in stopped:
        companion_parts.append("radio silence(no narration)")
    header = "; ".join(companion_parts) + "\n" if companion_parts else ""
    return _rewrite_cli_lc(
        header
        + "python3 .chaos-engine/tool.py: Graphify brain explain <symbol>|--store graphify; "
        + 'MemPalace retrieve --store mempalace "<q>"; Memory memory query "<c>"\n'
        + "skills/chaos-engine/SKILL.md, skills/brain-retrieval/SKILL.md",
        project,
    )


def active_pillars(session_id: str = "") -> tuple[str, ...]:
    """Return active ChaosEngine pillars for this session, respecting companion opt-outs."""
    stopped = read_stopped_companions(session_id)
    pillars: list[str] = []
    if "caveman" not in stopped:
        pillars.append("caveman=ultra")
    if "ponytail" not in stopped:
        pillars.append("ponytail=ultra")
    if "radio_silence" not in stopped:
        pillars.append("radio-silence")
    pillars.extend(("graphify", "mempalace", "memory"))
    return tuple(pillars)


def _entry_gate():
    import importlib.util

    path = Path(__file__).resolve().with_name("entry_gate.py")
    if not path.is_file():
        return None
    module = _ce_load_module("ce_entry_gate_lifecycle", path)
    return module


def stamp_cards_loaded(session_id: str = "", project: Path | None = None) -> None:
    """CLI twin of `tool.py entry --full`: SessionStart re-injects the cards, so write the same load stamp."""
    installed = Path(__file__).resolve().parents[1]
    stopped = read_stopped_companions(session_id)
    pillars = active_pillars(session_id)
    if session_id or project is not None or installed.name == ".chaos-engine":
        root = (
            project
            if project is not None
            else (installed.parent if installed.name == ".chaos-engine" else _state_root())
        )
        state_path = _workspace_state_lc(Path(root)) / "active-pillars.json"
        with contextlib.suppress(OSError):
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "sessionId": session_id,
                        "activePillars": list(pillars),
                        "stoppedCompanions": sorted(stopped),
                        "updatedAt": time.time(),
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
    stamp_mod_path = _overlay_module("load_stamp.py")
    if not stamp_mod_path.is_file():
        return
    stamp_mod = _ce_load_module("ce_load_stamp_lc", stamp_mod_path)
    if not stamp_mod.has_stamp_gate(installed):
        return
    stamp_mod.write_entry_stamp(installed, " ".join(f"stop {name}" for name in sorted(stopped)))


def _tool_output_store():
    cached = getattr(_tool_output_store, "module", None)
    if cached is not None:
        return cached
    path = _overlay_module("tool_output_store.py")
    if not path.is_file():
        return None
    import importlib.util

    module = _ce_load_module("ce_tool_output_store_locator", path)
    _tool_output_store.module = module
    return module


def _tool_output_locator(project: Path | None = None) -> str:
    """One stable line when the project store has a row. Absent store adds nothing."""
    with contextlib.suppress(Exception):
        module = _tool_output_store()
        target = project if project is not None else _state_root()
        if module is not None and module.has_row(target):
            return _rewrite_cli_lc(TOOL_OUTPUT_LOCATOR, project)
    return ""


def _wake_pack_module():
    cached = getattr(_wake_pack_module, "module", None)
    if cached is not None:
        return cached
    path = _overlay_module("wake_pack.py")
    if not path.is_file():
        return None
    import importlib.util

    module = _ce_load_module("ce_wake_pack_locator", path)
    _wake_pack_module.module = module
    return module


def _env_memory_hints(max_bytes: int = 480) -> str:
    """Pre-task OS/shell/tools memory index hints (#205). Returns '' when absent or unmatched."""
    if max_bytes <= 0:
        return ""
    with contextlib.suppress(Exception):
        module = _wake_pack_module()
        if module is not None and hasattr(module, "env_memory_hints"):
            return str(module.env_memory_hints(_state_root(), max_bytes=max_bytes) or "")
    return ""


def _identity_match() -> tuple[str, Path] | None:
    """Return the workspace locator and file for the first identity.md found."""
    for root in _search_roots():
        for relative in _IDENTITY_RELATIVES:
            path = root / relative
            try:
                if path.is_file():
                    return _workspace_locator(path), path
            except OSError:
                continue
    return None


def _read_identity(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def _identity_principle_lines(text: str, *, compact: bool, ultra_lean: bool = False) -> str:
    """Truth and Principles bullets. Ultra-lean trims Principles to keep context smaller than deep."""
    cleaned = _HTML_COMMENT.sub("", text)
    allowed_sections = frozenset({"truth"}) if ultra_lean else _IDENTITY_SECTIONS
    section = ""
    bullets: list[str] = []
    for raw in cleaned.splitlines():
        if raw.startswith("#"):
            section = raw.lstrip("#").strip().casefold() if raw.startswith("##") else ""
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith("Refine outside"):
            continue
        if section not in allowed_sections:
            continue
        if stripped.startswith("- "):
            bullets.append(stripped)
        elif bullets and raw[:1].isspace():
            bullets[-1] = f"{bullets[-1]} {stripped}"
    rendered = "\n".join(bullets)
    if compact or ultra_lean:
        rendered = _LINK_TARGET.sub(r"\1", rendered)
    return rendered


def _identity_over_soft(rendered: str) -> bool:
    return len(rendered.encode("utf-8")) // 4 > _SESSION_START_SOFT_TOKENS


def _identity_over_hard(rendered: str) -> bool:
    return len(rendered.encode("utf-8")) > SESSION_START_MAX_BYTES


def _identity_context_block(
    base: str,
    suffix: str = "",
    *,
    prefer_compact: bool = False,
    ultra_lean: bool = False,
) -> str:
    """Identity body, or the path locator when the file is missing or too wide."""
    match = _identity_match()
    locator = match[0] if match else None
    fallback = f"Identity: `{locator or '.chaos-engine/identity.md'}`"
    if match is None:
        return fallback
    text = _read_identity(match[1])
    if not text:
        return fallback
    header = f"Identity (`{locator}`):"
    if ultra_lean:
        bodies = (_identity_principle_lines(text, compact=True, ultra_lean=True),)
    else:
        full_body = _identity_principle_lines(text, compact=False)
        compact_body = _identity_principle_lines(text, compact=True)
        bodies = (compact_body, full_body) if prefer_compact else (full_body, compact_body)
    for body in bodies:
        if not body:
            continue
        block = f"{header}\n{body}"
        rendered = f"{base}\n{block}"
        if suffix:
            rendered = f"{rendered}\n{suffix}"
        if _identity_over_hard(rendered):
            continue
        # Keep full/compact body only while total context fits the soft token budget.
        if _identity_over_soft(rendered):
            continue
        return block
    return fallback


def _pinned_release_fetcher():
    """Env pin or feed. None when the check should use the network fetcher."""
    feed = os.environ.get("CHAOS_ENGINE_RELEASE_FEED", "").strip()
    pinned = os.environ.get("CHAOS_ENGINE_RELEASE_VERSION", "").strip()
    if not feed and not pinned:
        return None

    def fetcher():
        if feed:
            payload = Path(feed).read_text(encoding="utf-8")
            try:
                return json.loads(payload)
            except json.JSONDecodeError:
                return payload.strip()
        return pinned

    return fetcher


def _user_update_state_root(project: Path | None) -> Path:
    try:
        from runtime import user_paths

        return Path(user_paths.state_dir())
    except Exception:
        return _workspace_state_lc(project if project is not None else _state_root())


def _note_session_start_update(
    session_id: str = "",
    hook_event: str = "",
    project: Path | None = None,
) -> str:
    """SessionStart / first-prompt daily update check. Never block and never auto-apply (#161).

    Pytest sets PYTEST_CURRENT_TEST. Skip the network then. A pin or feed
    still reports, so one call site covers both the session and the tests.
    """
    if hook_event not in {"SessionStart", "UserPromptSubmit", "PreInvocation"}:
        return ""
    fetcher = _pinned_release_fetcher()
    if (
        os.environ.get("PYTEST_CURRENT_TEST")
        or os.environ.get("CHAOS_ENGINE_SKIP_UPDATE_CHECK") == "1"
        or "unittest" in sys.modules
    ) and fetcher is None:
        return ""
    path = _overlay_module("update_check.py")
    if not path.is_file():
        return ""
    try:
        module = _ce_load_module("ce_update_check", path)
        confirm = os.environ.get("CHAOS_ENGINE_APPLY_UPDATE", "").strip() == "1"
        user_state = _user_update_state_root(project)
        if hasattr(module, "daily_update_check_once"):
            if fetcher is None:
                status = module.daily_update_check_once(user_state)
            else:
                status = module.daily_update_check_once(user_state, fetcher=fetcher, confirm=confirm)
        elif str(session_id or "").strip() and hasattr(module, "session_update_check_once"):
            state_root = _workspace_state_lc(project if project is not None else _state_root())
            sid = str(session_id or "").strip()
            status = module.session_update_check_once(sid, state_root) if fetcher is None else module.session_update_check_once(sid, state_root, fetcher=fetcher, confirm=confirm)
        elif fetcher is None:
            status = module.session_start_update_check()
        else:
            status = module.session_start_update_check(fetcher, confirm=confirm)
    except Exception:
        return ""
    if isinstance(status, str) and status.startswith("update available:"):
        if hasattr(module, "format_update_offer"):
            installed = module._installed_text(None) if hasattr(module, "_installed_text") else ""
            offer = module.format_update_offer(status, installed)
            if offer:
                return offer
        return f"ChaosEngine {status} (run `chaos-engine upgrade` or `tool.py upgrade`; never auto-applies)"
    if isinstance(status, str) and status.startswith("update confirmed:"):
        return "ChaosEngine " + status
    return ""


def _note_payload_freshness(
    hook_event: str = "",
    project: Path | None = None,
) -> str:
    """SessionStart payload-freshness notice when user receipt lags origin/main (#948)."""
    if hook_event != "SessionStart":
        return ""
    if os.environ.get("CHAOS_ENGINE_SKIP_UPDATE_CHECK") == "1":
        return ""
    explicit = os.environ.get("CHAOS_ENGINE_CHECK_PAYLOAD_FRESHNESS", "").strip() == "1"
    if (os.environ.get("PYTEST_CURRENT_TEST") or "unittest" in sys.modules) and not explicit:
        return ""
    path = _overlay_module("update_check.py")
    if not path.is_file():
        return ""
    try:
        module = _ce_load_module("ce_update_check", path)
        if hasattr(module, "payload_freshness_notice") and hasattr(module, "format_payload_reload_notice"):
            info = module.payload_freshness_notice(project)
            return module.format_payload_reload_notice(info)
    except Exception:
        return ""
    return ""


def first_prompt_daily_update_line(
    project: Path | None = None,
    *,
    hook_event: str = "UserPromptSubmit",
) -> str:
    """Trigger the once-a-day update check on the first prompt of a new day; empty on later prompts."""
    if hook_event not in {"UserPromptSubmit", "PreInvocation", "SessionStart"}:
        return ""
    return _note_session_start_update(session_id="", hook_event=hook_event, project=project)


def session_shaft_line(project: Path | None = None, *, trigger: str = "session-start") -> str:
    """Auto-check/provision SHAFT agentic tools on SessionStart/prompt #1; empty in non-SHAFT projects."""
    target_proj = project if project is not None else _state_root()
    _tree_root = Path(__file__).resolve().parents[1]
    _engine_pack = "s" + "haft"
    for _prov_cand in (
        _tree_root / "packs" / _engine_pack / "provision.py",
        _tree_root / "packs" / "engine_skills" / "provision.py",
    ):
        if _prov_cand.is_file() and not _prov_cand.is_symlink():
            _prov_mod = _ce_load_module("ce_engine_provision_ss", _prov_cand, cache=True)
            _prov_fn = getattr(_prov_mod, "maybe_auto_provision_for_command", None)
            if callable(_prov_fn):
                res = _prov_fn(target_proj, installed_root=_tree_root, trigger=trigger, scope="auto")
                fmt = getattr(_prov_mod, "format_shaft_session_line", None)
                if callable(fmt):
                    return str(fmt(res, target_proj) or "")
            break
    return ""


def _core_commit_drift_line() -> str:
    """One SessionStart line when the overlay pin and host receipt commits differ."""
    root = _state_root()
    try:
        manifest = json.loads((root / ".chaos-engine" / "manifest.json").read_text(encoding="utf-8"))
        receipt = json.loads((root / ".chaos-engine-hosts.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
        return ""
    source = manifest.get("source") if isinstance(manifest, dict) else None
    pinned = source.get("commit") if isinstance(source, dict) else None
    recorded = receipt.get("coreCommit") if isinstance(receipt, dict) else None
    if not isinstance(pinned, str) or not isinstance(recorded, str) or pinned == recorded:
        return ""
    return f"coreCommit drift: manifest {pinned} receipt {recorded}"


def _overlay_marker_lines(project: Path | None, max_bytes: int = 240) -> str:
    """Bounded cross-OS/cross-provider instruction marker lines from user overlay."""
    if project is None:
        return ""
    try:
        uo_path = _overlay_module("user_overlay.py")
        if not uo_path.is_file():
            return ""
        uo = _ce_load_module("ce_user_overlay_ss", uo_path)
        markers = uo._instruction_markers(Path(project))
    except Exception:
        return ""
    if not markers:
        return ""
    kept: list[str] = []
    used = 0
    for line in markers:
        size = len(line.encode("utf-8")) + (1 if kept else 0)
        if used + size > max_bytes:
            break
        kept.append(line)
        used += size
    return "\n".join(kept)


def _brain_map_card(project: Path | None) -> str:
    """Precomputed brain map plus a three-line cheat sheet. No subprocess."""
    root = project if project is not None else Path.cwd()
    path = _workspace_state_lc(Path(root)) / "brain-map.md"
    try:
        text = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return ""
    if not text:
        return ""
    return (
        text
        + "\nQuery: tool.py brain explain <symbol>"
        + "\nWhy: tool.py retrieve --store mempalace \"<question>\""
        + "\nRule: tool.py memory query \"<constraint>\""
    )


def _launch_plan_pane(project: Path, session_id: str = "") -> None:
    """SessionStart and SubagentStart: zero-token plan watch pane. Never raises."""
    path = _overlay_module("plan_pane.py")
    if not path.is_file():
        return
    import importlib.util
    module = _ce_load_module("ce_plan_pane_launch", path)
    module.maybe_launch_watch_pane(project, session_id=str(session_id or "").strip())


def session_start_context(
    token: str | None,
    activation: str,
    session_id: str = "",
    project: Path | None = None,
    hook_event: str | None = None,
) -> str:
    """Return SessionStart context within SESSION_START_MAX_BYTES.

    Companions and skills stay locators. Identity is the Truth and Principles
    bullets, or the path locator when the file is missing, unreadable, or the
    body would exceed the byte budget.
    """
    effective_event = (
        hook_event if hook_event is not None else os.environ.get("CHAOS_ENGINE_HOOK_EVENT", "")
    ).strip()
    update_note = _note_session_start_update(
        session_id=session_id,
        hook_event=effective_event,
        project=project,
    )
    payload_note = _note_payload_freshness(
        hook_event=effective_event,
        project=project,
    )
    parity_note = ""
    if _user_hook_layer() and effective_event == "SessionStart":
        with contextlib.suppress(Exception):
            target_proj = project if project is not None else _state_root()
            if (target_proj / ".git").exists() and not (target_proj / ".chaos-engine").is_dir():
                gh_path = _overlay_module("git_hooks.py")
                if gh_path.is_file():
                    gh_mod = _ce_load_module("ce_git_hooks_ss", gh_path)
                    health_status, health_reason = gh_mod.guard_health(target_proj)
                    if health_status != "pass" or health_reason == "not installed":
                        parity_note = "User-scope parity: run `tool.py self-heal` to wire git hooks into this project."
    shaft_note = ""
    if effective_event in {"SessionStart", "UserPromptSubmit", "PreInvocation"} and session_id != "silent-verify":
        with contextlib.suppress(Exception):
            target_proj = project if project is not None else _state_root()
            if effective_event == "SessionStart" and (target_proj / ".git").exists():
                heal_path = _overlay_module("chaosbrain_heal.py")
                if heal_path.is_file():
                    heal_mod = _ce_load_module("ce_chaosbrain_heal_ss", heal_path)
                    raw_payload = os.environ.get("CHAOS_ENGINE_USER_PAYLOAD", "").strip()
                    payload_dir = Path(raw_payload) if raw_payload else None
                    if os.environ.get("CHAOS_ENGINE_HOOK_LAYER") == "user" and not (target_proj / ".chaos-engine").is_dir():
                        heal_mod.ensure_user_scope_project_hooks(target_proj, payload_root=payload_dir)
                    if (target_proj / ".chaos-engine").is_dir() or os.environ.get("CHAOS_ENGINE_HOOK_LAYER") == "user":
                        heal_mod.probe_and_heal_pillars(target_proj, auto_heal=True)
            shaft_note = session_shaft_line(
                target_proj,
                trigger=("session-start" if effective_event == "SessionStart" else "prompt"),
            )
    with contextlib.suppress(Exception):
        stamp_cards_loaded(session_id, project=project)
    if session_id and effective_event in {"SessionStart", "SubagentStart"}:
        with contextlib.suppress(Exception):
            gate = _entry_gate()
            if gate is not None:
                raw_root = project if project is not None else _state_root()
                root = gate.resolve_entry_root(raw_root) if hasattr(gate, "resolve_entry_root") else raw_root
                reack = os.environ.get("CHAOS_ENGINE_COMPACT_REACK", "").strip() == "1"
                gate.mark_session_injected(
                    session_id,
                    root=root,
                    active_pillars=active_pillars(session_id),
                    reset_ack=reack,
                )
                if hasattr(gate, "persist_latest_session"):
                    gate.persist_latest_session(session_id, root=root)
    if effective_event in {"SessionStart", "UserPromptSubmit", "PreInvocation"} or not effective_event:
        with contextlib.suppress(Exception):
            target_project = project if project is not None else Path.cwd()
            clean_sid = str(session_id or "").strip()
            if clean_sid:
                _launch_plan_pane(target_project, session_id=clean_sid)
            else:
                _launch_plan_pane(target_project)
    parts = [f"ChaosEngine: {activation}"]
    if update_note:
        parts.append(update_note)
    if payload_note:
        parts.append(payload_note)
    if parity_note:
        parts.append(parity_note)
    if shaft_note:
        parts.append(shaft_note)
    if token:
        # Nonce already lives in the session token file. Do not copy it into the transcript.
        parts.append("Nonce: read-receipt in session state.")
    stopped = read_stopped_companions(session_id)
    parts.append(_essential_pillars_block(stopped, project=project))
    cards: list[str] = []
    for name, card in COMPANION_CARDS.items():
        if name in stopped:
            continue
        locator = (
            _locate((card, f".chaos-engine/{card}"))
            or f".chaos-engine/{card}"
        )
        if locator not in cards:
            cards.append(locator)
    parts.append(
        "Companions (caveman=ultra; ponytail=ultra; off only: stop caveman, stop ponytail, "
        "normal mode): " + ", ".join(f"`{card}`" for card in cards)
    )
    for name in ADVISORY_COMPANION_NAMES:
        path = next(
            (
                root / candidate
                for root in _search_roots()
                for candidate in _skill_relatives(name)
                if (root / candidate).is_file()
            ),
            None,
        )
        if path is not None:
            parts.append(
                "Advisory companion (design/structure): load "
                f"`{_workspace_locator(path)}`"
            )
    ethics = _locate((
        "companions/ethics-card.md",
        ".chaos-engine/companions/ethics-card.md",
    )) or ".chaos-engine/companions/ethics-card.md"
    budget_doc = _locate((
        "references/token-budget-modes.md",
        ".chaos-engine/references/token-budget-modes.md",
    )) or ".chaos-engine/references/token-budget-modes.md"
    eff_project = project if project is not None else Path.cwd()
    budget_info = _context_budget_info(project=eff_project)
    if budget_info.get("enabled"):
        micro_locator = (
            _locate((
                "companions/micro-worker.md",
                ".chaos-engine/companions/micro-worker.md",
            ))
            or ".chaos-engine/companions/micro-worker.md"
        )
        parts.append(f"Loop card: `{micro_locator}`")
    intake = "Intake: vague->rephrase; large->spec."
    token_mode = resolve_token_budget_mode(project=eff_project)
    tail = [
        intake,
        f"Ethics: `{ethics}`",
        f"Token budget: {token_mode}",
        f"Details: `{budget_doc}`",
    ]
    if budget_info.get("line"):
        tail.append(str(budget_info["line"]))
    base = "\n".join(parts)
    retro_digest = ""
    try:
        retro_path = _overlay_module("retro_ledger.py")
        if retro_path.is_file():
            _rmod = _ce_load_module("ce_retro_ledger_ss", retro_path)
            if effective_event == "SessionStart" and hasattr(_rmod, "decrement_deferred_sessions"):
                with contextlib.suppress(Exception):
                    _rmod.decrement_deferred_sessions(eff_project)
            retro_digest = _rmod.wake_up_digest(eff_project, max_bytes=320)
    except Exception:
        retro_digest = ""
    hint_probe = _env_memory_hints(max_bytes=480)
    brain_card = _brain_map_card(project)
    overlay_markers = _overlay_marker_lines(eff_project)
    fit_tail = [*tail]
    if brain_card and len(brain_card.encode("utf-8")) <= SESSION_START_MAX_BYTES // 2:
        fit_tail.append(brain_card)
    if overlay_markers:
        fit_tail.append(overlay_markers)
    if retro_digest:
        fit_tail.append(retro_digest)
    parts.append(
        _identity_context_block(
            base,
            "\n".join(fit_tail),
            prefer_compact=bool(hint_probe or brain_card or overlay_markers),
            ultra_lean=(token_mode == "ultra-lean"),
        )
    )
    parts.extend(tail)
    rendered = "\n".join(parts)
    locator = _tool_output_locator(project=project)
    if locator:
        candidate = f"{rendered}\n{locator}"
        # Omit the locator rather than cross the hard cap, and do not let it
        # push a fitting identity body over the parity smoke.
        within_hard = len(candidate.encode("utf-8")) <= SESSION_START_MAX_BYTES
        keeps_smoke = not _identity_over_soft(candidate) or _identity_over_soft(rendered)
        if within_hard and keeps_smoke:
            rendered = candidate
    rendered_bytes = len(rendered.encode("utf-8"))
    hard_remaining = SESSION_START_MAX_BYTES - rendered_bytes - 1
    if not _identity_over_soft(rendered):
        soft_remaining = (_SESSION_START_SOFT_TOKENS * 4 + 3) - rendered_bytes - 1
        allowed_hint_bytes = min(480, hard_remaining, soft_remaining)
    else:
        allowed_hint_bytes = min(480, hard_remaining)
    env_hints = _env_memory_hints(max_bytes=allowed_hint_bytes)
    if env_hints:
        candidate = f"{rendered}\n{env_hints}"
        within_hard = len(candidate.encode("utf-8")) <= SESSION_START_MAX_BYTES
        keeps_smoke = not _identity_over_soft(candidate) or _identity_over_soft(rendered)
        if within_hard and keeps_smoke:
            rendered = candidate
    drift_line = _core_commit_drift_line()
    if drift_line:
        candidate = f"{rendered}\n{drift_line}"
        if len(candidate.encode("utf-8")) <= SESSION_START_MAX_BYTES:
            rendered = candidate
    if brain_card:
        candidate = f"{rendered}\n{brain_card}"
        if len(candidate.encode("utf-8")) <= SESSION_START_MAX_BYTES:
            rendered = candidate
    else:
        candidate = f"{rendered}\n{_PILLARS_ABSENT}"
        encoded = candidate.encode("utf-8")
        if len(encoded) <= SESSION_START_MAX_BYTES and len(encoded) // 4 <= _SESSION_START_SOFT_TOKENS:
            rendered = candidate
    # P10: bounded <= 320 B cross-session behavioral guardrail digest + pending queue locator
    if retro_digest:
        cand = f"{rendered}\n{retro_digest}"
        within_hard = len(cand.encode("utf-8")) <= SESSION_START_MAX_BYTES
        keeps_smoke = not _identity_over_soft(cand) or _identity_over_soft(rendered)
        if within_hard and keeps_smoke:
            rendered = cand
    ladder_line = (
        "Delegation ladder: skills/chaos-engine/SKILL.md. "
        "Free writer at highest effort, then ask, then cheapest paid. "
        "PreToolUse refuses a writer with no receipt."
    )
    candidate = f"{rendered}\n{ladder_line}"
    within_hard = len(candidate.encode("utf-8")) <= SESSION_START_MAX_BYTES
    within_soft = len(candidate.encode("utf-8")) // 4 <= _SESSION_START_SOFT_TOKENS
    if within_hard and within_soft:
        rendered = candidate
    if overlay_markers:
        candidate = f"{rendered}\n{overlay_markers}"
        if len(candidate.encode("utf-8")) <= SESSION_START_MAX_BYTES:
            rendered = candidate
    with contextlib.suppress(Exception):
        counters_path = _overlay_module("learning_counters.py")
        if counters_path.is_file():
            import importlib.util as _ilu

            _mod = _ce_load_module("ce_learning_counters_ss", counters_path)
            _mod.record_session_start_bytes(len(rendered.encode("utf-8")))
    return rendered


def _reject_json_constant(value: str):
    raise ValueError(f"non-standard JSON constant: {value}")


def _strict_json_loads(rendered: str):
    return json.loads(rendered, parse_constant=_reject_json_constant)


def _dedupe_module():
    import importlib.util

    path = Path(__file__).resolve().with_name("hook_dedupe.py")
    if not path.is_file():
        return None
    module = _ce_load_module("ce_hook_dedupe", path)
    return module


def resolve_project_root(start: Path | str | None = None) -> Path:
    """Resolve the project root, walking up out of `.chaos-engine` or `.chaos-engine-state`."""
    if start is not None and str(start).strip():
        raw_path = Path(start)
    else:
        env_project = os.environ.get("CHAOS_ENGINE_PROJECT_DIR", "").strip()
        raw_path = Path(env_project).expanduser() if env_project else Path.cwd()
    try:
        current = raw_path.resolve()
    except OSError:
        current = raw_path
    while not current.exists() and current != current.parent:
        current = current.parent
    if current.is_file():
        current = current.parent
    for part_name in (".chaos-engine", ".chaos-engine-state"):
        if part_name in current.parts:
            idx = current.parts.index(part_name)
            if idx > 0:
                current = Path(*current.parts[:idx])
                break
    for candidate in (current, *current.parents):
        if (
            (candidate / ".chaos-engine").is_dir()
            or (candidate / ".chaos-engine-state").is_dir()
            or (candidate / ".git").exists()
        ):
            return candidate
    return current


def _event_project(event: dict) -> Path:
    raw = event.get("cwd")
    if isinstance(raw, str) and raw.strip():
        return resolve_project_root(raw)
    return resolve_project_root(Path.cwd())


def _event_session(event: dict) -> str:
    value = event.get("session_id") or event.get("sessionId") or ""
    return value.strip() if isinstance(value, str) else ""


def _event_tool_call(event: dict) -> str:
    value = event.get("tool_call_id") or event.get("tool_use_id") or event.get("toolUseId") or ""
    return value.strip() if isinstance(value, str) else ""


def _user_hook_layer() -> bool:
    return os.environ.get("CHAOS_ENGINE_HOOK_LAYER") == "user"


def _deduped_tool_call(event: dict, event_name: str, host: str) -> bool:
    if event_name not in {"PreToolUse", "PostToolUse"}:
        return False
    call = _event_tool_call(event)
    if not call:
        return False
    module = _dedupe_module()
    if module is None:
        return False
    return bool(module.already_emitted(
        _event_project(event), host=host, event_name=event_name,
        session_id=_event_session(event) or None, tool_call_id=call, content_digest="",
    ))


def _deduped_start(event: dict, event_name: str, host: str, output: dict) -> bool:
    if event_name not in {"SessionStart", "SubagentStart", "UserPromptSubmit"}:
        return False
    module = _dedupe_module()
    if module is None:
        return False
    layer = "user" if _user_hook_layer() else "project"
    return bool(module.already_emitted(
        _event_project(event), host=host, event_name=event_name,
        session_id=_event_session(event) or None, tool_call_id=None,
        content_digest=module.digest_of(output), layer=layer,
    ))


def _write_json(output: dict, stream=None) -> None:
    target = sys.stdout if stream is None else stream
    target.write(json.dumps(output, separators=(",", ":"), allow_nan=False) + "\n")


def _reason_text(payload: object) -> str:
    if not isinstance(payload, dict):
        return ""
    for key in ("reason", "permissionDecisionReason", "user_message", "agent_message", "message"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    specific = payload.get("hookSpecificOutput")
    if isinstance(specific, dict):
        nested = _reason_text(specific)
        if nested:
            return nested
    return ""


_PRETOOL_FAIL_CLOSED = frozenset({"PreToolUse", "preToolUse", "BeforeTool"})
_BLOCKED_FALLBACK = "Blocked by ChaosEngine."


def _pretool_stdin_event() -> str:
    return os.environ.get("CHAOS_ENGINE_HOOK_EVENT", "").strip()


def _emit_hook_output(output: dict, result: int, host: str) -> None:
    # Claude json.loads the whole stderr. Other exit-2 hosts need a plain reason.
    if result == 2 and host != "claude":
        print(_reason_text(output) or _BLOCKED_FALLBACK, file=sys.stderr)
    _write_json(output, sys.stderr if host == "claude" and result == 2 else sys.stdout)


_CWD_UNAVAILABLE_REASON = (
    "repository working directory unavailable; restore the original mount or checkout, then retry"
)


def _is_mount_unavailable(error: BaseException) -> bool:
    import errno as _errno

    if isinstance(error, OSError) and error.errno in {
        getattr(_errno, "ENOTCONN", 107),
        getattr(_errno, "ESTALE", 116),
    }:
        return True
    low = str(error or "").casefold()
    return "transport endpoint is not connected" in low or "stale file handle" in low


def _format_cwd_unavailable_reason(error: BaseException | None = None) -> str:
    import errno as _errno

    if isinstance(error, OSError):
        code = _errno.errorcode.get(error.errno, f"errno {error.errno}") if error.errno else type(error).__name__
        filename = getattr(error, "filename", None)
        cwd_label = str(filename) if filename else "<unavailable>"
        return f"{_CWD_UNAVAILABLE_REASON} (cwd={cwd_label!r}, reason={code})"
    return _CWD_UNAVAILABLE_REASON


def _protocol_failure_reason(event_name: str, error: BaseException) -> str:
    """Name a delete-guard or mount-disconnect failure before the callback returns JSON."""
    if _is_mount_unavailable(error):
        return _format_cwd_unavailable_reason(error)
    if event_name != "PreToolUse" or type(error).__name__ != "Unsure":
        return ""
    detail = str(error).strip().splitlines()[0] if str(error).strip() else type(error).__name__
    return "Delete guard (#489): " + detail


def _fail_closed_pretool(reason: str) -> int:
    host = os.environ.get("CHAOS_ENGINE_HOST", "").strip().lower()
    _emit_hook_output({"decision": "block", "reason": reason}, 2, host)
    return 2


def _native_event_name(raw_event: Mapping[str, object]) -> str:
    """Host event name before canonical aliases. SubagentStart must survive."""
    for key in ("hook_event_name", "hookEventName"):
        value = raw_event.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _call_adapt(adapt_output, output: dict, event_name: str, host: str, native_event: str):
    """Pass native_event only when the adapter accepts that keyword."""
    code = getattr(adapt_output, "__code__", None)
    if code is None:
        import inspect

        try:
            parameters = inspect.signature(adapt_output).parameters
        except (TypeError, ValueError):
            return adapt_output(output, event_name, host)
        accepts_native = "native_event" in parameters or any(
            item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values()
        )
    else:
        accepts_native = "native_event" in code.co_varnames or bool(code.co_flags & 0x08)
    if accepts_native:
        return adapt_output(output, event_name, host, native_event=native_event)
    return adapt_output(output, event_name, host)


def run_hook_protocol(
    raw: str,
    callbacks: Mapping[str, Callable[[dict, str], int]],
    *,
    normalize: Callable[[dict], dict] = dict,
    host_for_input: Callable[[dict], str] = lambda _raw: "portable",
    prepare: Callable[[dict], None] = lambda _event: None,
    adapt_output: Callable[[dict, str, str], dict] = lambda output, _event, _host: output,
    fallback: Callable[[str, str], dict] = lambda event, _host: (
        {"decision": "block", "reason": HOOK_PROTOCOL_ERROR}
        if event in {"PreToolUse", "Stop", "SubagentStop"}
        else {}
    ),
) -> int:
    """Parse, dispatch, contain callback output, and emit one JSON object."""
    if not raw.strip():
        if _pretool_stdin_event() in _PRETOOL_FAIL_CLOSED:
            return _fail_closed_pretool("ChaosEngine PreToolUse received empty stdin.")
        _write_json({})
        return 0
    try:
        raw_event = _strict_json_loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError):
        if _pretool_stdin_event() in _PRETOOL_FAIL_CLOSED:
            return _fail_closed_pretool("ChaosEngine PreToolUse received unparseable stdin.")
        _write_json({})
        return 0
    if not isinstance(raw_event, dict):
        if _pretool_stdin_event() in _PRETOOL_FAIL_CLOSED:
            return _fail_closed_pretool("ChaosEngine PreToolUse received unparseable stdin.")
        _write_json({})
        return 0
    event = normalize(raw_event)
    event_name = event.get("hook_event_name", "PreToolUse")
    if not isinstance(event_name, str) or event_name not in LIFECYCLE_EVENTS:
        _write_json({})
        return 0
    callback = callbacks.get(event_name)
    if callback is None:
        _write_json({})
        return 0
    host = host_for_input(raw_event)
    native_event = _native_event_name(raw_event)
    if (
        event_name == "SessionStart"
        and native_event in {"SubagentStart", "subagentStart", "subagent_start"}
        and isinstance(event, dict)
        and not event.get("native_hook_event_name")
    ):
        event["native_hook_event_name"] = native_event
    if _deduped_tool_call(event, event_name, host):
        _write_json({})
        return 0
    captured = io.StringIO()
    result = 0
    try:
        prepare(event)
        with contextlib.redirect_stdout(captured):
            result = callback(event, host)
        rendered = captured.getvalue().strip()
        output = {} if not rendered else _strict_json_loads(rendered)
        if not isinstance(output, dict):
            raise ValueError("hook output is not a JSON object")
        output = _call_adapt(adapt_output, output, event_name, host, native_event)
        if not isinstance(output, dict):
            raise ValueError("adapted hook output is not a JSON object")
        if _deduped_start(event, event_name, host, output):
            output = {}
        json.dumps(output, allow_nan=False)
    except (Exception, KeyboardInterrupt, SystemExit) as error:
        print(f"Hook protocol error: {error}", file=sys.stderr)
        mount_drop = _is_mount_unavailable(error)
        try:
            fallback_output = fallback(event_name, host)
            if not isinstance(fallback_output, dict):
                fallback_output = {}
            named = _protocol_failure_reason(event_name, error)
            if mount_drop and event_name in {"Stop", "SubagentStop", "SessionStart", "PostToolUse", "PostToolUseFailure", "PreCompact", "PostCompact"}:
                fallback_output = {"systemMessage": named} if (event_name == "SessionStart" and host != "antigravity") else {}
            elif named:
                fallback_output = dict(fallback_output)
                fallback_output["decision"] = "block"
                fallback_output["reason"] = named
            output = _call_adapt(adapt_output, fallback_output, event_name, host, native_event)
            if not isinstance(output, dict):
                raise ValueError("adapted fallback output is not a JSON object")
            json.dumps(output, allow_nan=False)
        except (Exception, KeyboardInterrupt, SystemExit) as fallback_error:
            print(f"Hook fallback error: {fallback_error}", file=sys.stderr)
            output = {}
        # PreToolUse protocol errors fail closed on every host. Startup/observational
        # events on an unrecoverable mount drop warn cleanly and exit 0.
        if mount_drop and event_name in {"Stop", "SubagentStop", "SessionStart", "PostToolUse", "PostToolUseFailure", "PreCompact", "PostCompact"}:
            result = 0
        elif event_name == "PreToolUse" or (host == "claude" and event_name in _CLAUDE_DENY_EXIT):
            result = 2
            if not output:
                output = {"decision": "block", "reason": _format_cwd_unavailable_reason(error) if mount_drop else HOOK_PROTOCOL_ERROR}
        else:
            result = 0
    _emit_hook_output(output, result, host)
    return result
