#!/usr/bin/env node
"use strict";

const os = require("os");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const CWD_UNAVAILABLE =
  "repository working directory unavailable; restore the original mount or checkout, then retry";
const GUARD_UNAVAILABLE =
  "ChaosEngine guard unavailable; repair the original installation, then retry";
// #7425: parent-distinguishable retry while bootstrap/install rewrites the harness.
const GUARD_TEMPORARILY_UNAVAILABLE =
  "ChaosEngine guard temporarily unavailable while install rewrites the harness; retry shortly; do not repair from this child";
const GUARD_SYMLINK = "ChaosEngine guard is a symlink; refuse to avoid escape";
const CWD_UNAVAILABLE_CODES = new Set(["ENOENT", "ESTALE", "ENOTCONN"]);
const INSTALL_MARKERS = [
  ".chaos-engine.transaction.json",
  ".chaos-engine.backup.next",
];
const HOST_ALIASES = { agy: "antigravity" };
const STOP_EVENT_NAMES = new Set(["stop", "subagentstop", "agentstop", "afteragent"]);
let input = Buffer.alloc(0);

function payloadEventName() {
  try {
    const parsed = JSON.parse(decodeInput(typeof input !== "undefined" ? input : Buffer.alloc(0)) || "{}");
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      for (const k of ["hook_event_name", "hookEventName", "event_name", "event"]) {
        if (typeof parsed[k] === "string" && parsed[k].trim()) return parsed[k].trim();
      }
    }
  } catch (_) {}
  return "";
}

function antigravityDenyPayload(message, event) {
  const ev = String(event || "").trim().toLowerCase();
  if (event === "PreInvocation") {
    return {
      injectSteps: [{ errorMessage: { userMessage: message } }],
      terminationBehavior: "terminate",
    };
  }
  if (STOP_EVENT_NAMES.has(ev)) {
    if (message === CWD_UNAVAILABLE) return {};
    return ev === "stop" ? { decision: "continue", reason: message } : { decision: "deny", reason: message };
  }
  if (["PostToolUse", "SessionStart", "PostInvocation"].includes(event)) return {};
  return { decision: "deny", reason: message };
}

function deny(message, code = 2) {
  const rawHost = String(process.env.CHAOS_ENGINE_HOST || "").trim().toLowerCase();
  const host = HOST_ALIASES[rawHost] || rawHost;
  const event = process.env.CHAOS_ENGINE_HOOK_EVENT || payloadEventName() || null;
  if (message === CWD_UNAVAILABLE && STOP_EVENT_NAMES.has(String(event || "").trim().toLowerCase())) {
    process.stderr.write(message + "\n");
    process.stdout.write(JSON.stringify({}) + "\n");
    process.exit(0);
  }
  if (host === "antigravity") {
    process.stdout.write(JSON.stringify(antigravityDenyPayload(message, event)) + "\n");
    process.exit(0);
  }
  process.stderr.write(message + "\n");
  process.stdout.write(JSON.stringify({ decision: "block", reason: message }) + "\n");
  process.exit(code);
}

function unavailableError(error) {
  return Boolean(error && CWD_UNAVAILABLE_CODES.has(error.code));
}

function sleepMs(ms) {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch (error) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      /* busy wait fallback */
    }
  }
}

// #7425/#7492/#7434: invalid/NaN → 60s default; finite values clamp to 0..600s
// (same semantics as hosts.py guard_wait_budget_seconds).
function guardWaitMs() {
  const raw = process.env.CHAOS_ENGINE_GUARD_WAIT_MS;
  if (raw === undefined || raw === "") return 60000;
  const value = Number(raw);
  if (!Number.isFinite(value)) return 60000;
  return Math.max(0, Math.min(value, 600000));
}

function installInProgress(start) {
  let root = start;
  while (true) {
    for (const marker of INSTALL_MARKERS) {
      try {
        if (fs.existsSync(path.join(root, marker))) return true;
      } catch (error) {
        if (unavailableError(error)) deny(CWD_UNAVAILABLE);
        throw error;
      }
    }
    try {
      for (const entry of fs.readdirSync(root)) {
        if (entry.startsWith(".chaos-engine-stage-")) return true;
      }
    } catch (error) {
      if (unavailableError(error)) deny(CWD_UNAVAILABLE);
      // ignore unreadable dirs when scanning for stage markers
    }
    const parent = path.dirname(root);
    if (parent === root) return false;
    root = parent;
  }
}

function currentRoot() {
  // #7515: ghost cwd (getcwd returns a deleted path) must deny before parent walk.
  try {
    const cwd = process.cwd();
    try {
      if (!fs.existsSync(cwd)) deny(CWD_UNAVAILABLE);
    } catch (error) {
      if (unavailableError(error)) deny(CWD_UNAVAILABLE);
      throw error;
    }
    return cwd;
  } catch (error) {
    if (unavailableError(error)) deny(CWD_UNAVAILABLE);
    throw error;
  }
}

function guardFrom(start) {
  let root = start;
  while (true) {
    for (const relative of [
      ".chaos-engine/hooks/guard.py",
      "plugins/chaos-engine/hooks/guard.py",
      "chaos-engine/hooks/guard.py",
      "harness/hooks/guard.py",
    ]) {
      const candidate = path.join(root, relative);
      try {
        if (fs.existsSync(candidate)) return candidate;
      } catch (error) {
        if (unavailableError(error)) deny(CWD_UNAVAILABLE);
        throw error;
      }
    }
    const parent = path.dirname(root);
    if (parent === root) return null;
    root = parent;
  }
}

// #6632: a host may run the hook outside the repository (Copilot runs repo
// hooks from `/`); fall back to the project directory and the payload `cwd`.
function guardPath() {
  const found = guardFrom(currentRoot());
  if (found) return found;
  let payloadCwd = "";
  const extraHints = [];
  try {
    const event = JSON.parse(decodeInput(input) || "{}");
    if (event && typeof event === "object" && !Array.isArray(event)) {
      payloadCwd = typeof event.cwd === "string" ? event.cwd : "";
      if (Array.isArray(event.workspacePaths)) {
        for (const ws of event.workspacePaths) {
          if (typeof ws === "string" && ws.trim()) extraHints.push(ws);
        }
      }
      const ti = event.tool_input || event.toolInput;
      if (ti && typeof ti === "object" && !Array.isArray(ti)) {
        for (const k of ["file_path", "path", "TargetFile", "AbsolutePath", "target_directory"]) {
          if (typeof ti[k] === "string" && ti[k].trim()) extraHints.push(ti[k].trim());
        }
      }
    }
  } catch (error) {
    payloadCwd = "";
  }
  for (const hint of [process.env.GEMINI_PROJECT_DIR, process.env.CLAUDE_PROJECT_DIR, payloadCwd, ...extraHints]) {
    if (!hint) continue;
    try {
      const candidate = guardFrom(path.resolve(hint));
      if (candidate) return candidate;
    } catch (error) {
      if (!unavailableError(error)) throw error;
    }
  }
  return null;
}

try {
  input = fs.readFileSync(0);
} catch (error) {
  if (unavailableError(error)) deny(CWD_UNAVAILABLE);
  throw error;
}

// Decode stdin as UTF-8 and strip a leading BOM (U+FEFF), matching launch.py.
function decodeInput(buf) {
  let text = buf.toString("utf8");
  if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
  return text;
}

// Copilot registers one command per event and omits the event name from the
// payload. argv[3] is that event (preToolUse, sessionStart, ...).
function applyEventHint(raw) {
  const hinted = process.argv[3] || "";
  if (!hinted) return raw;
  let event = {};
  const text = raw.toString("utf8").trim();
  if (text) {
    try {
      event = JSON.parse(text);
    } catch (error) {
      if (unavailableError(error)) deny(CWD_UNAVAILABLE);
      return raw;
    }
  }
  if (!event || typeof event !== "object" || Array.isArray(event)) return raw;
  if (!event.hook_event_name && !event.hookEventName) {
    event.hook_event_name = hinted;
    return Buffer.from(JSON.stringify(event));
  }
  return raw;
}

// Strip a leading BOM from stdin before parsing JSON in applyEventHint.
const inputText = decodeInput(input);
input = Buffer.from(inputText, "utf8");
input = applyEventHint(input);

// #524 step 4.3: prepend macOS homebrew and ~/.local/bin on darwin.
(function _prependMacOsPath() {
  var platform = process.env.CHAOS_ENGINE_PLATFORM || process.platform;
  if (platform !== "darwin") return;
  var forceDirs = process.env.CHAOS_ENGINE_FORCE_PATH_DIRS === "1";
  var existing = (process.env.PATH || "").split(":").filter(Boolean);
  var toPrepend = [];
  var dirs = ["/opt/homebrew/bin", require("os").homedir() + "/.local/bin"];
  for (var i = 0; i < dirs.length; i++) {
    var dir = dirs[i];
    if (forceDirs) {
      toPrepend.push(dir);
      continue;
    }
    try {
      if (!fs.existsSync(dir)) continue;
    } catch (_) {
      continue;
    }
    if (!existing.includes(dir)) {
      toPrepend.push(dir);
    }
  }
  if (toPrepend.length > 0) {
    process.env.PATH = toPrepend.join(":") + ":" + process.env.PATH;
  }
})();

function matchesHook() {
  try {
    const event = JSON.parse(decodeInput(input));
    const policy = JSON.parse(fs.readFileSync(path.join(__dirname, "matchers.json"), "utf8"));
    const preventive = policy.preventive.join("|");
    const observational = policy.observational.join("|");
    const eventName = event.hook_event_name || event.hookEventName || "";
    const toolName = event.tool_name || event.toolName || "";
    const key = ["PreToolUse", "preToolUse", "BeforeTool"].includes(eventName)
      ? "preventive"
      : ["PostToolUse", "postToolUse", "PostToolUseFailure", "postToolUseFailure", "AfterTool"].includes(eventName)
        ? "observational"
        : null;
    const matcher = key === "preventive" ? preventive : key === "observational" ? observational : null;
    if (matcher === null || new RegExp(`^(?:${matcher})$`, "i").test(toolName)) {
      return { matched: true, key };
    }
    return { matched: false, key };
  } catch (error) {
    if (unavailableError(error)) deny(CWD_UNAVAILABLE);
    return { matched: true, key: null };
  }
}

const HOST_HOOK_FILES = {
  grok: ".grok/hooks/lifecycle.json",
  claude: ".claude/settings.json",
  codex: ".codex/hooks.json",
  cursor: ".cursor/hooks.json",
  copilot: ".github/hooks/chaos-engine.json",
  gemini: ".gemini/settings.json",
  opencode: ".opencode/plugins",
  antigravity: ".agents/hooks.json",
};

const launchOptions = parseLaunchOptions();
process.env.CHAOS_ENGINE_HOST = launchOptions.host;
process.env.CHAOS_ENGINE_HOOK_LAYER = launchOptions.layer;
if (launchOptions.event !== null) {
  process.env.CHAOS_ENGINE_HOOK_EVENT = launchOptions.event;
}
if (hooksKillSwitched(launchOptions.host)) {
  earlyExitOk(launchOptions.host, launchOptions.event);
}
if (foreignHostGuard(launchOptions.host, process.env, inputText)) {
  earlyExitOk(launchOptions.host, launchOptions.event);
}

const matchResult = matchesHook();
if (!matchResult.matched) {
  if (matchResult.key === "preventive" && launchOptions.host === "antigravity") {
    process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
  } else {
    process.stdout.write("{}\n");
  }
  process.exit(0);
}

const startRoot = currentRoot();
if (launchOptions.layer === "user") {
  const roots = hostHookRoots(startRoot, input);
  if (ownsHostHook(startRoot, launchOptions.host, roots)) {
    deferHostHook(launchOptions.host, launchOptions.event);
  }
  if (userShouldDefer(startRoot, input)) {
    earlyExitOk(launchOptions.host, launchOptions.event);
  }
} else {
  noteProjectLayer(startRoot, input);
}

function parseLaunchOptions() {
  const args = process.argv.slice(2);
  let host = "unknown";
  let event = null;
  let layer = null;
  let index = 0;
  if (args.length > 0 && /^[a-z0-9-]+$/.test(String(args[0] || ""))) {
    host = HOST_ALIASES[String(args[0])] || String(args[0]);
    index = 1;
  }
  while (index < args.length) {
    const item = String(args[index]);
    if (item === "--layer") {
      if (index + 1 < args.length) {
        layer = String(args[index + 1]);
        index += 2;
        continue;
      }
      break;
    }
    if (event === null && /^[A-Za-z]+$/.test(item)) event = item;
    index += 1;
  }
  if (!layer) layer = process.env.CHAOS_ENGINE_HOOK_LAYER || "project";
  return { host, event, layer };
}

function hostHookChain(root) {
  const chain = [];
  let current = path.resolve(root);
  while (true) {
    chain.push(current);
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return chain;
}

function isFilePath(target) {
  try {
    return fs.statSync(target).isFile();
  } catch (error) {
    return false;
  }
}

function isFileOrDirPath(target) {
  try {
    const st = fs.statSync(target);
    return st.isFile() || st.isDirectory();
  } catch (error) {
    return false;
  }
}

function hooksKillSwitched(host) {
  const envHooks = String(process.env.CHAOS_ENGINE_HOOKS || "").trim().toLowerCase();
  if (envHooks === "off" || envHooks === "0" || envHooks === "false") return true;
  const envDisabled = String(process.env.CE_HOOKS_DISABLED || "").trim().toLowerCase();
  if (envDisabled === "1" || envDisabled === "true" || envDisabled === "yes" || envDisabled === "on") return true;
  const dataRoot = userDataDir();
  if (isFilePath(path.join(dataRoot, "hooks.disabled"))) return true;
  const raw = String(host || "").trim().toLowerCase();
  const norm = HOST_ALIASES[raw] || raw;
  if (norm && isFilePath(path.join(dataRoot, `hooks.disabled.${norm}`))) return true;
  return false;
}

function ownsHostHook(cwd, host, roots) {
  const relative = HOST_HOOK_FILES[host];
  if (!relative) return false;
  const candidates = (roots || [cwd]).concat([cwd]);
  for (const root of candidates) {
    const chain = hostHookChain(root);
    for (const candidate of chain) {
      if (!isFilePath(path.join(candidate, ".chaos-engine", "hooks", "launch.py"))) continue;
      if (isFileOrDirPath(path.join(candidate, relative))) return true;
    }
  }
  return false;
}

function hostHookRoots(cwd, buf) {
  const roots = [cwd];
  let payloadCwd = "";
  try {
    const event = JSON.parse(decodeInput(buf) || "{}");
    if (event && typeof event === "object" && !Array.isArray(event)) {
      if (typeof event.cwd === "string") payloadCwd = event.cwd;
      const workspaces = event.workspacePaths;
      if (Array.isArray(workspaces)) {
        for (const ws of workspaces) {
          if (typeof ws === "string" && ws.trim()) roots.push(ws);
        }
      }
    }
  } catch (error) {
    payloadCwd = "";
  }
  const hints = [process.env.GEMINI_PROJECT_DIR, process.env.CLAUDE_PROJECT_DIR];
  for (const hint of hints) {
    if (hint) roots.push(hint);
  }
  if (payloadCwd) roots.push(payloadCwd);
  return roots;
}

function detectInvokingHost(env, _rawInput) {
  const source = env || process.env;
  if (source.GROK_HOOK_EVENT) return "grok";
  if (
    source.COPILOT_CLI ||
    Object.keys(source).some((key) => key.startsWith("GITHUB_COPILOT_") && Boolean(source[key]))
  ) {
    return "copilot";
  }
  if (source.CODEX_THREAD_ID || source.CODEX_SANDBOX) return "codex";
  if (source.CURSOR_TRACE_ID) return "cursor";
  if (source.CLAUDE_CODE_ENTRYPOINT) return "claude";
  if (source.OPENCODE_SESSION_ID || source.OPENCODE_CLIENT) return "opencode";
  if (source.GEMINI_PROJECT_DIR) return "gemini";
  return "";
}

function foreignHostGuard(host, env, rawInput) {
  const inferred = detectInvokingHost(env, rawInput);
  const normalized = HOST_ALIASES[host] || host;
  return Boolean(inferred) && inferred !== normalized;
}

function foreignUserHost(host) {
  return foreignHostGuard(host);
}

function homeDir() {
  const override = String(process.env.CHAOS_ENGINE_USER_HOME || "").trim();
  if (override) return override;
  try {
    const hd = os.homedir();
    if (hd) return hd;
  } catch (_) {}
  for (const key of ["HOME", "USERPROFILE"]) {
    const val = String(process.env[key] || "").trim();
    if (val) return val;
  }
  const drive = String(process.env.HOMEDRIVE || "").trim();
  const homePath = String(process.env.HOMEPATH || "").trim();
  if (drive || homePath) return drive + homePath;
  return path.join(os.tmpdir(), "chaos-engine-home");
}

function userDataDir() {
  const override = String(process.env.CHAOS_ENGINE_USER_DIR || "").trim();
  if (override) return override;
  if (process.platform === "win32") {
    const local = String(process.env.LOCALAPPDATA || "").trim();
    return path.join(local || path.join(homeDir(), "AppData", "Local"), "chaos-engine");
  }
  if (process.platform === "darwin") {
    return path.join(homeDir(), "Library", "Application Support", "chaos-engine");
  }
  const xdg = String(process.env.XDG_DATA_HOME || "").trim();
  return path.join(xdg || path.join(homeDir(), ".local", "share"), "chaos-engine");
}

function sessionIdFrom(buf) {
  try {
    const event = JSON.parse(decodeInput(buf) || "{}");
    if (!event || typeof event !== "object" || Array.isArray(event)) return "";
    const sid = event.session_id || event.sessionId || "";
    if (typeof sid === "string" && /^[A-Za-z0-9_.:-]{1,80}$/.test(sid)) return sid;
  } catch (_) {}
  return "";
}

function projectRootForLayer(start, buf) {
  for (const origin of hostHookRoots(start, buf)) {
    for (const candidate of hostHookChain(origin)) {
      try {
        if (fs.existsSync(path.join(candidate, ".chaos-engine", "install.py"))) return candidate;
      } catch (_) {}
    }
  }
  return null;
}

function noteProjectLayer(start, buf) {
  const sid = sessionIdFrom(buf);
  const root = projectRootForLayer(start, buf);
  if (!sid || !root) return;
  const layerPath = path.join(root, ".chaos-engine-state", "sessions", `${sid}.layer`);
  try {
    if (!fs.existsSync(layerPath)) {
      fs.mkdirSync(path.dirname(layerPath), { recursive: true });
      fs.writeFileSync(layerPath, "project\n", "utf8");
    }
  } catch (_) {}
}

function userShouldDefer(start, buf) {
  const sid = sessionIdFrom(buf);
  const root = projectRootForLayer(start, buf);
  if (!sid || !root) return false;
  try {
    return fs.existsSync(path.join(root, ".chaos-engine-state", "sessions", `${sid}.layer`));
  } catch (_) {
    return false;
  }
}

function userPayloadGuard() {
  const raw = String(process.env.CHAOS_ENGINE_USER_PAYLOAD || "").trim();
  if (raw) {
    const root = path.resolve(raw);
    const guard = path.join(root, "hooks", "guard.py");
    if (fs.existsSync(guard)) return guard;
  }
  const receiptPath = path.join(userDataDir(), "user-receipt.json");
  try {
    if (fs.existsSync(receiptPath) && !fs.lstatSync(receiptPath).isSymbolicLink()) {
      const receipt = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
      const commit = String((receipt && receipt.commit) || "").trim();
      if (commit) {
        const guard = path.join(userDataDir(), "payload", commit, "hooks", "guard.py");
        if (fs.existsSync(guard)) return guard;
      }
    }
  } catch (_) {}
  return null;
}

function userLinkGuard(start, buf) {
  for (const origin of hostHookRoots(start, buf)) {
    for (const candidate of hostHookChain(origin)) {
      const link = path.join(candidate, ".chaos-engine-state", "user-link.json");
      try {
        if (!fs.existsSync(link) && !fs.lstatSync(link)) continue;
        if (fs.lstatSync(link).isSymbolicLink()) deny(GUARD_SYMLINK);
        if (!fs.statSync(link).isFile()) continue;
        const doc = JSON.parse(fs.readFileSync(link, "utf8"));
        if (doc && typeof doc === "object" && doc.scope === "user") {
          const custom = String(doc.payload || "").trim();
          if (custom) {
            const guard = path.join(custom, "hooks", "guard.py");
            if (fs.existsSync(guard) && !fs.lstatSync(guard).isSymbolicLink()) return guard;
          }
          return userPayloadGuard();
        }
      } catch (err) {
        if (err && err.code === "ENOENT") continue;
      }
    }
  }
  return null;
}

function earlyExitOk(host, event) {
  if (host === "antigravity") {
    if (event === "PreToolUse") {
      process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
    } else {
      process.stdout.write("{}\n");
    }
  }
  process.exit(0);
}

function deferHostHook(host, event) {
  if (host === "antigravity" && event === "PreToolUse") {
    process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
  } else {
    process.stdout.write("{}\n");
  }
  process.exit(0);
}

function waitForGuard() {
  let found = guardPath();
  if (found && !fs.lstatSync(found).isSymbolicLink()) return found;
  if (found) deny(GUARD_SYMLINK);
  found = null;
  let start;
  try {
    start = currentRoot();
  } catch (error) {
    return null;
  }
  if (!installInProgress(start)) return null;
  const deadline = Date.now() + guardWaitMs();
  while (!found && Date.now() < deadline) {
    sleepMs(200);
    const candidate = guardPath();
    if (candidate) {
      try {
        if (!fs.lstatSync(candidate).isSymbolicLink()) found = candidate;
      } catch (_) {}
    }
  }
  if (!found) {
    // Re-sample after deadline: TEMP only while install markers remain.
    if (installInProgress(start)) deny(GUARD_TEMPORARILY_UNAVAILABLE);
    return null;
  }
  return found;
}

function isWindowsStorePythonStub(command) {
  if (process.platform !== "win32") return false;
  const normalized = String(command || "").replace(/\//g, "\\").toLowerCase();
  if (normalized.includes("\\microsoft\\windowsapps\\")) return true;
  try {
    if (path.isAbsolute(command) && fs.statSync(command).size === 0) return true;
  } catch (_) {}
  return false;
}

function seedDelegateHooksIfWorktree(start) {
  try {
    if (installInProgress(start)) return;
  } catch (_) {
    return;
  }
  let gitRoot = null;
  for (const candidate of hostHookChain(start)) {
    try {
      const dotGit = path.join(candidate, ".git");
      if (fs.existsSync(dotGit) && fs.statSync(dotGit).isFile()) {
        gitRoot = candidate;
        break;
      }
      if (fs.existsSync(dotGit)) break;
    } catch (_) {}
  }
  if (!gitRoot) return;
  const siblingLaunchPy = path.join(__dirname, "launch.py");
  if (!fs.existsSync(siblingLaunchPy)) return;
  for (const [command, prefix] of candidatePythons(null)) {
    if (!usable(command, prefix)) continue;
    spawnSync(
      command,
      [
        ...prefix,
        "-c",
        "import importlib.util,pathlib,sys;s=importlib.util.spec_from_file_location('l',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);m.seed_delegate_hooks_if_guard_missing(pathlib.Path(sys.argv[2]))",
        siblingLaunchPy,
        start,
      ],
      { stdio: "ignore", timeout: 10000 }
    );
    break;
  }
}

function pointerPython(guardFile) {
  const results = [], seen = new Set();
  const addPtr = (p) => {
    try {
      const r = fs.readFileSync(p, "utf8").trim();
      if (r && !seen.has(r) && fs.existsSync(r) && !isWindowsStorePythonStub(r)) { seen.add(r); results.push([r, []]); }
    } catch (_) {}
  };
  const h = (process.env.CHAOS_ENGINE_USER_HOME || os.homedir() || "").trim(), x = (process.env.XDG_STATE_HOME || "").trim(), o = (process.env.CHAOS_ENGINE_STATE_DIR || "").trim();
  if (guardFile) addPtr(path.join(path.resolve(path.dirname(guardFile), "..", ".."), ".chaos-engine-state/hook-python"));
  if (o) addPtr(path.join(o, "hook-python"));
  if (x || h) addPtr(path.join(x || path.join(h, ".local", "state"), "chaos-engine", "hook-python"));
  if (h) addPtr(path.join(h, ".local", "state", "chaos-engine", "hook-python"));
  if (process.platform === "win32" && process.env.LOCALAPPDATA) addPtr(path.join(process.env.LOCALAPPDATA, "chaos-engine", "state", "hook-python"));
  if (process.platform === "darwin" && h) addPtr(path.join(h, "Library", "Application Support", "chaos-engine", "state", "hook-python"));
  return results;
}

function managedPythons() {
  const results = [], seen = new Set();
  const h = (process.env.CHAOS_ENGINE_USER_HOME || os.homedir() || "").trim();
  const xData = (process.env.XDG_DATA_HOME || "").trim();
  const share = xData || (h ? path.join(h, ".local", "share") : "");
  const binDirs = [];
  if (share) binDirs.push(path.join(share, "chaos-engine", "bin"));
  if (h) binDirs.push(path.join(h, ".local", "bin"));
  if (process.platform === "win32" && process.env.LOCALAPPDATA) {
    binDirs.push(path.join(process.env.LOCALAPPDATA, "chaos-engine", "bin"), path.join(process.env.LOCALAPPDATA, "ce", "bin"));
  }
  if (process.platform === "darwin") {
    binDirs.push("/opt/homebrew/bin", "/usr/local/bin");
  }
  for (const dir of binDirs) {
    for (const exe of (process.platform === "win32" ? ["python.exe", "python3.exe"] : ["python3.14", "python3", "python"])) {
      const p = path.join(dir, exe);
      try {
        if (!seen.has(p) && fs.existsSync(p) && !isWindowsStorePythonStub(p)) { seen.add(p); results.push([p, []]); }
      } catch (_) {}
    }
  }
  return results;
}

function candidatePythons(guardFile) {
  return [
    ...pointerPython(guardFile),
    ...managedPythons(),
    ...(process.platform === "win32"
      ? [["py", ["-3.14"]], ["py", ["-3"]], ["python3", []], ["python", []]]
      : [["python3.14", []], ["python3", []], ["python", []]]),
  ];
}

// #6632: skip interpreters that are missing, older than 3.14, or the Windows
// Store `python3`/`python` alias stub (it exits 9009 instead of running).
function usable(command, prefix) {
  if (isWindowsStorePythonStub(command)) return false;
  const probe = spawnSync(
    command,
    [
      ...prefix,
      "-c",
      "import sys;p=sys.executable.lower().replace('/','\\\\');sys.exit(1 if ('\\\\microsoft\\\\windowsapps\\\\' in p or sys.version_info<(3,14)) else 0)",
    ],
    {
      stdio: "ignore",
      timeout: 10000,
    }
  );
  return !probe.error && probe.status === 0;
}

if (!guardPath()) {
  seedDelegateHooksIfWorktree(startRoot);
}

let guard = waitForGuard();
if (!guard && launchOptions.layer === "user") {
  guard = userPayloadGuard();
}
if (!guard) {
  guard = userLinkGuard(startRoot, input);
}
if (!guard && launchOptions.layer === "user") {
  // Outside ChaosEngine with no user payload: loaded in every workspace, so do not deny.
  earlyExitOk(launchOptions.host, launchOptions.event);
}
if (!guard) {
  deny(GUARD_UNAVAILABLE);
}

function realLaunchPyFor(guardFile) {
  const candidate = path.join(path.dirname(guardFile), "launch.py");
  try {
    if (!fs.existsSync(candidate) || fs.lstatSync(candidate).isSymbolicLink()) return null;
    const text = fs.readFileSync(candidate, "utf8");
    return text.includes("def main(") ? candidate : null;
  } catch (_) {
    return null;
  }
}

const launchPyTarget = process.env.CHAOS_ENGINE_LAUNCH_JS_DIRECT === "1" ? null : realLaunchPyFor(guard);
const candidates = candidatePythons(guard);

for (const [command, prefix] of candidates) {
  if (!usable(command, prefix)) continue;
  const targetArgs = launchPyTarget ? [launchPyTarget, ...process.argv.slice(2)] : [guard];
  const result = spawnSync(command, [...prefix, ...targetArgs], {
    input,
    env: {
      ...process.env,
      PYTHONUTF8: "1",
      CHAOS_ENGINE_HOST: launchOptions.host,
      CHAOS_ENGINE_HOOK_LAYER: launchOptions.layer,
    },
    encoding: "buffer",
  });
  if (result.error && result.error.code === "ENOENT") continue;
  if (result.error && unavailableError(result.error)) deny(CWD_UNAVAILABLE);
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  process.exit(result.status === null ? 1 : result.status);
}
try {
  if (installInProgress(currentRoot())) deny(GUARD_TEMPORARILY_UNAVAILABLE);
} catch (error) {
  /* fall through to permanent */
}
deny(GUARD_UNAVAILABLE);
