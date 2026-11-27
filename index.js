import { basename } from "node:path";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { join } from "node:path";
import z from "@deepseek-ai/schemastery";

export const name = "dsh-process-guardian";
export const inject = ["tools", "systemPrompt"];

const DEFAULTS = Object.freeze({
  protectProcessGroup: true,
  protectTerminalSend: true,
  additionalProtectedPids: [],
  additionalProtectedPorts: [],
  additionalProcessNames: [],
});

const CONTROL_PREFIXES = new Set([
  "!",
  "{",
  "do",
  "elif",
  "else",
  "if",
  "then",
  "until",
  "while",
]);

const SHELL_COMMANDS = new Set(["bash", "dash", "ksh", "sh", "zsh"]);
const POWERSHELL_COMMANDS = new Set(["powershell", "pwsh"]);
const LANGUAGE_COMMANDS = new Set(["node", "nodejs", "python", "python3", "ruby", "perl", "php"]);
const KILL_SIGNAL_OPTION_ARGUMENTS = new Set(["-s", "--signal", "-n"]);
const PKILL_OPTION_ARGUMENTS = new Set(["-F", "-G", "-P", "-U", "-g", "-s", "-t", "-u"]);
const SIGNAL_NAMES = new Set([
  "ABRT", "ALRM", "BUS", "CHLD", "CONT", "EMT", "FPE", "HUP", "ILL", "INFO", "INT", "IO", "IOT",
  "KILL", "PIPE", "POLL", "PROF", "PWR", "QUIT", "SEGV", "STKFLT", "STOP", "SYS", "TERM", "TRAP",
  "TSTP", "TTIN", "TTOU", "URG", "USR1", "USR2", "VTALRM", "WINCH", "XCPU", "XFSZ",
]);

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unique(values) {
  return [...new Set(values)];
}

function positiveInteger(value, label, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
    throw new Error(`${name}: ${label} must be a positive safe integer${maximum < Number.MAX_SAFE_INTEGER ? ` no greater than ${maximum}` : ""}`);
  }
  return value;
}

function validateConfig(input) {
  const source = input ?? {};
  if (!isRecord(source)) throw new Error(`${name}: config must be an object`);
  for (const key of Object.keys(source)) {
    if (!(key in DEFAULTS)) throw new Error(`${name}: unknown key "${key}"`);
  }
  const config = { ...DEFAULTS, ...source };
  if (typeof config.protectProcessGroup !== "boolean") {
    throw new Error(`${name}: protectProcessGroup must be a boolean`);
  }
  if (typeof config.protectTerminalSend !== "boolean") {
    throw new Error(`${name}: protectTerminalSend must be a boolean`);
  }
  if (!Array.isArray(config.additionalProtectedPids)) {
    throw new Error(`${name}: additionalProtectedPids must be an array`);
  }
  if (!Array.isArray(config.additionalProtectedPorts)) {
    throw new Error(`${name}: additionalProtectedPorts must be an array`);
  }
  if (!Array.isArray(config.additionalProcessNames)) {
    throw new Error(`${name}: additionalProcessNames must be an array`);
  }
  const additionalProtectedPids = unique(config.additionalProtectedPids.map((value, index) =>
    positiveInteger(value, `additionalProtectedPids[${index}]`)));
  const additionalProtectedPorts = unique(config.additionalProtectedPorts.map((value, index) =>
    positiveInteger(value, `additionalProtectedPorts[${index}]`, 65_535)));
  const additionalProcessNames = unique(config.additionalProcessNames.map((value, index) => {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new Error(`${name}: additionalProcessNames[${index}] must be a non-empty string`);
    }
    return value.trim();
  }));
  return Object.freeze({
    protectProcessGroup: config.protectProcessGroup,
    protectTerminalSend: config.protectTerminalSend,
    additionalProtectedPids: Object.freeze(additionalProtectedPids),
    additionalProtectedPorts: Object.freeze(additionalProtectedPorts),
    additionalProcessNames: Object.freeze(additionalProcessNames),
  });
}

function parseWebPorts(argv) {
  const ports = [];
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === "--port") {
      const value = Number(argv[index + 1]);
      if (Number.isSafeInteger(value) && value > 0 && value <= 65_535) ports.push(value);
      index += 1;
      continue;
    }
    const match = /^--port=(\d+)$/.exec(token);
    if (match) {
      const value = Number(match[1]);
      if (value > 0 && value <= 65_535) ports.push(value);
    }
  }
  if (ports.length === 0 && argv.some((token) => token === "web")) ports.push(3_080);
  return unique(ports);
}

function discoverProcessGroup(pid, run = spawnSync) {
  if (process.platform === "win32") return undefined;
  // 容器里常没有 ps（本机就是），Linux 上优先读 /proc/<pid>/stat：第 5 字段 = pgrp，
  // comm 可能含空格/右括号，所以从最后一个 ") " 之后起算。
  if (process.platform === "linux") {
    try {
      const stat = readFileSync(join("/proc", String(pid), "stat"), "utf8");
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      const pgrp = Number(fields[2]);
      if (Number.isSafeInteger(pgrp) && pgrp > 0) return pgrp;
    } catch {}
  }
  for (const executable of ["/bin/ps", "/usr/bin/ps", "ps"]) {
    const result = run(executable, ["-o", "pgid=", "-p", String(pid)], {
      encoding: "utf8",
      timeout: 1_000,
      windowsHide: true,
    });
    if (result.error || result.status !== 0) continue;
    const pgid = Number(String(result.stdout).trim());
    if (Number.isSafeInteger(pgid) && pgid > 0) return pgid;
  }
  return undefined;
}

/** Build the process facts captured once when the plugin is loaded. */
export function createProcessIdentity(overrides = {}) {
  const pid = overrides.pid ?? process.pid;
  const ppid = overrides.ppid ?? process.ppid;
  const argv = overrides.argv ?? process.argv;
  const execPath = overrides.execPath ?? process.execPath;
  const title = overrides.title ?? process.title;
  let username = overrides.username;
  if (username === undefined) {
    try {
      username = userInfo().username;
    } catch {
      username = undefined;
    }
  }
  positiveInteger(pid, "host pid");
  if (!Number.isSafeInteger(ppid) || ppid < 0) throw new Error(`${name}: host parent pid must be a non-negative safe integer`);
  if (!Array.isArray(argv) || argv.some((value) => typeof value !== "string")) {
    throw new Error(`${name}: argv must be an array of strings`);
  }
  const pgid = overrides.pgid ?? discoverProcessGroup(pid, overrides.spawnSync ?? spawnSync);
  const argvEntry = argv[1] ? basename(argv[1]) : undefined;
  const executable = execPath ? basename(execPath) : undefined;
  // Desktop's Electron parent owns the Host lifetime: a lost IPC connection
  // shuts the Host down, so killing that parent also interrupts every task.
  const desktopHost = argv.some((entry) => /(?:^|[\\/])dsh-desktop-host[\\/]/.test(entry));
  const processNames = unique([
    executable,
    argvEntry,
    title,
    "dsh",
  ].filter((value) => typeof value === "string" && value.trim().length > 0).map((value) => value.trim()));
  return Object.freeze({
    pid,
    ppid,
    desktopHost,
    pgid,
    platform: overrides.platform ?? process.platform,
    uid: overrides.uid ?? process.getuid?.(),
    gid: overrides.gid ?? process.getgid?.(),
    username,
    argv: Object.freeze([...argv]),
    commandLine: argv.join(" "),
    processNames: Object.freeze(processNames),
    ports: Object.freeze(parseWebPorts(argv)),
  });
}

/** Combine runtime identity with user-configured extra protected targets. */
export function createProtectionPolicy(configInput = {}, identityInput) {
  const config = validateConfig(configInput);
  const identity = identityInput ?? createProcessIdentity();
  const protectedPids = unique([
    identity.pid,
    ...(identity.desktopHost && identity.ppid > 0 ? [identity.ppid] : []),
    ...config.additionalProtectedPids,
  ]);
  const protectedPgids = config.protectProcessGroup && identity.pgid !== undefined
    ? [identity.pgid]
    : [];
  const protectedPorts = unique([...identity.ports, ...config.additionalProtectedPorts]);
  const processNames = unique([...identity.processNames, ...config.additionalProcessNames]);
  return Object.freeze({
    identity,
    config,
    protectedPids: Object.freeze(protectedPids),
    protectedPgids: Object.freeze(protectedPgids),
    protectedPorts: Object.freeze(protectedPorts),
    processNames: Object.freeze(processNames),
  });
}

function scanActiveShellLine(line, initialQuote) {
  let quote = initialQuote;
  let escaped = false;
  const heredocs = [];
  let text = "";
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (escaped) {
      text += char;
      escaped = false;
      continue;
    }
    if (quote === "'") {
      text += char;
      if (char === "'") quote = undefined;
      continue;
    }
    if (quote === '"') {
      text += char;
      if (char === "\\") escaped = true;
      else if (char === '"') quote = undefined;
      continue;
    }
    if (char === "\\") {
      text += char;
      escaped = true;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      text += char;
      continue;
    }
    if (char === "#" && (index === 0 || /[\s;&|()]/.test(line[index - 1]))) {
      text += " ".repeat(line.length - index);
      break;
    }
    if (char === "<" && line[index + 1] === "<" && line[index + 2] !== "<") {
      const match = /^<<(-)?[ \t]*(?:(["'])([^"']+)\2|([^\s;&|()<>]+))/.exec(line.slice(index));
      if (match) heredocs.push({
        delimiter: match[3] ?? match[4],
        stripTabs: match[1] === "-",
        quoted: match[2] !== undefined,
      });
    }
    text += char;
  }
  return { text, quote, heredocs };
}

function stripInertShellText(command) {
  const lines = command.split("\n");
  const pendingHeredocs = [];
  const output = [];
  let quote;
  for (const line of lines) {
    if (pendingHeredocs.length > 0) {
      const current = pendingHeredocs[0];
      const candidate = current.stripTabs ? line.replace(/^\t+/, "") : line;
      if (candidate === current.delimiter) pendingHeredocs.shift();
      output.push("");
      continue;
    }
    const scanned = scanActiveShellLine(line, quote);
    quote = scanned.quote;
    pendingHeredocs.push(...scanned.heredocs);
    output.push(scanned.text);
  }
  return output.join("\n");
}

function readCommandSubstitution(command, openIndex) {
  let depth = 1;
  let quote;
  let escaped = false;
  for (let index = openIndex + 1; index < command.length; index += 1) {
    const char = command[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === "'") {
      if (char === "'") quote = undefined;
      continue;
    }
    if (quote === '"') {
      if (char === "\\") escaped = true;
      else if (char === '"') quote = undefined;
      continue;
    }
    if (char === "\\") {
      escaped = true;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === "(") depth += 1;
    if (char === ")") {
      depth -= 1;
      if (depth === 0) return { body: command.slice(openIndex + 1, index), end: index };
    }
  }
  return undefined;
}

function activeCommandSubstitutions(command) {
  const substitutions = [];
  let quote;
  let escaped = false;
  for (let index = 0; index < command.length; index += 1) {
    const char = command[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === "'") {
      if (char === "'") quote = undefined;
      continue;
    }
    if (char === "\\") {
      escaped = true;
      continue;
    }
    if (char === "'" && quote !== '"') {
      quote = "'";
      continue;
    }
    if (char === '"') {
      quote = quote === '"' ? undefined : '"';
      continue;
    }
    if (char === "$" && command[index + 1] === "(" && command[index + 2] !== "(") {
      const parsed = readCommandSubstitution(command, index + 1);
      if (parsed) {
        substitutions.push(parsed.body);
        index = parsed.end;
      }
      continue;
    }
    if (char === "`") {
      let end = index + 1;
      let backtickEscaped = false;
      for (; end < command.length; end += 1) {
        if (backtickEscaped) {
          backtickEscaped = false;
          continue;
        }
        if (command[end] === "\\") {
          backtickEscaped = true;
          continue;
        }
        if (command[end] === "`") break;
      }
      if (end < command.length) {
        substitutions.push(command.slice(index + 1, end));
        index = end;
      }
    }
  }
  return substitutions;
}

function splitShellSegments(command) {
  const segments = [];
  let current = "";
  let quote;
  let escaped = false;
  for (let index = 0; index < command.length; index += 1) {
    const char = command[index];
    if (escaped) {
      current += char;
      escaped = false;
      continue;
    }
    if (quote === "'") {
      current += char;
      if (char === "'") quote = undefined;
      continue;
    }
    if (quote === '"') {
      current += char;
      if (char === "\\") escaped = true;
      else if (char === '"') quote = undefined;
      continue;
    }
    if (char === "\\") {
      current += char;
      escaped = true;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      current += char;
      continue;
    }
    if (char === ";" || char === "\n" || char === "|" || char === "&" || char === "(" || char === ")") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      continue;
    }
    current += char;
  }
  if (current.trim()) segments.push(current.trim());
  return segments;
}

function shellWords(segment) {
  const words = [];
  let current = "";
  let quote;
  let escaped = false;
  const finish = () => {
    if (current.length > 0) words.push(current);
    current = "";
  };
  for (let index = 0; index < segment.length; index += 1) {
    const char = segment[index];
    if (escaped) {
      current += char;
      escaped = false;
      continue;
    }
    if (quote === "'") {
      if (char === "'") quote = undefined;
      else current += char;
      continue;
    }
    if (quote === '"') {
      if (char === '"') quote = undefined;
      else if (char === "\\") escaped = true;
      else current += char;
      continue;
    }
    if (char === "\\") {
      escaped = true;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (/\s/.test(char)) {
      finish();
      continue;
    }
    current += char;
  }
  finish();
  return words;
}

function commandBasename(token) {
  return basename(token.replace(/^['"]|['"]$/g, "")).replace(/\.exe$/i, "").toLowerCase();
}

function isAssignment(token) {
  return /^[A-Za-z_][A-Za-z0-9_]*=/.test(token);
}

function skipWrapperOptions(tokens, index, optionsWithArguments = new Set()) {
  while (index < tokens.length && tokens[index].startsWith("-")) {
    const option = tokens[index];
    index += 1;
    if (optionsWithArguments.has(option) && index < tokens.length) index += 1;
  }
  return index;
}

function commandIndex(tokens) {
  let index = 0;
  while (index < tokens.length && CONTROL_PREFIXES.has(tokens[index].toLowerCase())) index += 1;
  while (index < tokens.length && isAssignment(tokens[index])) index += 1;
  while (index < tokens.length && isRedirection(tokens[index])) {
    const standalone = /^\d*(?:>>?|<<?|<>|>&|<&)$/.test(tokens[index]);
    index += 1;
    if (standalone && index < tokens.length) index += 1;
  }
  while (index < tokens.length && isAssignment(tokens[index])) index += 1;
  for (;;) {
    const command = tokens[index] ? commandBasename(tokens[index]) : undefined;
    if (command === "sudo") {
      index = skipWrapperOptions(tokens, index + 1, new Set(["-C", "-D", "-g", "-h", "-p", "-r", "-t", "-u"]));
      while (index < tokens.length && isAssignment(tokens[index])) index += 1;
      continue;
    }
    if (command === "env") {
      index = skipWrapperOptions(tokens, index + 1, new Set(["-C", "-S", "-u"]));
      while (index < tokens.length && isAssignment(tokens[index])) index += 1;
      continue;
    }
    if (command === "command" || command === "builtin" || command === "exec" || command === "nohup" || command === "setsid") {
      index = skipWrapperOptions(tokens, index + 1);
      continue;
    }
    if (command === "time") {
      index = skipWrapperOptions(tokens, index + 1, new Set(["-f", "--format", "-o", "--output"]));
      continue;
    }
    if (command === "nice") {
      index += 1;
      if (tokens[index] === "-n") index += 2;
      else index = skipWrapperOptions(tokens, index);
      continue;
    }
    if (command === "timeout" || command === "gtimeout") {
      index = skipWrapperOptions(tokens, index + 1, new Set(["-k", "--kill-after", "-s", "--signal"]));
      if (index < tokens.length) index += 1;
      continue;
    }
    return index;
  }
}

function heredocConsumer(line) {
  const segment = splitShellSegments(line).at(-1);
  if (!segment) return undefined;
  const tokens = shellWords(segment);
  const index = commandIndex(tokens);
  if (index >= tokens.length) return undefined;
  const executable = commandBasename(tokens[index]);
  if (SHELL_COMMANDS.has(executable)) return "shell";
  if (LANGUAGE_COMMANDS.has(executable)) return "language";
  return undefined;
}

function heredocPayloads(command) {
  const payloads = [];
  const pending = [];
  let quote;
  for (const line of command.split("\n")) {
    if (pending.length > 0) {
      const current = pending[0];
      const candidate = current.stripTabs ? line.replace(/^\t+/, "") : line;
      if (candidate === current.delimiter) {
        payloads.push(current);
        pending.shift();
      } else {
        current.lines.push(line);
      }
      continue;
    }
    const scanned = scanActiveShellLine(line, quote);
    quote = scanned.quote;
    if (scanned.heredocs.length === 0) continue;
    const consumer = heredocConsumer(scanned.text);
    for (const heredoc of scanned.heredocs) pending.push({ ...heredoc, consumer, lines: [] });
  }
  payloads.push(...pending);
  return payloads;
}

function normalizeSignal(value) {
  return String(value).replace(/^SIG/i, "").toUpperCase();
}

function isSignalZero(value) {
  return normalizeSignal(value) === "0";
}

function isRedirection(token) {
  return /^\d*(?:>>?|<<?|<>|>&|<&)/.test(token);
}

function parseKill(tokens, index) {
  let signal = "TERM";
  let sawSignal = false;
  let listOnly = false;
  let options = true;
  const targets = [];
  for (let cursor = index + 1; cursor < tokens.length; cursor += 1) {
    const token = tokens[cursor];
    if (isRedirection(token)) continue;
    if (options && token === "--") {
      options = false;
      continue;
    }
    if (options && KILL_SIGNAL_OPTION_ARGUMENTS.has(token)) {
      if (cursor + 1 < tokens.length) {
        signal = tokens[cursor + 1];
        sawSignal = true;
        cursor += 1;
      }
      continue;
    }
    const longSignal = options ? /^--signal=(.+)$/.exec(token) : undefined;
    if (longSignal) {
      signal = longSignal[1];
      sawSignal = true;
      continue;
    }
    if (options && (token === "-l" || token === "-L" || token === "--list" || token === "--table")) {
      listOnly = true;
      continue;
    }
    const shortSignal = options ? /^-([A-Za-z]+|\d+)$/.exec(token) : undefined;
    if (shortSignal && !sawSignal) {
      signal = shortSignal[1];
      sawSignal = true;
      continue;
    }
    targets.push(token);
    options = false;
  }
  return { signal, targets, listOnly };
}

function numericToken(token) {
  return /^[+-]?\d+$/.test(token) ? Number(token) : undefined;
}

function containsProtectedPidLiteral(text, policy) {
  return policy.protectedPids.some((pid) => new RegExp(`(^|[^0-9])${pid}([^0-9]|$)`).test(text));
}

function containsProtectedPortSelector(text, policy) {
  return policy.protectedPorts.some((port) =>
    new RegExp(`(?:[:=]|\\bport(?:=|\\s+))${port}\\b`, "i").test(text));
}

function containsDshSelector(text, policy) {
  const lowered = text.toLowerCase();
  if (containsExplicitDshSelector(lowered)) return true;
  return policy.processNames.some((processName) => {
    const normalized = processName.toLowerCase();
    if (normalized.length < 3) return false;
    return lowered.includes(normalized);
  });
}

function containsExplicitDshSelector(text) {
  return /\bdeepseek[-_ ]?harness\b|@deepseek-ai\/dsh|\bdsh(?:\s+web)?\b/i.test(text);
}

function containsParentDiscovery(text) {
  return /\$(?:\{PPID\}|PPID)\b|\bppid\b/i.test(text);
}

function protectedSelector(text, policy) {
  return containsProtectedPidLiteral(text, policy)
    || containsProtectedPortSelector(text, policy)
    || containsDshSelector(text, policy)
    || containsParentDiscovery(text);
}

function explicitProtectedSelector(text, policy) {
  return containsProtectedPidLiteral(text, policy)
    || containsProtectedPortSelector(text, policy)
    || containsExplicitDshSelector(text)
    || containsParentDiscovery(text);
}

function containsProtectedGroupLiteral(text, policy) {
  return policy.protectedPgids.some((pgid) => new RegExp(`(^|[^0-9])-?${pgid}([^0-9]|$)`).test(text));
}

function zeroSignalExpression(value) {
  return typeof value === "string" && /^(?:0|["']0["'])$/.test(value.trim());
}

function pidExpressionSelectsHost(value, policy) {
  const trimmed = String(value).trim();
  const numeric = numericToken(trimmed);
  if (numeric === -1) return true;
  if (numeric !== undefined && numeric > 0) return policy.protectedPids.includes(numeric);
  if (numeric !== undefined && numeric < -1) return policy.protectedPgids.includes(Math.abs(numeric));
  return explicitProtectedSelector(trimmed, policy);
}

function groupExpressionSelectsHost(value, policy) {
  const trimmed = String(value).trim();
  const numeric = numericToken(trimmed);
  if (numeric !== undefined) return policy.protectedPgids.includes(Math.abs(numeric));
  return containsProtectedGroupLiteral(trimmed, policy) || containsParentDiscovery(trimmed);
}

function block(category, detail) {
  return Object.freeze({ blocked: true, category, detail });
}

const ALLOW = Object.freeze({ blocked: false });

function analyzeKillTargets(parsed, policy, segment, command) {
  if (parsed.listOnly || isSignalZero(parsed.signal)) return ALLOW;
  for (const target of parsed.targets) {
    if (/\$(?:\{PPID\}|PPID)\b/.test(target)) {
      return block("parent-pid", "the kill target uses $PPID, which resolves to the DSH host from a Bash tool");
    }
    const number = numericToken(target);
    if (number === -1) {
      return block("all-permitted-processes", "the kill target -1 broadcasts to every process the tool is permitted to signal, including the DSH host");
    }
    if (number !== undefined && number > 0 && policy.protectedPids.includes(number)) {
      return block("protected-pid", `the kill target is protected PID ${number}`);
    }
    if (number !== undefined && number < 0 && policy.protectedPgids.includes(Math.abs(number))) {
      return block("protected-process-group", `the kill target is protected process group ${Math.abs(number)}`);
    }
  }
  const dynamicTarget = parsed.targets.some((target) => /[$`]/.test(target));
  const dynamicSelector = explicitProtectedSelector(segment, policy)
    || activeCommandSubstitutions(command).some((substitution) => protectedSelector(substitution, policy));
  if (dynamicTarget && dynamicSelector) {
    return block("dynamic-protected-selector", "a dynamic kill target selects the DSH host, its parent, or its listening port");
  }
  return ALLOW;
}

function safeRegex(pattern, flags = "i") {
  try {
    return new RegExp(pattern, flags);
  } catch {
    return undefined;
  }
}

function parsePkill(tokens, index) {
  let signal = "TERM";
  let full = false;
  let exact = false;
  let ignoreCase = false;
  let invert = false;
  let options = true;
  const parentPids = [];
  const processGroups = [];
  const userSelectors = [];
  const groupSelectors = [];
  const operands = [];
  for (let cursor = index + 1; cursor < tokens.length; cursor += 1) {
    const token = tokens[cursor];
    if (options && token === "--") {
      options = false;
      continue;
    }
    if (options && (token === "--signal" || token === "--signal-name")) {
      if (cursor + 1 < tokens.length) {
        signal = tokens[cursor + 1];
        cursor += 1;
      }
      continue;
    }
    const longSignal = options ? /^--signal(?:-name)?=(.+)$/i.exec(token) : undefined;
    if (longSignal) {
      signal = longSignal[1];
      continue;
    }
    const shortSignal = options ? /^-([A-Za-z]+|\d+)$/.exec(token) : undefined;
    if (shortSignal && (/^\d+$/.test(shortSignal[1]) || SIGNAL_NAMES.has(normalizeSignal(shortSignal[1])))) {
      signal = shortSignal[1];
      continue;
    }
    if (options && /^-[A-Za-z]+$/.test(token) && !PKILL_OPTION_ARGUMENTS.has(token)) {
      const flags = token.slice(1);
      if (flags.includes("f")) full = true;
      if (flags.includes("x")) exact = true;
      if (flags.includes("i")) ignoreCase = true;
      if (flags.includes("v")) invert = true;
      continue;
    }
    if (options && ["--full"].includes(token)) {
      full = true;
      continue;
    }
    if (options && ["--exact"].includes(token)) {
      exact = true;
      continue;
    }
    if (options && ["--ignore-case"].includes(token)) {
      ignoreCase = true;
      continue;
    }
    if (options && ["--inverse"].includes(token)) {
      invert = true;
      continue;
    }
    if (options && PKILL_OPTION_ARGUMENTS.has(token)) {
      const value = tokens[cursor + 1];
      if (value !== undefined) {
        if (token === "-P") parentPids.push(...value.split(",").map(Number).filter(Number.isSafeInteger));
        if (token === "-g") processGroups.push(...value.split(",").map(Number).filter(Number.isSafeInteger));
        if (token === "-u" || token === "-U") userSelectors.push(...value.split(","));
        if (token === "-G") groupSelectors.push(...value.split(","));
        cursor += 1;
      }
      continue;
    }
    if (options && token.startsWith("-")) continue;
    operands.push(token);
    options = false;
  }
  return { signal, full, exact, ignoreCase, invert, parentPids, processGroups, userSelectors, groupSelectors, patterns: operands };
}

function selectorMatchesIdentity(selectors, numericIdentity, stringIdentity) {
  if (selectors.length === 0) return true;
  return selectors.some((selector) => {
    if (/[$`]/.test(selector)) return true;
    if (numericIdentity !== undefined && Number(selector) === numericIdentity) return true;
    return stringIdentity !== undefined && selector === stringIdentity;
  });
}

function pkillCanSelectHost(parsed, policy) {
  if (parsed.patterns.length === 0) return false;
  if (parsed.parentPids.length > 0 && !parsed.parentPids.includes(policy.identity.ppid)) return false;
  if (parsed.processGroups.length > 0 && !parsed.processGroups.includes(policy.identity.pgid)) return false;
  if (!selectorMatchesIdentity(parsed.userSelectors, policy.identity.uid, policy.identity.username)) return false;
  if (!selectorMatchesIdentity(parsed.groupSelectors, policy.identity.gid, undefined)) return false;
  const candidates = parsed.full
    ? [policy.identity.commandLine, ...policy.processNames]
    : policy.processNames;
  return parsed.patterns.some((pattern) => {
    const expression = safeRegex(parsed.exact ? `^(?:${pattern})$` : pattern, parsed.ignoreCase ? "i" : "");
    if (!expression) return false;
    const matches = candidates.some((candidate) => expression.test(candidate));
    return parsed.invert ? !matches : matches;
  });
}

function parseKillall(tokens, index, platform) {
  let signal = "TERM";
  let regexMode = false;
  let dryRun = false;
  let options = true;
  const names = [];
  const userSelectors = [];
  let selectorOnlyMayMatch = false;
  for (let cursor = index + 1; cursor < tokens.length; cursor += 1) {
    const token = tokens[cursor];
    if (options && token === "--") {
      options = false;
      continue;
    }
    if (options && (token === "-m" || token === "-r" || token === "--regexp")) {
      regexMode = true;
      continue;
    }
    if (platform === "darwin" && (token === "-d" || token === "-s")) {
      dryRun = true;
      continue;
    }
    if (options && (token === "-u" || token === "--user")) {
      if (tokens[cursor + 1] !== undefined) {
        userSelectors.push(...tokens[cursor + 1].split(","));
        cursor += 1;
      }
      continue;
    }
    if (options && platform === "darwin" && token === "-t") {
      if (tokens[cursor + 1] !== undefined) cursor += 1;
      selectorOnlyMayMatch = true;
      continue;
    }
    if (options && platform !== "darwin" && (token === "-s" || token === "--signal")) {
      if (cursor + 1 < tokens.length) {
        signal = tokens[cursor + 1];
        cursor += 1;
      }
      continue;
    }
    const shortSignal = options ? /^-([A-Z]+|\d+)$/.exec(token) : undefined;
    if (shortSignal) {
      signal = shortSignal[1];
      continue;
    }
    if (options && token.startsWith("-")) continue;
    names.push(token);
    options = false;
  }
  return { signal, regexMode, dryRun, names, userSelectors, selectorOnlyMayMatch };
}

function killallCanSelectHost(parsed, policy) {
  if (!selectorMatchesIdentity(parsed.userSelectors, policy.identity.uid, policy.identity.username)) return false;
  if (parsed.names.length === 0) return parsed.userSelectors.length > 0 || parsed.selectorOnlyMayMatch;
  return parsed.names.some((pattern) => {
    if (parsed.regexMode) {
      const expression = safeRegex(pattern);
      if (expression && policy.processNames.some((candidate) => expression.test(candidate))) return true;
    }
    const lowered = basename(pattern).toLowerCase();
    return policy.processNames.some((candidate) => basename(candidate).toLowerCase() === lowered)
      || lowered === "deepseek-harness";
  });
}

function analyzeTaskkill(tokens, policy) {
  const lowered = tokens.map((token) => token.toLowerCase());
  for (let index = 0; index < tokens.length; index += 1) {
    if (lowered[index] === "/pid" && policy.protectedPids.includes(Number(tokens[index + 1]))) {
      return block("protected-pid", `taskkill targets protected PID ${tokens[index + 1]}`);
    }
    if (lowered[index] === "/im") {
      const image = basename(tokens[index + 1] ?? "").replace(/\.exe$/i, "").toLowerCase();
      if (policy.processNames.some((candidate) => basename(candidate).replace(/\.exe$/i, "").toLowerCase() === image)) {
        return block("protected-process-name", `taskkill targets protected process name ${tokens[index + 1]}`);
      }
    }
  }
  return ALLOW;
}

function analyzeStopProcess(tokens, policy) {
  const lowered = tokens.map((token) => token.toLowerCase());
  for (let index = 0; index < tokens.length; index += 1) {
    if (["-id", "-pid"].includes(lowered[index]) && policy.protectedPids.includes(Number(tokens[index + 1]))) {
      return block("protected-pid", `Stop-Process targets protected PID ${tokens[index + 1]}`);
    }
    if (["-name", "-processname"].includes(lowered[index])) {
      const selected = String(tokens[index + 1] ?? "").toLowerCase();
      if (policy.processNames.some((candidate) => basename(candidate).toLowerCase() === selected)) {
        return block("protected-process-name", `Stop-Process targets protected process name ${tokens[index + 1]}`);
      }
    }
    if (/^\d+$/.test(tokens[index]) && policy.protectedPids.includes(Number(tokens[index]))) {
      return block("protected-pid", `Stop-Process targets protected PID ${tokens[index]}`);
    }
  }
  return ALLOW;
}

function analyzePowerShellPipeline(command, policy) {
  if (!/\b(?:Stop-Process|spps)\b/i.test(command)) return ALLOW;
  if (!/\b(?:Get-Process|gps)\b/i.test(command)) return ALLOW;
  return explicitProtectedSelector(command, policy)
    ? block("powershell-process-pipeline", "a Get-Process result selecting the DSH host is piped or passed to Stop-Process")
    : ALLOW;
}

function isProtectedPortToken(token, policy) {
  return policy.protectedPorts.some((port) => {
    const expression = new RegExp(`^(?::)?${port}(?:/(?:tcp|udp))?$`, "i");
    return expression.test(token);
  });
}

function analyzePortKiller(tokens, index, policy) {
  const executable = commandBasename(tokens[index] ?? "");
  if (executable === "fuser") {
    const options = tokens.slice(index + 1).filter((token) => token.startsWith("-"));
    const kills = options.some((token) => token === "--kill" || /^-[^-]*k/.test(token));
    if (kills && tokens.slice(index + 1).some((token) => isProtectedPortToken(token, policy))) {
      return block("protected-port", "fuser -k targets a port owned by the DSH host");
    }
  }
  const commandTokens = tokens.slice(index).map(commandBasename);
  const killPortIndex = commandTokens.findIndex((token) => token === "kill-port" || token === "kill-port-process");
  if (killPortIndex >= 0 && tokens.slice(index + killPortIndex + 1).some((token) => isProtectedPortToken(token, policy))) {
    return block("protected-port", "a port-killing utility targets a port owned by the DSH host");
  }
  return ALLOW;
}

function languageApiTermination(command, policy) {
  const denial = () => block("language-process-api", "an embedded language process API targets the DSH host or a protected selector");
  const patterns = [
    {
      starts: /\b(?:process|os)\s*\.\s*kill\s*\(/g,
      calls: /\b(?:process|os)\s*\.\s*kill\s*\(\s*([^,()]+?)\s*(?:,\s*([^()]+?)\s*)?\)/g,
      targetIndex: 1,
      signalIndex: 2,
      selects: pidExpressionSelectsHost,
    },
    {
      starts: /\bos\s*\.\s*killpg\s*\(/g,
      calls: /\bos\s*\.\s*killpg\s*\(\s*([^,()]+?)\s*,\s*([^()]+?)\s*\)/g,
      targetIndex: 1,
      signalIndex: 2,
      selects: groupExpressionSelectsHost,
    },
    {
      starts: /\bposix_kill\s*\(/g,
      calls: /\bposix_kill\s*\(\s*([^,()]+?)\s*,\s*([^()]+?)\s*\)/g,
      targetIndex: 1,
      signalIndex: 2,
      selects: pidExpressionSelectsHost,
    },
    {
      starts: /\bProcess\s*\.\s*kill\s*\(/g,
      calls: /\bProcess\s*\.\s*kill\s*\(\s*([^,()]+?)\s*,\s*([^()]+?)\s*\)/g,
      targetIndex: 2,
      signalIndex: 1,
      selects: pidExpressionSelectsHost,
    },
  ];
  for (const pattern of patterns) {
    const starts = [...command.matchAll(pattern.starts)];
    if (starts.length === 0) continue;
    const calls = [...command.matchAll(pattern.calls)];
    for (const call of calls) {
      if (!pattern.selects(call[pattern.targetIndex], policy)) continue;
      if (!zeroSignalExpression(call[pattern.signalIndex])) return denial();
    }
    const globalSelector = explicitProtectedSelector(command, policy)
      || containsProtectedGroupLiteral(command, policy)
      || /\(\s*-1(?:\s*[,\)])/m.test(command);
    if (starts.length !== calls.length && globalSelector) {
      return block("language-process-api", "an embedded language process API could not be proven to be a signal-zero probe");
    }
  }
  const opaqueApi = /\bTerminateProcess\s*\(|\b(?:process|Process)\s*\.\s*(?:getProcessById|getprocessbyid)\s*\([^)]*\)\s*\.\s*(?:kill|Kill|terminate|Terminate)\s*\(/;
  if (opaqueApi.test(command) && (explicitProtectedSelector(command, policy) || containsProtectedGroupLiteral(command, policy))) {
    return denial();
  }
  return ALLOW;
}

function envSplitCommand(tokens) {
  const envIndex = tokens.findIndex((token) => commandBasename(token) === "env");
  if (envIndex >= 0) {
    const splitIndex = tokens.findIndex((token, cursor) => cursor > envIndex && (token === "-S" || token === "--split-string"));
    if (splitIndex >= 0 && tokens[splitIndex + 1]) return tokens.slice(splitIndex + 1).join(" ");
    const inlineIndex = tokens.findIndex((token, cursor) => cursor > envIndex && token.startsWith("--split-string="));
    if (inlineIndex >= 0) {
      const split = tokens[inlineIndex].slice("--split-string=".length);
      return [split, ...tokens.slice(inlineIndex + 1)].join(" ");
    }
  }
  return undefined;
}

function expandShellPositionals(command, argv) {
  const positional = (index) => argv[index];
  return command
    .replace(/\$\{(\d+)\}|\$(\d+)/g, (match, braced, plain) => positional(Number(braced ?? plain)) ?? match)
    .replace(/\$(?:\{@\}|\{\*\}|@|\*)/g, () => argv.slice(1).join(" "));
}

function nestedCommand(tokens, index) {
  const command = commandBasename(tokens[index] ?? "");
  if (SHELL_COMMANDS.has(command)) {
    const option = tokens.findIndex((token, cursor) => cursor > index
      && (token === "--command" || (/^-[^-]*c/.test(token) && token.length > 1)));
    if (option >= 0 && tokens[option + 1]) {
      return expandShellPositionals(tokens[option + 1], tokens.slice(option + 2));
    }
  }
  if (POWERSHELL_COMMANDS.has(command)) {
    const option = tokens.findIndex((token, cursor) => cursor > index
      && ["-c", "-command", "--command", "/c"].includes(token.toLowerCase()));
    if (option >= 0 && tokens[option + 1]) return tokens.slice(option + 1).join(" ");
  }
  if (command === "cmd") {
    const option = tokens.findIndex((token, cursor) => cursor > index && ["/c", "/k"].includes(token.toLowerCase()));
    if (option >= 0 && tokens[option + 1]) return tokens.slice(option + 1).join(" ");
  }
  if (command === "eval" && tokens[index + 1]) return tokens.slice(index + 1).join(" ");
  return undefined;
}

function terminationSink(tokens) {
  const index = commandIndex(tokens);
  if (index >= tokens.length) return false;
  const executable = commandBasename(tokens[index]);
  if (["fuser", "kill", "kill-port", "kill-port-process", "killall", "pkill", "spps", "stop-process", "taskkill"].includes(executable)) {
    return true;
  }
  const nested = nestedCommand(tokens, index);
  return nested !== undefined && /\b(?:kill|killall|pkill|spps|stop-process|taskkill)\b/i.test(nested);
}

function xargsTermination(tokens, index) {
  if (commandBasename(tokens[index] ?? "") !== "xargs") return false;
  let cursor = index + 1;
  const optionsWithArguments = new Set(["-E", "-I", "-L", "-n", "-P", "-s", "--eof", "--max-args", "--max-chars", "--max-lines", "--max-procs", "--replace"]);
  while (cursor < tokens.length && tokens[cursor].startsWith("-")) {
    const option = tokens[cursor];
    if (option === "--") {
      cursor += 1;
      break;
    }
    if (optionsWithArguments.has(option)) cursor += 2;
    else cursor += 1;
  }
  return terminationSink(tokens.slice(cursor));
}

function findExecTermination(tokens, index) {
  if (commandBasename(tokens[index] ?? "") !== "find") return false;
  for (let cursor = index + 1; cursor < tokens.length; cursor += 1) {
    if (tokens[cursor] !== "-exec" && tokens[cursor] !== "-execdir") continue;
    let end = cursor + 1;
    while (end < tokens.length && tokens[end] !== ";" && tokens[end] !== "+") end += 1;
    if (terminationSink(tokens.slice(cursor + 1, end))) return true;
    cursor = end;
  }
  return false;
}

/**
 * Classify one shell command. This is a guardrail for model mistakes, not a
 * syscall sandbox; see the README for opaque-script and fragmented-input limits.
 */
export function classifyCommand(command, policy, depth = 0) {
  if (typeof command !== "string" || command.trim().length === 0) return ALLOW;
  const payloads = heredocPayloads(command);
  const activeCommand = stripInertShellText(command);
  if (depth > 8) {
    const boundedText = `${activeCommand}\n${payloads.map((payload) => payload.lines.join("\n")).join("\n")}`;
    return /\b(?:kill|killall|pkill|spps|stop-process|taskkill)\b/i.test(boundedText)
      && explicitProtectedSelector(boundedText, policy)
      ? block("nested-command-limit", "a deeply nested command still contains a protected process-termination selector")
      : ALLOW;
  }
  for (const payload of payloads) {
    const body = payload.lines.join("\n");
    if (payload.consumer === "shell") {
      const verdict = classifyCommand(body, policy, depth + 1);
      if (verdict.blocked) return verdict;
      continue;
    }
    if (payload.consumer === "language") {
      const verdict = languageApiTermination(stripInertShellText(body), policy);
      if (verdict.blocked) return verdict;
      continue;
    }
    if (!payload.quoted) {
      for (const substitution of activeCommandSubstitutions(body)) {
        const verdict = classifyCommand(substitution, policy, depth + 1);
        if (verdict.blocked) return verdict;
      }
    }
  }

  for (const substitution of activeCommandSubstitutions(activeCommand)) {
    const verdict = classifyCommand(substitution, policy, depth + 1);
    if (verdict.blocked) return verdict;
  }
  for (const segment of splitShellSegments(activeCommand)) {
    const tokens = shellWords(segment);
    const splitString = envSplitCommand(tokens);
    if (splitString !== undefined) {
      const verdict = classifyCommand(splitString, policy, depth + 1);
      if (verdict.blocked) return verdict;
    }
    const index = commandIndex(tokens);
    if (index >= tokens.length) continue;
    const executable = commandBasename(tokens[index]);

    const portKillerVerdict = analyzePortKiller(tokens, index, policy);
    if (portKillerVerdict.blocked) return portKillerVerdict;

    if (LANGUAGE_COMMANDS.has(executable)) {
      const verdict = languageApiTermination(segment, policy);
      if (verdict.blocked) return verdict;
    }

    if (executable === "kill") {
      const verdict = analyzeKillTargets(parseKill(tokens, index), policy, segment, activeCommand);
      if (verdict.blocked) return verdict;
      continue;
    }
    if (executable === "pkill") {
      const parsed = parsePkill(tokens, index);
      if (!isSignalZero(parsed.signal) && pkillCanSelectHost(parsed, policy)) {
        return block("protected-process-selector", `pkill pattern ${JSON.stringify(parsed.patterns)} can select the DSH host`);
      }
      continue;
    }
    if (executable === "killall") {
      const parsed = parseKillall(tokens, index, policy.identity.platform);
      if (!parsed.dryRun && !isSignalZero(parsed.signal) && killallCanSelectHost(parsed, policy)) {
        return block("protected-process-selector", "killall can select the DSH host executable");
      }
      continue;
    }
    if (executable === "taskkill") {
      const verdict = analyzeTaskkill(tokens.slice(index), policy);
      if (verdict.blocked) return verdict;
      continue;
    }
    if (executable === "stop-process" || executable === "spps") {
      const verdict = analyzeStopProcess(tokens.slice(index), policy);
      if (verdict.blocked) return verdict;
      const pipelineVerdict = analyzePowerShellPipeline(activeCommand, policy);
      if (pipelineVerdict.blocked) return pipelineVerdict;
      continue;
    }
    if (xargsTermination(tokens, index) && protectedSelector(activeCommand, policy)) {
      return block("dynamic-protected-selector", "xargs would pass a protected DSH process selector to a termination command");
    }
    if (findExecTermination(tokens, index) && explicitProtectedSelector(activeCommand, policy)) {
      return block("dynamic-protected-selector", "find -exec would run a termination command against a protected DSH selector");
    }

    const nested = nestedCommand(tokens, index);
    if (nested !== undefined) {
      const verdict = classifyCommand(nested, policy, depth + 1);
      if (verdict.blocked) return verdict;
    }
  }

  return ALLOW;
}

function commandFromExecution(execution, config) {
  if (!isRecord(execution.arguments)) return undefined;
  if (execution.name === "bash" || execution.name === "pwsh" || execution.name === "powershell") {
    return typeof execution.arguments.command === "string" ? execution.arguments.command : undefined;
  }
  if (execution.name === "terminal_send" && config.protectTerminalSend) {
    return typeof execution.arguments.text === "string" ? execution.arguments.text : undefined;
  }
  return undefined;
}

function denialMessage(verdict, policy) {
  return `Blocked by ${name}: ${verdict.detail}. `
    + `The DSH host (PID ${policy.identity.pid}) is control-plane state; stopping, suspending, or signaling it can terminate this task and sibling tasks. `
    + "Changing files may come from another active root task in the same workspace. Inspect concurrent work or ask the user; do not retry through another kill primitive.";
}

/** Create the monotonic DSH tool guard; exported for integration tests. */
export function createGuard(policy) {
  return (execution) => {
    const command = commandFromExecution(execution, policy.config);
    if (command === undefined) return undefined;
    const verdict = classifyCommand(command, policy);
    return verdict.blocked ? denialMessage(verdict, policy) : undefined;
  };
}

/** 只保留守卫策略认识的键：执行器时代的遗留键（cwd/timeoutMs/…）不进策略校验。 */
export function pickPolicyConfig(rawConfig) {
  const picked = {};
  if (!isRecord(rawConfig)) return picked;
  for (const key of Object.keys(DEFAULTS)) if (rawConfig[key] !== undefined) picked[key] = rawConfig[key];
  return picked;
}

/**
 * 挂载守卫：静态文本层（ctx.tools.guard）+ 运行时层（BASH_ENV 注入）。
 *
 * 不碰 ctx.shell：官方命令执行器原样保留，插件失效最多是「没有运行时拦截面」，
 * 绝不会让命令执行瘫痪。
 */
export function apply(ctx, rawConfig = {}, internals = {}) {
  const identity = internals.identity ?? createProcessIdentity();
  const policy = createProtectionPolicy(pickPolicyConfig(rawConfig), identity);
  ctx.tools.guard(createGuard(policy));
  // Desktop uses an OS-assigned listener port, which is absent from argv.
  // Keep this optional so the base guard also works in non-Web profiles.
  if (typeof ctx.inject === "function") ctx.inject(["tools", "webServer"], (webCtx) => {
    const port = webCtx.webServer.port;
    if (!Number.isSafeInteger(port) || port < 1 || port > 65_535 || policy.protectedPorts.includes(port)) return;
    webCtx.tools.guard(createGuard(createProtectionPolicy({
      ...pickPolicyConfig(rawConfig),
      additionalProtectedPorts: [...policy.config.additionalProtectedPorts, port],
    }, identity)));
  });
  ctx.systemPrompt.section({
    name: "policy:dsh-process-guardian",
    order: 92,
    text: "Treat the DSH host process and its process group as control-plane state: never stop, suspend, signal, or kill them from a tool. If files change unexpectedly, first consider another active root task in the same workspace; inspect concurrent work or ask the user instead of attributing changes to stale-state restoration. The process guardian denies host-termination commands; never work around that denial through another tool or language.",
  });
  if (!(isRecord(rawConfig) && rawConfig.runtimeGuard === false)) installRuntimeGuard(ctx, policy);
}

export const Config = z.object({
  protectProcessGroup: z.boolean().default(true),
  protectTerminalSend: z.boolean().default(true),
  additionalProtectedPids: z.array(z.number().step(1).min(1)).default([]),
  additionalProtectedPorts: z.array(z.number().step(1).min(1).max(65_535)).default([]),
  additionalProcessNames: z.array(z.string().min(1)).default([]),
  runtimeGuard: z.boolean().default(true),
});

// ─────────────────────────────────────────────────────────────────────────────
// fork 新增：运行时拦截层（v0.3，加法式）。
//
// 静态文本守卫（ctx.tools.guard → classifyCommand）在命令展开【前】检查文本，
// 变量构造的杀进程（如 `for p in …; do kill -9 $p; done`）在展开后才携带真实
// 目标 PID，文本层原理上看不见。
//
// 本层不改执行器：官方子进程服务会把宿主进程环境继承给每条命令（只剔除形似
// 凭据的变量名和 DSH_* 前缀），所以在宿主进程里设 BASH_ENV，每条非交互 bash
// 启动都会 source 守卫脚本，函数垫片在变量展开之后拿到真实参数，查 /proc 的
// 父进程链与进程组，拦住宿主与祖先的击杀。
//
// 边界（明文声明，别当它是安全边界）：
// - 只对 bash 生效：/bin/sh（dash）不读 BASH_ENV，`sh -c 'kill …'` 直接绕过；
//   `command kill`、`/bin/kill`、`env -i`、python/perl/node 里的 os.kill 同样绕过。
// - 交互式 shell（终端工具）不读 BASH_ENV。
// - 守卫脚本是宿主 HOME 下的普通文件，能写文件就能改它。
// 它要防的是「模型误杀宿主」这类事故，不是对抗刻意绕过的攻击者。
// ─────────────────────────────────────────────────────────────────────────────

const GUARD_DIR_NAME = "process-guardian";

/** 单引号安全转义，用于把宿主事实嵌进守卫脚本。 */
function shq(value) {
  return `'${String(value).replaceAll("'", `'\\''`)}'`;
}

/**
 * 守卫脚本路径。按宿主 PID 分文件：多个 dsh 实例共用同一个 HOME 时各自写各自的，
 * 不会互相覆盖成别人的宿主 PID。
 */
export function guardScriptPath(pid, home = homedir()) {
  return join(home, ".dsh", GUARD_DIR_NAME, `kill-guard.${pid}.sh`);
}

/**
 * 生成守卫脚本。只依赖 bash 与 /proc（容器里常没有 ps），每条非交互命令、
 * 每层嵌套 shell 都会重新 source 一遍。
 */
export function guardScriptSource(identity) {
  const pid = String(identity.pid);
  const pgid = identity.pgid === undefined ? "" : String(identity.pgid);
  // 进程名只保留 basename：killall/pkill 匹配的是 comm，不是可执行文件全路径；
  // 保留全路径会让 "usr" 这类正常模式误命中 /usr/local/bin/node
  const names = ` ${[...new Set(identity.processNames.map((name) => name.split("/").pop().toLowerCase()))].join(" ")} `;
  const cmd = identity.commandLine.slice(0, 400);
  return `# dsh-process-guardian 运行时垫片（每次 dsh 启动自动重写，勿手改）
# 三个函数在参数展开之后拿到真实目标，再决定拒绝或转交 builtin。
__pg_host_pid=${shq(pid)}
__pg_host_pgid=${shq(pgid)}
__pg_host_names=${shq(names)}
__pg_host_cmd=${shq(cmd)}
__pg_refused() { printf 'process-guardian: 拒绝对 DSH 宿主/祖先进程发送信号 (%s)\n' "$*" >&2; return 1; }
__pg_ppid_of() {
  local line
  [ -r "/proc/$1/status" ] || return 1
  while IFS= read -r line; do
    case "$line" in
      PPid:*) line=\${line#PPid:}; printf '%s' "\${line//[!0-9]/}"; return 0;;
    esac
  done < "/proc/$1/status"
  return 1
}
__pg_pgid_of() {
  local stat
  [ -r "/proc/$1/stat" ] || return 1
  stat=$(<"/proc/$1/stat")
  stat=\${stat##*) }
  read -r _ _ pgrp _ <<< "$stat"
  printf '%s' "\${pgrp:-}"
}
__pg_is_ancestor() {
  # 从父进程起算（自己不算祖先：kill $$ 只杀当前命令自己的 shell，与本守卫无关）
  # 上限 256 跳：正常进程树远小于它，纯防御 /proc 异常时的死循环
  local cur="\${PPID:-0}" hops=0
  while [ -n "$cur" ] && [ "$cur" != "0" ] && [ "$hops" -lt 256 ]; do
    [ "$cur" = "$1" ] && return 0
    cur=$(__pg_ppid_of "$cur") || return 1
    hops=$((hops + 1))
  done
  return 1
}
# 归一化进程号：去空白、去 + 号、前导零按十进制；非数字返回 1（jobspec 等交给 builtin）
__pg_num() {
  local v="\${1//[[:space:]]/}"
  case "$v" in ''|'+'|'-') return 1;; esac
  case "$v" in +*) v="\${v#+}";; esac
  case "$v" in
    -*) v="\${v#-}"; case "$v" in ''|*[!0-9]*) return 1;; esac; printf '%s' "$((-10#$v))";;
    *) case "$v" in *[!0-9]*) return 1;; esac; printf '%s' "$((10#$v))";;
  esac
}
# 匹配域跟着命令语义走：
#   killall        -> 进程名（默认字面、-r 正则）
#   pkill          -> 进程名（正则），带 -f 才看完整命令行
# 正则写法非法时一律保守拒绝。
__pg_regex_status() {
  [[ "" =~ $1 ]] 2>/dev/null
  printf '%s' "$?"
}
__pg_name_regex_hit() {
  # 逐个名字匹配：模式只该命中「某个进程名」，不能因为名字里带路径就整体命中
  local name rc
  for name in \${__pg_host_names}; do
    [[ "$name" =~ $1 ]] 2>/dev/null && return 0
  done
  rc=$(__pg_regex_status "$1")
  [ "$rc" = "2" ] && return 0
  return 1
}
__pg_cmd_regex_hit() {
  local rc
  [[ "\${__pg_host_cmd}" =~ $1 ]] 2>/dev/null && return 0
  rc=$(__pg_regex_status "$1")
  [ "$rc" = "2" ] && return 0
  return 1
}
kill() {
  local __orig=("$@") sig="" a n
  case "\${1:-}" in
    -l|-L) builtin kill "$@"; return $?;;
  esac
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -s|-n) sig="\${2:-}"; shift 2; break;;
      --) shift; break;;
      --signal=*) sig="\${1#*=}"; shift; break;;
      -[0-9]*) sig="\${1#-}"; shift; break;;
      -[A-Za-z]*) sig="\${1#-}"; shift; break;;
      *) break;;
    esac
  done
  if [ "$#" -eq 0 ]; then
    printf 'kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n' >&2
    return 2
  fi
  # 信号 0 只探测不发信号：放行，否则 kill -0 轮询这类存活检查全被打断
  if [ "$sig" = "0" ]; then builtin kill "\${__orig[@]}"; return $?; fi
  for a in "$@"; do
    if n=$(__pg_num "$a"); then
      if [ "$n" = "-1" ]; then
        __pg_refused "kill $a (broadcast)"; return 1
      elif [ "$n" -lt 0 ]; then
        if [ "$n" = "-\${__pg_host_pgid}" ]; then __pg_refused "kill $a (host process group)"; return 1; fi
      elif [ "$n" = "0" ]; then
        if [ -z "\${__pg_host_pgid}" ] || [ "$(__pg_pgid_of "$$")" = "\${__pg_host_pgid}" ]; then
          __pg_refused "kill $a (host process group)"; return 1
        fi
      elif [ "$n" = "1" ] || [ "$n" = "\${__pg_host_pid}" ] || __pg_is_ancestor "$n"; then
        __pg_refused "kill $a (protected target)"; return 1
      fi
    fi
  done
  builtin kill "\${__orig[@]}"
}
__pg_name_hit() {
  case "\${__pg_host_names}" in *" \${1,,} "*) return 0;; *) return 1;; esac
}
pkill() {
  local a full=0
  for a in "$@"; do
    case "$a" in -f|--full) full=1;; esac
  done
  for a in "$@"; do
    case "$a" in -*) continue;; esac
    if __pg_name_regex_hit "$a" || { [ "$full" = "1" ] && __pg_cmd_regex_hit "$a"; }; then
      __pg_refused "pkill $a（模式可能命中宿主；请改用 pgrep -f 取 PID 再 kill 指定 PID）"; return 1
    fi
  done
  command pkill "$@"
}
killall() {
  local a regex=0
  for a in "$@"; do
    case "$a" in -r|-R|--regexp|--regex) regex=1;; esac
  done
  for a in "$@"; do
    case "$a" in -*) continue;; esac
    if [ "$regex" = "1" ]; then
      if __pg_name_regex_hit "$a"; then
        __pg_refused "killall $a（正则模式可能命中宿主；请改用 pgrep -f 取 PID 再 kill 指定 PID）"; return 1
      fi
    elif __pg_name_hit "$a"; then
      __pg_refused "killall $a"; return 1
    fi
  done
  command killall "$@"
}
`;
}

/**
 * 落盘守卫脚本（tmp + rename 原子替换）。返回脚本绝对路径。
 * @param identity - 受保护的宿主身份
 * @param home - 覆盖 HOME（测试用）
 */
export function writeGuardScript(identity, home = homedir()) {
  const path = guardScriptPath(identity.pid, home);
  const dir = join(home, ".dsh", GUARD_DIR_NAME);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${path}.tmp.${process.pid}`;
  writeFileSync(tmp, guardScriptSource(identity), { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, path);
  cleanStaleGuardScripts(dir, path);
  return path;
}

/**
 * 清掉已经没用的旧守卫脚本：按文件名里的宿主 PID 判活，进程还在就留着（另一个 dsh 实例
 * 可能正在用），进程已死才删；不带 PID 的 v0.2 遗留 `kill-guard.sh` 直接删。
 */
function cleanStaleGuardScripts(dir, keepPath) {
  try {
    for (const entry of readdirSync(dir)) {
      if (!entry.startsWith("kill-guard")) continue;
      const full = join(dir, entry);
      if (full === keepPath) continue;
      const match = /^kill-guard\.(\d+)\.sh$/.exec(entry);
      try {
        if (match === null) {
          unlinkSync(full);
          continue;
        }
        if (!processAlive(Number(match[1]))) unlinkSync(full);
      } catch {}
    }
  } catch {}
}

function processAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    statSync(join("/proc", String(pid), "stat"));
    return true;
  } catch {
    return false;
  }
}

/**
 * 把 BASH_ENV 指到守卫脚本。失败只记日志——命令执行绝不能因此受影响。
 * 卸载时恢复宿主原来的 BASH_ENV。
 */
function installRuntimeGuard(ctx, policy) {
  if (process.platform !== "linux") {
    ctx.logger?.warn?.(`${name}: 运行时守卫依赖 /proc，仅支持 Linux（当前 ${process.platform}），本次跳过`);
    return undefined;
  }
  let scriptPath;
  try {
    scriptPath = writeGuardScript(policy.identity);
  } catch (error) {
    ctx.logger?.warn?.(`${name}: 运行时守卫脚本写入失败，仅保留静态拦截：${error?.message ?? error}`);
    return undefined;
  }
  const previous = process.env.BASH_ENV;
  try {
    ctx.effect(() => {
      process.env.BASH_ENV = scriptPath;
      return () => {
        if (previous === undefined) delete process.env.BASH_ENV;
        else process.env.BASH_ENV = previous;
      };
    });
  } catch (error) {
    ctx.logger?.warn?.(`${name}: 无法登记运行时守卫（${error?.message ?? error}），仅保留静态拦截`);
    return undefined;
  }
  ctx.logger?.info?.(`${name}: 运行时守卫已注入 BASH_ENV=${scriptPath}`);
  return scriptPath;
}
