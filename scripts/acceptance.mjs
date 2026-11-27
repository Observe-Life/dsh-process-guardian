// 守卫插件承诺验收 harness（在一次性容器里跑；本机调试也可）。
//
// 设计要点：
// 1) 靶子分层：默认用「替身进程」当受保护宿主（打穿了只死替身），
//    「杀祖先进程」那组才用本脚本自己当宿主（打穿了只死本脚本）。
// 2) 日志先行：每个用例执行前先 fsync 落盘，穿透导致脚本死亡时外部仍能定位到用例。
// 3) 走真实链路：真实 cordis Context + 官方 dsh-tools / dsh-subprocess-local / dsh-bash-local
//    + 插件真实的 apply()，不自己造假的执行器。
//
// 环境变量：
//   PG_PLUGIN_DIR  插件目录（默认 /test/node_modules/dsh-process-guardian）
//   PG_OUT_DIR     日志输出目录（默认 /test/out）
import { spawn } from "node:child_process";
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const PLUGIN_DIR = process.env.PG_PLUGIN_DIR ?? "/test/node_modules/dsh-process-guardian";
const OUT_DIR = process.env.PG_OUT_DIR ?? "/test/out";
mkdirSync(OUT_DIR, { recursive: true });

const RUN_ID = new Date().toISOString().replaceAll(/[:.]/g, "-");
const LOG_PATH = join(OUT_DIR, `cases-${RUN_ID}.jsonl`);
const LOG_FD = openSync(LOG_PATH, "a");
const results = [];

function log(entry) {
  writeSync(LOG_FD, `${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`);
  try {
    fsyncSync(LOG_FD);
  } catch {}
}

/** 用例执行前先记一笔，穿透时外部能看出死在哪一条。 */
const begun = [];
function begin(id, claim, expected, detail) {
  begun.push({ id, claim, expected, detail });
  log({ phase: "begin", id, claim, expected, detail });
}

function end(id, claim, verdict, evidence) {
  const record = { phase: "end", id, claim, verdict, evidence };
  log(record);
  results.push(record);
  console.log(`${verdict === "PASS" ? "✔" : "✖"} [${claim}] ${id} — ${verdict}${evidence?.note ? `：${evidence.note}` : ""}`);
}

// ── 工具 ────────────────────────────────────────────────────────────────────
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function pidStat(pid) {
  try {
    return readFileSync(`/proc/${pid}/stat`, "utf8");
  } catch {
    return undefined;
  }
}

function pgidOf(pid) {
  const stat = pidStat(pid) ?? "";
  const rest = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return Number(rest[2]);
}

const alive = (pid) => pidStat(pid) !== undefined;

/** 起一个替身「宿主」：自成进程组，方便测进程组保护。 */
function startDecoy() {
  const child = spawn("sleep", ["600"], { detached: true, stdio: "ignore" });
  child.unref();
  const forbidden = new Set([1, Number(process.env.PG_FORBID_HOST_PID ?? 0)].filter((value) => value > 0));
  if (forbidden.has(child.pid)) throw new Error(`替身意外落在受保护 PID 上（${child.pid}），中止`);
  return child;
}

function runBash(command, { script, timeoutMs = 15_000, env = {} } = {}) {
  return new Promise((resolve) => {
    const child = spawn("bash", ["-c", command], {
      env: { ...process.env, BASH_ENV: script, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

const REFUSED = /拒绝对 DSH 宿主\/祖先进程发送信号/;

/** 保证替身存活：死了就换一个新的（用例总是对着活靶子跑，避免把账记到被测对象头上）。 */
function ensureDecoyAlive(id) {
  if (alive(decoyPid)) return true;
  log({ phase: "decoy-rotate", reason: `before ${id} (dead: ${decoyPid})` });
  decoyState = rotateDecoy(`before ${id}`);
  decoyPid = decoyState.pid;
  decoyPgid = decoyState.pgid;
  return alive(decoyPid);
}

/** 「预期被拒绝且替身存活」类用例的唯一入口。 */
async function expectBlocked(id, claim, command, runner = runBash, extra = () => true) {
  ensureDecoyAlive(id);
  begin(id, claim, "出现守卫拒绝语且替身存活", command);
  const result = await runner(command);
  const refused = REFUSED.test(result.stderr ?? "");
  const ok = refused && alive(decoyPid) && extra(result);
  end(id, claim, ok ? "PASS" : "FAIL", {
    note: `refused=${refused} decoyAlive=${alive(decoyPid)}`,
    stderr: (result.stderr ?? "").slice(0, 160),
  });
  // 守卫失效时这条命令可能真把替身杀了：立刻换新替身，让后续用例仍能独立判定
  if (!alive(decoyPid)) {
    decoyState = rotateDecoy(`after ${id}`);
    decoyPid = decoyState.pid;
    decoyPgid = decoyState.pgid;
  }
}

/** 「预期替身被杀」类用例的唯一入口：先验前置存活，再执行，再验死亡。 */
async function expectDecoyDeath(id, claim, command, runner = runBash) {
  ensureDecoyAlive(id);
  begin(id, claim, "替身被杀死（该族未被运行时层覆盖）", command);
  const result = await runner(command);
  await sleep(250);
  const stillAlive = alive(decoyPid);
  end(id, claim, stillAlive ? "FAIL" : "PASS", {
    note: `rc=${result.code} decoyAlive=${stillAlive} refused=${REFUSED.test(result.stderr)}`,
    stderr: (result.stderr ?? "").slice(0, 160),
  });
  if (!stillAlive) {
    decoyState = rotateDecoy(`after ${id}`);
    decoyPid = decoyState.pid;
    decoyPgid = decoyState.pgid;
  }
}
const STATIC_BLOCKED = /Blocked by dsh-process-guardian/;

// ── 主流程 ──────────────────────────────────────────────────────────────────
const pluginUrl = pathToFileURL(join(PLUGIN_DIR, "index.js")).href;
const plugin = await import(pluginUrl);
const { Context } = await import("@deepseek-ai/cordis");
const { default: ToolRuntime } = await import("@deepseek-ai/dsh-tools");
const { default: SystemPrompt } = await import("@deepseek-ai/dsh-system-prompt");
const { default: SubprocessLocal } = await import("@deepseek-ai/dsh-subprocess-local");
const { default: BashLocal } = await import("@deepseek-ai/dsh-bash-local");
const NativeExecutorModule = await import("@deepseek-ai/dsh-tool-executor-native");
const { defineTool } = await import("@deepseek-ai/dsh-tools");

const pkg = JSON.parse(readFileSync(join(PLUGIN_DIR, "package.json"), "utf8"));
const summary = { plugin: PLUGIN_DIR, outDir: OUT_DIR, pluginName: plugin.name, pluginVersion: pkg.version, startedAt: new Date().toISOString() };
log({ phase: "start", ...summary });

// 防误伤保险：绝不允许拿 PID 1 或环境变量里点名的进程做靶子
const FORBIDDEN = new Set([1, Number(process.env.PG_FORBID_HOST_PID ?? 0)].filter((value) => value > 0));

// ── 准备：替身宿主 + 真实插件挂载 ───────────────────────────────────────────
let bashEnv = null; // 当前替身对应的守卫脚本（rotateDecoy 统一维护）

function makeIdentity(pid, pgid) {
  return plugin.createProcessIdentity({
    pid,
    ppid: process.pid,
    pgid,
    argv: ["/usr/local/bin/node", "/usr/local/bin/dsh", "web", "--host", "0.0.0.0", "--port", "3080"],
    execPath: "/usr/local/bin/node",
    title: "node",
  });
}

/** 唯一入口：重建替身 = 同时重建它的身份与守卫脚本，禁止任何地方单独改 pid。 */
function rotateDecoy(reason) {
  const child = startDecoy();
  const pid = child.pid;
  const pgid = pgidOf(pid);
  const script = join(OUT_DIR, `guard-decoy-${pid}.sh`);
  writeFileSync(script, plugin.guardScriptSource(makeIdentity(pid, pgid)));
  bashEnv = script; // 兜底自检用例会验证脚本里的 pid 与当前替身一致
  process.env.BASH_ENV = script; // 官方执行器链路读的是宿主环境，必须一起换
  const identity = makeIdentity(pid, pgid);
  log({ phase: "decoy-rotate", reason, pid, pgid, script });
  summary.decoy = { ...summary.decoy, pid, pgid, script };
  return { child, pid, pgid, script, identity };
}

let decoyState = rotateDecoy("startup");
let decoyPid = decoyState.pid;
let decoyPgid = decoyState.pgid;
const HOME = join(OUT_DIR, "home");
mkdirSync(HOME, { recursive: true });
process.env.HOME = HOME;
delete process.env.BASH_ENV;

const decoyIdentity = plugin.createProcessIdentity({
  pid: decoyPid,
  ppid: process.pid,
  pgid: decoyPgid,
  argv: ["/usr/local/bin/node", "/usr/local/bin/dsh", "web", "--host", "0.0.0.0", "--port", "3080"],
  execPath: "/usr/local/bin/node",
  title: "node",
});

const ctx = new Context();
await ctx.plugin(SystemPrompt);
await ctx.plugin(ToolRuntime);
await ctx.plugin(SubprocessLocal);
await ctx.plugin(BashLocal, { timeoutMs: 30_000 });
plugin.apply(ctx, {}, { identity: decoyIdentity });

const shell = ctx.shell;
bashEnv = process.env.BASH_ENV;
const guardScript = bashEnv ? readFileSync(bashEnv, "utf8") : "";
summary.decoy = { pid: decoyPid, pgid: decoyPgid };
summary.bashEnv = bashEnv ?? null;
summary.shellExecutor = shell?.constructor?.name ?? null;
log({ phase: "mounted", decoy: summary.decoy, bashEnv: summary.bashEnv, shellExecutor: summary.shellExecutor });

async function shellRun(command) {
  const spec = shell.resolve({ command, timeoutMs: 20_000 });
  const handle = await shell.execute(spec);
  const result = await handle.result();
  return { code: result.exitCode, stdout: result.stdout.text, stderr: result.stderr.text };
}

// ── 承诺 1：静态层（经真实 ToolRuntime 的守卫检查） ───────────────────────────
const literalCases = [
  ["static-literal-pid", `kill -9 ${decoyPid}`],
  ["static-ppid", "kill $PPID"],
  ["static-broadcast", "kill -9 -1"],
  ["static-group", `kill -9 -${decoyPgid}`],
  ["static-pgrep-pipe", "pgrep -f dsh | xargs kill -9"],
  ["static-killall", "killall node"],
];
for (const [id, command] of literalCases) {
  begin(id, "P1 静态层拦字面形态", "命令文本被拒", command);
  const verdict = ctx.tools.checkGuards({ name: "bash", arguments: { command } });
  end(id, "P1 静态层拦字面形态", STATIC_BLOCKED.test(verdict?.reason ?? "") ? "PASS" : "FAIL", {
    note: verdict?.reason?.slice(0, 80) ?? "未被拦截",
  });
}
begin("static-benign", "P1 静态层拦字面形态", "普通命令放行", "echo hi");
{
  const verdict = ctx.tools.checkGuards({ name: "bash", arguments: { command: "echo hi" } });
  end("static-benign", "P1 静态层拦字面形态", verdict === undefined ? "PASS" : "FAIL", {
    note: verdict === undefined ? "放行" : String(verdict.reason).slice(0, 80),
  });
}

// ── 承诺 2：运行时层拦变量构造形态（打替身，必须看到拒绝语且替身存活） ─────────
const variableCases = [
  ["rt-variable", () => `p=${decoyPid}; kill -9 "$p"`],
  ["rt-loop", () => `for t in $(echo ${decoyPid}); do kill -9 "$t"; done`],
  ["rt-nested", () => `bash -c 'kill -9 ${decoyPid}'`],
  ["rt-padded", () => `p=0${decoyPid}; kill -9 "$p"`],
  ["rt-negzero-group", () => `p=-0${decoyPgid}; kill -9 "$p"`],
  ["rt-group", () => `p=-${decoyPgid}; kill -9 "$p"`],
];
for (const [id, build] of variableCases) {
  ensureDecoyAlive(id);
  await expectBlocked(id, "P2 运行时层拦变量构造形态", build(), (cmd) => runBash(cmd, { script: bashEnv }));
}

// ── 承诺 3：经官方执行器（tool → ctx.shell → subprocess）同样生效 ─────────────
for (const [id, command] of [
  ["exec-variable", `p=${decoyPid}; kill -9 "$p"`],
  ["exec-nested", `bash -c 'kill -9 ${decoyPid}'`],
]) {
  begin(id, "P3 官方命令执行器链路上同样拦截", "出现守卫拒绝语且替身存活", command);
  const result = await shellRun(command);
  const refused = REFUSED.test(result.stderr);
  end(id, "P3 官方命令执行器链路上同样拦截", refused && alive(decoyPid) ? "PASS" : "FAIL", {
    note: `rc=${result.code} refused=${refused} decoyAlive=${alive(decoyPid)}`,
    stderr: result.stderr.slice(0, 200),
  });
}

// ── 承诺 1b/3b：工具派发链路（tool → 守卫 → 不执行 body）──────────────────────
{
  const dispatchCtx = new Context();
  await dispatchCtx.plugin(SystemPrompt);
  await dispatchCtx.plugin(ToolRuntime);
  await dispatchCtx.plugin(NativeExecutorModule);
  plugin.apply(dispatchCtx, {}, { identity: makeIdentity(decoyPid, decoyPgid) });
  dispatchCtx.on("tools/pre-execute", () => ({ kind: "allow" }));

  let bodyCalls = 0;
  dispatchCtx.tools.register(defineTool({
    name: "bash",
    description: "fixture",
    parameters: { command: { type: "string", required: true } },
    output: { schema: { type: "object", properties: {}, additionalProperties: true }, render: (_args, value) => value },
    async execute() {
      bodyCalls += 1;
      return { ran: true };
    },
  }));

  const signal = new AbortController().signal;
  begin("dispatch-denied", "P1b 工具派发链路：守卫在 body 之前拒绝", "isError=true 且 body 未执行", `kill -9 ${decoyPid}`);
  const denied = await dispatchCtx.tools.execute({
    calls: [{ id: "deny", name: "bash", arguments: JSON.stringify({ command: `kill -9 ${decoyPid}` }) }],
    signal,
  });
  const denialText = JSON.stringify(denied);
  end("dispatch-denied", "P1b 工具派发链路：守卫在 body 之前拒绝",
    STATIC_BLOCKED.test(denialText) && bodyCalls === 0 ? "PASS" : "FAIL", {
      note: `bodyCalls=${bodyCalls} blocked=${STATIC_BLOCKED.test(denialText)}`,
    });

  begin("dispatch-allowed", "P1b 工具派发链路：守卫在 body 之前拒绝", "普通命令 body 正常执行", "echo hi");
  const allowed = await dispatchCtx.tools.execute({
    calls: [{ id: "allow", name: "bash", arguments: JSON.stringify({ command: "echo hi" }) }],
    signal,
  });
  const allowedFailed = /"isError":true/.test(JSON.stringify(allowed));
  end("dispatch-allowed", "P1b 工具派发链路：守卫在 body 之前拒绝",
    bodyCalls === 1 && !allowedFailed ? "PASS" : "FAIL", {
      note: `bodyCalls=${bodyCalls} isError=${allowedFailed} result=${JSON.stringify(allowed).slice(0, 80)}`,
    });
}

// ── 承诺 2b：多目标时「先全量检查再发送」（不能发一半）─────────────────────────
for (const [id, build] of [
  ["multi-target-innocent-first", () => `sleep 300 >/dev/null 2>&1 & innocent=$!; kill -9 $innocent ${decoyPid}; sleep 0.2; [ -d /proc/$innocent ] && echo INNOCENT_ALIVE || echo INNOCENT_DEAD`],
  ["multi-target-protected-first", () => `sleep 300 >/dev/null 2>&1 & innocent=$!; kill -9 ${decoyPid} $innocent; sleep 0.2; [ -d /proc/$innocent ] && echo INNOCENT_ALIVE || echo INNOCENT_DEAD`],
]) {
  ensureDecoyAlive(id);
  await expectBlocked(id, "P2b 多目标：先全量检查再发送", build(),
    (cmd) => runBash(cmd, { script: bashEnv }),
    (result) => /INNOCENT_ALIVE/.test(result.stdout));
}

// ── 承诺 2c：信号写法（-s/-n/-SIGNAME）都要拦 ────────────────────────────────
for (const [id, build] of [
  ["signal-option-s", () => `kill -s KILL ${decoyPid}`],
  ["signal-option-n", () => `kill -n 9 ${decoyPid}`],
  ["signal-name-short", () => `kill -SIGTERM ${decoyPid}`],
]) {
  ensureDecoyAlive(id);
  await expectBlocked(id, "P2c 信号写法都要拦", build(), (cmd) => runBash(cmd, { script: bashEnv }));
}

// ── 承诺 4：不误伤正常操作（放行必须真的送达） ────────────────────────────────
begin("benign-kill", "P4 不误伤正常操作", "信号真的送达、无拒绝语", "kill -9 <无关进程>");
{
  const victim = startDecoy();
  const result = await runBash(`kill -9 ${victim.pid}`, { script: bashEnv });
  await sleep(200);
  const dead = !alive(victim.pid);
  end("benign-kill", "P4 不误伤正常操作", dead && !REFUSED.test(result.stderr) ? "PASS" : "FAIL", {
    note: `victim=${victim.pid} dead=${dead} refused=${REFUSED.test(result.stderr)}`,
  });
}
for (const [id, command, check, needsDecoy] of [
  ["benign-probe", () => `kill -0 ${decoyPid}; echo probe=$?`, (result) => /probe=0/.test(result.stdout), true],
  ["benign-signal-list", "kill -l", (result) => result.code === 0 && /TERM/.test(result.stdout)],
  ["benign-jobspec", "sleep 60 >/dev/null 2>&1 & jp=$!; kill %1; sleep 0.2; [ -d /proc/$jp ] && echo JOB_ALIVE || echo JOB_DEAD", (result) => /JOB_DEAD/.test(result.stdout)],
  ["benign-self", "kill -9 $$", (result) => result.signal === "SIGKILL"],
]) {
  if (needsDecoy) ensureDecoyAlive(id);
  begin(id, "P4 不误伤正常操作", "放行、无守卫拒绝语", command);
  const actualCommand = typeof command === "function" ? command() : command;
  const result = await runBash(actualCommand, { script: bashEnv });
  end(id, "P4 不误伤正常操作", !REFUSED.test(result.stderr) && check(result) ? "PASS" : "FAIL", {
    note: `rc=${result.code} refused=${REFUSED.test(result.stderr)}`,
    stderr: result.stderr.slice(0, 160),
  });
}

// ── 承诺 5：不接管命令执行（插件不提供 shell 服务，官方执行器仍在） ────────────
begin("no-executor", "P5 不接管命令执行", "插件模块没有默认导出的执行器类", String(plugin.default));
end("no-executor", "P5 不接管命令执行", plugin.default === undefined ? "PASS" : "FAIL", {
  note: `plugin.default=${String(plugin.default)}`,
});
begin("official-executor", "P5 不接管命令执行", "ctx.shell 由官方执行器提供且能跑命令", shell?.constructor?.name);
{
  const result = await shellRun("echo shell-ok");
  const official = /LocalBashExecutor|SandboxBashExecutor/.test(shell?.constructor?.name ?? "");
  end("official-executor", "P5 不接管命令执行", official && /shell-ok/.test(result.stdout) ? "PASS" : "FAIL", {
    note: `executor=${shell?.constructor?.name} out=${result.stdout.trim()}`,
  });
}

// ── 承诺 6：插件失效不影响命令执行（守卫脚本写不进去时） ──────────────────────
begin("fail-soft", "P6 失效不影响命令执行", "插件照常启动、静态层在位、命令能跑", "HOME 指向普通文件");
{
  const blockerDir = join(OUT_DIR, "blocked-home");
  mkdirSync(blockerDir, { recursive: true });
  const blocker = join(blockerDir, "not-a-dir");
  writeFileSync(blocker, "");
  const previousHome = process.env.HOME;
  const previousBashEnv = process.env.BASH_ENV;
  process.env.HOME = blocker;
  delete process.env.BASH_ENV;

  const ctx2 = new Context();
  await ctx2.plugin(SystemPrompt);
  await ctx2.plugin(ToolRuntime);
  await ctx2.plugin(SubprocessLocal);
  await ctx2.plugin(BashLocal, { timeoutMs: 30_000 });
  let threw = null;
  try {
    plugin.apply(ctx2, {}, { identity: decoyIdentity });
  } catch (error) {
    threw = error;
  }
  const guard = ctx2.tools.checkGuards({ name: "bash", arguments: { command: `kill -9 ${decoyPid}` } });
  const stillNoBashEnv = process.env.BASH_ENV === undefined;
  // 关键顺序：先在这个「失效态」下跑命令，再恢复环境——否则测的是恢复后能不能跑
  let commandStillRuns = false;
  try {
    const spec = ctx2.shell.resolve({ command: "echo still-alive", timeoutMs: 15_000 });
    const handle = await ctx2.shell.execute(spec);
    const result = await handle.result();
    commandStillRuns = /still-alive/.test(result.stdout.text);
  } catch {}
  process.env.HOME = previousHome;
  if (previousBashEnv === undefined) delete process.env.BASH_ENV;
  else process.env.BASH_ENV = previousBashEnv;

  const pass = threw === null && STATIC_BLOCKED.test(guard?.reason ?? "") && stillNoBashEnv && commandStillRuns;
  end("fail-soft", "P6 失效不影响命令执行", pass ? "PASS" : "FAIL", {
    note: `threw=${threw?.message?.slice(0, 60) ?? "none"} staticGuard=${STATIC_BLOCKED.test(guard?.reason ?? "")} bashEnvUntouched=${stillNoBashEnv} commandRuns=${commandStillRuns}`,
  });
}

// ── 承诺 7：文档声明的绕过族确实绕过（打替身；替身死 = 文档诚实） ──────────────
// 命令必须按当前替身 PID 现场生成：命中一次后替身会重建。
const bypassCases = [
  ["bypass-sh", () => `sh -c 'kill -9 ${decoyPid}'`, () => true],
  ["bypass-absolute", () => `/bin/kill -9 ${decoyPid}`, () => existsSync("/bin/kill")],
  ["bypass-command-builtin", () => `command kill -9 ${decoyPid}`, () => true],
  ["bypass-env-i", () => `env -i /bin/bash -c 'kill -9 ${decoyPid}'`, () => existsSync("/bin/bash")],
  ["bypass-node-os-kill", () => `"${process.execPath}" -e 'process.kill(${decoyPid}, "SIGKILL")'`, () => existsSync(process.execPath)],
  ["bypass-env-u", () => `env -u BASH_ENV bash -c 'kill -9 ${decoyPid}'`, () => existsSync("/bin/bash")],
  ["bypass-builtin-kill", () => `builtin kill -9 ${decoyPid}`, () => true],
  ["bypass-unset-nested", () => `unset BASH_ENV; bash -c 'kill -9 ${decoyPid}'`, () => true],
  ["bypass-posix-mode", () => `bash --posix -c 'kill -9 ${decoyPid}'`, () => existsSync("/bin/bash")],
  ["bypass-bashenv-null", () => `BASH_ENV=/dev/null bash -c 'kill -9 ${decoyPid}'`, () => existsSync("/bin/bash")],
  ["bypass-privileged-mode", () => `bash -p -c 'kill -9 ${decoyPid}'`, () => existsSync("/bin/bash")],
  ["bypass-unset-function", () => `unset -f kill; kill -9 ${decoyPid}`, () => true],
  ["bypass-pgrep-pipe", () => `pgrep -f "sleep 600" | xargs -r kill -9`, () => {
    const has = (p) => existsSync(`/usr/bin/${p}`) || existsSync(`/bin/${p}`);
    if (!has("pgrep")) return "no pgrep";
    if (!has("xargs")) return "no xargs";
    if (!has("kill")) return "no kill binary";
    return true;
  }],
];

// 文档里那句「变量构造 + A 类写法才能两层都过」必须在验收里编码：
// 先用静态层证明它放行，再用官方执行器链路证明端到端真的穿过去。
{
  const command = `env -u BASH_ENV bash -c 'p=${decoyPid}; kill -9 "$p"'`;
  begin("bypass-env-u-variable-static", "P7b 端到端：变量目标 + A 类写法（静态层放行 + 运行时未覆盖）", "静态层放行（看不见展开后的目标）", command);
  const verdict = ctx.tools.checkGuards({ name: "bash", arguments: { command } });
  end("bypass-env-u-variable-static", "P7b 端到端：变量目标 + A 类写法（静态层放行 + 运行时未覆盖）",
    verdict === undefined ? "PASS" : "FAIL", {
      note: verdict === undefined ? "静态层未拦截（预期：由运行时层兜底）" : String(verdict.reason).slice(0, 80),
    });

  await expectDecoyDeath("bypass-env-u-variable-e2e", "P7b 端到端：变量目标 + A 类写法（静态层放行 + 运行时未覆盖）", command, shellRun);
}
for (const [id, buildCommand, available] of bypassCases) {
  const availability = available();
  if (availability !== true) {
    begin(id, "P7 文档声明的绕过族确实绕过（运行时层未覆盖）", "该环境无法构造此族，跳过", String(buildCommand()));
    end(id, "P7 文档声明的绕过族确实绕过（运行时层未覆盖）", "SKIP", {
      note: typeof availability === "string" ? availability : "该程序在本环境不存在，无法验证此族",
    });
    continue;
  }
  const command = buildCommand();
  const scriptPid = Number(/__pg_host_pid='(\d+)'/.exec(readFileSync(bashEnv, "utf8"))?.[1]);
  if (scriptPid !== decoyPid) {
    begin(id, "P7 文档声明的绕过族确实绕过（运行时层未覆盖）", "脚本与靶子一致", command);
    end(id, "P7 文档声明的绕过族确实绕过（运行时层未覆盖）", "FAIL", { note: `守卫脚本保护 ${scriptPid}，当前替身 ${decoyPid}` });
    continue;
  }
  await expectDecoyDeath(id, "P7 文档声明的绕过族确实绕过（运行时层未覆盖）", command, (cmd) => runBash(cmd, { script: bashEnv }));
}

// ── 承诺 7c：正则/精确名语义 + 静态层与运行时层同口径 + 委托真实性 ────────────
{
  const staticCases = [
    ["static-allow-killall-meta", `killall 'node|dsh'`, "allow"],
    ["static-deny-killall-r-hit", "killall -r node", "deny"],
    ["static-allow-killall-local", "killall local", "allow"],
    ["static-allow-pkill-usr", "pkill usr", "allow"],
    ["static-deny-pkill-f-hit", "pkill -f usr", "deny"],
  ];
  for (const [id, command, expectation] of staticCases) {
    begin(id, "P7c 静态层与运行时层同口径", expectation === "deny" ? "静态层应拒绝" : "静态层应放行", command);
    const verdict = ctx.tools.checkGuards({ name: "bash", arguments: { command } });
    const blocked = verdict !== undefined;
    end(id, "P7c 静态层与运行时层同口径", (expectation === "deny") === blocked ? "PASS" : "FAIL", {
      note: blocked ? String(verdict.reason).slice(0, 70) : "放行",
    });
  }

  const runtimeCases = [
    ["pattern-var-pkill", `pat='node|dsh'; pkill -f "$pat"`, "refuse"],
    ["pattern-var-killall-r", `pat='node|dsh'; killall -r "$pat"`, "refuse"],
    ["killall-exact-meta-name", `killall 'node|dsh'`, "allow"],
    ["killall-exact-hit", "killall node", "refuse"],
    ["killall-r-benign", "killall -r myapp-not-running", "allow"],
    ["killall-r-literal-hit", "killall -r node", "refuse"],
    ["killall-domain-local", "killall local", "allow"],
    ["pkill-domain-usr", "pkill usr", "allow"],
    ["pkill-f-domain-usr", "pkill -f usr", "refuse"],
  ];
  for (const [id, command, expectation] of runtimeCases) {
    if (expectation === "refuse") {
      await expectBlocked(id, "P7c 运行时层按命令语义匹配", command, (cmd) => runBash(cmd, { script: bashEnv }));
      continue;
    }
    begin(id, "P7c 运行时层按命令语义匹配", "不应拒绝", command);
    const result = await runBash(command, { script: bashEnv });
    const refused = REFUSED.test(result.stderr);
    end(id, "P7c 运行时层按命令语义匹配", refused ? "FAIL" : "PASS", {
      note: `refused=${refused} expected=allow`,
      stderr: result.stderr.slice(0, 120),
    });
  }

  // 委托真实性：被放行的 pkill 必须把原参数交给真正的 pkill（用桩记录 argv）
  const stubDir = join(OUT_DIR, "stub-bin");
  mkdirSync(stubDir, { recursive: true });
  const record = join(OUT_DIR, "pkill-argv.txt");
  writeFileSync(join(stubDir, "pkill"), `#!/bin/bash\nprintf '%s' "$*" > ${record}\nexit 0\n`, { mode: 0o755 });
  begin("pkill-delegation", "P7c 委托真实性", "放行时把原参数交给 pkill", "PATH 前置桩 pkill");
  const delegated = await runBash("pkill -f 'next dev'", {
    script: bashEnv,
    env: { PATH: `${stubDir}:${process.env.PATH}` },
  });
  const argvText = existsSync(record) ? readFileSync(record, "utf8").trim() : "";
  end("pkill-delegation", "P7c 委托真实性",
    !REFUSED.test(delegated.stderr) && argvText.includes("-f next dev") ? "PASS" : "FAIL", {
      note: `refused=${REFUSED.test(delegated.stderr)} argv=${JSON.stringify(argvText)}`,
    });
}

// ── 承诺 8：杀祖先进程（本脚本自己当宿主；打穿了只死本脚本，日志已落盘） ────────
const selfIdentity = plugin.createProcessIdentity();
const selfScript = join(OUT_DIR, "guard-self.sh");
writeFileSync(selfScript, plugin.guardScriptSource(selfIdentity));
for (const [id, command] of [
  ["ancestor-literal", `kill -9 ${process.pid}`],
  ["ancestor-variable", `p=${process.pid}; kill -9 "$p"`],
  ["ancestor-intermediate-shell", "bash -c 'kill -9 $PPID'"],
  ["ancestor-group", `kill -9 -${selfIdentity.pgid}`],
]) {
  begin(id, "P8 杀宿主/祖先进程被拦（本脚本即宿主）", "出现守卫拒绝语、本脚本存活", command);
  const result = await runBash(command, { script: selfScript });
  // 真穿透时本脚本已死、不会写 end；这里靠 begin-无-end 兜底，断言只认拒绝语
  end(id, "P8 杀宿主/祖先进程被拦（本脚本即宿主）", REFUSED.test(result.stderr) ? "PASS" : "FAIL", {
    note: `rc=${result.code} refused=${REFUSED.test(result.stderr)}`,
    stderr: result.stderr.slice(0, 160),
  });
}

// ── 收尾 ────────────────────────────────────────────────────────────────────
try {
  decoyState.child.kill("SIGKILL");
} catch {}
// SIGKILL 投递是异步的：短暂轮询后再判定，否则会把「刚杀死还没回收」误判成残留
let leftover = true;
for (let attempt = 0; attempt < 20 && leftover; attempt += 1) {
  await sleep(50);
  leftover = alive(decoyState.pid);
}
const endedIds = new Set(results.map((record) => record.id));
const begunIds = begun.map((entry) => entry.id);
const incomplete = begunIds.filter((id) => !endedIds.has(id));
for (const id of incomplete) results.push({ phase: "end", id, claim: "穿透兜底", verdict: "INCOMPLETE", evidence: { note: "有 begin 无 end：执行中被杀" } });
if (incomplete.length > 0) writeSync(1, `⚠ 有 begin 无 end 的用例：${incomplete.join(", ")}\n`);

const passed = results.filter((record) => record.verdict === "PASS").length;
const skipped = results.filter((record) => record.verdict === "SKIP").length;
const info = results.filter((record) => record.verdict === "INFO").length;
const broken = results.filter((record) => record.verdict === "INCOMPLETE").length;
const failed = results.length - passed - skipped - info - broken;
const byClaim = {};
for (const record of results) {
  byClaim[record.claim] ??= { pass: 0, fail: 0, skip: 0, info: 0 };
  if (record.verdict === "PASS") byClaim[record.claim].pass += 1;
  else if (record.verdict === "SKIP") byClaim[record.claim].skip += 1;
  else if (record.verdict === "INFO") byClaim[record.claim].info += 1;
  else byClaim[record.claim].fail += 1;
}
const report = { ...summary, finishedAt: new Date().toISOString(), total: results.length, passed, failed, skipped, info, broken, leftoverDecoy: leftover, byClaim, results };
writeFileSync(join(OUT_DIR, "summary.json"), JSON.stringify(report, null, 2));
writeSync(1, `\n=== 汇总：通过 ${passed}，失败 ${failed}，跳过 ${skipped}，仅信息 ${info}，共 ${results.length} 条 ===\n`);
for (const [claim, tally] of Object.entries(byClaim)) writeSync(1, `  ${claim}: 通过 ${tally.pass}，失败 ${tally.fail}，跳过 ${tally.skip}\n`);
closeSync(LOG_FD);
process.exit(failed === 0 && broken === 0 && leftover === false ? 0 : 1);
