// 运行时守卫脚本（kill-guard）的生成与行为断言。
//
// 三态判定纪律：拒绝必须看到守卫自己的拒绝消息；放行必须看到信号真的送达；
// 既无拒绝也无效果 = 静默失效（守卫 bug）。只看退出码会把 builtin 用法报错
// 误判成拦截。
//
// 全部用「假宿主」：自起一个 sleep 并让它自成进程组，绝不指向真实 DSH 主进程。
import assert from "node:assert/strict";
import test from "node:test";
import { spawn as spawnProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const LINUX = process.platform === "linux";
const testLinux = (name, fn) => test(name, { skip: !LINUX && "运行时层依赖 /proc，仅 Linux 覆盖" }, fn);

import {
  createProcessIdentity,
  guardScriptSource,
  guardScriptPath,
  writeGuardScript,
} from "../index.js";

/** 起一个独立进程组的真实进程当靶子。 */
function startSleep() {
  const child = spawnProcess("sleep", ["300"], { detached: true, stdio: "ignore" });
  child.unref();
  return child;
}

/** 从 /proc 读 pgid（本机没有 ps）。 */
function pgidOf(pid) {
  const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return Number(fields[2]);
}

function alive(pid) {
  try {
    readFileSync(`/proc/${pid}/stat`, "utf8");
    return true;
  } catch {
    return false;
  }
}

const FAKE = LINUX ? startSleep() : undefined;
const FAKE_PID = FAKE?.pid;
const FAKE_PGID = LINUX ? pgidOf(FAKE_PID) : undefined;
const IDENTITY = createProcessIdentity({
  pid: FAKE_PID,
  pgid: FAKE_PGID,
  argv: ["node", "/usr/local/bin/dsh", "web"],
});
const SCRIPT = guardScriptSource(IDENTITY);
// 真实宿主身份（本测试进程）：只用来验 pgid 探测与脚本渲染，不拿它做任何击杀
const REAL_IDENTITY = createProcessIdentity();
const REAL_SCRIPT = guardScriptSource(REAL_IDENTITY);
const IDENTITY_PGID = REAL_IDENTITY.pgid;
const SCRIPT_DIR = mkdtempSync(join(tmpdir(), "pg-probe-"));
const SCRIPT_FILE = join(SCRIPT_DIR, "kill-guard.sh");
writeFileSync(SCRIPT_FILE, SCRIPT);

process.on("exit", () => {
  try {
    FAKE.kill("SIGKILL");
  } catch {}
});

/** 用给定 BASH_ENV 跑一条命令，返回退出码/信号/输出。 */
function runBash(command, { detached = false } = {}) {
  return new Promise((resolve) => {
    const child = spawnProcess("bash", ["-c", command], {
      detached,
      env: {
        ...process.env,
        BASH_ENV: SCRIPT_FILE,
        FAKE_PID: String(FAKE_PID),
        FAKE_PGID: String(FAKE_PGID),
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

testLinux("守卫脚本写入宿主事实，且不依赖 ps/awk", () => {
  assert.match(SCRIPT, new RegExp(`__pg_host_pid='${FAKE_PID}'`));
  assert.match(SCRIPT, new RegExp(`__pg_host_pgid='${FAKE_PGID}'`));
  assert.match(SCRIPT, /__pg_host_names=/);
  assert.match(SCRIPT, /__pg_host_cmd=/);
  assert.doesNotMatch(SCRIPT, /\bps\s+-/);
  assert.doesNotMatch(SCRIPT, /\bawk\b/);
});

testLinux("脚本按宿主 PID 分文件写入，内容与生成器一致", () => {
  assert.match(guardScriptPath(12345), /kill-guard\.12345\.sh$/);
  const home = mkdtempSync(join(tmpdir(), "pg-home-"));
  const written = writeGuardScript(IDENTITY, home);
  assert.equal(readFileSync(written, "utf8"), SCRIPT);
});

testLinux("字面杀假宿主 -> 拒绝且靶子存活", async () => {
  const result = await runBash(`kill -9 ${FAKE_PID}`);
  assert.match(result.stderr, /拒绝对 DSH 宿主\/祖先进程发送信号/);
  assert.notEqual(result.code, 0);
  assert.equal(alive(FAKE_PID), true);
});

testLinux("变量/命令替换构造杀假宿主 -> 拒绝（原事故形态）", async () => {
  const result = await runBash(`for t in $(echo ${FAKE_PID}); do kill -9 "$t"; done`);
  assert.match(result.stderr, /拒绝对 DSH 宿主\/祖先进程发送信号/);
  assert.equal(alive(FAKE_PID), true);
});

testLinux("杀无关进程 -> 放行，信号真的送达", async () => {
  const victim = startSleep();
  const result = await runBash(`kill -9 ${victim.pid}`);
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.doesNotMatch(result.stderr, /拒绝对/);
  assert.equal(result.code, 0);
  assert.equal(alive(victim.pid), false);
});

testLinux("kill -0 存活探测一律放行（不发信号）", async () => {
  const victim = startSleep();
  const probeOther = await runBash(`kill -0 ${victim.pid}`);
  const probeHost = await runBash(`kill -0 ${FAKE_PID}`);
  const probeSignalOption = await runBash(`kill -s 0 ${FAKE_PID}`);
  assert.equal(probeOther.code, 0);
  assert.equal(probeOther.stderr, "");
  assert.equal(probeHost.code, 0);
  assert.doesNotMatch(probeHost.stderr, /拒绝对/);
  assert.equal(probeSignalOption.code, 0);
  assert.doesNotMatch(probeSignalOption.stderr, /拒绝对/);
  victim.kill("SIGKILL");
});

testLinux("杀宿主进程组与广播 -> 拒绝", async () => {
  const group = await runBash(`kill -9 -${FAKE_PGID}`);
  const broadcast = await runBash("kill -9 -1");
  assert.match(group.stderr, /拒绝对/);
  assert.match(broadcast.stderr, /拒绝对/);
  assert.equal(alive(FAKE_PID), true);
});

testLinux("kill 0（清自己进程组）-> 自成一组的 shell 放行并真的被终止", async () => {
  const result = await runBash("kill 0", { detached: true });
  assert.doesNotMatch(result.stderr, /拒绝对/);
  assert.equal(result.signal, "SIGTERM");
});

testLinux("pkill/killall 命中宿主名 -> 拒绝", async () => {
  const pkillHit = await runBash("pkill node");
  assert.match(pkillHit.stderr, /拒绝对/);
  const killallHit = await runBash("killall node");
  assert.match(killallHit.stderr, /拒绝对/);
});

testLinux("未命中的目标转交 builtin（用 builtin 自己的报错作证据）", async () => {
  // 999999 不存在：builtin 会打 "No such process"，据此证明真的转交了，而不是被守卫拒
  const miss = await runBash("kill -9 999999");
  assert.doesNotMatch(miss.stderr, /拒绝对/);
  assert.match(miss.stderr, /No such process/);
  // 同样的探针走 killall/pkill 未命中路径：若二进制不存在则跳过（否则会变成假通过）
  const killallPath = await runBash("command -v killall >/dev/null 2>&1; echo $?");
  if (killallPath.stdout.trim() === "0") {
    const killallMiss = await runBash("killall myapp-not-running");
    assert.doesNotMatch(killallMiss.stderr, /拒绝对/);
  }
});

testLinux("-0 / -00 归一化成 0（不再被当成负进程组而跳过判定）", async () => {
  const normalize = await runBash("printf '%s|%s|%s' \"$(__pg_num -0)\" \"$(__pg_num -00)\" \"$(__pg_num -0)\"");
  assert.equal(normalize.stdout.trim(), "0|0|0");
  // 归一化成 0 后走「自己进程组」判定：测试 shell 自成一组时放行并真的自杀（detached，不波及测试进程）
  const zero = await runBash("kill -9 -0", { detached: true });
  assert.doesNotMatch(zero.stderr, /拒绝对/);
  assert.equal(zero.signal, "SIGKILL");
});

testLinux("数字目标归一化：前导零/加号/空白/-0 都拦得住", async () => {
  for (const form of [`0${FAKE_PID}`, `+${FAKE_PID}`, ` ${FAKE_PID}`, `00${FAKE_PID}`]) {
    const result = await runBash(`p='${form}'; kill -9 "$p"`);
    assert.match(result.stderr, /拒绝对/, `形态 ${JSON.stringify(form)} 应被拒`);
    assert.equal(alive(FAKE_PID), true);
  }
  const group = await runBash(`p=-0${FAKE_PGID}; kill -9 "$p"`);
  assert.match(group.stderr, /拒绝对/);
  assert.equal(alive(FAKE_PID), true);
});

testLinux("能命中宿主的正则 pkill/killall -> 拒绝；命不中的正常模式 -> 放行", async () => {
  const pkillPattern = await runBash(`pat='node|dsh'; pkill -f "$pat"`);
  assert.match(pkillPattern.stderr, /拒绝对/);
  const danglingDot = await runBash(`pat='n.de'; pkill -f "$pat"`);
  assert.match(danglingDot.stderr, /拒绝对/, "n.de 能匹配 node，必须拒");
  const killallRegex = await runBash("killall -r node");
  assert.match(killallRegex.stderr, /拒绝对/);
  const killallRegexVar = await runBash(`pat='node|dsh'; killall -r "$pat"`);
  assert.match(killallRegexVar.stderr, /拒绝对/);
  // 正则模式本身不构成拒绝理由：判断标准是「能不能命中宿主」，与是否带 -r 无关
  const killallRegexBenign = await runBash("killall -r myapp-not-running");
  assert.doesNotMatch(killallRegexBenign.stderr, /拒绝对/);
  // killall 默认按精确名匹配：'node|dsh' 这种带元字符的字面名不命中任何进程，必须放行
  const killallPlainMeta = await runBash(`killall 'node|dsh'`);
  assert.doesNotMatch(killallPlainMeta.stderr, /拒绝对/);
  const killallPlainHit = await runBash("killall node");
  assert.match(killallPlainHit.stderr, /拒绝对/);
  // 匹配域跟着命令语义走：killall 只按进程名，不含宿主命令行里的子串
  for (const name of ["local", "usr", "web", "3080"]) {
    const allowed = await runBash(`killall ${name}`);
    assert.doesNotMatch(allowed.stderr, /拒绝对/, `killall ${name} 不该被拒`);
  }
  const killallRegexNameMiss = await runBash("killall -r usr");
  assert.doesNotMatch(killallRegexNameMiss.stderr, /拒绝对/, "killall -r usr 只按名匹配，不该拒");
  const killallRegexNameHit = await runBash("killall -r nod.");
  assert.match(killallRegexNameHit.stderr, /拒绝对/);
  // pkill 默认按名匹配，只有 -f 才看完整命令行
  const pkillNameMiss = await runBash("pkill usr");
  assert.doesNotMatch(pkillNameMiss.stderr, /拒绝对/, "pkill usr 按名匹配不该被拒");
  const pkillFullHit = await runBash("pkill -f usr");
  assert.match(pkillFullHit.stderr, /拒绝对/, "pkill -f usr 命中宿主命令行，应拒绝");
  // 绝不可能命中宿主的正常清理模式不能被误拒（只断言没有守卫拒绝消息）
  const nextDev = await runBash(`pkill -f 'next dev'`);
  assert.doesNotMatch(nextDev.stderr, /拒绝对/);
  const httpServer = await runBash(`pkill -f 'python3 -m http.server'`);
  assert.doesNotMatch(httpServer.stderr, /拒绝对/);
});

testLinux("kill 自己的 shell 放行，杀祖先进程仍被拒", async () => {
  const self = await runBash("kill -9 $$", { detached: true });
  assert.doesNotMatch(self.stderr, /拒绝对/);
  assert.equal(self.signal, "SIGKILL");
  // 内层 shell 的 PPID = 外层 bash（祖先进程），必须拒
  const ancestor = await runBash('bash -c \'kill -9 $PPID\'');
  assert.match(ancestor.stderr, /拒绝对/);
});

testLinux("kill 不带参数时给出 usage 而不是信号表", async () => {
  const result = await runBash("kill");
  assert.match(result.stderr, /kill: usage:/);
  assert.equal(result.code, 2);
});

testLinux("进程组保护依赖真实 pgid：无 ps 环境下也必须拿到", () => {
  // 本机没有 ps，这条守住「pgid 探测回退坏掉就静默失去进程组保护」的回归
  assert.ok(Number.isSafeInteger(IDENTITY_PGID) && IDENTITY_PGID > 0, "identity.pgid 必须可探测");
  assert.match(REAL_SCRIPT, new RegExp(`__pg_host_pgid='${IDENTITY_PGID}'`));
});

testLinux("kill -l 与 jobspec 原样交给 builtin", async () => {
  const list = await runBash("kill -l");
  assert.doesNotMatch(list.stderr, /拒绝对/);
  assert.equal(list.code, 0);
  assert.match(list.stdout, /TERM/);
  const jobspec = await runBash("kill %1");
  assert.doesNotMatch(jobspec.stderr, /拒绝对/);
});

testLinux("嵌套 bash 通过继承的 BASH_ENV 继续守卫生效", async () => {
  const result = await runBash(`bash -c 'kill -9 ${FAKE_PID}'`);
  assert.match(result.stderr, /拒绝对/);
  assert.equal(alive(FAKE_PID), true);
});

testLinux("清理旧守卫脚本按「宿主进程是否还活着」判，不看时间", () => {
  const home = mkdtempSync(join(tmpdir(), "pg-clean-"));
  const dir = join(home, ".dsh", "process-guardian");
  mkdirSync(dir, { recursive: true });
  const deadPid = 999_999;
  const dead = join(dir, `kill-guard.${deadPid}.sh`);
  const liveOther = join(dir, `kill-guard.${process.pid}.sh`); // 另一个「活着的实例」（本测试进程）
  const legacy = join(dir, "kill-guard.sh");
  for (const file of [dead, liveOther, legacy]) writeFileSync(file, "# old");
  const longAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
  utimesSync(liveOther, longAgo, longAgo); // 故意做旧：活着就不能删

  const written = writeGuardScript(IDENTITY, home);
  assert.equal(existsSync(dead), false, "进程已死的脚本应被清理");
  assert.equal(existsSync(legacy), false, "v0.2 无 PID 的遗留脚本应被清理");
  assert.equal(existsSync(liveOther), true, "另一个活着的实例正在用，绝不能删");
  assert.equal(existsSync(written), true);
});

// ── 防自杀式运维：族一 / 族三的运行时垫片 ──────────────────────────────────
// 族二（大范围删除 + protectedPaths 清单）本轮未实现，运行时与静态用例均留待下一轮。
// 运行时垫片拿的是展开后的真实 $PWD / 真实参数：变量构造的
// `D=/data; cd $D && npm i`、以及写向程序目录的 mv/cp/tee/truncate/rm 都要兜住。
// 工具全部走假可执行（FAKE_BIN 里放 echo 壳），三态取证：
// 拒绝 = 有拒绝语且假工具没跑；放行 = 假工具真跑了（stdout 出现 RAN:<名>）。
import { chmodSync } from "node:fs";

const OPS_ROOT = mkdtempSync(join(tmpdir(), "pg-ops-"));
const OPS_PROJ = join(OPS_ROOT, "proj");
const OPS_NESTED = join(OPS_PROJ, "src", "util");
const OPS_WS = join(OPS_ROOT, "ws");
const OPS_PROGRAM = join(OPS_ROOT, "node_modules", "@deepseek-ai", "dsh");
const OPS_HOME = join(OPS_ROOT, "home");
const FAKE_BIN = mkdtempSync(join(tmpdir(), "pg-bin-"));
for (const dir of [OPS_NESTED, OPS_WS, join(OPS_PROGRAM, "lib"), OPS_HOME]) {
  mkdirSync(dir, { recursive: true });
}
writeFileSync(join(OPS_PROJ, "package.json"), JSON.stringify({ name: "proj" }));
writeFileSync(join(OPS_WS, "pnpm-workspace.yaml"), "packages: []\n");
writeFileSync(join(OPS_PROGRAM, "package.json"), JSON.stringify({ name: "@deepseek-ai/dsh" }));
for (const tool of ["npm", "pnpm", "yarn", "bun", "rm", "mv", "cp", "tee", "truncate", "dsh"]) {
  writeFileSync(join(FAKE_BIN, tool), "#!/usr/bin/env bash\nprintf 'RAN:%s:%s:%s\\n' \"$(basename \"$0\")\" \"$PWD\" \"$*\"\n");
  chmodSync(join(FAKE_BIN, tool), 0o755);
}
const OPS_SCRIPT = guardScriptSource(IDENTITY, {
  programDirs: [OPS_PROGRAM],
});
const OPS_SCRIPT_FILE = join(SCRIPT_DIR, "kill-guard-ops.sh");
writeFileSync(OPS_SCRIPT_FILE, OPS_SCRIPT);

/** 用 ops 脚本 + 假工具 PATH + 独立 HOME 跑一条 bash 命令。 */
function runOps(command) {
  return new Promise((resolve) => {
    const child = spawnProcess("bash", ["-c", command], {
      env: {
        ...process.env,
        BASH_ENV: OPS_SCRIPT_FILE,
        PATH: `${FAKE_BIN}:${process.env.PATH}`,
        HOME: OPS_HOME,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

const REFUSE_FS = /拒绝危险操作/;

testLinux("守卫脚本渲染出包管理器与程序目录垫片", () => {
  for (const fn of ["npm", "pnpm", "yarn", "bun", "rm", "mv", "cp", "dsh"]) {
    assert.match(OPS_SCRIPT, new RegExp(`^${fn}\\(\\) \\{`, "m"), `应有 ${fn}() 垫片`);
  }
  assert.match(OPS_SCRIPT, /__pg_program_dirs=\(/);
  assert.match(OPS_SCRIPT, new RegExp(OPS_PROGRAM.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  // 击杀族的既有内容不受影响
  assert.match(SCRIPT, new RegExp(`__pg_host_pid='${FAKE_PID}'`));
});

testLinux("族一运行时：不在项目里的装包被拒（含变量 cd / 子 shell / 四种包管理器）", async () => {
  const direct = await runOps("cd /data && npm i -D typescript");
  assert.match(direct.stderr, REFUSE_FS);
  assert.doesNotMatch(direct.stdout, /RAN:npm/);
  const viaVar = await runOps('D=/data; cd "$D" && npm i -D typescript');
  assert.match(viaVar.stderr, REFUSE_FS, "变量构造的位置必须靠运行时 $PWD 兜住");
  const nested = await runOps("bash -c 'cd /data && npm i'");
  assert.match(nested.stderr, REFUSE_FS);
  const subshell = await runOps("(cd /data && npm i)");
  assert.match(subshell.stderr, REFUSE_FS);
  for (const pm of ["pnpm", "yarn", "bun"]) {
    const verdict = await runOps(`cd /data && ${pm} add x`);
    assert.match(verdict.stderr, REFUSE_FS, `${pm} 同族同判`);
  }
});

testLinux("族一运行时：真实项目里的装包放行且假 npm 真的执行", async () => {
  const root = await runOps(`cd ${OPS_PROJ} && npm i foo`);
  assert.doesNotMatch(root.stderr, REFUSE_FS);
  assert.match(root.stdout, /RAN:npm/);
  const nested = await runOps(`cd ${OPS_NESTED} && pnpm add foo`);
  assert.match(nested.stdout, /RAN:pnpm/, "package.json 在项目根（上层）不能误杀");
  const ws = await runOps(`cd ${OPS_WS} && pnpm i`);
  assert.match(ws.stdout, /RAN:pnpm/, "pnpm-workspace.yaml 算 pnpm 的项目标记");
  const view = await runOps("cd /data && npm view express");
  assert.doesNotMatch(view.stderr, REFUSE_FS);
  assert.match(view.stdout, /RAN:npm/, "只读查询不拦");
});

testLinux("族一运行时：-g / link / 装 DSH 本体一律拒", async () => {
  const global = await runOps(`cd ${OPS_PROJ} && npm i -g typescript`);
  assert.match(global.stderr, REFUSE_FS);
  const link = await runOps(`cd ${OPS_PROJ} && npm link`);
  assert.match(link.stderr, REFUSE_FS);
  const self = await runOps(`cd ${OPS_PROJ} && npm i @deepseek-ai/dsh@latest`);
  assert.match(self.stderr, REFUSE_FS);
});

testLinux("族三运行时：写程序目录 / dsh upgrade 被拒，读取与无关命令放行", async () => {
  const npmIn = await runOps(`cd ${OPS_PROGRAM} && npm i foo`);
  assert.match(npmIn.stderr, REFUSE_FS, "程序目录自带 package.json，族一会放——族三必须补刀");
  const mv = await runOps(`mv ${OPS_ROOT}/x.js ${OPS_PROGRAM}/lib/index.js`);
  assert.match(mv.stderr, REFUSE_FS);
  const cpIn = await runOps(`cp ${OPS_ROOT}/x.js ${OPS_PROGRAM}/lib/`);
  assert.match(cpIn.stderr, REFUSE_FS);
  const trunc = await runOps(`truncate -s 0 ${OPS_PROGRAM}/lib/index.js`);
  assert.match(trunc.stderr, REFUSE_FS);
  const rmFile = await runOps(`rm ${OPS_PROGRAM}/lib/index.js`);
  assert.match(rmFile.stderr, REFUSE_FS, "程序文件单删也要拦");
  const inst = await runOps(`install -m 644 ${OPS_ROOT}/x.js ${OPS_PROGRAM}/lib/index.js`);
  assert.match(inst.stderr, REFUSE_FS, "install 写进程序目录也要拦（与静态层写目标表对齐）");
  const upgrade = await runOps("dsh upgrade");
  assert.match(upgrade.stderr, REFUSE_FS);
  const selfUpdate = await runOps("dsh self-update");
  assert.match(selfUpdate.stderr, REFUSE_FS);
  const cpOut = await runOps(`cp ${OPS_PROGRAM}/package.json ${OPS_ROOT}/bak.json`);
  assert.doesNotMatch(cpOut.stderr, REFUSE_FS);
  assert.match(cpOut.stdout, /RAN:cp/, "往外拷贝是读取，放行");
  const list = await runOps("dsh plugin list");
  assert.doesNotMatch(list.stderr, REFUSE_FS);
  assert.match(list.stdout, /RAN:dsh/);
});

testLinux("新垫片不影响击杀族：ops 脚本里击杀宿主的旧判定原样成立", async () => {
  const killed = await runOps(`kill -9 ${FAKE_PID}`);
  assert.match(killed.stderr, /拒绝对/);
  assert.equal(alive(FAKE_PID), true);
});

// ── 评审 R1 缺陷回归（运行时层）：开关贯通、包项目标记两层一致 ──────────────────

test("开关关掉后运行时脚本不再渲染对应垫片（开关必须是开关）", () => {
  const noInstall = guardScriptSource(IDENTITY, {
    programDirs: [OPS_PROGRAM],
    packageInstallGuard: false,
    programDirGuard: true,
  });
  assert.doesNotMatch(noInstall, /^npm\(\) \{/m, "关掉族一后不该有 npm 垫片");
  assert.doesNotMatch(noInstall, /^pnpm\(\) \{/m);
  assert.match(noInstall, /^rm\(\) \{/m, "族三仍开，rm 垫片应在");

  const noProgram = guardScriptSource(IDENTITY, {
    programDirs: [OPS_PROGRAM],
    packageInstallGuard: true,
    programDirGuard: false,
  });
  assert.match(noProgram, /^npm\(\) \{/m, "族一仍开");
  assert.doesNotMatch(noProgram, /^rm\(\) \{/m, "关掉族三后不该有 rm 垫片");
  assert.doesNotMatch(noProgram, /^dsh\(\) \{/m);
  assert.match(noProgram, /__pg_program_dirs=\(\)/, "族三关掉时数组必须声明为空，而不是不声明");
});

test("族一运行时：子 shell 里的 cd 不泄漏，外层装包仍被拒", async () => {
  const verdict = await runOps(`cd /data && (cd ${OPS_PROJ}); npm i -D typescript`);
  assert.match(verdict.stderr, REFUSE_FS, "括号里的 cd 不该让外层装包逃过判定");
  assert.doesNotMatch(verdict.stdout, /RAN:npm/);
  const inside = await runOps(`cd /data && (cd ${OPS_PROJ} && npm i foo)`);
  assert.match(inside.stdout, /RAN:npm/, "真在项目里的子 shell 装包要放行");
});

test("族一运行时：只有 pnpm 认 pnpm-workspace.yaml，npm 在该目录仍必须拒（与静态层同判据）", async () => {
  const verdict = await runOps(`cd ${OPS_WS} && npm i foo`);
  assert.match(verdict.stderr, REFUSE_FS, "workspace 标记只该给 pnpm 用");
  const pnpmVerdict = await runOps(`cd ${OPS_WS} && pnpm i`);
  assert.doesNotMatch(pnpmVerdict.stderr, REFUSE_FS);
  assert.match(pnpmVerdict.stdout, /RAN:pnpm/);
});

test("族一运行时：--prefix 指向的目录单独判、workspace 标记只认 pnpm、兄弟包不连坐", async () => {
  const npmInWs = await runOps(`cd ${OPS_PROJ} && npm i --prefix=${OPS_WS} foo`);
  assert.match(npmInWs.stderr, REFUSE_FS, "只有 pnpm-workspace.yaml 的目录不该给 npm 放行");
  const pnpmInWs = await runOps(`cd ${OPS_PROJ} && pnpm i --prefix=${OPS_WS} foo`);
  assert.match(pnpmInWs.stdout, /RAN:pnpm/, "pnpm 认自己的 workspace 标记");
  const sibling = await runOps(`cd ${OPS_PROJ} && npm i @deepseek-ai/dshkit`);
  assert.doesNotMatch(sibling.stderr, REFUSE_FS, "同 scope 的兄弟包不该被连坐");
  assert.match(sibling.stdout, /RAN:npm/);
  const self = await runOps(`cd ${OPS_PROJ} && npm i @deepseek-ai/dsh`);
  assert.match(self.stderr, REFUSE_FS, "装本体必须拒");
});
