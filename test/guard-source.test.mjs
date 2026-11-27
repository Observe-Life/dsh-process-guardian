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
