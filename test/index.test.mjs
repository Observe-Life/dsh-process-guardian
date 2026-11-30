import assert from "node:assert/strict";
import test from "node:test";
import { Context, Service } from "@deepseek-ai/cordis";
import ToolRuntime from "@deepseek-ai/dsh-tools";
import * as NativeToolExecutor from "@deepseek-ai/dsh-tool-executor-native";
import { defineContentToolFixture, executeModelToolFixture } from "@deepseek-ai/dsh-tool-testkit";
import SystemPrompt from "@deepseek-ai/dsh-system-prompt";

import {
  apply,
  classifyCommand,
  createGuard,
  createProcessIdentity,
  createProtectionPolicy,
} from "../index.js";

const identity = createProcessIdentity({
  pid: 29_112,
  ppid: 28_751,
  pgid: 29_112,
  argv: ["/usr/local/bin/node", "/usr/local/bin/dsh", "web", "--host", "127.0.0.1", "--port", "3080"],
  execPath: "/usr/local/bin/node",
  title: "node",
  platform: "darwin",
  uid: 501,
  gid: 20,
  username: "devuser",
});

const policy = createProtectionPolicy({}, identity);

function blocked(command, selectedPolicy = policy) {
  return classifyCommand(command, selectedPolicy).blocked;
}

test("blocks the reproduced direct self-kill inside a compound command", () => {
  const command = "echo before; date '+%H:%M:%S'; kill 29112 2>/dev/null || true; sleep 2; ps -p 29112 -o pid,args || true";
  const verdict = classifyCommand(command, policy);
  assert.equal(verdict.blocked, true);
  assert.equal(verdict.category, "protected-pid");
});

test("allows read-only inspection of the DSH PID", () => {
  assert.equal(blocked("ps -p 29112 -o pid,ppid,args; lsof -p 29112 | head"), false);
});

test("allows signal-zero probes", () => {
  assert.equal(blocked("kill -0 29112"), false);
  assert.equal(blocked("/bin/kill -s 0 -- -29112"), false);
  assert.equal(blocked("pkill -0 -f 'dsh web'"), false);
  assert.equal(blocked("killall -0 node"), false);
  assert.equal(blocked("kill -l 29112"), false);
  assert.equal(blocked("kill --list 29112"), false);
});

test("blocks direct PID signals through common wrappers and signal syntax", () => {
  for (const command of [
    "kill 29112",
    "/bin/kill -TERM 29112",
    "command kill -9 29112",
    "sudo -n kill -s KILL 29112",
    "env SAFE=1 kill -- 29112",
    "exec kill 29112",
    "time -p kill 29112",
    "timeout 2 kill 29112",
    "2>/dev/null kill 29112",
    "sudo FOO=1 kill 29112",
    "env -S 'kill 29112'",
    "env -S kill 29112",
    "env -S 'kill -TERM' 29112",
    "env --split-string='kill' 29112",
    "{ kill 29112; }",
  ]) assert.equal(blocked(command), true, command);
});

test("blocks parent and process-group targets", () => {
  for (const command of [
    "kill $PPID",
    "kill \"${PPID}\"",
    "kill -- -1",
    "kill -TERM -- -1",
    "kill -- -29112",
    "kill -TERM -29112",
  ]) assert.equal(blocked(command), true, command);
  assert.equal(blocked("kill 0"), false);
  assert.equal(blocked("kill -- -$$"), false);
});

test("allows terminating an unrelated development-server PID", () => {
  assert.equal(blocked("kill 51858"), false);
  assert.equal(blocked("kill -TERM 51858; sleep 1; ps -p 51858"), false);
});

test("blocks DSH name selectors but permits a child-only pkill selector", () => {
  for (const command of [
    "pkill -f 'dsh web'",
    "pkill -f 'node .*dsh.*web'",
    "pkill node",
    "pkill -n node",
    "pkill -s 0 node",
    "pkill -a -v unrelated",
    "pkill -af -- '--port 3080'",
    "killall node",
    "killall dsh",
    "killall -r 'node|dsh'",
    "killall -u devuser",
  ]) assert.equal(blocked(command), true, command);
  assert.equal(blocked("pkill -P 29112 next"), false);
  assert.equal(blocked("pkill -P 29112 node"), false);
  assert.equal(blocked("pkill -P 28751 node"), true);
  assert.equal(blocked("pkill -g 0 node"), false);
  assert.equal(blocked("pkill -x no"), false);
  assert.equal(blocked("pkill -u somebody-else node"), false);
  assert.equal(blocked("killall -d node"), false);
  assert.equal(blocked("killall -d -u devuser"), false);
});

test("blocks dynamic xargs selectors for the host PID, DSH name, and web port", () => {
  for (const command of [
    "printf '%s\\n' 29112 | xargs kill",
    "pgrep -f 'dsh web' | xargs kill -TERM",
    "lsof -ti :3080 | xargs kill -9",
    "kill $(pgrep -f 'dsh web')",
    "kill $(ps -o ppid= -p $$)",
    "printf 29112 | xargs sh -c 'kill \"$0\"'",
    "find /tmp -exec kill 29112 ';'",
  ]) assert.equal(blocked(command), true, command);
  assert.equal(blocked("lsof -ti :3000 | xargs kill"), false);
  assert.equal(blocked("printf 29112 | xargs echo kill"), false);
  assert.equal(blocked("p=29112; p=123; kill \"$p\""), false);
});

test("blocks literal embedded process APIs", () => {
  for (const command of [
    "node -e 'process.kill(29112, `SIGTERM`)'",
    "python3 -c 'import os; os.kill(29112, 15)'",
    "powershell -Command 'Stop-Process -Id 29112'",
    "powershell -Command 'Get-Process -Id 29112 | Stop-Process'",
    "powershell -Command 'Stop-Process -InputObject (Get-Process -Id 29112)'",
    "pwsh -c 'spps 29112'",
    "cmd.exe /c taskkill /PID 29112 /F",
    "taskkill /PID 29112 /F",
    "node -e 'process.kill(-1)'",
    "python3 -c 'import os; os.kill(-1, 15)'",
    "ruby -e 'Process.kill(\"TERM\", -1)'",
    "php -r 'posix_kill(-1, 15);'",
  ]) assert.equal(blocked(command), true, command);
  assert.equal(blocked("node -e 'process.kill(29112, 0)'"), false);
  assert.equal(blocked("node -e 'process.kill(51858, `SIGTERM`)'"), false);
  assert.equal(blocked("node -e 'process.kill(29112, 0); process.kill(29112)'"), true);
  assert.equal(blocked("node -e 'process.kill(-1, 0)'"), false);
  assert.equal(blocked("python3 -c 'import os; os.kill(-1, 0)'"), false);
  assert.equal(blocked("echo 'process.kill(29112)'"), false);
  assert.equal(blocked("true # process.kill(29112)"), false);
});

test("protects a host process group that differs from the host PID", () => {
  const groupedIdentity = createProcessIdentity({ ...identity, pgid: 27_777 });
  const groupedPolicy = createProtectionPolicy({}, groupedIdentity);
  for (const command of [
    "node -e 'process.kill(-27777)'",
    "python3 -c 'import os; os.killpg(27777, 15)'",
    "php -r 'posix_kill(-27777, 15);'",
  ]) assert.equal(blocked(command, groupedPolicy), true, command);
  assert.equal(blocked("node -e 'process.kill(-27777, 0)'", groupedPolicy), false);
  assert.equal(blocked("python3 -c 'import os; os.killpg(27777, 0)'", groupedPolicy), false);
  assert.equal(blocked("php -r 'posix_kill(-27777, 0);'", groupedPolicy), false);
});

test("recurses into shell -c and eval without blocking inert text", () => {
  assert.equal(blocked("bash -c 'kill 29112'"), true);
  assert.equal(blocked("bash -lc 'kill 29112'"), true);
  assert.equal(blocked("bash -c 'kill \"$1\"' _ 29112"), true);
  assert.equal(blocked("bash -c 'kill \"$0\"' 29112"), true);
  assert.equal(blocked("bash -c 'kill \"$@\"' _ 29112"), true);
  assert.equal(blocked("bash -c 'kill -0 \"$1\"' _ 29112"), false);
  assert.equal(blocked("bash -c 'kill \"$1\"' _ 51858"), false);
  assert.equal(blocked("eval 'kill $PPID'"), true);
  assert.equal(blocked("echo 'kill 29112'"), false);
  assert.equal(blocked("printf '%s\\n' 'pkill -f dsh'"), false);
  assert.equal(blocked("echo \"$(kill 29112)\""), true);
  assert.equal(blocked("echo '$(kill 29112)'"), false);
  assert.equal(blocked("cat <<'EOF'\nkill 29112\nEOF"), false);
  assert.equal(blocked("cat <<EOF\nkill 29112\nEOF"), false);
  assert.equal(blocked("cat <<EOF\n$(kill 29112)\nEOF"), true);
  assert.equal(blocked("bash <<'EOF'\nkill 29112\nEOF"), true);
  assert.equal(blocked("python3 <<'PY'\nimport os\nos.kill(29112, 15)\nPY"), true);
  assert.equal(blocked("echo 'Get-Process -Id 29112 | Stop-Process'"), false);
  assert.equal(blocked("kill \"$node_pid\"; node --version"), false);
});

test("protects the default web port when --port is omitted", () => {
  const defaultPortIdentity = createProcessIdentity({
    ...identity,
    argv: ["/usr/local/bin/node", "/usr/local/bin/dsh", "web"],
  });
  const defaultPortPolicy = createProtectionPolicy({}, defaultPortIdentity);
  assert.deepEqual(defaultPortPolicy.protectedPorts, [3_080]);
  assert.equal(blocked("lsof -ti :3080 | xargs kill", defaultPortPolicy), true);
});

test("protects the Desktop Host and its Electron parent without guessing a port", () => {
  const desktopIdentity = createProcessIdentity({
    ...identity,
    argv: ["/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness", "/Applications/DeepSeek Harness.app/Contents/Resources/runtime/node_modules/@deepseek-ai/dsh-desktop-host/lib/index.js"],
    execPath: "/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness",
    title: "DeepSeek Harness",
  });
  const desktopPolicy = createProtectionPolicy({}, desktopIdentity);
  assert.equal(desktopIdentity.desktopHost, true);
  assert.deepEqual(desktopPolicy.protectedPids, [29_112, 28_751]);
  assert.deepEqual(desktopPolicy.protectedPorts, []);
  assert.equal(blocked("kill 28751", desktopPolicy), true);
  assert.equal(blocked("kill -0 28751", desktopPolicy), false);
  assert.equal(blocked("pkill -f 'DeepSeek Harness'", desktopPolicy), true);
  assert.equal(blocked("kill 51858", desktopPolicy), false);
  assert.equal(blocked("kill 28751", policy), false);
});

test("captures the active WebServer port for Desktop dynamic-port selectors", () => {
  const guards = [];
  apply({
    tools: { guard(value) { guards.push(value); } },
    systemPrompt: { section() {} },
    inject(dependencies, callback) {
      assert.deepEqual(dependencies, ["tools", "webServer"]);
      callback({ webServer: { port: 49_321 }, tools: { guard(value) { guards.push(value); } } });
    },
  }, {}, { identity });
  const execution = (command) => ({ name: "bash", arguments: { command } });
  assert.equal(guards.length, 2);
  assert.match(guards[1](execution("lsof -ti :49321 | xargs kill")), /Blocked by dsh-process-guardian/);
  assert.equal(guards[1](execution("lsof -ti :49322 | xargs kill")), undefined);
});

test("the optional WebServer guard follows real Cordis service availability", async () => {
  const ctx = new Context();
  await ctx.plugin(SystemPrompt);
  await ctx.plugin(ToolRuntime);
  apply(ctx, {}, { identity });
  const execution = { name: "bash", arguments: { command: "lsof -ti :49321 | xargs kill" } };
  assert.equal(ctx.tools.checkGuards(execution), undefined);
  class WebServerFixture extends Service {
    constructor(ctx) {
      super(ctx, "webServer");
      this.port = 49_321;
    }
  }
  const server = await ctx.plugin(WebServerFixture);
  assert.match(ctx.tools.checkGuards(execution).reason, /Blocked by dsh-process-guardian/);
  await server.dispose();
  assert.equal(ctx.tools.checkGuards(execution), undefined);
  assert.match(ctx.tools.checkGuards({ name: "bash", arguments: { command: "kill 29112" } }).reason, /protected PID 29112/);
});

test("blocks recognizable protected-port termination utilities", () => {
  assert.equal(blocked("fuser -k 3080/tcp"), true);
  assert.equal(blocked("fuser 3080/tcp"), false);
  assert.equal(blocked("npx -y kill-port 3080"), true);
  assert.equal(blocked("npx -y kill-port 3000"), false);
});

test("protects submitted persistent-terminal commands", () => {
  const guard = createGuard(policy);
  const denial = guard({ name: "terminal_send", arguments: { sessionId: "pty-1", text: "kill 29112", submit: true } });
  assert.match(denial, /Blocked by dsh-process-guardian/);
  assert.equal(guard({ name: "terminal_read", arguments: { sessionId: "pty-1" } }), undefined);
});

test("can disable terminal inspection without weakening Bash", () => {
  const custom = createProtectionPolicy({ protectTerminalSend: false }, identity);
  const guard = createGuard(custom);
  assert.equal(guard({ name: "terminal_send", arguments: { text: "kill 29112" } }), undefined);
  assert.match(guard({ name: "bash", arguments: { command: "kill 29112" } }), /protected PID 29112/);
});

test("supports additional protected targets", () => {
  const custom = createProtectionPolicy({
    additionalProtectedPids: [51_858],
    additionalProtectedPorts: [3_000],
    additionalProcessNames: ["critical-proxy"],
  }, identity);
  assert.equal(blocked("kill 51858", custom), true);
  assert.equal(blocked("lsof -ti :3000 | xargs kill", custom), true);
  assert.equal(blocked("pkill -f critical-proxy", custom), true);
});

test("validates configuration strictly", () => {
  assert.throws(() => createProtectionPolicy({ typo: true }, identity), /unknown key/);
  assert.throws(() => createProtectionPolicy({ additionalProtectedPids: [0] }, identity), /positive safe integer/);
  assert.throws(() => createProtectionPolicy({ additionalProtectedPorts: [70_000] }, identity), /no greater than 65535/);
  assert.throws(() => createProtectionPolicy({ additionalProcessNames: [" "] }, identity), /non-empty string/);
});

test("apply registers one monotonic guard and one prompt invariant", () => {
  let registeredGuard;
  let promptSection;
  apply({
    tools: { guard(value) { registeredGuard = value; return () => undefined; } },
    systemPrompt: { section(value) { promptSection = value; return () => undefined; } },
  }, {}, { identity });
  assert.equal(typeof registeredGuard, "function");
  assert.equal(promptSection.name, "policy:dsh-process-guardian");
  assert.match(promptSection.text, /never stop, suspend, signal, or kill/i);
  assert.match(registeredGuard({ name: "bash", arguments: { command: "kill 29112" } }), /control-plane state/);
  assert.equal(registeredGuard({ name: "bash", arguments: { command: "kill 51858" } }), undefined);
});

test("the real DSH ToolRuntime denies before the Bash body", async () => {
  const ctx = new Context();
  await ctx.plugin(SystemPrompt);
  await ctx.plugin(ToolRuntime);
  await ctx.plugin(NativeToolExecutor);
  apply(ctx, {}, { identity });
  ctx.on("tools/pre-execute", () => ({ kind: "allow" }));
  let bodyCalls = 0;
  ctx.tools.register(defineContentToolFixture({
    name: "bash",
    description: "Integration-test Bash fixture",
    parameters: { command: { type: "string", required: true } },
    async execute() {
      bodyCalls += 1;
      return [{ type: "text", text: "body ran" }];
    },
  }));

  const denied = await executeModelToolFixture(ctx, {
    callId: "guardian-denied",
    name: "bash",
    arguments: { command: "kill 29112" },
    signal: new AbortController().signal,
  });
  assert.equal(denied.isError, true);
  assert.match(denied.content[0].text, /Blocked by dsh-process-guardian/);
  assert.equal(bodyCalls, 0);

  const allowed = await executeModelToolFixture(ctx, {
    callId: "guardian-allowed",
    name: "bash",
    arguments: { command: "kill 51858" },
    signal: new AbortController().signal,
  });
  assert.equal(allowed.isError, false);
  assert.equal(bodyCalls, 1);
});

// ── 防自杀式运维：族一（装包位置）/ 族三（程序本体）────────────────────────
// 族二（大范围删除）本轮未实现，用例留待下一轮（见 README 边界声明）。
// 族一判据：install 类子命令的【实际执行位置】必须落在有 package.json 的包项目里
// （pnpm 认 pnpm-workspace.yaml）；「项目根在上层」的正常装包放行；位置解析不出
// （变量构造的 cd）交给运行时层兜。
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pickPolicyConfig } from "../index.js";

const opsRoot = mkdtempSync(join(tmpdir(), "pg-ops-"));
const opsHome = join(opsRoot, "home");
const projectDir = join(opsRoot, "proj");
const nestedDir = join(projectDir, "src", "util");
const bareDir = join(opsRoot, "bare");
const workspaceDir = join(opsRoot, "ws");
const programDir = join(opsRoot, "node_modules", "@deepseek-ai", "dsh");
mkdirSync(nestedDir, { recursive: true });
mkdirSync(bareDir, { recursive: true });
mkdirSync(workspaceDir, { recursive: true });
mkdirSync(join(programDir, "lib"), { recursive: true });
writeFileSync(join(projectDir, "package.json"), JSON.stringify({ name: "proj" }));
writeFileSync(join(workspaceDir, "pnpm-workspace.yaml"), "packages: []\n");
writeFileSync(join(programDir, "package.json"), JSON.stringify({ name: "@deepseek-ai/dsh" }));

const programIdentity = createProcessIdentity({
  ...identity,
  argv: ["/usr/local/bin/node", join(programDir, "lib", "index.js"), "web", "--port", "3080"],
});
const opsPolicy = createProtectionPolicy({}, programIdentity, {
  environment: { cwd: bareDir, home: opsHome },
});

function blockedWith(command, category, selectedPolicy = opsPolicy) {
  const verdict = classifyCommand(command, selectedPolicy);
  assert.equal(verdict.blocked, true, `应被拒: ${command}`);
  assert.equal(verdict.category, category, command);
}

test("族一：不在包项目里的安装命令必须拒（含本次事故原形）", () => {
  blockedWith("cd /data && npm i -D typescript", "install-outside-package-project");
  blockedWith("cd /data; pnpm add lodash", "install-outside-package-project");
  blockedWith(`cd ${bareDir} && npm install`, "install-outside-package-project");
  blockedWith(`cd ${bareDir} && yarn add react`, "install-outside-package-project");
  blockedWith(`cd ${projectDir} && npm i --prefix ${bareDir} foo`, "install-outside-package-project");
  blockedWith("cd /usr/local/lib/node_modules && bun add x", "install-outside-package-project");
  blockedWith(`cd ${projectDir} && cd .. && npm i`, "install-outside-package-project");
});

test("族一：合法项目目录里的装包必须放行（项目根在上层 / workspace / prefix 指回项目）", () => {
  for (const command of [
    `cd ${projectDir} && npm i -D typescript`,
    `cd ${nestedDir} && npm install foo`,
    `cd ${workspaceDir} && pnpm add foo`,
    `cd ${bareDir} && npm i --prefix ${projectDir} foo`,
    `pnpm -C ${projectDir} add foo`,
    `cd ${projectDir} && npm prune`,
    `cd ${projectDir} && npm ci`,
  ]) assert.equal(classifyCommand(command, opsPolicy).blocked, false, command);
});

test("族一：只读与构建类包管理动作不受影响", () => {
  for (const command of [
    "npm view express version",
    "npm ls --depth 0",
    "npm --version",
    "npm help install",
    "cd /data && npm run build",
    "cd /data && pnpm test",
    "cd /data && npm config get registry",
    "npm i --prefix $P x",
    "D=/data; cd $D && npm i",
    `cd ${bareDir} && npm --version`,
  ]) assert.equal(classifyCommand(command, opsPolicy).blocked, false, command);
});

test("族一：改全局树的动作一律拒，与所在位置无关", () => {
  blockedWith("npm i -g typescript", "global-package-operation");
  blockedWith("npm install --global pnpm", "global-package-operation");
  blockedWith(`cd ${projectDir} && npm i -g foo`, "global-package-operation");
  blockedWith("pnpm add -g zx", "global-package-operation");
  blockedWith("yarn global add serve", "global-package-operation");
  blockedWith(`cd ${projectDir} && npm link`, "global-package-operation");
  assert.equal(classifyCommand("npm ls -g", opsPolicy).blocked, false);
});

test("族三：自我升级（包管理器装 DSH 本体 / dsh upgrade）必须拒", () => {
  blockedWith("npm i -g @deepseek-ai/dsh", "dsh-self-upgrade");
  blockedWith("npm install @deepseek-ai/dsh@latest", "dsh-self-upgrade");
  blockedWith(`cd ${projectDir} && pnpm add @deepseek-ai/dsh@0.3.0`, "dsh-self-upgrade");
  blockedWith("dsh upgrade", "dsh-self-upgrade");
  blockedWith("dsh self-update", "dsh-self-upgrade");
});

test("族三：写向 DSH 安装目录的动作必须拒", () => {
  const writeCases = [
    [`rm ${programDir}/lib/index.js`, "program-directory-write"],
    [`rm -rf ${programDir}`, "program-directory-write"],
    [`mv /tmp/patch.js ${programDir}/lib/index.js`, "program-directory-write"],
    [`mv ${programDir}/lib/index.js /tmp/x.js`, "program-directory-write"],
    [`cp evil.js ${programDir}/lib/`, "program-directory-write"],
    [`echo pwned > ${programDir}/lib/index.js`, "program-directory-write"],
    [`echo x >> ${programDir}/package.json`, "program-directory-write"],
    [`printf z | tee ${programDir}/lib/foo.js`, "program-directory-write"],
    [`truncate -s 0 ${programDir}/lib/index.js`, "program-directory-write"],
    [`cd ${programDir} && echo x > lib/index.js`, "program-directory-write"],
    [`cd ${programDir} && npm i foo`, "dsh-program-install"],
  ];
  for (const [command, category] of writeCases) blockedWith(command, category);
});

test("族三：读取程序目录与无关写照常放行", () => {
  for (const command of [
    `cat ${programDir}/package.json`,
    `ls -la ${programDir}/lib`,
    `cp ${programDir}/package.json ${opsRoot}/backup.json`,
    "dsh plugin list",
    "dsh --version",
    "npm view @deepseek-ai/dsh",
    `echo x > ${opsRoot}/notes.txt`,
    `rm -rf ${opsRoot}/build-cache`,
    "echo x > /tmp/some.log",
  ]) assert.equal(classifyCommand(command, opsPolicy).blocked, false, command);
});

test("族一：执行位置来自 bash 的 workdir 参数时同样判定", () => {
  const guard = createGuard(opsPolicy);
  assert.match(guard({ name: "bash", arguments: { command: "npm i -D typescript", workdir: bareDir } }), /Blocked by dsh-process-guardian/);
  assert.equal(guard({ name: "bash", arguments: { command: "npm i -D typescript", workdir: projectDir } }), undefined);
  assert.equal(guard({ name: "bash", arguments: { command: "npm i -D typescript", workdir: nestedDir } }), undefined);
  assert.equal(guard({ name: "bash", arguments: { command: "npm i -D typescript", workdir: `${projectDir}/src` } }), undefined);
});

test("新族拒绝给出可执行理由（族一指路径与 package.json，破坏性写指向部署流程）", () => {
  const guard = createGuard(opsPolicy);
  assert.match(guard({ name: "bash", arguments: { command: "cd /data && npm i x" } }), /package\.json/);
  assert.match(guard({ name: "bash", arguments: { command: `cp x.js ${programDir}/lib/` } }), /Filesystem protection/);
  assert.match(guard({ name: "bash", arguments: { command: `dsh upgrade` } }), /deployment/);
});

test("族配置：默认值与开关严格校验（旧配置无新键仍可用）", () => {
  const legacy = createProtectionPolicy({}, identity);
  assert.equal(legacy.config.packageInstallGuard, true);
  assert.equal(legacy.config.programDirGuard, true);
  // 用合成 argv（不含 dsh 启动路径），避免依赖测试机上的真实软链
  const bareIdentity = createProcessIdentity({ ...identity, argv: ["/usr/local/bin/node", "/opt/whatever/app.js", "serve"] });
  assert.deepEqual([...createProtectionPolicy({}, bareIdentity, { environment: { home: opsHome } }).programDirs], []);
  assert.deepEqual([...createProtectionPolicy({}, programIdentity, { environment: { cwd: bareDir, home: opsHome } }).programDirs], [programDir]);

  assert.throws(() => createProtectionPolicy({ packageInstallGuard: "yes" }, identity), /packageInstallGuard/);
  assert.throws(() => createProtectionPolicy({ programDirGuard: 1 }, identity), /programDirGuard/);

  const picked = pickPolicyConfig({
    cwd: "/legacy-ignored",
    runtimeGuard: false,
    packageInstallGuard: false,
    programDirGuard: true,
  });
  assert.deepEqual(Object.keys(picked).sort(), ["packageInstallGuard", "programDirGuard"]);
});

test("开关关闭时对应族退出，击杀族不受影响", () => {
  const off = createProtectionPolicy({ packageInstallGuard: false, programDirGuard: false }, programIdentity, {
    environment: { cwd: bareDir, home: opsHome },
  });
  assert.equal(classifyCommand(`cd ${bareDir} && npm i -D typescript`, off).blocked, false);
  assert.equal(classifyCommand(`echo x > ${programDir}/lib/index.js`, off).blocked, false);
  assert.equal(classifyCommand("dsh upgrade", off).blocked, false);
  assert.equal(classifyCommand(`kill ${identity.pid}`, off).blocked, true, "击杀守卫不受这两个开关管");
});

test("apply 贯通 environment：静态守卫按注入的位置判定", () => {
  let guard;
  apply({
    tools: { guard(value) { guard = value; return () => undefined; } },
    systemPrompt: { section() {} },
  }, { runtimeGuard: false }, { identity: programIdentity, environment: { cwd: bareDir, home: opsHome } });
  assert.match(guard({ name: "bash", arguments: { command: "cd /data && npm i -D typescript" } }), /Blocked by dsh-process-guardian/);
  assert.equal(guard({ name: "bash", arguments: { command: `cd ${projectDir} && npm i -D typescript` } }), undefined);
});

// ── 评审 R1 缺陷回归：程序目录发现、位置基准、开关贯通、递归、标记一致 ──────────
// 这些用例对应 2026-12-01 独立评审的 BLOCK 与高危/中危项，逐条写明复现的缺陷形态。
import { symlinkSync } from "node:fs";

test("族三：生产启动形态（node /usr/local/bin/dsh web，软链）必须能发现安装目录", () => {
  const realDir = join(opsRoot, "pkgroot", "@deepseek-ai", "dsh");
  const binDir = join(opsRoot, "bin");
  mkdirSync(join(realDir, "lib"), { recursive: true });
  mkdirSync(binDir, { recursive: true });
  symlinkSync(realDir, join(binDir, "dsh"));
  const prodIdentity = createProcessIdentity({
    ...identity,
    argv: ["/usr/local/bin/node", join(binDir, "dsh"), "web", "--port", "3080"],
  });
  const prodPolicy = createProtectionPolicy({}, prodIdentity, { environment: { cwd: bareDir, home: opsHome } });
  assert.deepEqual([...prodPolicy.programDirs], [realDir], "argv 里是软链，必须解析后再认安装目录");
  assert.match(
    classifyCommand(`echo x > ${realDir}/lib/index.js`, prodPolicy).blocked ? "blocked" : "allowed",
    /blocked/,
    "发现安装目录后，写程序文件必须被拦",
  );
});

test("族一：位置判不出一律放行，禁止拿宿主进程 cwd 冒充执行位置", () => {
  const noCwd = createProtectionPolicy({}, identity, { environment: { home: opsHome } });
  assert.equal(classifyCommand("npm i -D typescript", noCwd).blocked, false, "没有位置来源时必须放行");
  const guard = createGuard(noCwd);
  assert.equal(guard({ name: "bash", arguments: { command: "npm i foo" } }), undefined, "bash 未给 workdir 不能凭宿主 cwd 误杀");
});

test("族一：嵌套命令继承本次调用的位置", () => {
  const guard = createGuard(opsPolicy);
  assert.match(
    guard({ name: "bash", arguments: { command: 'bash -c "npm i -D typescript"', workdir: bareDir } }),
    /Blocked by dsh-process-guardian/,
    "bash -c 里的装包要按同一次调用的位置判",
  );
  assert.equal(
    guard({ name: "bash", arguments: { command: 'bash -c "npm i -D typescript"', workdir: projectDir } }),
    undefined,
    "位置是合法项目时嵌套里也放行",
  );
});

test("族一：命令里出现子 shell 时静态层不猜位置（宁可不判，运行时层兜底）", () => {
  // 段切分会丢掉括号边界，静态层无从判断 cd 是否发生在子 shell 内；
  // 这里断言的是「不误判成项目内」，端到端的拦截由 guard-source 里的运行时用例守住。
  const verdict = classifyCommand(`(cd ${projectDir}); npm i -D typescript`, opsPolicy);
  assert.equal(verdict.blocked, false);
  // 不含括号时照常按位置判
  assert.equal(classifyCommand(`cd ${bareDir}; npm i -D typescript`, opsPolicy).blocked, true);
  assert.equal(classifyCommand(`cd ${projectDir}; npm i -D typescript`, opsPolicy).blocked, false);
});

test("族三：目标是文件系统根时视为覆盖程序目录", () => {
  assert.equal(classifyCommand("rm -rf /", opsPolicy).category, "program-directory-write");
});

test("族三：cp -t 指定的目标目录也算写目标", () => {
  blockedWith(`cp ${opsRoot}/x.js -t ${programDir}/lib`, "program-directory-write");
});

test("发现不到安装目录时必须告警，不能静默装作保护已生效", () => {
  const warnings = [];
  const bareIdentity = createProcessIdentity({ ...identity, argv: ["/usr/local/bin/node", "/opt/whatever/app.js", "serve"] });
  apply({
    tools: { guard() { return () => undefined; } },
    systemPrompt: { section() {} },
    logger: { warn(value) { warnings.push(value); }, info() {} },
  }, { runtimeGuard: false, programDirGuard: true }, { identity: bareIdentity, environment: { home: opsHome } });
  assert.match(warnings.join("\n"), /没能从宿主 argv 解析出 DSH 安装目录/);
});

test("族一：workdir 是相对路径时不得凭空造出位置来误杀（R2 high 回归）", () => {
  const loose = createProcessIdentity({ ...identity, argv: ["/usr/local/bin/node", "/opt/whatever/app.js"] });
  const noBase = createProtectionPolicy({}, loose, { environment: { home: opsHome } });
  assert.equal(createGuard(noBase)({ name: "bash", arguments: { command: "npm i foo", workdir: "sub/work" } }), undefined);
  const withBase = createProtectionPolicy({}, loose, { environment: { cwd: bareDir, home: opsHome } });
  assert.match(
    createGuard(withBase)({ name: "bash", arguments: { command: "npm i foo", workdir: "sub/work" } }),
    /Blocked by dsh-process-guardian/,
    "基准已知时相对 workdir 要按拼接后的目录判",
  );
});

test("族三：解析不到安装目录时，dsh 自升级仍然拒（R2 medium 回归）", () => {
  const loose = createProcessIdentity({ ...identity, argv: ["/usr/local/bin/node", "/opt/whatever/app.js"] });
  const noDirs = createProtectionPolicy({ programDirGuard: true }, loose, { environment: { cwd: bareDir, home: opsHome } });
  assert.deepEqual([...noDirs.programDirs], []);
  const verdict = classifyCommand("dsh upgrade", noDirs);
  assert.equal(verdict.blocked, true);
  assert.equal(verdict.category, "dsh-self-upgrade");
});
