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
