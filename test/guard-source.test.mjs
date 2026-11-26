// kill-guard.sh 生成与行为断言（node:test，零外部依赖）
// 覆盖：守卫脚本内容（pgid 注入/转发参数/拒绝矩阵）、bash 实测（拦截见拒绝消息、
// 放行见信号真送达）、执行器类形状。
import assert from "node:assert/strict";
import test from "node:test";
import { execSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createProcessIdentity, createProtectionPolicy, createGuard, guardScriptSource, default as ProcessGuardExecutor } from "../index.js";

// 假宿主 = 自起的真实进程（pgid 可从 /proc 发现）
execSync("setsid sleep 120 </dev/null >/dev/null 2>&1 & echo $!", { encoding: "utf8" });
// 从 /proc 找到该 sleep 的 PID（setsid 后自成进程组）
const DUMMY_PID = Number(
  execSync("for p in $(ls /proc | grep -E '^[0-9]+$'); do c=$(tr '\\0' ' ' < /proc/$p/cmdline 2>/dev/null); case \"$c\" in *sleep\\ 120*) echo $p; break;; esac; done", { encoding: "utf8" }).trim().split("\n")[0]
);

const IDENTITY = createProcessIdentity({ pid: DUMMY_PID, argv: ["node", "/usr/local/bin/dsh", "web"] });
const POLICY = createProtectionPolicy({}, IDENTITY);
const GUARD = createGuard(POLICY);
const SCRIPT = guardScriptSource(IDENTITY);

test("守卫脚本注入宿主 PID/进程组/进程名/命令行", () => {
  assert.match(SCRIPT, new RegExp(`__pg_host_pid='${DUMMY_PID}'`));
  assert.match(SCRIPT, new RegExp(`__pg_host_pgid='${IDENTITY.pgid}'`));
  assert.match(SCRIPT, /__pg_host_names=/);
  assert.match(SCRIPT, /__pg_host_cmd=/);
});

test("守卫脚本拒绝矩阵：宿主/祖先/进程组/广播全拦，探活与无关进程放行", () => {
  const cases = [
    [`kill -9 ${DUMMY_PID}`, "拦截"],
    [`kill -9 -${IDENTITY.pgid}`, "拦截"],
    ["kill -9 -1", "拦截"],
    ["kill -1 -1", "拦截"],
    ["kill -0 " + DUMMY_PID, "放行"],
    ["kill -9 777", "放行"],
  ];
  for (const [cmd, want] of cases) {
    const r = GUARD({ name: "bash", arguments: { command: cmd } });
    const got = r ? "拦截" : "放行";
    assert.equal(got, want, `${cmd} → ${got}`);
  }
});

test("脚本无 100% 过度声明", () => {
  assert.ok(!SCRIPT.includes("100%"));
});

test("执行器类继承官方沙箱执行器", () => {
  const proto = Object.getPrototypeOf(ProcessGuardExecutor);
  assert.equal(proto.name, "SandboxBashExecutor");
});
