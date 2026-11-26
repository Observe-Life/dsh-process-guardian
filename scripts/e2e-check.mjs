// 端到端自检（手动运行，不参与 CI）：
//
// 证明「宿主进程设 BASH_ENV → 官方命令执行器跑出来的 bash 真的 source 了守卫」，
// 而不是只证明插件自己启动了。用官方的 subprocess / sandbox / shell 服务拼一个
// 最小运行时，然后跑一条杀「宿主」（本脚本进程）的命令，期望看到守卫拒绝消息。
//
// 运行：node scripts/e2e-check.mjs
// 前置：需要能解析 @deepseek-ai/dsh-subprocess-local 与 @deepseek-ai/dsh-bash-local
// （在装了 DSH 的机器上跑，或用符号链接指过去）。干净 clone + pnpm install 不具备，
// 所以它不进 CI，只做本地集成自检。
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Context } from "@deepseek-ai/cordis";
import SubprocessLocal from "@deepseek-ai/dsh-subprocess-local";
import BashLocal from "@deepseek-ai/dsh-bash-local";

import { createProcessIdentity, writeGuardScript } from "../index.js";

const home = mkdtempSync(join(tmpdir(), "pg-e2e-"));
process.env.HOME = home;
const identity = createProcessIdentity();
const script = writeGuardScript(identity, home);
process.env.BASH_ENV = script;
console.log(`宿主 PID=${identity.pid}，守卫脚本=${script}`);

const ctx = new Context();
// 官方子进程服务 + 官方命令执行器；沙箱层在这里省略（full-access 走同一条 spawn 路径）
ctx.plugin(SubprocessLocal);
ctx.plugin(BashLocal, { timeoutMs: 60_000 });
await new Promise((resolve) => setTimeout(resolve, 200));

const run = async (command) => {
  const spec = ctx.shell.resolve({ command, timeoutMs: 15_000 });
  const handle = await ctx.shell.execute(spec);
  const result = await handle.result();
  return { code: result.exitCode, stdout: result.stdout.text, stderr: result.stderr.text };
};

let failures = 0;
const check = (label, ok, detail) => {
  console.log(`${ok ? "✔" : "✖"} ${label}${detail ? `：${detail}` : ""}`);
  if (!ok) failures += 1;
};

const literal = await run(`kill -9 ${identity.pid}`);
check("字面杀宿主被拦（守卫真的 source 了）", /拒绝对/.test(literal.stderr), literal.stderr.trim());

const variable = await run(`for p in $(echo ${identity.pid}); do kill -9 "$p"; done`);
check("变量构造杀宿主被拦（原事故形态）", /拒绝对/.test(variable.stderr), variable.stderr.trim());

const benign = await run("kill -0 $$ && echo alive");
check("kill -0 存活探测放行", benign.code === 0 && /alive/.test(benign.stdout), benign.stdout.trim());

const nested = await run(`bash -c 'kill -9 ${identity.pid}'`);
check("嵌套 bash 仍被拦", /拒绝对/.test(nested.stderr), nested.stderr.trim());

const plain = await run("echo hello");
check("普通命令输出干净（守卫脚本不污染 stdout）", plain.code === 0 && plain.stdout.trim() === "hello", JSON.stringify(plain.stdout));

await ctx[Symbol.for("cordis.dispose")]?.();
process.exit(failures === 0 ? 0 : 1);
