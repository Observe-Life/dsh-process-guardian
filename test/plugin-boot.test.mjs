// 插件形态断言：必须能在真实 cordis Context 里启动，且是「加法」插件。
//
// 这组测试专门盯住 v0.3 的架构边界：不替换 ctx.shell（不接管命令执行器）、
// 只通过 process.env.BASH_ENV 注入运行时层；插件启动失败绝不能让命令执行瘫痪。
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Context, Service } from "@deepseek-ai/cordis";

const LINUX = process.platform === "linux";
const testLinux = (name, fn) => test(name, { skip: !LINUX && "运行时层仅 Linux 安装" }, fn);
import * as plugin from "../index.js";

class Tools extends Service {
  guards = [];
  constructor(ctx) {
    super(ctx, "tools");
  }
  guard(guard) {
    this.guards.push(guard);
    return () => {};
  }
}

class Prompt extends Service {
  sections = [];
  constructor(ctx) {
    super(ctx, "systemPrompt");
  }
  section(section) {
    this.sections.push(section);
    return () => {};
  }
}

/** 在临时 HOME 下启动插件，返回运行现场。 */
async function boot(config = { protectProcessGroup: true }) {
  const home = mkdtempSync(join(tmpdir(), "pg-boot-"));
  const previousHome = process.env.HOME;
  const previousBashEnv = process.env.BASH_ENV;
  process.env.HOME = home;
  delete process.env.BASH_ENV;

  const ctx = new Context();
  ctx.plugin(Tools);
  ctx.plugin(Prompt);
  await new Promise((resolve) => setTimeout(resolve, 20));

  const fiber = ctx.plugin(plugin, config);
  await new Promise((resolve) => setTimeout(resolve, 50));

  return {
    home,
    ctx,
    fiber,
    restore() {
      process.env.HOME = previousHome;
      if (previousBashEnv === undefined) delete process.env.BASH_ENV;
      else process.env.BASH_ENV = previousBashEnv;
    },
  };
}

test("模块不再导出执行器类（不接管命令执行）", () => {
  assert.equal(plugin.default, undefined);
  assert.equal(typeof plugin.apply, "function");
  assert.deepEqual(plugin.inject, ["tools", "systemPrompt"]);
});

testLinux("在真实 Context 里启动：注册静态守卫、注入提示词、设置 BASH_ENV", async () => {
  const { ctx, home, fiber, restore } = await boot();
  try {
    const tools = ctx.tools;
    const prompt = ctx.systemPrompt;
    assert.equal(tools.guards.length, 1, "应注册一个静态守卫");
    assert.equal(prompt.sections.length, 1, "应写入一条系统提示词");
    assert.equal(prompt.sections[0].name, "policy:dsh-process-guardian");

    const bashEnv = process.env.BASH_ENV;
    assert.ok(bashEnv, "应注入 BASH_ENV");
    assert.ok(bashEnv.startsWith(home), "守卫脚本应落在当前 HOME 下");
    assert.match(bashEnv, new RegExp(`kill-guard\\.${process.pid}\\.sh$`));
    const script = readFileSync(bashEnv, "utf8");
    assert.match(script, new RegExp(`__pg_host_pid='${process.pid}'`));
    // pgid 丢失会静默丢掉进程组保护，必须在启动测试里盯住
    const stat = readFileSync(`/proc/${process.pid}/stat`, "utf8");
    const pgrp = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[2];
    assert.match(script, new RegExp(`__pg_host_pgid='${pgrp}'`));
  } finally {
    await fiber.dispose();
    restore();
  }
});

test("静态守卫真的拦截杀主进程的文本", async () => {
  const { ctx, fiber, restore } = await boot();
  try {
    const guard = ctx.tools.guards[0];
    const denial = guard({ name: "bash", arguments: { command: `kill -9 ${process.pid}` } });
    assert.match(denial, /Blocked by dsh-process-guardian/);
    const allowed = guard({ name: "bash", arguments: { command: "echo hi" } });
    assert.equal(allowed, undefined);
  } finally {
    await fiber.dispose();
    restore();
  }
});

testLinux("卸载后 BASH_ENV 复原，不污染宿主进程", async () => {
  const { fiber, restore } = await boot();
  const injected = process.env.BASH_ENV;
  assert.ok(injected);
  await fiber.dispose();
  assert.equal(process.env.BASH_ENV, undefined);
  restore();
});

test("脚本写不进去时插件仍启动（静态层保留，命令执行不受影响）", async () => {
  const previousHome = process.env.HOME;
  const previousBashEnv = process.env.BASH_ENV;
  // 用一个普通文件当 HOME：mkd 会立刻 ENOTDIR 失败（/proc 下的无效路径在容器里会卡住）
  const blocker = join(mkdtempSync(join(tmpdir(), "pg-blocked-")), "blocker");
  writeFileSync(blocker, "");
  process.env.HOME = blocker;
  delete process.env.BASH_ENV;

  const ctx = new Context();
  ctx.plugin(Tools);
  ctx.plugin(Prompt);
  await new Promise((resolve) => setTimeout(resolve, 20));
  const fiber = ctx.plugin(plugin, { protectProcessGroup: true });
  await new Promise((resolve) => setTimeout(resolve, 50));
  try {
    assert.equal(process.env.BASH_ENV, undefined, "写不进去时不应注入坏路径");
    assert.equal(ctx.tools.guards.length, 1, "静态层仍应在位");
    assert.equal(ctx.get("shell"), undefined, "插件不应提供 shell 服务");
  } finally {
    await fiber.dispose();
    process.env.HOME = previousHome;
    if (previousBashEnv === undefined) delete process.env.BASH_ENV;
    else process.env.BASH_ENV = previousBashEnv;
  }
});

test("runtimeGuard:false 时只留静态层，不碰 BASH_ENV", async () => {
  const { fiber, restore } = await boot({ protectProcessGroup: true, runtimeGuard: false });
  try {
    assert.equal(process.env.BASH_ENV, undefined);
  } finally {
    await fiber.dispose();
    restore();
  }
});
