# DSH Process Guardian

> **Fork 说明（Observe-Life，2026-11，v0.4）**：本 fork 在上游静态守卫之外新增**运行时拦截层**，
> 且**不改任何官方行、不替换命令执行器**——插件是纯加法：
>
> 1. 静态层照旧：`ctx.tools.guard()` 在命令文本执行前拦住能直接看出的形态；
> 2. 运行时层：插件把 `BASH_ENV` 指向自动生成的 `kill-guard.<宿主PID>.sh`。DSH 的子进程服务
>    会把宿主环境继承给每条命令（只剔除形似凭据的变量名和 `DSH_*` 前缀），因此每条非交互
>    bash 启动都会 source 这个脚本；脚本里的 kill/pkill/killall 函数在变量展开**之后**拿到
>    真实 PID，查 `/proc` 祖先链与进程组，拦住宿主与祖先的击杀——正是文本层的时序盲区。
>
> 这样设计的原因：先前的 v0.2 版本靠继承 `SandboxBashExecutor` 替换官方执行器，并在补丁里
> 禁用官方 `bash-sandbox` 行。那种做法一旦插件启动失败，`ctx.shell` 就没人提供，`bash` 工具
> 会整体消失。v0.3 把这份风险拿掉：插件失效最多是「没有运行时拦截面」，命令执行永远不受影响。
>
> 安装：`dsh plugin --profile web add github:Observe-Life/dsh-process-guardian`。
>
> 边界（明文声明，这不是安全边界）：只覆盖 **bash** 且仅 Linux（依赖 `/proc`）。不覆盖的族分两类：
> **A 类（守卫没被加载）** `sh`/dash、`env -i`、`env -u BASH_ENV`、`unset BASH_ENV` /
> `export -n BASH_ENV`（只影响后续子 shell）、命令前置 `BASH_ENV=/dev/null`、`bash -p`、
> `bash --posix`、交互式 shell（终端工具），以及 python/perl/node 里直接 `os.kill`；**B 类（加载了但绕过垫片）** `command kill`、`builtin kill`、`unset -f kill`、
> `/bin/kill` 等绝对路径、`pgrep | xargs kill`。
> 措辞要说准：这些只说明**运行时层不覆盖，不等于端到端穿透**——命令文本里若是字面宿主
> PID/进程组/`$PPID`，静态层仍先拦；只有「变量构造的目标 + A 类写法」才两层都过
> （2026-11-27 独立验收实测：`env -u BASH_ENV` 可端到端穿透）。要挡刻意绕过只能靠 OS 级隔离
> （PID 命名空间容器），函数垫片挡不住「先抹环境再动手」。
> `pkill`/`killall` 的匹配域跟着命令语义走：`killall` 默认按进程名精确匹配、`-r` 时在进程名上
> 按正则匹配；`pkill` 默认在进程名上按正则匹配、带 `-f` 才匹配完整命令行。判定标准统一是
> 「这个模式按该命令的语义会不会命中宿主」，命中或写法非法才拒绝，正常清理（`killall local`、
> `pkill usr`）照常放行（若被拒，改用 `pgrep -f …` 取 PID 再 `kill <pid>`）。守卫脚本是宿主 HOME 下的普通
> 文件，能写文件就能改。它防的是「模型误杀宿主」这类事故，不是对抗刻意绕过的攻击者。

### Post-install smoke test (after restarting dsh web)

1. `type kill` should report `kill is a function`.
2. `echo $BASH_ENV` should point at `~/.dsh/process-guardian/kill-guard.<host-pid>.sh`.
3. `bash -c 'p=$PPID; kill -9 $p'` should print `process-guardian: 拒绝对 …`. The variable form
   matters: a literal `$PPID` is caught by the static layer first, which only proves the text check.
   This probe can at worst kill that command's own parent shell, never the host.

### Upgrading from v0.2

v0.2 replaced DSH's shell executor; that is gone in v0.3. The patch entry id changed from
`bash-process-guardian` to `dsh-process-guardian`, and no official line is disabled anymore. If you
overrode config under the old id in your profile's `cordis.patch.yml`, rename that entry.

---


[中文说明](README.zh-CN.md)

A Cordis plugin for [DeepSeek Harness (DSH)](https://github.com/deepseek-ai/deepseek-harness) that guards against accidental, model-authored termination of the DSH host process running the task.

## Why this exists

The incident that motivated this plugin was not an automatic DSH “stale state restore.” Two independent root tasks were editing the same workspace toward opposing goals. One model saw the other task's writes, misdiagnosed DSH itself as the writer, found the `dsh web` PID, and issued the equivalent of:

```bash
kill <dsh-host-pid>
```

Because the Bash tool is a child of that DSH process, the signal stopped the host, interrupted every hosted task, and prevented the tool result from being recorded normally.

The command and its UI description were model-authored Bash arguments. DSH's Bash source explicitly places deployment policy at `tools/pre-execute`, while DSH's current tool runtime provides a monotonic `tools.guard()` stage whose denials cannot be force-allowed by a later listener. This plugin installs that guard and adds a matching system-prompt invariant.

Relevant upstream contracts:

- [`ToolGuard` is monotonic](https://github.com/deepseek-ai/deepseek-harness/blob/b150a551b8d465e31e418e1b2eaf5e79bbb7d28e/packages/core/tools/src/index.ts#L704-L711)
- [`ToolRuntime.guard()` registration](https://github.com/deepseek-ai/deepseek-harness/blob/b150a551b8d465e31e418e1b2eaf5e79bbb7d28e/packages/core/tools/src/index.ts#L1101-L1115)
- [Bash policy belongs before execution](https://github.com/deepseek-ai/deepseek-harness/blob/b150a551b8d465e31e418e1b2eaf5e79bbb7d28e/packages/shell/tool-bash/src/index.ts#L1-L7)
- [The DSH file sandbox does not express process/syscall restrictions](https://github.com/deepseek-ai/deepseek-harness/blob/b150a551b8d465e31e418e1b2eaf5e79bbb7d28e/packages/sandbox/sandbox/README.md)

## What it blocks

The plugin captures the host PID, parent PID, process group, command line, and executable names at startup. On Desktop it also protects the Electron parent, whose exit shuts down the Host, and reads the actual OS-assigned port from the optional WebServer service. CLI Web profiles retain `--port` detection and the default `3080` fallback. Before a `bash`, `pwsh`, or submitted `terminal_send` command runs, it denies recognizable attempts such as:

```bash
kill <dsh-host-pid>
kill $PPID
kill -- -<dsh-process-group>
pkill -f 'dsh web'
killall node
pgrep -f dsh | xargs kill
lsof -ti :<dsh-web-port> | xargs kill
node -e 'process.kill(<dsh-host-pid>)'
```

Signal-zero probes such as `kill -0 <dsh-host-pid>` remain allowed, as do signals to unrelated application-server PIDs. For example, `kill <next-dev-pid>` and `pkill -P <dsh-host-pid> next` can still stop a DSH-owned development child without killing DSH itself.

Denied calls return an actionable model-visible error: inspect concurrent root tasks in the workspace or ask the user, and do not retry with another termination primitive.

## Install

Version 0.2.0 is tested against the official Desktop 0.2.2-rc.3 runtime, Cordis 4.1, and Schemastery 3.19. For DSH 0.1.x, retain plugin v0.1.1.

### Desktop

Launch [the official Desktop app](https://www.deepseek.com/harness/) once to initialize its managed profile, then fully quit it (closing the window only hides it). Use Desktop's bundled command to install the plugin; on macOS:

```bash
"/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh" plugin --profile desktop add github:emeryxu1-blip/dsh-process-guardian#v0.2.0
```

Reopen **DeepSeek Harness** from Applications. The plugin now starts with the app; no terminal launch is needed. The app's Plugins page manages the installed plugin. If you register Desktop's command through **Manage dsh Command…**, the equivalent command is `dsh plugin --profile desktop add github:emeryxu1-blip/dsh-process-guardian#v0.2.0` while Desktop is quit. An npm-installed DSH command cannot manage Desktop's profile.

To inspect or remove the Desktop installation, use the same bundled command with `plugin --profile desktop list` or `plugin --profile desktop remove dsh-process-guardian`, then reopen Desktop.

### CLI Web

```bash
dsh plugin --profile web add github:emeryxu1-blip/dsh-process-guardian#v0.2.0
dsh --profile web --dump-config
```

Restart Web once after installation so the guard is active before new tasks. Remove it with `dsh plugin --profile web remove dsh-process-guardian`. Desktop and Web plugin activation are separate.

## Configuration

| Option | Default | Purpose |
|---|---:|---|
| `protectProcessGroup` | `true` | Protect the discovered DSH process group from negative-PGID signals. |
| `protectTerminalSend` | `true` | Inspect commands submitted through a persistent terminal. |
| `additionalProtectedPids` | `[]` | Extra fixed PIDs to protect for the lifetime of this DSH process. |
| `additionalProtectedPorts` | `[]` | Extra ports to protect in dynamic `lsof`/`xargs kill` selectors. |
| `additionalProcessNames` | `[]` | Extra executable or selector names treated as protected. |
| `packageInstallGuard` | `true` | Family 1: refuse package-manager writes outside a package project, plus any global install or `link`. |
| `programDirGuard` | `true` | Family 3: refuse writes into the DSH installation tree, installs inside it, and self-upgrades. |

The Host PID, Desktop parent PID, and active WebServer port are discovered automatically. Do not hard-code them in normal configuration.

## Scope and limits

This plugin fixes the direct self-termination path. It does not serialize unrelated root tasks or decide which task owns a shared workspace. Avoid running opposing goals against the same checkout; use separate worktrees or stop one task first.

The v0.4 families must be read per layer:

- **Static layer** (command text): catches literal paths, and it is the only layer that can see an output
  redirection target. It deliberately lets anything built from variables pass, and it stops tracking `cd`
  entirely as soon as the command contains a subshell or a command substitution (`(`, `$(`) — segment splitting
  discards the parenthesis boundaries, and guessing there would misfire.
- **Runtime layer** (`BASH_ENV` shell functions, values already expanded): covers `npm`/`pnpm`/`yarn`/`bun`,
  `rm`/`mv`/`cp`/`tee`/`truncate`/`install` and `dsh upgrade`. It cannot see output redirections at all, because
  the shell consumes them before the function runs, and it inherits the known holes of that mechanism: other
  shells (sh/dash), a wiped `BASH_ENV`, explicit `command npm`, absolute-path calls, and writes made directly
  from an interpreter.
- **Invisible to both layers**: a redirection target assembled from a variable (`F=<program file>; echo x > $F`),
  and symlinked spellings — the installation directory is discovered after `realpath`, but write targets are
  compared lexically, so a different path to the same file may not be recognised.

The terminal tool is covered by the static layer only: it has no `workdir` argument and interactive shells do not
read `BASH_ENV`, so a bare `npm i` typed into a terminal is judged solely when the command text states the
location.

The installation directory is discovered from the host argv both literally and after `realpath` (production
launches as `node /usr/local/bin/dsh web`); when nothing is found the plugin logs a warning at startup instead of
pretending the protection is active. Blocking deliberate evasion needs OS-level isolation, which is out of scope.

Static command inspection is not syscall isolation. Opaque scripts, package scripts, encoded commands, native binaries, or commands assembled across multiple terminal writes can hide a signal from the classifier. See [SECURITY.md](SECURITY.md) and use an OS/container boundary for hostile code.

## Development

```bash
pnpm install
pnpm test
```

The test suite includes the original direct-PID failure shape, process-group variants, name selectors, dynamic pipelines, embedded language APIs, signal-zero probes, unrelated development-server kills, terminal submissions, configuration validation, Cordis service availability and disposal, Desktop parent and dynamic-port protection, and the real 0.2.2-rc.3 native execution pipeline. An explicit pre-execute allow policy cannot override the guard; the denied Bash fixture body never runs.

## License

MIT
