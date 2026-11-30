# DSH Process Guardian

[English](README.md)


## 本 fork 的改动（v0.4，Observe-Life）

在上游静态守卫之外新增**运行时拦截层**，并且**不改任何官方行、不替换命令执行器**：

1. 静态层：`ctx.tools.guard()`，在命令文本执行前拦住能直接看出的形态（字面 PID、`$PPID`、
   `kill -1`、进程组、`pgrep | xargs kill` 等）。
2. 运行时层：插件把 `BASH_ENV` 指向自动生成的 `~/.dsh/process-guardian/kill-guard.<宿主PID>.sh`。
   DSH 的子进程服务会把宿主环境继承给每条命令，所以每条非交互 bash 启动都会 source 它；
   脚本里的 kill/pkill/killall 函数在变量展开**之后**拿到真实 PID，查 `/proc` 祖先链与进程组，
   拦住宿主与祖先的击杀——这是文本层原理上做不到的部分。

3. v0.4 新增两族「防自杀式运维」判定，静态层与运行时层都覆盖：
   - **装包位置**：`npm`/`pnpm`/`yarn`/`bun` 的写动作（install / i / add / ci / update /
     remove / uninstall / prune / link）只有当执行位置自身或某个祖先目录存在 `package.json`
     （pnpm 还认 `pnpm-workspace.yaml`）时才放行；否则拒绝——在没有项目清单的目录跑装包，
     包管理器会把那里的依赖树判为无主文件并清空。全局安装（`-g`/`--global`）、`npm link`、
     以及安装 `@deepseek-ai/dsh` 本体一律拒绝。位置按命令里显式的 `cd`/`pushd`/`--prefix`/
     `--dir`/`--cwd`/`-C` 依次跟踪，也接受 bash 工具的 `workdir` 参数；判不出位置（变量构造）
     时静态层放行，交给运行时层按真实 `$PWD` 判。
   - **程序本体**：`rm`/`mv`/`tee`/`truncate`/`install` 的写目标、`cp` 的目标、输出重定向落点
     指向 DSH 安装目录，或在该目录内装包、执行 `dsh upgrade` / `dsh self-update`，一律拒绝并
     指向部署流程。安装目录从宿主进程 argv 自动发现；只读动作（`cat`、`ls`、把程序里的文件
     拷出去、`npm view`、`dsh plugin list`）照常放行。

为什么不再替换执行器：v0.2 曾继承 `SandboxBashExecutor` 并在补丁里禁用官方 `bash-sandbox` 行，
一旦插件启动失败，`ctx.shell` 无人提供，`bash` 工具会整体消失。v0.3 是纯加法，插件失效最多是
「没有运行时拦截面」，命令执行永远不受影响。

**边界（明文声明，这不是安全边界）**：只覆盖 bash、且仅 Linux（依赖 `/proc`）。不覆盖的族分两类：

- **A 类：守卫根本没被加载。** `sh`（dash）、`env -i`、`env -u BASH_ENV`、
  `unset BASH_ENV` / `export -n BASH_ENV`（只影响后续子 shell）、命令前置 `BASH_ENV=/dev/null`、
  `bash -p`（特权模式不读 `BASH_ENV`）、`bash --posix`（POSIX 模式改用 `ENV`，非交互实测也不加载）、
  终端工具（交互式 shell）；以及在 python/perl/node 里直接 `os.kill`（根本不经过 shell）。
- **B 类：bash 加载了脚本，但绕过了函数垫片。** `command kill`、`builtin kill`、`unset -f kill`、
  `/bin/kill` 等绝对路径、以及 `pgrep | xargs kill` 里 xargs 调的是可执行文件。

两点要说准：①上面这些**只说明运行时层不覆盖，不等于端到端一定能穿透**——如果命令文本里是
**字面**宿主 PID/进程组/`$PPID`，静态层仍会先拦住；**只有「变量/命令替换构造的目标」加上 A 类写法**
才能两层都过去（2026-11-27 的独立验收实测确认了 `env -u BASH_ENV` 这条端到端路径）。
②要彻底挡住刻意绕过，只能在操作系统层面隔离（PID 命名空间容器），函数垫片做不到——
因为 `BASH_ENV` 由子进程自己掌控，任何 shell 函数都挡不住「先把环境抹掉再动手」。

`pkill` 与 `killall` 的匹配**域**跟着命令语义走：`killall` 默认按进程名精确匹配、`-r` 时在进程名上
按正则匹配；`pkill` 默认在进程名上按正则匹配，带 `-f` 才匹配完整命令行。判定标准统一是
「这个模式按该命令的语义会不会命中宿主」，命中或写法非法才拒绝；正常清理（如 `killall local`、
`pkill usr`）照常放行（若被拒，改用 `pgrep -f …` 取 PID 再 `kill <pid>`）。守卫脚本是宿主 HOME 下的普通文件，
能写文件就能改。它防的是「模型误杀宿主」这类事故，不是对抗刻意绕过的攻击者。

### 装好后自检（重启 dsh web 之后）

1. `type kill` 应显示 `kill is a function`（说明守卫被 source 了）。
2. `echo $BASH_ENV` 应指向 `~/.dsh/process-guardian/kill-guard.<宿主PID>.sh`。
3. `bash -c 'p=$PPID; kill -9 $p'` 应打印 `process-guardian: 拒绝对 DSH 宿主/祖先进程发送信号`。
   注意必须写成变量形态：字面 `$PPID` 会被静态层先拦，看到的是 `Blocked by dsh-process-guardian`，
   验证不到运行时层。这条即使守卫失效也只杀掉那条命令自己的父 shell，不会波及宿主。
4. 两层要各验各的（字面形态会被静态层先拦，验不到运行时层）：
   - 静态层：`bash -c "cd / && npm i -D x"` → 文案 `Blocked by dsh-process-guardian: the package manager runs in /…`
   - 运行时层：`bash -c "D=/; cd \"$D\" && npm i -D x"` → 文案 `process-guardian: 拒绝危险操作`，且 `type npm` 显示它是函数
   两条都被拒才算都活着；在自有项目目录里 `npm i` 必须照常执行。
5. 程序目录保护：`bash -c "P=<DSH 安装目录>; mv /tmp/a.js \"$P/lib/index.js\""` 与 `bash -c "dsh upgrade"` 应被运行时层拒；
   `bash -c "echo x > <DSH 安装目录>/lib/y.js"` 由静态层拒（重定向在函数拿到参数之前就被 shell 处理掉了，运行时层看不到它）。
6. 启动日志里若出现「没能从宿主 argv 解析出 DSH 安装目录」，说明程序本体保护没生效，需要检查启动方式。

### 从 v0.2 升级

v0.2 靠替换官方命令执行器实现，已在 v0.3 整体删除。补丁里的行 id 由 `bash-process-guardian`
改为 `dsh-process-guardian`，也不再禁用官方 `bash-sandbox` 行；若你按旧 id 在 profile 的
`cordis.patch.yml` 里覆盖过配置，请把那段改名，否则会成为孤儿节点。


这是一个用于 [DeepSeek Harness（DSH）](https://github.com/deepseek-ai/deepseek-harness) 的 Cordis 插件，用于拦截常见的、由模型误判产生的 DSH 主进程终止操作。

## 根因

触发本插件开发的事故并不是 DSH 自动“恢复旧状态”。当时有两个互相独立的根任务在同一个工作区执行相反目标，并持续覆盖同一批文件。一个模型发现文件被另一任务改回后，误判 DSH 服务在恢复旧文件，定位到 `dsh web` 的 PID，并执行了：

```bash
kill <dsh-host-pid>
```

Bash 工具本身是该 DSH 进程的子进程，因此这条命令会终止宿主、打断所有任务，并使工具结果无法正常持久化。命令和界面中的描述均由模型生成，不是 DSH 内置的清理逻辑。

## 保护方式

插件启动时记录 DSH 宿主 PID、父 PID、进程组、命令行和进程名。桌面版会额外保护拥有 Host 生命周期的 Electron 父进程，并通过可选的 WebServer 服务读取系统实际分配的端口；CLI Web 仍识别 `--port`，缺省时使用 `3080`。在 `bash`、`pwsh` 或 `terminal_send` 命令执行前，通过不可被后续监听器覆盖的 `tools.guard()` 拦截以下风险：

- 直接 `kill` DSH PID；
- `kill $PPID` 或以负 PGID 终止 DSH 进程组；
- 能匹配 DSH 的 `pkill`、`killall`；
- `pgrep`/`lsof` 配合 `xargs kill`；
- 带有明确 DSH PID 的 Node、Python、PowerShell 或 `taskkill` 调用。

`kill -0 <dsh-host-pid>` 这类只探测进程是否存在的操作仍然允许；终止无关的本地开发服务器 PID 也仍然允许。

## 安装

0.2.0 已使用官方 Desktop 0.2.2-rc.3、Cordis 4.1 和 Schemastery 3.19 验证。DSH 0.1.x 请继续使用插件 v0.1.1。

### 桌面版

先启动一次[官方桌面版](https://www.deepseek.com/harness/)，让应用初始化其专用 profile，再完全退出（关闭窗口仅会隐藏应用）。然后通过桌面版自带命令安装；macOS 示例：

```bash
"/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh" plugin --profile desktop add github:emeryxu1-blip/dsh-process-guardian#v0.2.0
```

从“应用程序”重新打开 **DeepSeek Harness**，插件会随应用启动，无需终端启动 DSH。之后可在应用的插件页面管理。若已通过 **Manage dsh Command…** 注册桌面版命令，也可在应用完全退出时执行 `dsh plugin --profile desktop add github:emeryxu1-blip/dsh-process-guardian#v0.2.0`。npm 安装的 DSH 命令不能管理桌面版 profile。

检查或卸载时，使用同一自带命令执行 `plugin --profile desktop list` 或 `plugin --profile desktop remove dsh-process-guardian`，然后重新打开应用。

### CLI Web

```bash
dsh plugin --profile web add github:emeryxu1-blip/dsh-process-guardian#v0.2.0
dsh --profile web --dump-config
```

安装后重启 Web，使保护在新任务开始前生效。卸载命令为 `dsh plugin --profile web remove dsh-process-guardian`。桌面版与 Web 的插件激活配置互相独立。

## 配置

| 配置项 | 默认值 | 作用 |
|---|---:|---|
| `protectProcessGroup` | `true` | 防止通过负 PGID 向已发现的 DSH 进程组发送信号。 |
| `protectTerminalSend` | `true` | 检查提交到持久终端的命令。 |
| `additionalProtectedPids` | `[]` | 在本次 DSH 生命周期内额外保护的固定 PID。 |
| `additionalProtectedPorts` | `[]` | 在动态 `lsof`/`xargs kill` 中额外保护的端口。 |
| `additionalProcessNames` | `[]` | 额外保护的进程名或选择器。 |
| `packageInstallGuard` | `true` | 族一：不在包项目里的装包、全局安装、link 一律拒绝。 |
| `programDirGuard` | `true` | 族三：写 DSH 安装目录、在该目录装包、自我升级一律拒绝。 |

一般无需手动填写 Host PID、桌面父进程 PID 或端口；插件会自动发现。

## 边界

本插件解决“DSH 误杀自身”的直接路径，但不会自动仲裁多个根任务对同一工作区的所有权。不要让目标冲突的任务同时修改同一个 checkout；应使用不同 worktree，或先停止其中一个任务。

v0.4 两族判定的边界要按层看，不要混为一谈：

- **静态层**（看命令文本）：能拦住字面写法与写在文本里的路径，包括输出重定向的落点；但它拿不到展开后的值，
  所以变量构造的位置（`D=/x; cd $D && npm i`）与括号内的子 shell 一律故意放行，交给运行时层。命令里出现
  括号（子 shell 或命令替换，含 `$(`）时整条不再跟踪 cd——段切分会丢掉括号边界，硬猜会误判。
  终端工具只有静态层：它没有 workdir 参数、交互式 shell 也不读 `BASH_ENV`，所以在终端里直接敲的
  `npm i` 只在命令文本自己写了位置时才判。
- **运行时层**（`BASH_ENV` 函数垫片，看展开后的真值）：拦住 `npm`/`pnpm`/`yarn`/`bun` 的写动作、`rm`/`mv`/`cp`/
  `tee`/`truncate`/`install` 的写目标与 `dsh upgrade`。它看不到输出重定向（重定向在函数拿到参数之前就被 shell
  处理掉了），也沿用同一批既有盲区：别的 shell（sh/dash）、先抹掉或清空 `BASH_ENV`、显式调内建（`command npm`）、
  不经 shell 直接在解释器里读写文件。
- **两层都不判的**：用变量拼出来的重定向落点（`F=<程序文件>; echo x > $F` 里静态层看到的是变量名）；符号链接——
  安装目录的发现会解析软链，但写目标的比较仍是词法路径，指向同一文件的不同路径写法可能不被认成同一个目标。

程序目录来自宿主进程 argv 的原样值与 `realpath` 解析结果（生产启动形态常是 `node /usr/local/bin/dsh web` 这类软链）；
解析不到时插件会在启动日志里明确告警，不会静默装作已生效。要 100% 挡住刻意绕过只能靠操作系统级隔离。

这是一层静态命令保护，不是操作系统级安全沙箱。隐藏在不透明脚本、package script、编码载荷、原生程序或多次终端输入中的信号仍可能绕过检查。恶意代码隔离应使用独立系统用户、容器、虚拟机或 syscall 策略。详见 [SECURITY.md](SECURITY.md)。

## 开发

```bash
pnpm install
pnpm test
```

测试包括真实 Cordis 服务可用性和卸载、桌面父进程与动态端口，以及 0.2.2-rc.3 原生工具执行管线：显式允许执行的前置策略无法绕过保护，被拒绝的 Bash 测试工具不会执行。

## License

MIT
