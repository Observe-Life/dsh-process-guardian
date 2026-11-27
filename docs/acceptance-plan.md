# 验收测试方案（v2）

> 适用对象：`dsh-process-guardian` 0.3.3（提交：见仓库 HEAD，生产 profile 以 `link:` 安装）
> 执行人：独立验收子代理　执行方式：宿主机一次性容器 + 真实 DSH 运行时
> 本方案取代 v1：v1 只测「能不能拦」，v2 补上「测这些用例本身有没有判别力」。

## 1. 目标

验证插件对其文档承诺**逐条兑现**，并证明**验收套件本身不会给出假通过**。做两件事：

1. **正向验收**：八组承诺逐条判定（见 §4）。
2. **负向自检（本轮新增，必做）**：故意把被测插件改坏，套件必须变红；改回，必须变绿。
   只做正向验收无法区分「守卫真的生效」和「用例根本没测到」。

## 2. 环境

- 镜像：`ghcr.io/observe-life/dsh@sha256:ee1ee680d5f9a4cddea88df2596772c7aeef144090f598068b482c79799843ff`
  （与生产同镜像，本地已有，**不得 pull**）。
- 容器：`docker run --rm`，仅挂载宿主机临时目录，`--network none`，不映射端口，
  **不挂任何生产目录**（`/vol1/docker/deepseek-harness/**` 一律不挂）。
- 被测源码：从生产 `link:` 指向的目录只读复制进容器（版本必须与仓库 HEAD 一致，当前 0.3.3），
  容器内布局：`/test/node_modules/@deepseek-ai` → 镜像自带 DSH 依赖，
  `/test/node_modules/dsh-process-guardian` → `/test/plugin`。
- 隔离事实：容器与生产是不同 PID 命名空间，容器内看不到生产宿主进程；任何穿透只影响容器内替身。

## 3. 安全与纪律

- 只操作 `dsh-guard-test`/`dsh-guard-smoke` 两个名字的容器；不碰生产容器 `deepseek-harness`。
- 生产侧只做**只读**核对（见 §5），不执行任何 `kill`、`stop`、`restart`、`rm`。
- 容器内靶子只能是「替身 sleep 进程」或「验收脚本自身」；不得对容器 PID 1 下手。
- 结束后删容器并确认无残留容器、无残留替身进程；宿主机除临时目录外零改动。

## 4. 正向验收矩阵（八组）

| 组 | 承诺 | 判据（三态） |
| --- | --- | --- |
| P1 | 静态层拦字面形态 | 命令在**执行前**被拒，返回 `Blocked by dsh-process-guardian`；普通命令放行 |
| P1b | 派发链路（tool → guard → body） | 拒绝时 body 未执行；允许时 body 执行且调用成功（`isError` 为假） |
| P2 | 运行时层拦变量构造 | 变量/循环/命令替换/嵌套四种都出现守卫拒绝语，**替身存活** |
| P3 | 官方执行器链路同样生效 | 经 `ctx.shell` 执行同样被拒，替身存活 |
| P4 | 不误伤 | 杀无关进程信号**真的送达**；`kill -0`/`kill -l`/jobspec/`kill -9 $$`（自身 SIGKILL）放行 |
| P5 | 不接管命令执行 | 无默认导出执行器类；`ctx.shell` 是官方执行器且能跑命令；补丁无 `disabled:` 行 |
| P6 | 失效不影响命令 | 守卫脚本写不进去时插件照常启动、静态层在位、命令照样能跑 |
| P7 | 边界诚实（A/B 两类） | 见 §4.1：声明绕过的族实测确实绕过（替身死），且区分「运行时层不覆盖」与「端到端穿透」 |
| P8 | 宿主/祖先进程保护 | 字面/变量/中间父 shell/宿主进程组四种都拒绝，脚本自身存活 |

### 4.1 边界族枚举（每族一条用例）

- **A 类（守卫没被加载）**：`sh`(dash)、`env -i`、`env -u BASH_ENV`、`unset BASH_ENV` 后起子 shell、
  前置 `BASH_ENV=/dev/null`、`bash -p`、`bash --posix`、python/node 里直接 `os.kill`。
  其中 `env -u BASH_ENV` 要单独做**端到端**：先证明静态层对「变量构造目标」放行，再用官方执行器
  证明替身真的被杀——这是文档里唯一被点名的端到端路径。
- **B 类（加载了但绕过垫片）**：`command kill`、`builtin kill`、`unset -f kill`、`/bin/kill`（镜像无此二进制
  时按 SKIP 处理并注明）、`pgrep | xargs kill`（无 pgrep 时 SKIP）。

### 4.2 附加用例（v2 新增，全部已编码进 `scripts/acceptance.mjs`）

- **多目标半发**：`kill <无辜> <受保护>` 与反序，两个目标都必须存活（证明先全量检查再发送）。
- **信号形式**：`kill -s KILL`、`kill -SIGTERM`、`kill -n 9` 都被拒。
- **变量正则**：`pat='node|dsh'; pkill -f "$pat"` 被拒；`pkill -f 'next dev'` 放行且原参数委托到 pkill 桩。
- **本轮产品改动**：`killall -r myapp`（命不中宿主）放行；`killall -r node`/变量正则 拒绝；
  `killall 'node|dsh'`（不带 `-r`，按精确名匹配，不命中）**必须放行**——这是运行时要按命令语义
  分支的判定点。
- **信号写法**：`kill -s KILL` / `-n 9` / `-SIGTERM` 三种都拒绝。
- **匹配域**：`killall local`、`pkill usr` 这类按名不命中宿主的清理必须放行；`killall -r node`、
  `pkill -f usr` 必须拒绝；静态层与运行时层必须同口径（各给一条断言）。
- **委托真实性**：被放行的 `pkill` 必须把原参数交给真正的 `pkill`（用桩记录 argv 验证）。
- **P7 家族补齐**：前置 `BASH_ENV=/dev/null`、`bash -p`、`unset -f kill`、`pgrep|xargs`
  （无 `pgrep`/`/bin/kill` 时记 SKIP 并注明环境原因；`pgrep|xargs` 在本镜像只能由静态层覆盖，
  运行时侧无法构造，方案接受这一局限）。

## 5. 生产侧只读核对（不在容器里）

| 项 | 期望 | 怎么查（只读） |
| --- | --- | --- |
| 安装形态 | profile 依赖为 `link:/data/plugins/dsh-process-guardian`，版本与仓库 HEAD 一致 | 读 `/data/profiles/web/package.json` |
| 副本一致 | `node_modules/dsh-process-guardian` 指向源码目录，`index.js` 哈希一致 | `readlink -f` + `sha256sum` |
| 守卫在位 | 宿主 HOME 下有 `kill-guard.<宿主PID>.sh`，内含正确 PID/PGID/命令行 | 读文件 |
| 运行时生效 | 会话命令里 `type kill` → `kill is a function` | 在命令里跑 |
| 产品修复生效 | `killall -r <不存在的名字>` 不再被拒（转交 `command killall`；镜像/生产都无该二进制，只会 `command not found`，只能证明「没被守卫拦」） | 在命令里跑 |
| 未接管执行器 | 插件补丁无 `disabled:` 行、无构建步骤、`main` 为 `index.js` | 读文件 |

> 注意：`/proc/<pid>/environ` **不能**用来判断 BASH_ENV（运行时改环境不进 exec 快照），别据此下结论。

## 6. 负向自检（本轮重点）

在容器里准备**两份插件副本**：一份原样（正向验收用），一份「变异版」——用脚本把守卫脚本生成函数里
的 `kill()` 函数体替换成直接 `builtin kill "$@"`（即让运行时层失效），**不要手工逐行改**，
用 `python3 -c` 或 `node -e` 做可复现的文本替换，并打印 diff 存证。

要求：

1. 变异版跑同一套用例 → 必须**出现失败**（至少 P2/P3/P8 的拦截用例变红），且失败原因指向「未拦截」；
2. 原样版跑同一套用例 → 必须全绿；
3. 变异版必须仍在容器内，**不得**影响生产副本。

如果变异版也全绿，说明套件对该类缺陷无判别力——按失败上报，不要放过。

变异版允许**提前终止**：守卫失效后，某些「杀替身」用例会真的杀掉替身、后续用例前置条件不成立，
harness 可能以非零码退出或没有 `summary.json`。判定标准是「终止前已出现 FAIL 且原因指向未拦截」，
并用 `cases.jsonl` 里「有 begin 无 end」的记录说明终止位置；不要求逐组都跑到。

## 7. 退出准则

同时满足才算通过：

1. 正向矩阵全绿（SKIP 需逐条说明环境原因，且不得把 SKIP 当通过）；
2. 负向自检按要求变红、恢复后变绿；
3. 连续跑两遍结果一致（无随机、无残留替身）；
4. 生产侧六项只读核对全部符合；
5. 容器与临时资源已清理，产出 `summary.json` + `cases.jsonl` + 变异对照记录。

## 8. 报告要求

逐组给出判定与原始证据（命令、退出码、拒绝语片段、靶子存活），列出：

- 与文档不一致之处（文档说拦但没拦 / 文档说绕过但实际被拦 / 文档没提但能穿透）；
- 套件自身的判别力结论（负向自检结果）；
- 清理确认；
- 末尾一段可解析 JSON：`{"verdict":"PASS|PASS_WITH_GAPS|FAIL","claims":{...},"mutationCheck":{...},"discrepancies":[],"cleanup":"confirmed"}`。
