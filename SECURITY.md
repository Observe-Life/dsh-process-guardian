# Security model

`dsh-process-guardian` is a defense-in-depth guardrail for accidental, model-authored process termination. It is not an operating-system security boundary.

The plugin inspects DSH shell-tool command strings before dispatch and blocks recognizable commands that target the DSH host PID, process group, executable name, parent reference, or web port. On Desktop, the Electron parent PID is also protected because its exit shuts the Host down; the active WebServer supplies the OS-assigned port rather than assuming port 3080. This covers direct `kill`, `pkill`, `killall`, common `xargs` pipelines, literal Node/Python process APIs, PowerShell `Stop-Process`, Windows `taskkill`, and submitted persistent-terminal commands.

## Runtime layer (v0.3, Linux only)

In addition to the text check, the plugin points the host process's `BASH_ENV` at a generated script
(`~/.dsh/process-guardian/kill-guard.<host-pid>.sh`). DSH spawns every command with the parent
environment inherited (credential-shaped names and `DSH_*` are scrubbed), so each non-interactive
bash sources that script. It defines `kill`, `pkill`, and `killall` functions that inspect the
**expanded** arguments against `/proc` (ancestor chain, host pid, host process group, process
names) before delegating to the builtin. This closes the text layer's timing gap for
variable-constructed targets such as `for p in …; do kill -9 "$p"; done`.

Known limits of the runtime layer, by construction:

- bash only — `/bin/sh` (dash) does not read `BASH_ENV`, so `sh -c 'kill …'` bypasses it;
- Linux only — it reads `/proc` (many containers have no `ps`); on other platforms the plugin
  logs a warning and installs only the text layer;
- family A — the guard is never loaded: `sh`/dash, `env -i`, `env -u BASH_ENV`,
  `unset BASH_ENV` / `export -n BASH_ENV` (affects nested shells only), an inline
  `BASH_ENV=/dev/null` prefix, `bash -p`, `bash --posix`, interactive shells (the terminal
  tool), and `os.kill` inside python/perl/node (no shell involved);
- family B — the script is loaded but the shim is bypassed: `command kill`, `builtin kill`,
  `unset -f kill`, absolute paths (`/bin/kill`), and `pgrep | xargs kill`;
- matching domain follows the command: `killall` matches process **names** (exact by default,
  regex with `-r`); `pkill` matches **names** by default and the full command line only with
  `-f`. Both are refused only when the pattern, applied that way, can actually reach the host,
  or when it is malformed;
- these describe what the **runtime layer** misses, not automatic end-to-end bypass: a literal
  host PID / process group / `$PPID` is still caught by the text layer. Only "variable-built
  target + family A" gets through both layers (`env -u BASH_ENV` was confirmed end-to-end on
  2026-11-27). Defending against deliberate evasion needs OS-level isolation such as a PID
  namespace container — no shell shim can stop "clear the environment first, then signal";
- the generated script is a regular file in the host's `HOME`: any process able to write there can
  modify or remove the guard. It is written once when the plugin loads (named after the host PID),
  so a modification stays in effect until the next DSH start;
- `builtin kill`, `unset -f kill`, and any helper binary invoked with an absolute path skip the
  shell functions entirely.

The plugin deliberately does **not** replace DSH's shell executor and does not disable any official
patch line: if it fails to load or fails to write the script, command execution is unaffected.

It cannot reliably inspect termination hidden inside an opaque executable, package script, downloaded script, encoded payload, native program, or command assembled across several terminal writes. It also cannot stop a process outside DSH from signaling the host. Use a separate OS user, container, VM, or syscall policy when hostile-code isolation is required.

Please report a bypass that affects normal model-authored commands through a private GitHub security advisory. Include the DSH version, plugin version, operating system, tool name, and a minimized command. Do not include credentials or private workspace contents.
