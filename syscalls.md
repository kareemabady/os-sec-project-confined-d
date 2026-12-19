# Seccomp Allowlist Justification (`confined_d`)

Default action: `SCMP_ACT_KILL_PROCESS` (applied after `PR_SET_NO_NEW_PRIVS` and dropping privileges to `confd`).

Because the listening socket is bound before `confine()` runs and the AppArmor attribute file descriptors (`/proc/self/attr/apparmor/current` or `/proc/self/attr/current`) are pre-opened before `seccomp_load()`, the daemon requires only the following minimal syscall set after confinement:

| Syscall | Purpose after confinement |
|---|---|
| `read` | Reading client bytes in `handle_client()` and verifying the AppArmor label from the pre-opened proc fd in `enter_mac()`. |
| `write` | Sending uppercased replies to the TCP client, writing raw error logs to `stderr`, and writing `changeprofile confined_d` to the pre-opened proc fd. |
| `accept` | Accepting incoming client connections on the pre-bound listening socket `lfd`. |
| `accept4` | Compatibility allow for glibc wrappers that dispatch `accept()` to `accept4()`. |
| `close` | Closing client sockets after EOF/oversized lines and closing the pre-opened AppArmor proc fds. |
| `exit_group` | Clean termination via `_exit()` after `--probe` or fatal `accept` / AppArmor verification failure. |
| `exit` | Single-thread exit fallback. |
| `rt_sigreturn` | Safe return from signal frames if a signal handler executes. |

### Intentionally Excluded High-Risk Syscalls
- `open` / `openat`: blocks filesystem access (including `/etc/shadow` and `/etc/passwd`).
- `execve` / `execveat`: blocks spawning shells or binaries (`/bin/sh`).
- `clone` / `fork` / `vfork`: enforces single-process operation.
- `socket` / `connect` / `bind` / `listen`: prevents creating raw, UDP, or UNIX sockets after startup.
- `setuid` / `setgid` / `setresuid` / `setgroups`: prevents privilege re-escalation attempts.
- `ptrace` / `mount`: prevents debugging/injection and filesystem mounting.
