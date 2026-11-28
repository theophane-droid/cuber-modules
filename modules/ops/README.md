# ops — process operations

Run things, probe the FFI surface, look at processes. Zero fork except where
a program must actually run (`exec_run`), everything else is native API.

| module         | platform | role |
|----------------|----------|------|
| `ops.exec_run` | linux    | capture or detached `runbg=yes` execution (fork+setsid+execvp), `bgout=<path>` for a detached log, `exitcode=yes` to report rc |
| `ops.ps`       | windows  | process list (pid/ppid/name) via CreateToolhelp32Snapshot — the companion of `tok.steal_token` to pick a PID (`ops.ps winlogon`) |
| `ops.ffi_probe`| any      | resolve and call a DLL export from the job (debugging / capability probing) |

    cube> runbc ops.ps lsass            # find the pid, then:
    cube> runbc tok.steal_token 672
