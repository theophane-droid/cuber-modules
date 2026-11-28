# fs — zero-fork filesystem helpers

Move and fix up the files the operator pushes. No shell involved: nothing
shows up in a `ps` of the target, permissions/timestamps stay operator-driven.

| module           | platform | role |
|------------------|----------|------|
| `fs.file_copy`   | any      | binary-safe copy (`fs.read`/`fs.write` + `mem` staging) + chmod; used to stage the runner and bytecode of a future agent |
| `fs.file_chmod`  | linux    | chmod with manual octal parsing (ARGV_INT is base-10 only) |
| `fs.dir`         | any      | list a local OR UNC directory (share browsing once `lat.smb_mount` opened a session) |
| `fs.rm`          | any      | delete a file (DeleteFileW / unlink) — opsec rollback of staged artifacts |

    cube> runbc fs.file_copy /home/webops/.sysd/cuber /tmp/.croot 0755
    cube> runbc fs.file_chmod /tmp/.aroot 0644

Errors surface as `FFI_LAST_ERR` values (2 = ENOENT, 1 = EPERM) — no
exception noise, easy to script around.
