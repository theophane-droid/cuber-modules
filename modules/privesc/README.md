# privesc — local privilege escalation

From a foothold user to SYSTEM/root, using the target's own misconfigurations.

| module                   | platform | role |
|--------------------------|----------|------|
| `privesc.win_services_scan` | windows | enumerate services (SCM), binPath/account, writable dirs/binaries, unquoted-path planting dirs — the recon step |
| `privesc.win_svc_hijack`    | windows | exploit one: `replace` (stop/copy/overwrite/start), `binpath` (rewrite ImagePath), `restart` (tolerant stop/start for unquoted-path hijacks) |
| `privesc.svc_rights_probe`  | windows | per-service ACL/rights analysis of the pivot user (which SERVICE_* rights we hold) |
| `privesc.write_backup`      | linux    | rewrite the sudo-owned backup script to `exec /tmp/.croot -n /tmp/.aroot` (original saved as `.orig`) |

Classical chains:

- Windows (mutable service dir):
  `win_services_scan` → `win_svc_hijack CorpUpdateSvc C:\...\pwn.exe replace`
- Linux (webops owns a NOPASSWD sudo script):
  `cred.lin_cred_scan` → stage with `fs.file_copy` → `write_backup` →
  `ops.exec_run runbg=yes sudo -n /opt/backup/run_backup.sh`

Warnings (artefacts) stay in the module headers: `replace` overwrites the
original binary (restore the `.orig`), `binpath` shows in config/7045.

## `privesc.lin_suid_find` — the other half of Linux privesc

`cred.lin_cred_scan` finds sudoers rules; `lin_suid_find` walks the trees
(defaults /usr /bin /sbin /opt, or explicit args) for SUID/SGID bits AND the
`security.capability` xattr — gtfobins-style reuse or misconfigured custom
binaries. Proven locally (sudo/mount/pkexec SUID, wall SGID, caps on
networking helpers).

    cube> runbc privesc.lin_suid_find /usr /opt
    [SUID] /usr/bin/sudo  (mode 35309 uid=0)
    [CAP ] /usr/bin/rsh  (capabilities xattr, 20B)
