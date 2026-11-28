# tok — tokens & tickets (Rubeus/incognito style, zero fork)

Manipulate WHO the agent thread is, then let the system do the rest. All
three modules are pure FFI (advapi32/secur32/kernel32) — no `runas`, no
`klist`, no Cobalt motif. The impersonation **persists on the agent job
thread across jobs** until revert (or agent restart): every later job that
runs without explicit credentials negotiates as the new identity, and
SSPI/Kerberos fetches TGT/TGS on demand — the natural-context chain.

| module              | role |
|---------------------|------|
| `tok.make_token`    | `LogonUserW(NEW_CREDENTIALS)` (the `runas /netonly` logon type) + `ImpersonateLoggedOnContext` — present domain creds without touching the DC until used |
| `tok.steal_token`   | enable SeDebugPrivilege → `OpenProcessToken(pid)` → duplicate → `SetThreadToken`; shows the stolen account + SID (`ops.ps` finds the pid) |
| `tok.triage`        | klist/Rubeus-triage: `LsaCallAuthenticationPackage(KerbQueryTicketCache)` — every ticket of the current context (server, realm, times, etype, flags), plus who the thread currently is |

    cube> runbc tok.make_token CORP\domainadmin 'AALab-Dm1n-2026!'
    cube> runbc tok.triage                 # cache of the new identity (empty until used)
    cube> runbc lat.wmi_exec "cmd /c whoami > C:\proof.txt" host=10.5.10.10   # no creds!
    cube> runbc tok.triage                 # now shows krbtgt TGT + host TGS
    cube> runbc tok.make_token revert      # drop the impersonation

Operational notes:

- `revert` is available from both `make_token` and `steal_token`
  (`RevertToSelf`).
- `steal_token` reports clearly when SeDebugPrivilege is absent (filtered
  token): other users' processes will fail with `OpenProcess` err 5 — steal
  same-user tokens or run from an elevated context instead.
- `make_token` validates the credentials materially only when they are
  USED (LOGON32_LOGON_NEW_CREDENTIALS performs no online logon) — a wrong
  password surfaces later as the lateral call's auth error.
- `triage` also prints the current context (`GetUserNameExW`), so the union
  of make/steal/triage is enough to reason about "who am I / what do I hold".

## `tok.privs` — whoami /priv from bytecode

    cube> runbc tok.privs
    [privs] user: THEO-SRV01\localuser
    [privs]   SeDebugPrivilege [ENABLED by-default]
    [privs]   SeImpersonatePrivilege [ENABLED by-default]

Reads the THREAD token first (the one `make_token`/`steal_token` set), then
the process token; every LUID resolved via LookupPrivilegeNameW. The JSON
`enabled` list gates a chain: SeImpersonate -> potato family, SeDebug ->
token theft anywhere, SeBackup/SeRestore -> raw registry/SAM reads.
Proven live on SRV01 (24 enabled privileges on the elevated agent).
