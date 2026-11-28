# lat — lateral movement

Every module reaches the remote host through native FFI (no fork of cmd /
powershell / wmic / psexec) and reports each step'sHRESULT / WNet code.
Two families:

| module             | footprint on the target                  | rollback |
|--------------------|------------------------------------------|----------|
| `lat.wmi_exec`     | Win32_Process.Create via DCOM: **no service (7045), no task (4698)** — only the spawned process (4688) and WMI-Operational activity | kill the process |
| `lat.svc_mod`      | repoints an EXISTING service binPath, **no 7045**; the changed ImagePath is the only trace | binPath restored automatically |
| `lat.scm_exec`     | psexec pattern: new service (**event 7045**) + ADMIN$ copy | `cleanup=yes` (DeleteService + DeleteFile + WNet cancel) |
| `lat.smb_mount`    | SMB sessions only (IPC$/ADMIN$), to validate creds or stage a share | `cleanup=yes` (WNetCancelConnection2W) |
| `lat.smb_probe`    | **bytecode-only SMB2 client**: native-shaped negotiate round trip — first stone of the ntlm-relay chain, prints the negotiated dialect + signing policy (relay viability) | connection closed |
| `lat.ssh_write_exec`| linux: push binary + bytecode over ssh.exe (base64 chunks) and launch detached | delete the staged files |

## `lat.smb_probe` — relay stone 1 (bytecode SMB)

    cube> runbc lat.smb_probe 10.5.10.11 445
    ->  dialect=2.??? (SMB2+ active) securityMode=1 (bit0 signing enabled, bit1 REQUIRED)
    ->  signing optional -> this host is a viable SMB relay target
    ___JSON___{"type":"smb_probe","host":"...","dialect":767,"secmode":1,"signing_required":0}

Wire findings baked into the module (validated live against SRV01/DC01 +
pktmon traces on DC01): this srvnet stack expects the 4-byte NBT length
prefix on every message even on port 445 (bare packets = TCP RST) and only
accepts the SMB1-compat negotiate entry (dialects `NT LM 0.12` /
`SMB 2.002` / `SMB 2.???` — the module replays a byte-exact native capture);
a bare SMB2 NEGOTIATE gets `STATUS_INVALID_PARAMETER`. Run it FROM an agent
inside the range: SMB data sent from the operator box is RST'd by the range
firewall (a probe from there proves nothing).

## Natural context (no authentication when possible)

`wmi_exec` runs with the current thread identity whenever `user=`/`pass=`
are omitted; `scm_exec`, `svc_mod` and `smb_mount` accept `user=- pass=-`
(NULL credentials). SSPI negotiates with the thread token — Kerberos fetches
the TGT/TGS on demand. Combine with the `tok` pack:

    cube> runbc tok.make_token CORP\domainadmin 'LongPassword!'
    cube> runbc lat.wmi_exec "cmd /c whoami > C:\wmi_ctx_proof.txt" host=10.5.10.10    # no creds
    cube> runbc lat.smb_mount 10.5.10.10 - -                                          # NULL creds
    cube> runbc tok.triage                                                            # see the fetched tickets

Explicit credentials (`user=DOMAIN\x pass=...`) remain available: the module
then builds a COAUTHIDENTITY (for DCOM) or WNet strings (for SMB) and
authenticates exactly that identity — required on hardened DCOM (the module
applies `PKT_PRIVACY` per the KB5004442 hardening).

## `lat.smb_anon` — relay stone 2 (SPNEGO/NTLM session machinery)

Full SMB2 session machinery from bytecode: SMB1-compat negotiate (byte-exact
replica) -> SESSION_SETUP (GSS negTokenInit + NTLM type1, native-shaped
header/body) -> type2 parse (challenge + session id) -> SESSION_SETUP #2
(negTokenResp + type3) -> TREE CONNECT `\\host\IPC$` -> LOGOFF. Validated
end-to-end against a faithful fake server (see rapport §13). Live note
(honesty): against the range srvnet the negotiate passes but the SESSION
SETUP is TCP-RST despite byte-identical frames to a native-captured setup —
investigation and the next discriminator (neutral Winsock replay) are
documented in rapport §13 / the handoff note.
