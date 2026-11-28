# cred — credential hunting

Turn files, registry, LDAP and backups into usable credentials. Every module
emits one `___JSON___` line per finding (`type` = cred/gpp/ldap...) plus
human output.

| module              | platform | role |
|----------------------|----------|------|
| `cred.reg_read`      | windows  | read a registry value (SZ/DWORD/QWORD/BINARY/MULTI_SZ); the Winlogon autologon pair lives here (`DefaultUserName`/`DefaultPassword`) |
| `cred.win_cred_files_scan` | windows | recursive scan of user-writable trees for password patterns (chunked reads, skip >2MB and binaries) |
| `cred.gpp_scan`      | windows  | Group Policy Preferences cpassword decode (AES MS-GPP key, zero fork) |
| `cred.win_ad_ldap`   | windows  | LDAP queries against the DC through wldap32 (users, SPNs, groups, descriptions) |
| `cred.lin_cred_scan` | linux    | recursive config scan (opendir/stat/read FFI) + `/etc/sudoers.d` NOPASSWD detection |
| `cred.lin_ldap`      | linux    | LDAP queries via runtime-resolved libldap (libs/lin/ldap.cube): bind UPN/DN, auto rootDSE base DN, LDIF + JSON per entry |
| `cred.ad_netapi`     | windows  | AD/SAM recon over NetApi32 (libs/win/ad.cube, the console `ad` builtin as a module): dc / users / groups / localgroups / shares / sessions / user, JSON per result |

Typical chain (engagement range):

    cube> runbc cred.reg_read HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" DefaultPassword
    cube> runbc cred.win_ad_ldap query=users server=10.5.10.10

The harvested identity feeds either explicit-credential modules
(`lat.wmi_exec user=... pass=...`) or the clean chain
`tok.make_token` + natural-context modules (no creds in job history).
