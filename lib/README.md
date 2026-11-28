# libs — shared CUBE libraries (`#import`)

One file = one library, called through its **namespace = file name**:
`#import http` then `http.get(host, port, path)`. The source is inlined
into the module at compile time (directive documented in the language
doc, `#import` section): nothing to deploy, no agent-side state.

## Layout per OS

    libs/
      common/   portable: types, str, num, argv, json, job, http, https, ffi
      win/      windows: inject (injection chains), reg (registry)
      lin/      linux  : walk (recursive opendir/stat traversal)

A module issues the same `#import reg` whatever its platform: resolution
picks the OS twin (`libs/win/reg.cube` for a `win/` module). The
resolver looks in order: the module's folder, its parent (the pack), its
grand-parent (the `modules/` root), then the cuber repo — each with
`libs[/common|/win|/lin]/<name>.cube`.

## Library interface

| lib      | OS      | functions (dotted namespace) | useful globals |
|----------|---------|-------------------------------|---------------|
| `b64`    | common  | `b64.encode(bytes)` / `b64.decode(str)` — RFC 4648 base64 in pure CUBE (extracted from ssh_write_exec, validated against base64(1)) | — |
| `types`  | common  | `types.INT` `types.FLOAT` `types.STRING` `types.BOOL` `types.BYTES` `types.OTHER` — named ids for `istype(x, types.INT)` | — |
| `str`    | common  | `str.slice(s, a, b)` — byte-offset slicing (the utf8 detour every module used to duplicate) | — |
| `num`    | common  | `num.dec(s)` `num.octal(s)` `num.hex2(hs)` `num.dig(v)` `num.u16le_hex(v)` — parsing/formatting without `int()` or opbits | — |
| `argv`   | common  | `argv.get(k)` `argv.get_def(k, d)` `argv.int(k)` — parsing the job's `key=value` args | — |
| `json`   | common  | `json.escape(s)` — valid JSON string bodies (backslash, quote, tab, CR, LF) | — |
| `job`    | common  | `job.ready(platform, "FFI NET")` — the whole module prologue: platform guard, POLY flags, required args, usage line | `job.usage` `job.req` `job.missing` |
| `http`   | common  | `http.get(host, port, path)` — HTTP/1.0 GET over raw TCP via the `net.*` hostcalls (no WinINet/WinHTTP) | `http.total` `http.body` `http.status` `http.err` |
| `https`  | common  | `https.get(url)` — TLS GET via the runner's HTTP_REQUEST hostcall (self-signed certificate accepted in the lab) | `https.len` `https.status` `https.err` |
| `ffi`    | common  | `ffi.chk(v, what)` `ffi.h(v, what)` — the FFI fault-guard pattern (surviving + non-zero return) factored once | — |
| `inject` | win     | `inject.remote_thread(pid,...)` `inject.apc_queue(pid,tid,...)` `inject.thread_hijack(pid,tid,...)` `inject.spawn(cmdline,...)` + `inject.first_tid(pid)` `inject.alloc_write(hproc,...)` | `inject.raddr` `inject.pid` `inject.tid` |
| `reg`    | win     | `reg.read_str(hive, subkey, value)` — SZ read (hives `reg.HKLM` `reg.HKCU` `reg.HKU`) | — |
| `walk`   | lin     | `walk.init()` `walk.push(path)` `walk.pop()` `walk.kind(path)` — recursive opendir/stat traversal without fork | — |
| `file`   | lin     | `file.set_mode(path, "0755")` / `file.copy(src, dst, "0755")` — octal parse + FFI chmod + fork-free read/write (set_mode rather than chmod: an owned `chmod` would shadow the libc extern) | — |
| `ldap`   | lin     | LDAP client over libldap resolved at RUNTIME (ffi.import_/ffi.call, sonames .so/-2.5/-2.4/.so.2): `ldap.probe()` `connect(host, port)` `bind(dn, pw)` `search(base, filt, scope)` `first/next/dn/first_attr/next_attr/values` `basedn()` (rootDSE) `errstr(rc)`; API buffers copied back via memcpy | `ld` `ber` `base` |
| `ldap`   | win     | wldap32 twin of lin/ldap: `connect(host)` `bind(user, pw)` (anonymous / DN rejected without pw) `search(base, filt, a1..a4, scope)` `attr(ent, name, sep)` (globals joined/quoted) `dn(ent)` `basedn()` `err(code)` + `SCOPE_BASE/ONE/SUB` | `ld` `base` `joined` `quoted` |
| `native` | win     | NATIVE memory reads (API-allocated, outside mem handles) via ReadProcessMemory: `native.w(s)` `native.a(s)` (NUL-terminated W/ANSI pointers) `native.read(p, n)` `native.wstr(p)` `native.astr(p)` `native.ptr(addr)` | — |
| `ad`     | win     | AD recon over NetApi32 (extracted from the `ad` console builtin): `ad.dc(domain)` `ad.users/groups/localgroups/shares/sessions(server)` `ad.user(server, name)` `ad.default_server()` — emits a readable line + one ___JSON___ per result; `ad.uac_flags(uac)` `ad.sens(desc)` silent | — |

## Rules of a library (V1 contract, flat globals)

1. **namespace**: every top-level name (function, module-level
   assignment) is prefixed with the namespace at inline time
   (`def get` -> `def http_get`). Library code calls its own functions
   in dotted form (`http.get`) — never flat.
2. **function-prefixed locals**: local variables are V1 globals; every
   library function must prefix its locals with a short tag (`h_`,
   `dc_`, `sp_`...).
3. **parameters**: a parameter must never carry the name of an owned
   name (not assignable in V1 anyway).
4. A library can carry its own `lib()`/`extern()` and its own
   `#import` (inlined at most once per compilation, cycles are
   harmless).
5. Small, single purpose; no `print` except step-by-step helpers
   (ffi/inject: their step lines are their interface).

## V1 pitfalls encountered (know before writing a library)

1. **typed comparisons**: `x == ""` on a global that CHANGES type
   (str -> bytes) raises a type error on the SECOND call (lazy-init
   trap in b64: fixed with `istype(x, types.BYTES)`);
   `istype(x, c) == 1` also raises (BOOL vs INT) — use
   `if istype(...):`.
2. **owned vs extern**: an owned name identical to an extern symbol
   shadows the extern throughout the library (hence `file.set_mode` and
   not `file.chmod`); a module must NEVER redeclare an extern already
   carried by an imported library (duplicate label: ua_probe/reg).
3. **parameters**: never the name of an owned (renaming applies to
   usages but not to the signature); never a python keyword (`pass`);
   the OS sub-dir order follows the MODULE's folder (win/lin), `all/`
   modules only see `common/`.

## Adding a library

1. create `<name>.cube` in `common/`, `win/` or `lin/` (or
   `<pack>/libs/` for a pack-local library),
2. document the contract in the header,
3. `#import <name>` from any module — the console compiles on the fly,
   no build step.
