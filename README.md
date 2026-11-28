# cuber-modules — cuber module plugin

A plugin = **a self-sufficient repository** that contains everything cuber
can load, in the spirit of a Splunk app: a single installable folder that
brings its modules AND its shared libraries, and will later be able to
bring other resource types.

## Layout (the template)

    cuber-modules/
      lib/                  shared libraries (#import, inlined at compile time)
        common/             portable: types, str, num, argv, json, job, http, https, ffi, b64
        win/                windows: inject, reg, native, ldap, ad
        lin/                linux  : walk, file, ldap
      modules/              one folder = one pack, addressed as pack.module
        cred/{win,lin,all}/ credential hunting (LDAP, NetApi32, GPP, scans)
        fs/{win,lin,all}/    zero-fork filesystem helpers
        lat/{win,lin,all}/   lateral movement (WMI, SCM, SMB, SSH)
        load/win/           virtualized loader (HTTP(S) staging + injection)
        ops/{win,all}/      process operations (ps, exec, FFI probe)
        opsec/win/          blending (UA, netstat)
        privesc/{win,lin}/   local privilege escalation
        persist/{win,lin}/  persistence (run key, cron, authorized_keys)
        tok/win/            tokens & tickets (make/steal/triage/privs)

Tree rules:

- a module: `modules/<pack>/{win,lin,all}/<name>.cube` — `all/` =
  multi-platform (META `platform: any`, pure VM or gated on
  `sys.platform()`).
- a lib: `lib/{common,win,lin}/<ns>.cube` — the namespace is the file
  name, calls are dotted (`http.get(...)`), the OS twin is chosen after
  the module's folder (see cuber's `#import` doc).
- identity (pack/name/platform/args) = each module's `# META` block;
  one `___JSON___{...}` line per result.

## Future folders (extensible template)

Following the same model (one root folder = one resource type):

- `agents/` — agent templates (bake profiles, dedicated wrappers)
- `scripts/` — operator helpers (staging servers, JSON parsers)
- `docs/` — per-engagement notes
The loader only scans `modules/` today; the other folders travel with
the plugin without breaking anything.

## Installation

From the cuber console (the server recognizes them immediately):

    cube> install /home/theo/project/cuber-modules        # local path
    cube> install https://github.com/theophane-droid/cuber-modules.git        # git repo

`install` clones (git) or registers (local path), reloads the pack index
and the modules become callable (`runbc pack.module ...`), TAB
completion included. Library resolution walks the repo: `lib/` (this
layout) as well as `libs/` (the older cuber-demo layout) are accepted.

## Tests

    tests/test_libs.sh   # b64, file, walk, ssh fake, lin_ldap (cf. cuber-demo/tests)
