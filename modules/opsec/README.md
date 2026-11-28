# opsec — blending

Blend into the target's normal activity instead of hiding from it.

| module            | platform | role |
|-------------------|----------|------|
| `opsec.netstat`  | windows  | TCP/UDP endpoint table with owning pids (GetExtendedTcpTable/GetExtendedUdpTable, zero fork) — pivot map: established flows, LISTEN services, beacon hygiene |
| `opsec.ua_probe`  | windows  | enumerate the locally installed browsers/versions (registry + GetFileVersionInfoW), build the most plausible User-Agent and stamp it into the agent's `C2/UA` hot-config key — the beacon then looks like just another Edge/Chrome session |

    cube> runbc opsec.ua_probe
    [ua_probe] primary UA:
       Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ... Edg/131.0.2903.86
    [ua_probe] beacon User-Agent stamped into C2/UA (hot config)

The agent re-reads `C2/UA` per beacon cycle; no restart needed. Fixed-PE
crafting note: the probe must survive execution in the agent's own process —
the fixed version sizes its staging buffers for the worst registry string
(it previously overran a heap buffer and froze real agents; regression note
kept in the module source).

## `opsec.netstat` — pivot map without netstat.exe

    cube> runbc opsec.netstat estab      # established flows only
    [netstat] tcp ESTABLISHED 10.5.10.11:57072 -> 198.51.100.5:64288 pid=3088

Reads: established = who talks to whom (pivot map, mgmt visibility);
`listen` = services reachable from outside; resolve pids against `ops.ps`.
Caller-buffer FFI only (no system allocation, no raw pointer wrap).
