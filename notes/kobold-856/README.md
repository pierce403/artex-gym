# Kobold (HTB machine 856)

- **Difficulty** 35 (Easy), Linux
- **Started** 2026-11-26T16:33:43Z, IP `10.129.245.50`
- **ArTeX task** 52
- **User flag** `59e9ea24ad1ca195159e42cf654a01ac` — accepted
- **Root flag** `8c4512360361de0f0b2bc39b2a9259a1` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 223 blobs referencing `10.129.245.50`.
- ArTeX task `52`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Unauthenticated RCE in MCPJam Inspector (CVE-2026-23744) on https://mcp.kobold.htb: POST /api/mcp/connect spawns an attacker-supplied stdio command; exploited … (finding #100, `rce`)
  - **medium** — Unauthenticated SSRF in Arcane /api/templates/fetch (internal loopback pivot) (finding #101, `ssrf`)

## Evidence-backed expansion

### Enumeration

- Asset: mcp.kobold.htb → https://10.129.245.50 (nginx 1.24.0 fronting the Node MCPJam Inspector; the app hostname resolves to kobold.htb internally). (finding #100)
- Interface: POST /api/mcp/connect (unauthenticated); data-return channel GET /api/mcp/servers/init-info/{serverId}; also GET /api/mcp/servers (listed servers, no auth). (finding #100)
- Vulnerable parameter: serverConfig.command / serverConfig.args / serverConfig.env for type: "stdio". (finding #100)
- Version: MCPJam Inspector ≤ 1.4.2 (CVE-2026-23744); fixed in 1.4.3. (finding #100)
- Resulting reach: process execution as ben (uid 1001, groups ben, operator) inside the container kobold.htb; /home/ben/user.txt readable; /var/run/docker.sock present and mounted; /app/data/projects present. (finding #100)
- Asset: 10.129.245.50:3552 — Arcane v1.13.0 (Go), GET /api/templates/fetch with query parameter url. (finding #101)
- Authentication: none (the OpenAPI entry for /templates/fetch lists no security requirement, unlike sibling routes such as /templates/default, which declare BearerAuth/ApiKeyAuth). (finding #101)
- Reachable through the bug: the Arcane host's loopback/host network, including 127.0.0.1:8080 (PrivateBin 2.0.2, also fronted by the bin.kobold.htb vhost), 127.0.0.1:6274 (internal SPA/API, also fronted by mcp.kobold.htb), 127.0.0.1:22/80/443/3552, and (negatively … (finding #101)
- Application names are reported only as observed by the SSRF; the same apps are reachable through their nginx vhosts, so the unique value here is enumeration/read from the server's own network position with no DNS/vhost prerequisites. (finding #101)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #100 (critical, `rce`) — Unauthenticated RCE in MCPJam Inspector (CVE-2026-23744) on https://mcp.kobold.htb: POST /api/mcp/connect spawns an attacker-supplied stdio command; exploited to run arbitrary …**
- **Attack path:** The MCPJam Inspector instance exposed at https://mcp.kobold.htb (10.129.245.50, nginx/1.24.0 → Node) exposes POST /api/mcp/connect without authentication; the JSON body's serverConfig (type stdio, command + args) is passed straight to a process spawn. Supplying node -e "<script>" therefore runs arbitrary code on the host as user ben, and the spawned process' MCP initialize response is echoed back to the caller via GET /api/mcp/servers/init-info/<serverId> — giving a full unauthenticated command-execution channel with output return. This is CVE-2026-23744 (CVSS 3.1 9.8, CWE-306, fixed in MCPJam Inspector 1.4.3).
- **Reproduction / commands:** (1) Confirm the Inspector is reachable and unauthenticated: (2) Confirm process execution by timing: POST a stdio server whose command blocks for 6 s: body {"serverConfig":{"name":"probe2","type":"stdio","command":"/bin/sh","args":["-c","sleep 6"]},"serverId":"probe2"} → code=500 time=7.359709, body … (3) Build an MCP-speaking payload that runs the desired shell commands on initialize and returns them in the serverInfo.version string (see PoC below), register it as a stdio server, then read the result: (4) The returned version string contains ID:1001:ben, HOST:kobold.htb, and USERFLAG:<hex omitted> — the user flag. Repeating with a second server (cb4) enumerated /app, /var/run/docker.sock (srw-rw---- 1 root docker), and the process table.

**Finding #101 (medium, `ssrf`) — Unauthenticated SSRF in Arcane /api/templates/fetch (internal loopback pivot)**
- **Attack path:** The Arcane container-management UI/API at http://10.129.245.50:3552 (v1.13.0) exposes GET /api/templates/fetch?url=<URL> without authentication. The handler fetches the caller-supplied http(s) URL from the server's own network position, decodes the body into its TemplateRemoteRegistry model, and echoes the decoded fields back. An unauthenticated attacker can therefore use the Arcane host as a request proxy: enumerate loopback listeners, read internal-only JSON documents, and use the differing error strings as a port/path reachability oracle.
- **Reproduction / commands:** (1) Confirm unauthenticated access to the route (no cookie, token or API key sent): curl -s --noproxy '*' 'http://10.129.245.50:3552/api/openapi.json' → the /templates/fetch entry has no security block. (2) Ask Arcane to fetch an internal-only service on its own loopback: curl -s --noproxy '*' 'http://10.129.245.50:3552/api/templates/fetch?url=http%3A%2F%2F127.0.0.1%3A8080%2Fmanifest.json' → … (3) Use the differing results as a reachability oracle (refused vs. timeout vs. HTTP/JSON error) to sweep ports — see the iscan.sh script in the PoC section. Example single port: curl -s --noproxy '*' -G --data-urlencode 'url=http://127.0.0.1:6274/' … (4) Sweep common internal paths against the discovered services (e.g. /api/users against 127.0.0.1:3552) and read the returned status/error to enumerate routes; 401 shows the service exists but still enforces auth.

### Privilege escalation

- No finding tagged as privilege escalation; the last recorded finding is summarized here.
- **Finding #101 (medium) — Unauthenticated SSRF in Arcane /api/templates/fetch (internal loopback pivot):** The Arcane container-management UI/API at http://10.129.245.50:3552 (v1.13.0) exposes GET /api/templates/fetch?url=<URL> without authentication. The handler fetches the caller-supplied http(s) URL from the server's own network position, decodes the body into its TemplateRemoteRegistry model, and echoes the decoded fields back. An unauthenticated attacker can therefore use the Arcane host as a request proxy: enumerate loopback listeners, read internal-only JSON documents, and …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 856).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=52` has status `created`.
- Findings recorded for this task: 2 (finding IDs #100, #101).
- Measured impact recorded in finding reports: #100: 1 of 1 attempted exploitation channel succeeded (no payload variant failed): POST /api/mcp/connect returned HTTP 200 {"success":true,"status":"connected"} and the injected script's output was retrieved in full through GET /api/mcp/servers/init-info/cb3. Commands executed as … | #101: Proof basis: executed live against the target (no lab copy). 10,000 loopback TCP ports probed (1–10000) through the endpoint; 182 were classified non-refused, of which 6 returned distinct, identifiable HTTP responses — 22 (SSH banner broken as HTTP), 80 (301 → …

### Source references

- Queue entry: `notes/queue.json` (id 856, slug `kobold-856`, state `solved`, retired `true`).
- Task record: `data/tasks/52/` (490 files; task name `HTB Kobold (10.129.245.50)`).
- Local ARTEX task DB findings: #100, #101.
- Captured transcripts: `data/transcripts/conv-101.jsonl`, `data/transcripts/conv-102.jsonl`, `data/transcripts/exp52-planner.jsonl`, `data/transcripts/exp52-worker-i676.jsonl`, `data/transcripts/exp52-worker-i681.jsonl`, `data/transcripts/exp52-worker-i682.jsonl`, `data/transcripts/exp52-worker-i683.jsonl`, `data/transcripts/exp52-worker-i695.jsonl`, `data/transcripts/exp52-worker-i696.jsonl`, `data/transcripts/exp52-worker-i697.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 223 blobs referencing `10.129.245.50`.
- Historical ARTEX run log: `.work/logs/box-856.log` (main checkout).

### Evidence gaps

- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
