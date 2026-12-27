# Reactor (HTB machine 900)

- **Difficulty** 32 (Easy), Linux
- **Started** 2026-11-26T10:45:29Z, IP `10.129.245.214`
- **ArTeX task** 27
- **User flag** `9d59521856987eb9a85f118f88a30c4f` — accepted
- **Root flag** `52deb39bc4b1c56565bcbb926792bdb1` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 105 blobs referencing `10.129.245.214`.
- ArTeX task `27`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — CVE-2025-55182 React Server Components unauthenticated RCE in ReactorWatch (Next.js 15.0.3 / React 19.0.0) (finding #50, `rce`)
  - **high** — Root-owned Node.js inspector bound to 127.0.0.1:9229 (uptime-monitor.service) allows local privilege escalation to root (finding #51, `privilege_escalation`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.245.214:3000 (http://10.129.245.214:3000/, GET/POST on the root route, Next.js Server-Action/RSC request path — header Next-Action, Content-Type: multipart/form-data). (finding #50)
- Software: next 15.0.3, react 19.0.0, react-dom 19.0.0 (from /opt/reactor-app/package.json), Node.js v20.20.2, ReactorWatch v3.2.1, NODE_ENV=production, experimental.serverActions enabled in next.config.js. (finding #50)
- Account reached: node (uid 999, gid 988); app working dir /opt/reactor-app. (finding #50)
- Asset: 10.129.245.214 (ReactorWatch v3.2.1), Linux/Ubuntu host. (finding #51)
- Listening surface: 127.0.0.1:9229/tcp (Node.js inspector, node.js/v20.20.2), reachable by every local user; not visible in the external nmap scan (22/tcp, 3000/tcp were the only open ports). (finding #51)
- Configuration: /etc/systemd/system/uptime-monitor.service — User=root, ExecStart=/usr/bin/node --inspect=127.0.0.1:9229 /opt/uptime-monitor/worker.js. (finding #51)
- Program: /opt/uptime-monitor/worker.js (1684 bytes, -rw-r--r-- root root), directory /opt/uptime-monitor (drwxr-xr-x root root). (finding #51)
- Related data exposed to the root process: /var/log/uptime-monitor.csv (-rw-r--r-- root root, 5115 bytes at test time) and the app secrets in /opt/reactor-app/.env (SENSOR_API_KEY=...). (finding #51)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #50 (critical, `rce`) — CVE-2025-55182 React Server Components unauthenticated RCE in ReactorWatch (Next.js 15.0.3 / React 19.0.0)**
- **Enumeration / affected scope:** (1) Asset: 10.129.245.214:3000 (http://10.129.245.214:3000/, GET/POST on the root route, Next.js Server-Action/RSC request path — header Next-Action, Content-Type: multipart/form-data). (2) Software: next 15.0.3, react 19.0.0, react-dom 19.0.0 (from /opt/reactor-app/package.json), Node.js v20.20.2, ReactorWatch v3.2.1, NODE_ENV=production, experimental.serverActions enabled in next.config.js. (3) Account reached: node (uid 999, gid 988); app working dir /opt/reactor-app.
- **Attack path:** http://10.129.245.214:3000/ (ReactorWatch "Core Monitoring System" v3.2.1) runs Next.js 15.0.3 / React 19.0.0 and is vulnerable to CVE-2025-55182, a React Server Components (Flight) deserialization flaw. A single unauthenticated POST / with the header Next-Action: x and a crafted multipart payload executes attacker-supplied JavaScript in the RSC response path, which yields arbitrary OS command execution as the node user (uid 999).
- **Key reproduction steps:** (1) Confirm the target and version banner: curl -s --noproxy '*' -i http://10.129.245.214:3000/ | head -20 → 200 OK, X-Powered-By: Next.js, HTML title ReactorWatch | Core Monitoring System, build id L3bimJe_3LvBcFWAnK5L4. (2) Save the PoC below as rce.py (requires the requests module) and run it with a harmless command: python3 rce.py http://10.129.245.214:3000 "id; hostname; whoami" (3) Expected result: HTTP 500, Content-Type: text/x-component, and a body line of the form 1:E{"digest":"uid=999(node) gid=988(node) groups=988(node)\nreactor\nnode"} — the command's stdout, proving code execution as node. (4) Repeat with any command to read/alter the host, e.g.: python3 rce.py http://10.129.245.214:3000 "ls -la /opt/reactor-app; cat /opt/reactor-app/.env" python3 rce.py http://10.129.245.214:3000 "cat /etc/systemd/system/uptime-monitor.service" (5) Note: keep commands exiting with status 0; a non-zero exit replaces stdout with a digest hash.
- **Outcome / measured impact:** 1 HTTP request is sufficient to execute an arbitrary command — the first successful payload returned uid=999(node) gid=988(node) groups=988(node) / hostname reactor / whoami = node. Executed live: 7 distinct command invocations were run through the same endpoint (identity check, /home listing, /opt//srv//var/www listing plus sudo -n -l and /etc/crontab//etc/cron.d, recursive listing of /opt/uptime-monitor and /opt/reactor-app, and reads of 6 files). Each returned real server output Data actually extracted: the full contents of /opt/uptime-monitor/worker.js, /etc/systemd/system/uptime-monitor.service, /etc/systemd/system/reactor-app.service, /opt/reactor-app/.env (including SENSOR_API_KEY=<redacted>), /opt/reactor-app/package.json, /opt/reactor-app/next.config.js, plus directory metadata for /home/engineer, /home/node and /opt/reactor-app (with reactor.db). Authentication blocked: nothing — 0 credentials were sent in any request; the endpoint is a public page. Detection/defence observed: none (no WAF, rate-limit or challenge triggered across the 7 requests). Limitation measured: output exfiltration requires command exit code 0 — a payload whose execSync exited non-zero returned only a numeric digest ("1228136346") instead of stdout. Proof basis: executed live against the target.

**Finding #51 (high, `privilege_escalation`) — Root-owned Node.js inspector bound to 127.0.0.1:9229 (uptime-monitor.service) allows local privilege escalation to root**
- **Enumeration / affected scope:** (1) Asset: 10.129.245.214 (ReactorWatch v3.2.1), Linux/Ubuntu host. (2) Listening surface: 127.0.0.1:9229/tcp (Node.js inspector, node.js/v20.20.2), reachable by every local user; not visible in the external nmap scan (22/tcp, 3000/tcp were the only open ports). (3) Configuration: /etc/systemd/system/uptime-monitor.service — User=root, ExecStart=/usr/bin/node --inspect=127.0.0.1:9229 /opt/uptime-monitor/worker.js. (4) Program: /opt/uptime-monitor/worker.js (1684 bytes, -rw-r--r-- root root), directory /opt/uptime-monitor (drwxr-xr-x root root). (5) Related data exposed to the root process: /var/log/uptime-monitor.csv (-rw-r--r-- root root, 5115 bytes at test time) and the app secrets in /opt/reactor-app/.env (SENSOR_API_KEY=...).
- **Attack path:** The host 10.129.245.214 (HTB "Reactor") runs a systemd unit /etc/systemd/system/uptime-monitor.service that starts /usr/bin/node --inspect=127.0.0.1:9229 /opt/uptime-monitor/worker.js as User=root. The Node.js inspector speaks CDP (Chrome DevTools Protocol) over a WebSocket with no authentication of any kind, so any local process can attach and call Runtime.evaluate — arbitrary JavaScript executed inside the root-owned process. Using the low-privileged node shell obtained from the web RCE (finding 50), the inspector was attached over loopback and id returned uid=0(root), and both user.txt and root.txt were read.
- **Key reproduction steps:** (1) Confirm the listening inspector and enumerate sessions (no auth required): curl -s http://127.0.0.1:9229/json/list curl -s http://127.0.0.1:9229/json/version (2) Read the unit that proves the process is root-owned and exposes the debug port: # User=root # ExecStart=/usr/bin/node --inspect=127.0.0.1:9229 /opt/uptime-monitor/worker.js grep -E '^(UID | GID)' /proc/$(pgrep -f uptime-monitor/worker.js)/status 2>/dev/null ps -o user,pid,args -C node (3) Deliver the inspector client (below) and run it — it does the WebSocket handshake by hand, because the app's node_modules does not ship the ws package: CMD_EXPR="process.mainModule.require('child_process').execSync('id; cat /home/engineer/user.txt; cat /root/root.txt',{timeout:5000}).toString()" \ (In the tested run the Python client was base64-transferred to /tmp/i.py and executed from the node shell that the web RCE provides: echo $B | base64 -d > /tmp/i.py; python3 /tmp/i.py.) (4) Observe the single JSON reply with uid=0(root) and both flag values.
- **Outcome / measured impact:** 1 of 1 inspector RPC attempts succeeded: a single Runtime.evaluate returned uid=0(root) gid=0(root) groups=0(root) plus both flags in one response (proof basis: executed live against 10.129.245.214). 2 of 2 inspector HTTP endpoints enumerated without credentials: /json/list (leaked the session UUID and script path /opt/uptime-monitor/worker.js) and /json/version (node.js/v20.20.2). 2 of 2 target flags read from inside the root process: user.txt and root.txt. Note user.txt lived under /home/engineer and was readable only through the root process in this chain. Defense that was expected to block it and did not: TTY/password requirement of sudo (confirmed blocked: sudo: a password is required) — the inspector path bypasses it entirely; and the node account's lack of write access to /opt/uptime-monitor — inspector code execution does not need write access, only an attach. Reaching the loopback port required a local shell; this was obtained via the separate React Flight RCE (finding 50) as user node, so the escalation was measured from a genuine unprivileged context, not from an assumed one.

### Privilege escalation

- **Finding #50 (critical) — CVE-2025-55182 React Server Components unauthenticated RCE in ReactorWatch (Next.js 15.0.3 / React 19.0.0):** http://10.129.245.214:3000/ (ReactorWatch "Core Monitoring System" v3.2.1) runs Next.js 15.0.3 / React 19.0.0 and is vulnerable to CVE-2025-55182, a React Server Components (Flight) deserialization flaw. A single unauthenticated POST / with the header Next-Action: x and a crafted multipart payload executes attacker-supplied JavaScript in the RSC response path, which yields arbitrary OS command execution as the node user (uid 999).
- **Finding #51 (high) — Root-owned Node.js inspector bound to 127.0.0.1:9229 (uptime-monitor.service) allows local privilege escalation to root:** The host 10.129.245.214 (HTB "Reactor") runs a systemd unit /etc/systemd/system/uptime-monitor.service that starts /usr/bin/node --inspect=127.0.0.1:9229 /opt/uptime-monitor/worker.js as User=root. The Node.js inspector speaks CDP (Chrome DevTools Protocol) over a WebSocket with no authentication of any kind, so any local process can attach and call Runtime.evaluate — arbitrary JavaScript executed inside the root-owned process. Using the low-privileged node shell obtained from the web RCE (finding 50), the inspector was attached over loopback and id returned uid=0(root), and both user.txt and root.txt were read.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 900).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=27` has status `done`, completed `2026-11-26T10:54:19.854918+00:00`.
- Findings recorded for this task: 2 (finding IDs #50, #51).

### Source references

- Queue entry: `notes/queue.json` (id 900, slug `reactor-900`, state `solved`, retired `true`).
- Task record: `data/tasks/27/` (16 files; task name `HTB Reactor (10.129.245.214)`).
- Local ARTEX task DB findings: #50, #51.
- Captured transcripts: `data/transcripts/conv-51.jsonl`, `data/transcripts/conv-52.jsonl`, `data/transcripts/exp27-planner.jsonl`, `data/transcripts/exp27-worker-i366.jsonl`, `data/transcripts/exp27-worker-i372.jsonl`, `data/transcripts/exp27-worker-i374.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 105 blobs referencing `10.129.245.214`.
- Historical ARTEX run log: `.work/logs/box-900.log` (main checkout).
