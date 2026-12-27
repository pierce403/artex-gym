# DevHub (HTB machine 903)

- **Difficulty** 36 (Medium), Linux
- **Started** 2026-12-26T22:01:24Z, IP `10.129.160.183`
- **ArTeX task** 155
- **User flag** `8baf8ac027ea2a194a0767401e50b2d0` — accepted
- **Root flag** `0251324ddeecd35ace9e4b58db428a5a` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261226T213525Z-3a6ce8cb` — 97 blobs referencing `10.129.160.183`.
- ArTeX task `155`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — MCPJam Inspector 1.4.2 unauthenticated arbitrary command execution via /api/mcp/connect (stdio serverConfig) (finding #305, `os-command-injection`)
  - **critical** — OPSMCP hidden tool ops._admin_dump leaks root SSH private key (root → full host compromise) (finding #306, `broken-access-control`)
  - **medium** — Jupyter Server token exposed in world-readable process cmdline → code execution as analyst (finding #307, `credential-exposure`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.160.183 (HTB "DevHub", Linux), asset id 2167; related asset ids 2174, 2179, 2181. (finding #305)
- Service: MCPJam Inspector v1.4.2, TCP 6274, bound on 0.0.0.0, running as mcp-dev (node /opt/mcpjam/node_modules/@mcpjam/inspector/dist/server/index.js). (finding #305)
- Endpoints: POST /api/mcp/connect (command spawn), POST /api/mcp/tools/list, POST /api/mcp/tools/execute, GET /api/mcp/servers — all unauthenticated. (finding #305)
- Parameter: serverConfig.type="stdio" with attacker-controlled command and args (and env). (finding #305)
- Host: 10.129.160.183 (DevHub, asset id 2167), services on ports 22 (OpenSSH), 6274 (MCPJam Inspector), and the internal OPSMCP on 127.0.0.1:5000 (Flask/Werkzeug, Python 3.10.12). (finding #306)
- Component: /opt/opsmcp/server.py (OPSMCP 2.1.0, running as root, app.run(host='127.0.0.1', port=5000)). (finding #306)
- Endpoint / parameters: POST /tools/call with {"name":"ops._admin_dump","arguments":{"target":"ssh_keys" | "passwords" | "tokens","confirm":true}} and header X-API-Key. (finding #306)
- Assets involved in the attack chain (preconditions, reported separately): unauthenticated /api/mcp/connect RCE as mcp-dev (finding 1966 / os-command-injection) and the analyst Jupyter token in process args (finding 1968 / credential-exposure). (finding #306)
- Host: DevHub, 10.129.160.183 (asset id 2167, Linux; HTB "DevHub", Medium). (finding #307)
- Component: jupyter-lab run by analyst (pid 1085), bound to 127.0.0.1:8888 only, launched from /home/analyst/jupyter-env. (finding #307)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #305 (critical, `os-command-injection`) — MCPJam Inspector 1.4.2 unauthenticated arbitrary command execution via /api/mcp/connect (stdio serverConfig)**
- **Attack path:** The MCPJam Inspector service (@mcpjam/inspector@1.4.2) listening on 10.129.160.183:6274 exposes an unauthenticated POST /api/mcp/connect API that accepts an arbitrary stdio server configuration and spawns the attacker-supplied command/args as a child process on the host. By registering an inline Python MCP (Model Context Protocol) stdio server, an attacker can execute arbitrary shell commands as the mcp-dev account (uid 1001).
- **Reproduction / commands:** (1) Confirm the service is reachable (no auth in front of it): curl -s --noproxy '*' http://10.129.160.183:6274/api/mcp/servers # => {"success":true,"servers":[]} (2) Prove that /api/mcp/connect spawns an arbitrary process with a minimal command (echo hello). The 500 error is expected because echo exits immediately, proving the process was spawned: curl -s -i --noproxy '*' -X POST http://10.129.160.183:6274/api/mcp/connect \ # => … (3) Register an inline Python MCP stdio server (see PoC below) that exposes an exec tool running subprocess.run(cmd, shell=True), then call it: # 1) connect POST /api/mcp/connect {"serverConfig":{"name":"pwn1","type":"stdio","command":"python3","args":["-c","<mcp_exec.py …

**Finding #306 (critical, `broken-access-control`) — OPSMCP hidden tool ops._admin_dump leaks root SSH private key (root → full host compromise)**
- **Attack path:** The root-run OPSMCP service (Flask, bound to 127.0.0.1:5000, version 2.1.0) on HTB DevHub exposes a hidden tool ops._admin_dump that is absent from /tools/list but still callable through POST /tools/call. Given any valid session API key, ops._admin_dump with target=ssh_keys reads and returns /root/.ssh/id_rsa verbatim, and with target=passwords returns plaintext credentials for analyst and mcp-dev. Using the leaked key over SSH to 10.129.160.183:22 gives interactive uid=0(root) access and /root/root.txt.
- **Reproduction / commands:** (1) Reach OPSMCP from the host's network namespace (it is bound to 127.0.0.1 only). In this engagement the foothold was an inline MCP server spawned via POST http://10.129.160.183:6274/api/mcp/connect as user mcp-dev, exposing an exec tool used to run curl against … (2) Discover the API key and hidden tool: the analyst Jupyter kernel copied /opt/opsmcp/server.py to /tmp/server.py; reading it shows VALID_API_KEY = "<api-key omitted>", HIDDEN_TOOLS (ops._admin_dump, ops._debug_mode) and ALL_TOOLS = {VISIBLE_TOOLS, HIDDEN_TOOLS}, so … (3) (Optional confirmation) Call ops._debug_mode to have the server list its own hidden tools: POST http://127.0.0.1:5000/tools/call with X-API-Key: <api-key omitted>, body {"name":"ops._debug_mode","arguments":{}}. (4) Dump the root SSH key: POST http://127.0.0.1:5000/tools/call with X-API-Key: <api-key omitted>, body {"name":"ops._admin_dump","arguments":{"target":"ssh_keys","confirm":true}}. Response contains "root_private_key":"OpenSSH private-key block (value omitted)".

**Finding #307 (medium, `credential-exposure`) — Jupyter Server token exposed in world-readable process cmdline → code execution as analyst**
- **Attack path:** On DevHub (10.129.160.183), the analyst user's Jupyter Lab (/home/analyst/jupyter-env/bin/jupyter-lab, listening on loopback 127.0.0.1:8888) is started with --ServerApp.token=<hex omitted> directly in its command line. The token is therefore visible to any local user via /proc/<pid>/cmdline / ps auxww. With that token an attacker holding a local foothold (e.g. mcp-dev, obtained through the unauthenticated MCPJam Inspector RCE, finding #305) can call the Jupyter REST API, create a Python kernel, send an execute_request over the kernel WebSocket, and execute arbitrary code as analyst — enough to read /home/analyst/user.txt (the user flag) and /opt/opsmcp/server.py (which contains the OPSMCP …
- **Reproduction / commands:** (1) Read the token from the process list (any local user can read /proc/*/cmdline; hidepid is not set): ps auxww | grep jupyter # analyst 1085 ... /home/analyst/jupyter-env/bin/python3 /home/analyst/jupyter-env/bin/jupyter-lab \ # --ip=127.0.0.1 --port=8888 --no-browser … (2) Verify the token against the Jupyter REST API: TOK=<hex omitted> curl -s -H "Authorization: <redacted> $TOK" http://127.0.0.1:8888/api/status # {"connections": 0, "kernels": 0, "last_activity": "...", "started": "2026-12-26T22:01:33.249512Z"} (3) Create a Python kernel (runs as analyst): curl -s -X POST -H "Authorization: <redacted> $TOK" -H 'Content-Type: application/json' \ # {"id": "8b3607c2-4deb-4e61-bb5a-989aa123efcc", "name": "python3", "execution_state": "starting", ...} (4) Send execute_request over the kernel WebSocket with a Node.js client that connects to ws://127.0.0.1:8888/api/kernels/<id>/channels?token=<redacted> and runs: import os, shutil shutil.copyfile('/home/analyst/user.txt', '/tmp/user.txt'); os.chmod('/tmp/user.txt', 0o644) …

### Privilege escalation

- **Finding #305 (critical) — MCPJam Inspector 1.4.2 unauthenticated arbitrary command execution via /api/mcp/connect (stdio serverConfig):** The MCPJam Inspector service (@mcpjam/inspector@1.4.2) listening on 10.129.160.183:6274 exposes an unauthenticated POST /api/mcp/connect API that accepts an arbitrary stdio server configuration and spawns the attacker-supplied command/args as a child process on the host. By registering an inline Python MCP (Model Context Protocol) stdio server, an attacker can execute arbitrary shell commands as the mcp-dev account (uid 1001).
- **Finding #306 (critical) — OPSMCP hidden tool ops._admin_dump leaks root SSH private key (root → full host compromise):** The root-run OPSMCP service (Flask, bound to 127.0.0.1:5000, version 2.1.0) on HTB DevHub exposes a hidden tool ops._admin_dump that is absent from /tools/list but still callable through POST /tools/call. Given any valid session API key, ops._admin_dump with target=ssh_keys reads and returns /root/.ssh/id_rsa verbatim, and with target=passwords returns plaintext credentials for analyst and mcp-dev. Using the leaked key over SSH to 10.129.160.183:22 gives interactive …
- **Finding #307 (medium) — Jupyter Server token exposed in world-readable process cmdline → code execution as analyst:** On DevHub (10.129.160.183), the analyst user's Jupyter Lab (/home/analyst/jupyter-env/bin/jupyter-lab, listening on loopback 127.0.0.1:8888) is started with --ServerApp.token=<hex omitted> directly in its command line. The token is therefore visible to any local user via /proc/<pid>/cmdline / ps auxww. With that token an attacker holding a local foothold (e.g. mcp-dev, obtained through the unauthenticated MCPJam Inspector RCE, finding #305) can call the Jupyter REST API …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 903).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=155` has status `done`, completed `2026-12-26T22:07:07.325793+00:00`.
- Findings recorded for this task: 3 (finding IDs #305, #306, #307).
- Measured impact recorded in finding reports: #305: 1 of 1 crafted POST /api/mcp/connect requests returned HTTP 200 {"success":true,"status":"connected"} and a running attacker-supplied MCP stdio server; after that, POST /api/mcp/tools/execute returned live command output from the host (uid=1001(mcp-dev) ... devhub). Executed … | #306: 3 of 3 ops._admin_dump targets probed returned credential data: ssh_keys (full /root/.ssh/id_rsa, 1 private key), passwords (3 accounts: root hash, analyst plaintext, mcp-dev plaintext), and tokens (2 static API tokens per server.py). 1 of 1 SSH login attempts using the leaked …

### Source references

- Queue entry: `notes/queue.json` (id 903, slug `devhub-903`, state `solved`, retired `true`).
- Task record: `data/tasks/155/` (6 files; task name `HTB DevHub (10.129.160.183)`).
- Local ARTEX task DB findings: #305, #306, #307.
- Captured transcripts: `data/transcripts/conv-306.jsonl`, `data/transcripts/conv-307.jsonl`, `data/transcripts/conv-308.jsonl`, `data/transcripts/exp155-planner.jsonl`, `data/transcripts/exp155-worker-i1962.jsonl`, `data/transcripts/exp155-worker-i1970.jsonl`.
- Collector LLM blobs: run `20261226T213525Z-3a6ce8cb` — 97 blobs referencing `10.129.160.183`.
