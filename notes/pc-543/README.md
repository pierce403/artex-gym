# PC (HTB machine 543)

- **Difficulty** 39 (Easy), Linux
- **Started** 2026-11-27T05:36:38Z, IP `10.129.138.62`
- **ArTeX task** 102
- **User flag** `bca37e28aa6095694bdc5be64edbdc49` — accepted
- **Root flag** `eb97e65e8dacb2544a26e2f425d6d389` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 140 blobs referencing `10.129.138.62`.
- ArTeX task `102`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Unauthenticated (self-registration) SQL injection in HTB PC's gRPC SimpleApp/getInfo 'id' parameter leaks the entire accounts table in plaintext (admin:admin … (finding #199, `sqli`)
  - **high** — pyLoad running as root on 127.0.0.1:8000 on HTB PC is vulnerable to CVE-2023-0297 pre-auth RCE via POST /flash/addcrypted2, giving a root shell (SUID bash) and … (finding #200, `rce`)
  - **high** — gRPC getInfo id parameter UNION SQL injection (credential disclosure) (finding #201, `sql_injection`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.138.62, TCP/50051 (only externally reachable service besides 22/tcp; 80/443/8000 filtered from outside). (finding #199)
- Interface: gRPC SimpleApp/getInfo, request field id (protobuf field 1, length-delimited string). (finding #199)
- Related methods used: SimpleApp/RegisterUser, SimpleApp/LoginUser (token in trailing metadata, header key token). (finding #199)
- Backend: SQLite; tables accounts(username, password), messages(id, username, message). (finding #199)
- Host: 10.129.138.62 ("pc", Linux). (finding #200)
- Service: pyLoad started from /usr/local/bin/pyload by /usr/bin/python3, running as root, listening on 127.0.0.1:8000 (ss -tln also showed a 0.0.0.0:9666 listener, consistent with pyLoad's default ports; 9666 was not exercised). (finding #200)
- Endpoint / parameter: POST /flash/addcrypted2, body parameter jk (with package=, crypted=, passwords= required to reach the vulnerable handler). (finding #200)
- Version: pyLoad version string was not directly queried on the box, so the exact build is unverified; behaviour matches the publicly documented CVE-2023-0297 (pyLoad fixed in 0.5.0b3.dev31). (finding #200)
- Credential needed: sau:<password omitted> (obtained from the separate SQL-injection finding — finding #199, exploration node 1331 — not re-exploited here). (finding #200)
- Asset: 10.129.138.62:50051, gRPC service SimpleApp (reflection enabled), method getInfo. (finding #201)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #199 (high, `sqli`) — Unauthenticated (self-registration) SQL injection in HTB PC's gRPC SimpleApp/getInfo 'id' parameter leaks the entire accounts table in plaintext (admin:admin, sau:<password …**
- **Attack path:** The gRPC service SimpleApp on 10.129.138.62:50051 (HTB "PC") concatenates the user-supplied id field of SimpleApp/getInfo directly into a SQLite query. Any party who can register a throwaway account (open RegisterUser + LoginUser, token returned in the gRPC response trailers) can inject a UNION SELECT and read arbitrary rows of the backend database — in this case the entire accounts table, including the OS credentials of sau, which were then used to SSH into the host.
- **Reproduction / commands:** (1) Confirm the gRPC endpoint: python3 -c "import socket;s=socket.create_connection(('10.129.138.62',50051),5);print(s.recv(64))" (h2c preface / HTTP/2 server response on 50051). (2) Register a throwaway account: SimpleApp/RegisterUser with field 1 = username, field 2 = password → Account created for user <user>!. (3) Log in: SimpleApp/LoginUser with the same two fields. The response trailers carry the JWT in header key token (value is a bytes-repr string, e.g. b'<jwt omitted>' — strip the b'/' wrapper). (4) Baseline: call SimpleApp/getInfo with trailing metadata token: <JWT> and id = "1" → The admin is working hard to fix the issues.

**Finding #200 (high, `rce`) — pyLoad running as root on 127.0.0.1:8000 on HTB PC is vulnerable to CVE-2023-0297 pre-auth RCE via POST /flash/addcrypted2, giving a root shell (SUID bash) and root.txt.**
- **Attack path:** pyLoad (/usr/local/bin/pyload, PID 987) runs as root on HTB host "pc" (10.129.138.62) and listens only on 127.0.0.1:8000. Its POST /flash/addcrypted2 endpoint evaluates the user-supplied jk parameter as Python (CVE-2023-0297), so any local user — here the SSH-capable account sau — can run arbitrary commands as root, escalate to euid=0, and read /root/root.txt.
- **Reproduction / commands:** (1) From an attacking host, open an SSH session as the low-privileged user (no ssh binary in the test container; paramiko was used): c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy()) c.connect("10.129.138.62", 22, username="sau" … (2) Confirm the root-owned pyLoad service and its loopback binding (run over that session): ps aux | grep -i pyload | grep -v grep # root 987 ... /usr/local/bin/pyload ss -tln # LISTEN 127.0.0.1:8000 (3) Send the CVE-2023-0297 payload from the box itself (loopback reachability; curl is present at /usr/bin/curl): curl -s -X POST --data-binary … (4) Verify the SUID copy and escalate: ls -l /tmp/bash # -rwsr-xr-x 1 root root /tmp/bash -p -c 'id; cat /root/root.txt' # uid=1001(sau) gid=1001(sau) euid=0(root) groups=1001(sau) # <hex omitted>

**Finding #201 (high, `sql_injection`) — gRPC getInfo id parameter UNION SQL injection (credential disclosure)**
- **Attack path:** The gRPC service SimpleApp on 10.129.138.62:50051 (h2c, reflection enabled) concatenates the getInfoRequest.id string directly into a SQLite query and returns the single result column verbatim as getInfoResponse.message. Any authenticated caller (and account creation via RegisterUser is unauthenticated) can inject UNION SELECT and read arbitrary query output, including the whole accounts table with plaintext passwords. Duplicate note: the same root cause/endpoint/parameter was already registered as finding #199 (node 1331) from work cycle #1324. This report (finding node 1335) is the credential-exploitation expansion of that finding: it adds the schema dump, the full row count, the …
- **Reproduction / commands:** (1) Reach the gRPC port (h2c, no TLS) and confirm reflection: nmap -Pn -n -p 50051 10.129.138.62 shows open; python3 + grpcio insecure_channel('10.129.138.62:50051'), call the reflection service → SimpleApp listed (no grpcio-reflection package needed; the raw … (2) Create any account (unauthenticated): RegisterUser with {1: "u<random>", 2: "<password omitted>"} → Account created for user u<random>! (3) Log in and grab the JWT from trailing metadata key token: <redacted> user, 2: pass}) → response Your id is <n>., trailing metadata token: <JWT>. (4) Call getInfo with header metadata=[('token', <JWT>)] (lower-case key token; Token is rejected as "Illegal header key", authorization gives "Missing 'token' header") and id set to a payload.

### Privilege escalation

- **Finding #199 (high) — Unauthenticated (self-registration) SQL injection in HTB PC's gRPC SimpleApp/getInfo 'id' parameter leaks the entire accounts table in plaintext …:** The gRPC service SimpleApp on 10.129.138.62:50051 (HTB "PC") concatenates the user-supplied id field of SimpleApp/getInfo directly into a SQLite query. Any party who can register a throwaway account (open RegisterUser + LoginUser, token returned in the gRPC response trailers) can inject a UNION SELECT and read arbitrary rows of the backend database — in this case the entire accounts table, including the OS credentials of sau, which were then used to SSH into the host.
- **Finding #200 (high) — pyLoad running as root on 127.0.0.1:8000 on HTB PC is vulnerable to CVE-2023-0297 pre-auth RCE via POST /flash/addcrypted2, giving a root shell (SUID …:** pyLoad (/usr/local/bin/pyload, PID 987) runs as root on HTB host "pc" (10.129.138.62) and listens only on 127.0.0.1:8000. Its POST /flash/addcrypted2 endpoint evaluates the user-supplied jk parameter as Python (CVE-2023-0297), so any local user — here the SSH-capable account sau — can run arbitrary commands as root, escalate to euid=0, and read /root/root.txt.
- **Finding #201 (high) — gRPC getInfo id parameter UNION SQL injection (credential disclosure):** The gRPC service SimpleApp on 10.129.138.62:50051 (h2c, reflection enabled) concatenates the getInfoRequest.id string directly into a SQLite query and returns the single result column verbatim as getInfoResponse.message. Any authenticated caller (and account creation via RegisterUser is unauthenticated) can inject UNION SELECT and read arbitrary query output, including the whole accounts table with plaintext passwords. Duplicate note: the same root cause/endpoint/parameter …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 543).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=102` has status `done`, completed `2026-11-27T05:55:29.92497+00:00`.
- Findings recorded for this task: 3 (finding IDs #199, #200, #201).
- Measured impact recorded in finding reports: #199: 4 of 4 rows of the accounts table returned in a single injected response: admin:admin, sau:<password omitted>, ti89866:p15319, ti70261:p17695 (4/4 = 100% of the credential store; two of those accounts are the throwaway users created during testing). 2 of 2 payload encodings for … | #200: 1 of 1 RCE payload variants tried succeeded: the single jk= request returned HTTP:500 ("Could not decrypt key") yet still executed the injected Python as root — the error status is cosmetic and does not indicate failure. 1 of 1 SUID-escalation attempt worked: /tmp/bash became …

### Source references

- Queue entry: `notes/queue.json` (id 543, slug `pc-543`, state `solved`, retired `true`).
- Task record: `data/tasks/102/` (27 files; task name `HTB PC (10.129.138.62)`).
- Local ARTEX task DB findings: #199, #200, #201.
- Captured transcripts: `data/transcripts/conv-200.jsonl`, `data/transcripts/conv-201.jsonl`, `data/transcripts/conv-202.jsonl`, `data/transcripts/exp102-planner.jsonl`, `data/transcripts/exp102-worker-i1324.jsonl`, `data/transcripts/exp102-worker-i1328.jsonl`, `data/transcripts/exp102-worker-i1336.jsonl`, `data/transcripts/exp102-worker-i1337.jsonl`, `data/transcripts/exp102-worker-i1340.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 140 blobs referencing `10.129.138.62`.
- Historical ARTEX run log: `.work/logs/box-543.log` (main checkout).
