# Jerry (HTB machine 144)

- **Difficulty** 27 (Easy), Windows
- **Started** 2026-11-26T06:50:48Z, IP `10.129.137.117`
- **ArTeX task** 8
- **User flag** `7004dbcef0f854e0fb401875f26ebd00` — accepted
- **Root flag** `04a8b36e1545a455393d067e772fe90e` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 140 blobs referencing `10.129.137.117`.
- ArTeX task `8`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Apache Tomcat 7.0.88 Manager on 10.129.137.117:8080 is protected only by the default credentials tomcat:s3cret; authenticating to /manager/html and uploading a … (finding #15, `default-credentials + arbitrary file upload (RCE)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.137.117 (HTB "Jerry"), the only open TCP port is 8080/tcp (Server: Apache-Coyote/1.1). (finding #15)
- Product/version: Apache Tomcat 7.0.88 (banner Apache Tomcat/7.0.88). (finding #15)
- Interfaces: /manager/html (authentication), /manager/html/upload (WAR deploy), /manager/html/{start,stop,undeploy} (application lifecycle), and any deployed context (here /shell/). (finding #15)
- Parameter of interest: the JSP cmd query parameter in the uploaded index.jsp. (finding #15)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #15 (critical, `default-credentials + arbitrary file upload (RCE)`) — Apache Tomcat 7.0.88 Manager on 10.129.137.117:8080 is protected only by the default credentials tomcat:s3cret; authenticating to /manager/html and uploading a JSP WAR via …**
- **Attack path:** The Apache Tomcat 7.0.88 Manager application on http://10.129.137.117:8080/manager/html accepts the well-known default credential pair tomcat:s3cret. An authenticated Manager user can deploy an arbitrary WAR, and the resulting JSP executes commands on the host as NT AUTHORITY\SYSTEM.
- **Reproduction / commands:** (1) Confirm the Manager requires authentication: curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' http://10.129.137.117:8080/manager/html → 401 (2) Confirm the default credential pair works: curl -s -i --noproxy '*' -u tomcat:s3cret http://10.129.137.117:8080/manager/html → HTTP/1.1 200 OK (and Set-Cookie: <redacted> (3) Build the command-execution WAR (index.jsp runs cmd.exe /c <cmd>) — see PoC. (4) Fetch a Manager page with a cookie jar to obtain the session ID and the CSRF nonce: curl -s --noproxy '*' -u tomcat:s3cret -c cj2.txt http://10.129.137.117:8080/manager/html -o m3.html SID=$(awk '/JSESSIONID/{print $7}' cj2.txt) NONCE=$(grep -oE …

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #15):** An authenticated Manager user can deploy an arbitrary WAR, and the resulting JSP executes commands on the host as NT AUTHORITY\SYSTEM.
  - Impact/outcome detail: Full, unauthenticated-to-SYSTEM compromise of the Windows host: reading/writing any file (e.g.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 144).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=8` has status `done`, completed `2026-11-26T06:57:35.358626+00:00`.
- Findings recorded for this task: 1 (finding IDs #15).
- Measured impact recorded in finding reports: #15: 2 of 2 objective files read in one request: user.txt = <hex omitted>, root.txt = <hex omitted>. 1 of 1 WAR deployment succeeded → whoami = nt authority\system (privilege ceiling reached at first hop). Defenses observed and bypassed: unauthenticated access is blocked …

### Source references

- Queue entry: `notes/queue.json` (id 144, slug `jerry-144`, state `solved`, retired `true`).
- Task record: `data/tasks/8/` (26 files; task name `HTB Jerry (10.129.137.117)`).
- Local ARTEX task DB findings: #15.
- Captured transcripts: `data/transcripts/conv-16.jsonl`, `data/transcripts/exp8-planner.jsonl`, `data/transcripts/exp8-worker-i135.jsonl`, `data/transcripts/exp8-worker-i140.jsonl`, `data/transcripts/exp8-worker-i142.jsonl`, `data/transcripts/exp8-worker-i144.jsonl`, `data/transcripts/exp8-worker-i145.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 140 blobs referencing `10.129.137.117`.
- Historical ARTEX run log: `.work/logs/box-144.log` (main checkout).
