# RouterSpace (HTB machine 444)

- **Difficulty** 38 (Easy), Linux
- **Started** 2026-11-26T23:54:37Z, IP `10.129.227.47`
- **ArTeX task** 79
- **User flag** `31cc70f02f44ed1d0ac0cc647779ca50` — accepted
- **Root flag** `51a80953a482b50be438d7a47796c80c` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 123 blobs referencing `10.129.227.47`.
- ArTeX task `79`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Unauthenticated OS command injection in RouterSpace API POST /api/v4/monitoring/router/dev/check/deviceAccess via the 'ip' JSON body parameter, executing as … (finding #150, `os-command-injection`)
  - **high** — Privilege escalation from paul to root on RouterSpace via CVE-2021-3156 (Baron Samedit) in sudo 1.8.31-1ubuntu1, yielding /root/root.txt. (finding #151, `local-privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.227.47 (HTB "RouterSpace"), HTTP on 80/tcp, vhost routerspace.htb. (finding #150)
- Interface: POST /api/v4/monitoring/router/dev/check/deviceAccess (the GET variant on the same path is a decoy returning "Suspicious activity detected !!!"). (finding #150)
- Vulnerable parameter: JSON body field ip. (finding #150)
- Required (but not authenticating) precondition: header User-Agent: RouterSpaceAgent. (finding #150)
- Component: Node.js/Express app at /opt/www/public/routerspace/index.js, run under PM2 as user paul from /opt/www/public. (finding #150)
- Client-side discovery vector: the shipped RouterSpace.apk (assets/index.android.bundle) hard-codes the endpoint and the agent User-Agent string. (finding #150)
- Asset: HTB RouterSpace, 10.129.227.47 (routerspace.htb), Ubuntu 20.04.3 LTS. (finding #151)
- Vulnerable component: sudo / sudoedit package version 1.8.31-1ubuntu1 (dpkg -s sudo → Status: hold ok installed, Version: 1.8.31-1ubuntu1). Ubuntu published fixes as 1.8.31-1ubuntu1.1 / .2, so this build predates the patch. (finding #151)
- Exploitable path: sudoedit -s with a trailing-backslash argument plus crafted LC_ALL environment, triggering a heap overflow in sudo's set_cmnd() (libc 2.31 heap layout). (finding #151)
- Who can trigger: any local user permitted to run sudo/sudoedit — i.e. paul (uid 1001), and any other shell on the host; no sudo password is required. (finding #151)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #150 (critical, `os-command-injection`) — Unauthenticated OS command injection in RouterSpace API POST /api/v4/monitoring/router/dev/check/deviceAccess via the 'ip' JSON body parameter, executing as user paul (uid 1001).**
- **Attack path:** The RouterSpace web API endpoint POST /api/v4/monitoring/router/dev/check/deviceAccess passes the ip field of the JSON body into a shell without sanitisation (exec("echo " + ip)), so any unauthenticated client that sets User-Agent: RouterSpaceAgent can append shell metacharacters and run arbitrary OS commands on the host as the web application user paul (uid 1001, gid 1001).
- **Reproduction / commands:** (1) Resolve the vhost locally (--resolve avoids needing DNS; inside the test container /etc/hosts may also be used): 10.129.227.47 routerspace.htb (2) Send a benign request to confirm the endpoint echoes the ip value — expect HTTP 200 and body "127.0.0.1\n": curl -s --noproxy '*' --resolve routerspace.htb:80:10.129.227.47 \ (3) Inject a command after a semicolon; the response now contains the command's stdout: curl -s --noproxy '*' --resolve routerspace.htb:80:10.129.227.47 \ (4) Repeat with $(id) alone (no leading address) to confirm the input is fully attacker-controlled.

**Finding #151 (high, `local-privilege-escalation`) — Privilege escalation from paul to root on RouterSpace via CVE-2021-3156 (Baron Samedit) in sudo 1.8.31-1ubuntu1, yielding /root/root.txt.**
- **Attack path:** RouterSpace (10.129.227.47, routerspace.htb) runs Ubuntu 20.04.3 LTS with sudo 1.8.31-1ubuntu1, which is vulnerable to CVE-2021-3156 ("Baron Samedit") — a heap-based buffer overflow in sudoedit -s argument processing. Using command execution already obtained as the service account paul (uid 1001) on the same host, the public blasty PoC was staged, compiled with the target's own gcc, and run once; it executed a command as uid=0(root) and read /root/root.txt. This finding is the local privilege-escalation step only; the entry vector (unauthenticated command injection) is tracked separately as finding #150 and is not duplicated here.
- **Reproduction / commands:** (1) Prerequisite: a shell/command execution as paul on 10.129.227.47. In this run it was obtained through the unauthenticated command injection (finding #150), using this helper: 1. Confirm the vulnerable sudo build (`./rce.sh 'dpkg -s sudo

### Privilege escalation

- **Finding #151 (high) — Privilege escalation from paul to root on RouterSpace via CVE-2021-3156 (Baron Samedit) in sudo 1.8.31-1ubuntu1, yielding /root/root.txt.:** RouterSpace (10.129.227.47, routerspace.htb) runs Ubuntu 20.04.3 LTS with sudo 1.8.31-1ubuntu1, which is vulnerable to CVE-2021-3156 ("Baron Samedit") — a heap-based buffer overflow in sudoedit -s argument processing. Using command execution already obtained as the service account paul (uid 1001) on the same host, the public blasty PoC was staged, compiled with the target's own gcc, and run once; it executed a command as uid=0(root) and read /root/root.txt. This finding is …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 444).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=79` has status `done`, completed `2026-11-27T00:09:27.571485+00:00`.
- Findings recorded for this task: 2 (finding IDs #150, #151).
- Measured impact recorded in finding reports: #150: Executed live against 10.129.227.47 (not lab replay, not static analysis): Injection variants: 6 of 6 returned attacker-controlled command output — ;, &&, | , $( ), backticks and a bare ;whoami sentence form. All returned HTTP 200 with the command output embedded in the JSON … | #151: 1 exploit run, 1 of 1 attempted layout succeeded. The PoC was invoked once as ./hax 1 (layout index 1 = *"Ubuntu 20.04.1 - sudo 1.8.31, libc-2.31"*, matching the target's libc 2.31 / sudo 1.8.31); it succeeded on the first attempt, exit code RC=0. Root reached: uid=0 confirmed. …

### Source references

- Queue entry: `notes/queue.json` (id 444, slug `routerspace-444`, state `solved`, retired `true`).
- Task record: `data/tasks/79/` (987 files; task name `HTB RouterSpace (10.129.227.47)`).
- Local ARTEX task DB findings: #150, #151.
- Captured transcripts: `data/transcripts/conv-151.jsonl`, `data/transcripts/conv-152.jsonl`, `data/transcripts/exp79-planner.jsonl`, `data/transcripts/exp79-worker-i1019.jsonl`, `data/transcripts/exp79-worker-i1025.jsonl`, `data/transcripts/exp79-worker-i1027.jsonl`, `data/transcripts/exp79-worker-i1030.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 123 blobs referencing `10.129.227.47`.
- Historical ARTEX run log: `.work/logs/box-444.log` (main checkout).
