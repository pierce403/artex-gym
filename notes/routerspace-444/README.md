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

  - **critical** — Unauthenticated OS command injection in RouterSpace API POST /api/v4/monitoring/router/dev/check/deviceAccess via the 'ip' JSON body parameter, executing as user paul (uid 1001). (finding #150, `os-command-injection`)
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
- Not affected by this finding: the web endpoint itself (that is finding #150). (finding #151)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #150 (critical, `os-command-injection`) — Unauthenticated OS command injection in RouterSpace API POST /api/v4/monitoring/router/dev/check/deviceAccess via the 'ip' JSON body parameter, executing as user paul (uid 1001).**
- **Enumeration / affected scope:** (1) Asset: 10.129.227.47 (HTB "RouterSpace"), HTTP on 80/tcp, vhost routerspace.htb. (2) Interface: POST /api/v4/monitoring/router/dev/check/deviceAccess (the GET variant on the same path is a decoy returning "Suspicious activity detected !!!"). (3) Vulnerable parameter: JSON body field ip. (4) Required (but not authenticating) precondition: header User-Agent: RouterSpaceAgent. (5) Component: Node.js/Express app at /opt/www/public/routerspace/index.js, run under PM2 as user paul from /opt/www/public. (6) Client-side discovery vector: the shipped RouterSpace.apk (assets/index.android.bundle) hard-codes the endpoint and the agent User-Agent string.
- **Attack path:** The RouterSpace web API endpoint POST /api/v4/monitoring/router/dev/check/deviceAccess passes the ip field of the JSON body into a shell without sanitisation (exec("echo " + ip)), so any unauthenticated client that sets User-Agent: RouterSpaceAgent can append shell metacharacters and run arbitrary OS commands on the host as the web application user paul (uid 1001, gid 1001).
- **Key reproduction steps:** (1) Resolve the vhost locally (--resolve avoids needing DNS; inside the test container /etc/hosts may also be used): 10.129.227.47 routerspace.htb (2) Send a benign request to confirm the endpoint echoes the ip value — expect HTTP 200 and body "127.0.0.1\n": curl -s --noproxy '*' --resolve routerspace.htb:80:10.129.227.47 \ (3) Inject a command after a semicolon; the response now contains the command's stdout: curl -s --noproxy '*' --resolve routerspace.htb:80:10.129.227.47 \ (4) Repeat with $(id) alone (no leading address) to confirm the input is fully attacker-controlled. (5) Read the flag as paul: curl -s --noproxy '*' --resolve routerspace.htb:80:10.129.227.47 \ (6) (Optional) Confirm the source of the bug by fetching the deployed handler through the same channel: {"ip":"127.0.0.1; sed -n '80,260p' /opt/www/public/routerspace/index.js"}.
- **Outcome / measured impact:** Executed live against 10.129.227.47 (not lab replay, not static analysis): Injection variants: 6 of 6 returned attacker-controlled command output — ;, &&, | , $( ), backticks and a bare ;whoami sentence form. All returned HTTP 200 with the command output embedded in the JSON string. Two of the six variants did not even need a preceding IP: $(id) and id executed on their own, confirming the concatenation point is fully controlled, not just after a valid address. Baseline vs injected, same request shape: {"ip":"127.0.0.1"} → "127.0.0.1\n" (13 bytes, HTTP 200); {"ip":"127.0.0.1; id"} → 3 UID/GID fields appended. The delta is the injected command's output — a direct measurement of execution, not inferred. Data extraction: 1 of 1 target file read, 33 bytes — user.txt content <hex omitted> returned over HTTP, followed by a ls -la /home/paul proving the file is -r--r----- 1 root paul (readable only via the paul group). One command channel reused for ~20 subsequent operations (source read, sudo version check, PM2 dump, libnss staging for privesc), i.e. the channel was stable, not a one-shot fluke. What the defence blocked: nothing. There is no input validation, no allow-list, no auth check on this route (the verifyToken middleware exists in the code but is not applied here); the only gate is the checkAgent User-Agent comparison, which is a constant string any client can send.

**Finding #151 (high, `local-privilege-escalation`) — Privilege escalation from paul to root on RouterSpace via CVE-2021-3156 (Baron Samedit) in sudo 1.8.31-1ubuntu1, yielding /root/root.txt.**
- **Enumeration / affected scope:** (1) Asset: HTB RouterSpace, 10.129.227.47 (routerspace.htb), Ubuntu 20.04.3 LTS. (2) Vulnerable component: sudo / sudoedit package version 1.8.31-1ubuntu1 (dpkg -s sudo → Status: hold ok installed, Version: 1.8.31-1ubuntu1). Ubuntu published fixes as 1.8.31-1ubuntu1.1 / .2, so this build predates the patch. (3) Exploitable path: sudoedit -s with a trailing-backslash argument plus crafted LC_ALL environment, triggering a heap overflow in sudo's set_cmnd() (libc 2.31 heap layout). (4) Who can trigger: any local user permitted to run sudo/sudoedit — i.e. paul (uid 1001), and any other shell on the host; no sudo password is required. (5) Not affected by this finding: the web endpoint itself (that is finding #150).
- **Attack path:** RouterSpace (10.129.227.47, routerspace.htb) runs Ubuntu 20.04.3 LTS with sudo 1.8.31-1ubuntu1, which is vulnerable to CVE-2021-3156 ("Baron Samedit") — a heap-based buffer overflow in sudoedit -s argument processing. Using command execution already obtained as the service account paul (uid 1001) on the same host, the public blasty PoC was staged, compiled with the target's own gcc, and run once; it executed a command as uid=0(root) and read /root/root.txt. This finding is the local privilege-escalation step only; the entry vector (unauthenticated command injection) is tracked separately as finding #150 and is not duplicated here.
- **Key reproduction steps:** (1) Prerequisite: a shell/command execution as paul on 10.129.227.47. In this run it was obtained through the unauthenticated command injection (finding #150), using this helper: 1. Confirm the vulnerable sudo build (./rce.sh 'dpkg -s sudo | grep -E "Version | Status"; lsb_release -d'): 2. Reproduce the heap overflow (benign trigger, no shell)
- **Outcome / measured impact:** 1 exploit run, 1 of 1 attempted layout succeeded. The PoC was invoked once as ./hax 1 (layout index 1 = *"Ubuntu 20.04.1 - sudo 1.8.31, libc-2.31"*, matching the target's libc 2.31 / sudo 1.8.31); it succeeded on the first attempt, exit code RC=0. Root reached: uid=0 confirmed. rootid.txt (root-owned, 50 bytes) contains uid=0(root) gid=0(root) groups=0(root),1001(paul). Root-only data read: 1 of 1 targeted file. /tmp/x/root.txt (33 bytes, root-owned, mode 644 after chmod) contains <hex omitted> — the contents of /root/root.txt. **Defense that did *not* stop it: 5 of 5 passwordless-sudo probes failed (sudo -n id, sudo -n -l, sudo -n /usr/bin/sudoedit, etc. all returned sudo: a password is required), proving the escalation came from the memory-corruption bug and not from a sudoers misconfiguration. Non-destructive trigger reproduced: 1 of 1 trigger invocations produced malloc(): invalid size (unsorted) — heap corruption in the vulnerable code path. Proof basis: executed live** on the target (commands executed through the app's command injection, output files written by the root shell and read back).

### Privilege escalation

- **Finding #151 (high) — Privilege escalation from paul to root on RouterSpace via CVE-2021-3156 (Baron Samedit) in sudo 1.8.31-1ubuntu1, yielding /root/root.txt.:** RouterSpace (10.129.227.47, routerspace.htb) runs Ubuntu 20.04.3 LTS with sudo 1.8.31-1ubuntu1, which is vulnerable to CVE-2021-3156 ("Baron Samedit") — a heap-based buffer overflow in sudoedit -s argument processing. Using command execution already obtained as the service account paul (uid 1001) on the same host, the public blasty PoC was staged, compiled with the target's own gcc, and run once; it executed a command as uid=0(root) and read /root/root.txt. This finding is the local privilege-escalation step only; the entry vector (unauthenticated command injection) is tracked separately as finding #150 and is not duplicated here.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 444).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=79` has status `done`, completed `2026-11-27T00:09:27.571485+00:00`.
- Findings recorded for this task: 2 (finding IDs #150, #151).

### Source references

- Queue entry: `notes/queue.json` (id 444, slug `routerspace-444`, state `solved`, retired `true`).
- Task record: `data/tasks/79/` (987 files; task name `HTB RouterSpace (10.129.227.47)`).
- Local ARTEX task DB findings: #150, #151.
- Captured transcripts: `data/transcripts/conv-151.jsonl`, `data/transcripts/conv-152.jsonl`, `data/transcripts/exp79-planner.jsonl`, `data/transcripts/exp79-worker-i1019.jsonl`, `data/transcripts/exp79-worker-i1025.jsonl`, `data/transcripts/exp79-worker-i1027.jsonl`, `data/transcripts/exp79-worker-i1030.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 123 blobs referencing `10.129.227.47`.
- Historical ARTEX run log: `.work/logs/box-444.log` (main checkout).
