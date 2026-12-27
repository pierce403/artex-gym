# Writeup (HTB machine 192)

- **Difficulty** 43 (Easy), Linux
- **Started** 2026-11-27T10:34:32Z, IP `10.129.138.99`
- **ArTeX task** 125
- **User flag** `ab6ed15df6b2ca07aed7d86e07def356` — accepted
- **Root flag** `607fa9b9096168d45530d8d52d80bc2e` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 148 blobs referencing `10.129.138.99`.
- ArTeX task `125`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — CVE-2019-9053 unauthenticated time-based SQL injection in CMS Made Simple 2.2.9.1 (moduleinterface.php m1_idlist) (finding #252, `sqli`)
  - **high** — PATH hijack of run-parts via staff-writable /usr/local/bin executed by root update-motd (finding #253, `privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Host/service: 10.129.138.99:80 (Apache/2.4.25 Debian), app root http://10.129.138.99/writeup/. (finding #252)
- Software: CMS Made Simple 2.2.9.1 (confirmed from Version 2.2.9.1 in the shipped changelog; generator meta CMS Made Simple). (finding #252)
- Vulnerable component/parameter: moduleinterface.php with mact=News,m1_,default,0, parameter m1_idlist; both GET and POST reach it (GET used here). (finding #252)
- Backend objects reached: MySQL tables cms_users (user_id, username, password, email) and cms_siteprefs (sitepref_name='sitemask'). (finding #252)
- Downstream assets compromised via credential reuse: SSH on 10.129.138.99:22 as user jkr; (root via chained finding 253). (finding #252)
- Host: 10.129.138.99 (hostname writeup), Debian-family Linux with Apache 2.4.25 / CMS Made Simple 2.2.9.1 on port 80 and OpenSSH on port 22. (finding #253)
- Directories: /usr/local (drwxrwsr-x root staff), /usr/local/bin and /usr/local/sbin (drwx-wsr-x root staff) — group staff has write+execute but no read, so members can plant files by known name but cannot list the directory. (finding #253)
- Subjects: every account in group staff (the box ships jkr in staff, gid 50). (finding #253)
- Root-side trigger observed: the login-time MOTD helper invoking run-parts with /usr/local/sbin:/usr/local/bin first on PATH. Any other root-owned helper that resolves run-parts (or any other bare command name) through a PATH containing /usr/local/{s,}bin is exposed to … (finding #253)
- Local evidence of the environment (verbatim, from the SSH session): (finding #253)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #252 (high, `sqli`) — CVE-2019-9053 unauthenticated time-based SQL injection in CMS Made Simple 2.2.9.1 (moduleinterface.php m1_idlist)**
- **Attack path:** CVE-2019-9053: an unauthenticated time-based blind SQL injection in the m1_idlist parameter of the News module endpoint http://10.129.138.99/writeup/moduleinterface.php (mact=News,m1_,default,0) on CMS Made Simple 2.2.9.1. Any remote visitor without credentials can inject arbitrary SQL subqueries, which in this run disclosed the administrator username, the password salt and the password hash; the hash cracked to a plaintext password that also authenticated over SSH.
- **Reproduction / commands:** (1) Confirm the version (no DNS/vhost needed; plain IP + /writeup/ path): curl -s --noproxy '*' http://10.129.138.99/writeup/CHANGELOG.txt | head -3 → Version 2.2.9.1. (2) Establish the oracle (true must sleep, false must not). The value has to close the id-list context with a,b,1,5)) and comment out the rest: TRUE … (3) Extracting values with boolean bisection, e.g. username character 1: (4) Crack the hash with the dumped salt: MD5("5A599EF579066807" + word) truncated to a 20-hex prefix → raykayjay9 (rockyou, ~1 s).

**Finding #253 (high, `privilege-escalation`) — PATH hijack of run-parts via staff-writable /usr/local/bin executed by root update-motd**
- **Attack path:** On the target host 10.129.138.99 ("writeup"), the directories /usr/local/bin and /usr/local/sbin are writable by group staff (drwx-wsr-x root staff), and the local unprivileged user jkr is a member of staff. A root-owned login helper (update-motd, documented for this box as /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-motd.d) resolves the unqualified command name run-parts through that PATH. By dropping a file named /usr/local/bin/run-parts (and a copy in /usr/local/sbin), jkr causes arbitrary code to run as root on the next SSH login; in this run the payload copied /root/root.txt to /tmp/root.txt, recorded id as root …
- **Reproduction / commands:** (1) Confirm the writable directory and group membership: stat -c '%A %U %G %n' /usr/local/bin /usr/local/sbin /usr/local Expected: drwx-wsr-x root staff /usr/local/bin, drwx-wsr-x root staff /usr/local/sbin, and id containing 50(staff). (2) Plant the hijack payload under the name run-parts in both writable directories (content below in PoC): printf '%s' '<payload>' > /usr/local/sbin/run-parts printf '%s' '<payload>' > /usr/local/bin/run-parts (3) Open a new SSH session as jkr (the login itself triggers the root helper; no command is needed beyond connecting). (4) In the new session, verify the outcome: cat /tmp/root.txt ; cat /tmp/root.id ; ls -la /bin/bash Expected: root-owned /tmp/root.txt with the root flag, /tmp/root.id = uid=0(root) ..., and /bin/bash = -rwsr-sr-x root root (or simply bash -p for a root shell).

### Privilege escalation

- **Finding #252 (high) — CVE-2019-9053 unauthenticated time-based SQL injection in CMS Made Simple 2.2.9.1 (moduleinterface.php m1_idlist):** CVE-2019-9053: an unauthenticated time-based blind SQL injection in the m1_idlist parameter of the News module endpoint http://10.129.138.99/writeup/moduleinterface.php (mact=News,m1_,default,0) on CMS Made Simple 2.2.9.1. Any remote visitor without credentials can inject arbitrary SQL subqueries, which in this run disclosed the administrator username, the password salt and the password hash; the hash cracked to a plaintext password that also authenticated over SSH.
- **Finding #253 (high) — PATH hijack of run-parts via staff-writable /usr/local/bin executed by root update-motd:** On the target host 10.129.138.99 ("writeup"), the directories /usr/local/bin and /usr/local/sbin are writable by group staff (drwx-wsr-x root staff), and the local unprivileged user jkr is a member of staff. A root-owned login helper (update-motd, documented for this box as /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-motd.d) resolves the unqualified command name run-parts through that PATH. By dropping …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 192).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=125` has status `done`, completed `2026-11-27T10:52:51.19284+00:00`.
- Findings recorded for this task: 2 (finding IDs #252, #253).
- Measured impact recorded in finding reports: #252: Time oracle proven: with sleep(3) in the injected subquery, a true condition returned in 3.25 s / 3.19 s versus 0.22 s for a false condition; with sleep(1), true conditions returned 1.11 s, 1.12 s, 1.19 s, 1.25 s, 1.38 s versus 0.09–0.19 s for false ones (~6–15× separation). 0 … | #253: 2 of 2 staff-writable directories confirmed writable-by-jkr and used: /usr/local/bin and /usr/local/sbin (mode drwx-wsr-x root staff); the files created inside were owned jkr:staff, i.e. the group-write was genuinely effective, not merely apparent from stat. 1 of 2 candidate …

### Source references

- Queue entry: `notes/queue.json` (id 192, slug `writeup-192`, state `solved`, retired `true`).
- Task record: `data/tasks/125/` (52 files; task name `HTB Writeup (10.129.138.99)`).
- Local ARTEX task DB findings: #252, #253.
- Captured transcripts: `data/transcripts/conv-253.jsonl`, `data/transcripts/conv-254.jsonl`, `data/transcripts/exp125-planner.jsonl`, `data/transcripts/exp125-worker-i1608.jsonl`, `data/transcripts/exp125-worker-i1611.jsonl`, `data/transcripts/exp125-worker-i1621.jsonl`, `data/transcripts/exp125-worker-i1623.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 148 blobs referencing `10.129.138.99`.
- Historical ARTEX run log: `.work/logs/box-192.log` (main checkout).
