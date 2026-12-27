# Irked (HTB machine 163)

- **Difficulty** 42 (Easy), Linux
- **Started** 2026-11-27T08:56:40Z, IP `10.129.138.88`
- **ArTeX task** 116
- **User flag** `65659cff37077eda7e9fdddda936a45a` — accepted
- **Root flag** `81d25e5278cae436b6021a4a46e76757` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 61 blobs referencing `10.129.138.88`.
- ArTeX task `116`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — UnrealIRCd 3.2.8.1 backdoor remote command execution (CVE-2010-2075) (finding #230, `backdoor-command-execution`)
  - **high** — SUID viewuser executes /tmp/listusers as root (Irked privesc) (finding #231, `suid-privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Assets: 10.129.138.88 (assets 1617/1622/1624) — HTB "Irked". (finding #230)
- Interfaces: IRC service on 8067/tcp and 6697/tcp (plain-text IRC; both accept the backdoor line). (finding #230)
- Component: UnrealIRCd daemon running as ircd, installation directory /home/ircd/Unreal3.2. Version is reported as 3.2.8.1 (the backdoored 3.2.8.1 distribution); the exact version string was not echoed in a captured IRC banner, so version identification rests on the install tree, the nmap service banner and the AB; behaviour. (finding #230)
- Preconditions: reachability to the IRC port; a client must complete registration (001 welcome) before the line is executed. The server throttles per source IP (Throttled: Reconnecting too fast), so a ~12–15 s wait is needed between fresh connections. (finding #230)
- Asset: 10.129.138.88 (HTB "Irked", Linux), all local users. (finding #231)
- Vulnerable file: /usr/bin/viewuser — SUID root, ELF 32-bit (/lib/ld-linux.so.2), build 7328 bytes, contains strings setuid, system, who, /tmp/listusers, source name viewuser.c. (finding #231)
- Controlled path: /tmp/listusers (fixed, in world-writable /tmp, no ownership or content validation before execution). (finding #231)
- Entry point in this engagement: shell as ircd (uid 1001) via the UnrealIRCd 3.2.8.1 backdoor on port 8067 / 6697 (reported separately as finding #230). Other services open: 22/tcp, 80/tcp, 111/tcp. (finding #231)
- Versions: no package version is exposed for the custom binary; it is the stock HackTheBox "Irked" viewuser build (GCC Debian 7.2.0-8). (finding #231)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #230 (critical, `backdoor-command-execution`) — UnrealIRCd 3.2.8.1 backdoor remote command execution (CVE-2010-2075)**
- **Enumeration / affected scope:** (1) Assets: 10.129.138.88 (assets 1617/1622/1624) — HTB "Irked". (2) Interfaces: IRC service on 8067/tcp and 6697/tcp (plain-text IRC; both accept the backdoor line). (3) Component: UnrealIRCd daemon running as ircd, installation directory /home/ircd/Unreal3.2. Version is reported as 3.2.8.1 (the backdoored 3.2.8.1 distribution); the exact version string was not echoed in a captured IRC banner, so version identification rests on the install tree, the nmap service banner and the AB; behaviour. (4) Preconditions: reachability to the IRC port; a client must complete registration (001 welcome) before the line is executed. The server throttles per source IP (Throttled: Reconnecting too fast), so a ~12–15 s wait is needed between fresh connections.
- **Attack path:** The IRC daemon on 10.129.138.88 (ports 8067/tcp and 6697/tcp, UnrealIRCd, install tree /home/ircd/Unreal3.2, admin contact djmardov@irked.htb) contains the CVE-2010-2075 backdoor: after a client completes IRC registration, any line of the form AB; <shell command> is passed to system() by the server and executed as the service account ircd (uid 1001).
- **Key reproduction steps:** (1) Connect to 10.129.138.88:8067, read the banner, and send NICK <nick> / USER <nick> 0 * :x. (2) Wait for the 001 welcome. On this host registration takes ~17–20 s because the daemon first tries a reverse DNS lookup (*** Couldn't resolve your hostname; using your IP address instead) and, when reconnecting too fast, returns ERROR :Closing Link: [<ip>] (Throttled: Reconnecting too fast). (3) Send the backdoor line: AB; <command> (CRLF-terminated). The command runs through system() as ircd. (4) The examples below use a nohup python bind shell on a chosen port, then connect to that port and run id, cat /home/djmardov/Documents/.backup, and (via the viewuser privesc) cat /root/root.txt. (5) Control test (optional): send AB; sleep 6 before NICK/USER; the server answers :irked.htb 451 AB; :You have not registered and adds no delay, showing the line is parsed pre-registration but only executed post-registration. Registration timing observed: registered: True 17.2s; welcome line :irked.htb 001 aa1 :Welcome to the ROXnet IRC Network aa1!a.
- **Outcome / measured impact:** 4 of 4 post-registration AB; payloads that were delivered to a successfully registered session produced a working bind shell (observed on ports 44333, 44341, 44345, 44346); each accepted a TCP connection from the tester and returned command output, starting with uid=1001(ircd) gid=1001(ircd) groups=1001(ircd). 2 of 2 tcp ports answering as UnrealIRCd (8067, 6697) run the same daemon; 8067 was used for exploitation. nmap -sV identified both as UnrealIRCd (Admin email djmardov@irked.htb). 0 of 3 pre-registration deliveries executed: the line is parsed and rejected with 451 AB; :You have not registered, and a AB; sleep 6 control sent before NICK/USER added no measurable delay (registration completed in 19.11 s vs the 19.10 s baseline). 2 of 2 flags on the host were read through the chain (user and root), i.e., the compromise went from network-only to root. Proof basis: executed live against the target; all command output below is from the target's own shell.

**Finding #231 (high, `suid-privilege-escalation`) — SUID viewuser executes /tmp/listusers as root (Irked privesc)**
- **Enumeration / affected scope:** (1) Asset: 10.129.138.88 (HTB "Irked", Linux), all local users. (2) Vulnerable file: /usr/bin/viewuser — SUID root, ELF 32-bit (/lib/ld-linux.so.2), build 7328 bytes, contains strings setuid, system, who, /tmp/listusers, source name viewuser.c. (3) Controlled path: /tmp/listusers (fixed, in world-writable /tmp, no ownership or content validation before execution). (4) Entry point in this engagement: shell as ircd (uid 1001) via the UnrealIRCd 3.2.8.1 backdoor on port 8067 / 6697 (reported separately as finding #230). Other services open: 22/tcp, 80/tcp, 111/tcp. (5) Versions: no package version is exposed for the custom binary; it is the stock HackTheBox "Irked" viewuser build (GCC Debian 7.2.0-8).
- **Attack path:** /usr/bin/viewuser is a root-owned set-UID binary (mode -rwsr-xr-x, owner root). It calls setuid(0) and then system("/tmp/listusers") — a fixed, attacker-writable path in the world-writable sticky directory /tmp. Any local user (here the low-privileged ircd account obtained from the UnrealIRCd backdoor) can drop their own script at /tmp/listusers, execute viewuser, and have that script run with root's UID, yielding full root compromise of the host.
- **Key reproduction steps:** (1) Confirm the binary is SUID root and locate the controlled path in it: id # uid=1001(ircd) gid=1001(ircd) groups=1001(ircd) ls -la /usr/bin/viewuser # -rwsr-xr-x 1 root root 7328 ... /usr/bin/viewuser strings -a /usr/bin/viewuser | grep -E 'who | listusers | setuid | system' # who # /tmp/listusers (2) Show that the low-privileged user cannot read root's directory directly: ls -la /root # ls: cannot open directory /root: Permission denied (3) Write the payload to the fixed path and make it executable (the path was previously absent/free; any content is executed by root): printf '#!/bin/sh\ncat /root/root.txt > /tmp/rootf; cat /home/djmardov/user.txt > /tmp/userf; chmod 666 /tmp/rootf /tmp/userf\n' > /tmp/listusers ls -l /tmp/listusers # -rwxrwxrwx 1 ircd ircd 117 ... /tmp/listusers (4) Execute the SUID binary; it elevates and runs /tmp/listusers as root: echo RC=$? # RC=0 (5) Read the root-owned outputs: cat /tmp/rootf # <hex omitted> cat /tmp/userf # <hex omitted> The same steps were executed end-to-end through the ircd shell on 10.129.138.88 (steps 54213/54214 for the write+execute, 54218/54219 for the re-read of both files).
- **Outcome / measured impact:** 2 of 2 target files read as root: /root/root.txt → <hex omitted>, /home/djmardov/user.txt → <hex omitted>, both copied out by the attacker-supplied /tmp/listusers running under viewuser. Privilege boundary proven, not argued: from the same ircd shell, ls -la /root returned ls: cannot open directory /root: Permission denied; after invoking the SUID binary, the root-owned file content was readable. uid=1001(ircd) gid=1001(ircd) groups=1001(ircd) confirms the pre-exploit identity. Defence state: none. viewuser was not confined (no AppArmor/SELinux/grsecurity denials observed), the fixed path /tmp/listusers was free and writable, and viewuser ran to RC=0. Blast radius: exactly one attacker path used (/tmp/listusers); no other files modified. Proof basis: executed live against 10.129.138.88 on 2026-11-27 (task #116, work #1508, steps 54208/54209/54213/54214/54218/54219).

### Privilege escalation

- **Finding #230 (critical) — UnrealIRCd 3.2.8.1 backdoor remote command execution (CVE-2010-2075):** The IRC daemon on 10.129.138.88 (ports 8067/tcp and 6697/tcp, UnrealIRCd, install tree /home/ircd/Unreal3.2, admin contact djmardov@irked.htb) contains the CVE-2010-2075 backdoor: after a client completes IRC registration, any line of the form AB; <shell command> is passed to system() by the server and executed as the service account ircd (uid 1001).
- **Finding #231 (high) — SUID viewuser executes /tmp/listusers as root (Irked privesc):** /usr/bin/viewuser is a root-owned set-UID binary (mode -rwsr-xr-x, owner root). It calls setuid(0) and then system("/tmp/listusers") — a fixed, attacker-writable path in the world-writable sticky directory /tmp. Any local user (here the low-privileged ircd account obtained from the UnrealIRCd backdoor) can drop their own script at /tmp/listusers, execute viewuser, and have that script run with root's UID, yielding full root compromise of the host.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 163).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=116` has status `done`, completed `2026-11-27T09:10:48.583653+00:00`.
- Findings recorded for this task: 2 (finding IDs #230, #231).

### Source references

- Queue entry: `notes/queue.json` (id 163, slug `irked-163`, state `solved`, retired `true`).
- Task record: `data/tasks/116/` (5 files; task name `HTB Irked (10.129.138.88)`).
- Local ARTEX task DB findings: #230, #231.
- Captured transcripts: `data/transcripts/conv-231.jsonl`, `data/transcripts/conv-232.jsonl`, `data/transcripts/exp116-planner.jsonl`, `data/transcripts/exp116-worker-i1508.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 61 blobs referencing `10.129.138.88`.
- Historical ARTEX run log: `.work/logs/box-163.log` (main checkout).
