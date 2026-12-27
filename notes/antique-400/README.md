# Antique (HTB machine 400)

- **Difficulty** 32 (Easy), Linux
- **Started** 2026-11-26T09:16:58Z, IP `10.129.137.131`
- **ArTeX task** 20
- **User flag** `4b01c855424540f44c8fb063fb88dfbc` — accepted
- **Root flag** `e1ff0c60da26f57194fee980c60e1cc3` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 106 blobs referencing `10.129.137.131`.
- ArTeX task `20`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Local privilege escalation from user lp to root on HTB Antique via CVE-2021-4034 (PwnKit) in SUID /usr/bin/pkexec, yielding /root/root.txt. (finding #33, `local privilege escalation (CVE-2021-4034 PwnKit)`)
  - **high** — SNMP community 'public' on 10.129.137.131:161/udp discloses the HP JetDirect admin password (OID 1.3.6.1.4.1.11.2.3.9.1.1.13.0 = <password omitted>); logging into telnet/23 with it reaches the JetDirect menu whose 'exec' verb runs arbitrary shell commands as user lp, allowing read of /home/lp/user.txt. (finding #34, `credential disclosure via SNMP + telnet command execution (initial access)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.137.131 (hostname antique), 23/tcp HP JetDirect telnet (entry), local shell as lp (finding #33)
- Vulnerable binary: /usr/bin/pkexec, SUID root (finding #33)
- Vulnerable package/version: policykit-1 0.105-26ubuntu1.1 (amd64) (finding #33)
- OS / kernel: Ubuntu 20.04 base; Linux antique 5.13.0-051300-generic #202106272333 SMP Sun Jun 27 23:36:43 UTC 2021 x86_64 (finding #33)
- Attacker context: uid=7(lp) gid=7(lp) groups=7(lp),19(lpadmin) (finding #33)
- Parameter/vector: pkexec argv with argv[0]=NULL + attacker-controlled GCONV_PATH/CHARSET environment (finding #33)
- Asset: 10.129.137.131 (HackTheBox "Antique"), hostname antique, Linux antique 5.13.0-051300-generic #202106272333 SMP Sun Jun 27 23:36:43 UTC 2021 x86_64. (finding #34)
- Interface 1: UDP/161 SNMP agent, community public, HP JetDirect MIB subtree 1.3.6.1.4.1.11.2.3.9.1.1.*; leaking OID 1.3.6.1.4.1.11.2.3.9.1.1.13.0 (jdAuthPassword). (finding #34)
- Interface 2: TCP/23 telnet, banner HP JetDirect, JetDirect parameter menu (single shared password, no username). (finding #34)
- Also reachable: TCP/631 CUPS on localhost (relevant to the separate privesc finding, not to this one). (finding #34)
- Version scope: this is the HP JetDirect embedded SNMP/telnet stack as shipped in this image; the exposure is configuration-driven (default community + telnet administratively enabled + password shared between SNMP and telnet), so any JetDirect-era device with these defaults is affected. (finding #34)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #33 (high, `local privilege escalation (CVE-2021-4034 PwnKit)`) — Local privilege escalation from user lp to root on HTB Antique via CVE-2021-4034 (PwnKit) in SUID /usr/bin/pkexec, yielding /root/root.txt.**
- **Enumeration / affected scope:** (1) Asset: 10.129.137.131 (hostname antique), 23/tcp HP JetDirect telnet (entry), local shell as lp (2) Vulnerable binary: /usr/bin/pkexec, SUID root (3) Vulnerable package/version: policykit-1 0.105-26ubuntu1.1 (amd64) (4) OS / kernel: Ubuntu 20.04 base; Linux antique 5.13.0-051300-generic #202106272333 SMP Sun Jun 27 23:36:43 UTC 2021 x86_64 (5) Attacker context: uid=7(lp) gid=7(lp) groups=7(lp),19(lpadmin) (6) Parameter/vector: pkexec argv with argv[0]=NULL + attacker-controlled GCONV_PATH/CHARSET environment
- **Attack path:** The SUID-root binary /usr/bin/pkexec (package policykit-1 0.105-26ubuntu1.1, Ubuntu 20.04, kernel 5.13.0-051300-generic) on HTB host antique (10.129.137.131) is vulnerable to CVE-2021-4034 ("PwnKit"). Any local user — here the low-privileged lp account reached through the HP JetDirect telnet exec menu — can execute arbitrary code as uid=0 and read /root/root.txt.
- **Key reproduction steps:** (1) Obtain the lp shell: telnet 10.129.137.131 23, answer the password prompt, then prefix each command with exec (e.g. exec id → uid=7(lp) gid=7(lp) groups=7(lp),19(lpadmin)). (2) Verify the vulnerable precondition: exec sh -c "dpkg -l policykit-1 | tail -1; find / -perm -4000 -type f 2>/dev/null | grep pk" → ii policykit-1 0.105-26ubuntu1.1 and /usr/bin/pkexec. (3) Stage the PoC in /tmp/pk (files below; cve.c, lib.c, gconv-modules written via base64 to avoid shell quoting problems). (4) Create the GCONV_PATH directory and the trigger file: mkdir -p /tmp/pk/'GCONV_PATH=.'; cp /usr/bin/true /tmp/pk/'GCONV_PATH=./pwnkit.so:.' (5) Build on target: cd /tmp/pk && gcc --shared -fPIC -o pwnkit.so lib.c && gcc -o cve cve.c (6) Trigger and collect: exec "cd /tmp/pk; ./cve >/dev/null 2>&1; cat /tmp/pk/rootout.txt 2>&1; echo ZZZ" (7) Result: <hex omitted> (= /root/root.txt), with SUID shell at /tmp/pk/sh.
- **Outcome / measured impact:** 1 of 1 successful /usr/bin/pkexec invocations returned root output: harness log ### try 0 ok len 39 → body <hex omitted> + ZZZ (33-byte root flag plus marker). Earlier attempts failed only due to the transport quirk described below (marker check showed cat: /tmp/pk/rootout.txt: No such file or directory), not because the target was patched. Target root file read in full: 33 bytes = the complete /root/root.txt. Artifacts created as root on the target: /tmp/pk/rootout.txt (mode 666) and /tmp/pk/sh (SUID 4755) — confirming code execution actually ran under uid 0, not just a successful setuid() syscall. Preconditions measured directly on the host: dpkg -l policykit-1 → ii policykit-1 0.105-26ubuntu1.1; find / -perm -4000 -type f lists /usr/bin/pkexec (1 of 16 SUID binaries); which gcc → /usr/bin/gcc (on-target compilation possible); sudo -l → sudo: a password is required (so no other trivial escalation was used). Proof basis: executed live against 10.129.137.131. No HTTP request/response is bound to this finding (traffic.version = 0, empty bindings list): the exploit was driven over the bare TCP telnet channel on 23/tcp using a raw-socket Python harness (run_cmd.py / drive.py / retry.py), and the JetDirect service emits a menu, not HTTP, so the HTTP capture layer recorded nothing. The proof is the recorded tool output of those commands (see Evidence).

**Finding #34 (high, `credential disclosure via SNMP + telnet command execution (initial access)`) — SNMP community 'public' on 10.129.137.131:161/udp discloses the HP JetDirect admin password (OID 1.3.6.1.4.1.11.2.3.9.1.1.13.0 = <password omitted>); logging into telnet/23 with it reaches the JetDirect menu whose 'exec' verb runs arbitrary shell commands as user lp, allowing read of /home/lp/user.txt.**
- **Enumeration / affected scope:** (1) Asset: 10.129.137.131 (HackTheBox "Antique"), hostname antique, Linux antique 5.13.0-051300-generic #202106272333 SMP Sun Jun 27 23:36:43 UTC 2021 x86_64. (2) Interface 1: UDP/161 SNMP agent, community public, HP JetDirect MIB subtree 1.3.6.1.4.1.11.2.3.9.1.1.*; leaking OID 1.3.6.1.4.1.11.2.3.9.1.1.13.0 (jdAuthPassword). (3) Interface 2: TCP/23 telnet, banner HP JetDirect, JetDirect parameter menu (single shared password, no username). (4) Also reachable: TCP/631 CUPS on localhost (relevant to the separate privesc finding, not to this one). (5) Version scope: this is the HP JetDirect embedded SNMP/telnet stack as shipped in this image; the exposure is configuration-driven (default community + telnet administratively enabled + password shared between SNMP and telnet), so any JetDirect-era device with these defaults is affected.
- **Attack path:** The SNMP agent on 10.129.137.131:161/udp answers with the default community string public and returns the HP JetDirect administrative password in cleartext from OID 1.3.6.1.4.1.11.2.3.9.1.1.13.0 (jdAuthPassword, type 3 = OCTET STRING) as <password omitted>. That same password authenticates the HP JetDirect telnet service on TCP/23, whose menu exposes an exec verb ("exec: execute system commands") that runs arbitrary /bin/sh commands on the host as the service account lp (uid=7(lp) gid=7(lp) groups=7(lp),19(lpadmin)), which was used to read the 33-byte, mode -rw------- file /home/lp/user.txt.
- **Key reproduction steps:** (1) Confirm the service set (only TCP/23 replies to the full TCP scan; SNMP is UDP and needs a separate probe): nmap -Pn -p- --min-rate 3000 -T4 10.129.137.131 (2) Query SNMP with the default community. snmpwalk/snmpget binaries were not installed in the test container, so a small BER client was used (full source in the PoC section; saved as snmpwalk.py): python3 snmpwalk.py public | head -60 If net-snmp is available, the equivalent one-liner is: snmpwalk -v1 -c public 10.129.137.131:161 1.3.6.1.4.1.11.2.3.9.1.1.13.0 (3) Note the returned password for OID ...9.1.1.13.0: <password omitted>. (4) Connect to the telnet service and authenticate with that password (enter it once at the Password: prompt): # HP JetDirect # Password: <redacted> # > (5) Type ? to list the menu; confirm exec: execute system commands (exec id). (6) Execute commands. Either interactively at the > prompt, or with the harness in the PoC section: (7) Observe uid=7(lp) ... lpadmin and the 32-hex-character flag from the otherwise -rw------- file.
- **Outcome / measured impact:** Credential disclosure: 1 of 1 SNMP walk attempts succeeded. The very first OID returned by the getnext loop was the password OID and it carried the cleartext value (1.3.6.1.4.1.11.2.3.9.1.1.13.0 3 b'<password omitted>'). 60+ further OIDs in the HP JetDirect subtree were returned, all empty except this one. Telnet authentication: 1 of 1 login attempts with the recovered password succeeded — no guessing, no retries with other credentials; the identical string read over SNMP was accepted on the first try and dropped the session into the JetDirect > menu. Arbitrary command execution: 5 of 5 exec invocations produced target-side output, all as lp: exec id, exec ls -la /home, exec cat /home/lp/user.txt, exec sh -c "id; hostname; uname -a; ls -la /; ls -la /home/lp", and exec "id; echo OK" via a scripted harness. Data extracted: the full user flag from a file whose permissions are -rw------- 2 lp lp 33 — i.e. the shell genuinely carried lp's identity, it was not a world-readable path. Privilege ceiling measured: lp, not root. id and ls -la /root attempts notwithstanding, the demonstrated identity is uid=7(lp). Root is a separate finding. Proof basis: executed live against 10.129.137.131 on 2026-11-26 (~09:18–09:36 UTC).

### Privilege escalation

- **Finding #33 (high) — Local privilege escalation from user lp to root on HTB Antique via CVE-2021-4034 (PwnKit) in SUID /usr/bin/pkexec, yielding /root/root.txt.:** The SUID-root binary /usr/bin/pkexec (package policykit-1 0.105-26ubuntu1.1, Ubuntu 20.04, kernel 5.13.0-051300-generic) on HTB host antique (10.129.137.131) is vulnerable to CVE-2021-4034 ("PwnKit"). Any local user — here the low-privileged lp account reached through the HP JetDirect telnet exec menu — can execute arbitrary code as uid=0 and read /root/root.txt.
- **Finding #34 (high) — SNMP community 'public' on 10.129.137.131:161/udp discloses the HP JetDirect admin password (OID 1.3.6.1.4.1.11.2.3.9.1.1.13.0 = <password omitted>); logging into telnet/23 with it reaches the JetDirect menu whose 'exec' verb runs arbitrary shell commands as user lp, allowing read of /home/lp/user.txt.:** The SNMP agent on 10.129.137.131:161/udp answers with the default community string public and returns the HP JetDirect administrative password in cleartext from OID 1.3.6.1.4.1.11.2.3.9.1.1.13.0 (jdAuthPassword, type 3 = OCTET STRING) as <password omitted>. That same password authenticates the HP JetDirect telnet service on TCP/23, whose menu exposes an exec verb ("exec: execute system commands") that runs arbitrary /bin/sh commands on the host as the service account lp (uid=7(lp) gid=7(lp) groups=7(lp),19(lpadmin)), which was used to read the 33-byte, mode -rw------- file /home/lp/user.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 400).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=20` has status `created`.
- Findings recorded for this task: 2 (finding IDs #33, #34).

### Source references

- Queue entry: `notes/queue.json` (id 400, slug `antique-400`, state `solved`, retired `true`).
- Task record: `data/tasks/20/` (20 files; task name `HTB Antique (10.129.137.131)`).
- Local ARTEX task DB findings: #33, #34.
- Captured transcripts: `data/transcripts/conv-34.jsonl`, `data/transcripts/conv-35.jsonl`, `data/transcripts/exp20-planner.jsonl`, `data/transcripts/exp20-worker-i273.jsonl`, `data/transcripts/exp20-worker-i276.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 106 blobs referencing `10.129.137.131`.
- Historical ARTEX run log: `.work/logs/box-400.log` (main checkout).

### Evidence gaps

- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
