# Netmon (HTB machine 177)

- **Difficulty** 29 (Easy), Windows
- **Started** 2026-11-26T07:04:09Z, IP `10.129.230.176`
- **ArTeX task** 10
- **User flag** `4c8ae28f45934551c67a0516528c4be2` — accepted
- **Root flag** `06290f4dc9c5c128d55e66a2fc618341` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 168 blobs referencing `10.129.230.176`.
- ArTeX task `10`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Authenticated PRTG Network Monitor 18.1.37 'Execute Program' notification parameter injection (CVE-2018-9276) executes arbitrary OS commands as NT … (finding #18, `command_injection`)
  - **high** — Anonymous FTP on Netmon exposes the Windows C: drive, including the user flag and the PRTG configuration backup containing the prtgadmin DB password (finding #19, `information_disclosure`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.230.176, HTTP port 80, Server: PRTG/18.1.37.13946, page title "PRTG Network Monitor (NETMON)". (finding #18)
- Endpoints: POST /public/checklogin.htm (auth), POST /editsettings (objecttype=notification), POST /api/notificationtest.htm (trigger). (finding #18)
- Parameters: address_10 (program), message_10 (parameters), timeout_10. (finding #18)
- Affected identity: any PRTG user with permission to edit notifications (here prtgadmin); result runs as NT AUTHORITY\SYSTEM. (finding #18)
- Credential path: prtgadmin password recovered from the FTP-exposed PRTG Configuration.old.bak; the file's value <password omitted> was stale and <password omitted> authenticated. (finding #18)
- Asset: 10.129.230.176 (HTB "Netmon"), Windows Server 2016 Standard (10.0 Build 14393). (finding #19)
- Interface: TCP/21, Microsoft FTP Service, anonymous authentication enabled, virtual/physical root at C:\. (finding #19)
- Readable paths confirmed: /, /Users, /Users/Public, /Users/Public/Desktop, /ProgramData, /ProgramData/Paessler, /ProgramData/Paessler/PRTG Network Monitor (+ Logs (System), Logs (Web Server)), /ProgramData/Paessler/PRTG Network Monitor/PRTG Configuration.old.bak, .old. (finding #19)
- Related application: PRTG Network Monitor 18.1.37.13946 on TCP/80 (credential from this finding used in finding #18). (finding #19)
- Note: ProgramData is a hidden/system directory — not returned by LIST /, but fully accessible when addressed by path. (finding #19)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #18 (critical, `command_injection`) — Authenticated PRTG Network Monitor 18.1.37 'Execute Program' notification parameter injection (CVE-2018-9276) executes arbitrary OS commands as NT AUTHORITY\\SYSTEM**
- **Attack path:** PRTG Network Monitor 18.1.37.13946 on 10.129.230.176 (host "NETMON") passes the "Execute Program" notification's *Program File* and *Parameters* fields into a shell command line without quoting or sanitization. An authenticated user (the leaked prtgadmin account was enough) can therefore break out of the intended program.exe <parameters> invocation with ; and execute arbitrary OS commands in the PRTG core-service context — NT AUTHORITY\SYSTEM (CVE-2018-9276).
- **Reproduction / commands:** (1) Authenticate: POST http://10.129.230.176/public/checklogin.htm with username=prtgadmin&password=<redacted> → 302 Location: /home (worker step 6154/6155: "LOGGED", /home 302). (2) Create/overwrite notification id 2018: POST http://10.129.230.176/editsettings with body objecttype=notification&id=2018&active_10=10&address_10=Demo EXE Notification - OutFile.ps1&message_10="C:\Users\Public\Desktop\poc1.txt;copy … (3) Trigger: POST http://10.129.230.176/api/notificationtest.htm with id=2018 → 200 ... EXE notification is queued up. (4) Wait ~8 s, then read the result over FTP: RETR /Users/Public/Desktop/root.txt → <hex omitted> (worker steps 6297/6298).

**Finding #19 (high, `information_disclosure`) — Anonymous FTP on Netmon exposes the Windows C: drive, including the user flag and the PRTG configuration backup containing the prtgadmin DB password**
- **Attack path:** The FTP service on 10.129.230.176:21 (220 Microsoft FTP Service) accepts the anonymous:anonymous login and serves the entire C: volume as its root. An unauthenticated attacker can list C:\, read C:\Users\Public\Desktop\user.txt, and download PRTG Network Monitor configuration files — including PRTG Configuration.old.bak, which stores the PRTG system administrator database password in plaintext. That password disclosure is what enabled authenticated access to the PRTG console and, from there, SYSTEM-level RCE (CVE-2018-9276, finding #18).
- **Reproduction / commands:** (1) Confirm the port and service: nmap -p21 --script=banner 10.129.230.176 → 21/tcp open ftp, banner 220 Microsoft FTP Service. (2) Log in anonymously: ftp -p 10.129.230.176 → user anonymous, password anonymous → 230 User logged in, proceed. (3) List the volume root (LIST /) — the Windows system directories appear. (4) Read the user flag: RETR /Users/Public/Desktop/user.txt → <hex omitted>.

### Privilege escalation

- **Finding #18 (critical) — Authenticated PRTG Network Monitor 18.1.37 'Execute Program' notification parameter injection (CVE-2018-9276) executes arbitrary OS commands as NT …:** PRTG Network Monitor 18.1.37.13946 on 10.129.230.176 (host "NETMON") passes the "Execute Program" notification's *Program File* and *Parameters* fields into a shell command line without quoting or sanitization. An authenticated user (the leaked prtgadmin account was enough) can therefore break out of the intended program.exe <parameters> invocation with ; and execute arbitrary OS commands in the PRTG core-service context — NT AUTHORITY\SYSTEM (CVE-2018-9276).
- **Finding #19 (high) — Anonymous FTP on Netmon exposes the Windows C: drive, including the user flag and the PRTG configuration backup containing the prtgadmin DB password:** The FTP service on 10.129.230.176:21 (220 Microsoft FTP Service) accepts the anonymous:anonymous login and serves the entire C: volume as its root. An unauthenticated attacker can list C:\, read C:\Users\Public\Desktop\user.txt, and download PRTG Network Monitor configuration files — including PRTG Configuration.old.bak, which stores the PRTG system administrator database password in plaintext. That password disclosure is what enabled authenticated access to the PRTG console …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 177).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=10` has status `done`, completed `2026-11-26T07:13:30.966471+00:00`.
- Findings recorded for this task: 2 (finding IDs #18, #19).
- Measured impact recorded in finding reports: #18: 2 of 2 PowerShell (.ps1) payload variants executed: (a) copy C:\Users\Administrator\Desktop\root.txt C:\Users\Public\Desktop\root.txt → file appeared with <hex omitted>; (b) whoami > C:\Users\Public\Desktop\whoami.txt → file contained nt authority\system. 2 of 2 batch (.bat) … | #19: 1 of 1 anonymous logins succeeded (230 User logged in); 6 entries under C:\ enumerated (.rnd, inetpub, PerfLogs, Program Files, Program Files (x86), Users, Windows). 1 of 1 user-flag reads succeeded unauthenticated: RETR /Users/Public/Desktop/user.txt → 34 bytes → <hex omitted>. …

### Source references

- Queue entry: `notes/queue.json` (id 177, slug `netmon-177`, state `solved`, retired `true`).
- Task record: `data/tasks/10/` (21 files; task name `HTB Netmon (10.129.230.176)`).
- Local ARTEX task DB findings: #18, #19.
- Captured transcripts: `data/transcripts/conv-19.jsonl`, `data/transcripts/conv-20.jsonl`, `data/transcripts/exp10-planner.jsonl`, `data/transcripts/exp10-worker-i158.jsonl`, `data/transcripts/exp10-worker-i164.jsonl`, `data/transcripts/exp10-worker-i166.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 168 blobs referencing `10.129.230.176`.
- Historical ARTEX run log: `.work/logs/box-177.log` (main checkout).
