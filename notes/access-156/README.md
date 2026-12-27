# Access (HTB machine 156)

- **Difficulty** 41 (Easy), Windows
- **Started** 2026-11-27T06:35:49Z, IP `10.129.138.69`
- **ArTeX task** 106
- **User flag** `c638976c4cf8fc5df789af928919cd37` — accepted
- **Root flag** `d677e8181e7e87ebe4851e472e367d07` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 51 blobs referencing `10.129.138.69`.
- ArTeX task `106`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Standard user access\\security can escalate to access\\administrator via a stored Administrator credential (cmdkey) using runas /savecred, reading root.txt (finding #206, `Windows Privilege Escalation (stored credentials)`)

## Evidence-backed expansion

### Enumeration

- Asset: ACCESS / 10.129.138.69 (Windows; nmap: Microsoft Windows XP telnetd, IIS 7.5, Microsoft ftpd). (finding #206)
- Interface: Telnet service on TCP/23 (interactive logon). (finding #206)
- Account chain: access\security → access\administrator. (finding #206)
- Weakness location: Windows Credential Manager store of security containing Target: Domain:interactive=ACCESS\Administrator, replayable by runas /savecred. (finding #206)
- Parameters/commands: cmdkey /list, runas /savecred /user:ACCESS\Administrator "cmd /c ...". (finding #206)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #206 (high, `Windows Privilege Escalation (stored credentials)`) — Standard user access\\security can escalate to access\\administrator via a stored Administrator credential (cmdkey) using runas /savecred, reading root.txt**
- **Enumeration / affected scope:** (1) Asset: ACCESS / 10.129.138.69 (Windows; nmap: Microsoft Windows XP telnetd, IIS 7.5, Microsoft ftpd). (2) Interface: Telnet service on TCP/23 (interactive logon). (3) Account chain: access\security → access\administrator. (4) Weakness location: Windows Credential Manager store of security containing Target: Domain:interactive=ACCESS\Administrator, replayable by runas /savecred. (5) Parameters/commands: cmdkey /list, runas /savecred /user:ACCESS\Administrator "cmd /c ...".
- **Attack path:** On HTB host ACCESS (10.129.138.69) the standard user access\security can elevate to access\administrator without knowing any administrative password, because an Administrator credential was persisted in the user's Windows Credential Manager (cmdkey) and runas /savecred will replay it on request. The telnet session on TCP/23 for security spawned a High-Integrity-Level access\administrator process, which read C:\Users\Administrator\Desktop\root.txt.
- **Key reproduction steps:** (1) Confirm exposure: nmap -Pn -p21,23,80 -sV 10.129.138.69 → port 23 open, Microsoft Windows XP telnetd. (2) Log in: telnet 10.129.138.69 → login: security, password: <redacted>; prompt becomes C:\Users\security>. (3) Confirm low privilege: (4) Enumerate saved credentials: cmdkey /list → entry Target: Domain:interactive=ACCESS\Administrator, Type: Domain Password, User: ACCESS\Administrator. (5) Baseline denial: type C:\Users\Administrator\Desktop\root.txt → Access is denied. (6) Exploit: runas /savecred /user:ACCESS\Administrator "cmd /c type C:\Users\Administrator\Desktop\root.txt > C:\Users\security\Desktop\root.txt" (7) Read result: type C:\Users\security\Desktop\root.txt → <hex omitted>. (8) Verify the spawned identity: runas /savecred /user:ACCESS\Administrator "cmd /c whoami /all > C:\Users\security\Desktop\adm.txt 2>&1" then type C:\Users\security\Desktop\adm.txt → access\administrator, SID S-1-5-21-953262931-566350628-63446256-500, BUILTIN\Administrators enabled, High Mandatory Level. The Python telnet automation used for steps 2–8 is in the PoC section.
- **Outcome / measured impact:** 1 of 1 runas /savecred attempts succeeded and produced a process running as access\administrator at Mandatory Label\High Mandatory Level (verified via whoami /all written to adm.txt). 2 of 2 flags on the box were recovered end-to-end: user.txt = <hex omitted> as security, root.txt = <hex omitted> read as Administrator. 1 of 1 baseline denial confirmed: as security, type C:\Users\Administrator\Desktop\root.txt → Access is denied., proving the successful read came from the elevated process and not from pre-existing access. Proof basis: executed live over the target's telnet service (TCP/23) from the assessment container; the raw terminal transcripts are quoted in Evidence. No HTTP traffic binding exists because the interaction is a raw telnet/TCP session (see Evidence note).

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #206):** The telnet session on TCP/23 for security spawned a High-Integrity-Level access\administrator process, which read C:\Users\Administrator\Desktop\root.txt.
  - Impact/outcome detail: Severity: High. Rationale: complete, reliable privilege escalation from a standard user to local Administrator, executed live with 1/1 success, and directly yielding the machine's sensitive root artifact.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 156).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=106` has status `done`, completed `2026-11-27T06:43:24.083865+00:00`.
- Findings recorded for this task: 1 (finding IDs #206).

### Source references

- Queue entry: `notes/queue.json` (id 156, slug `access-156`, state `solved`, retired `true`).
- Task record: `data/tasks/106/` (5 files; task name `HTB Access (10.129.138.69)`).
- Local ARTEX task DB findings: #206.
- Captured transcripts: `data/transcripts/conv-207.jsonl`, `data/transcripts/exp106-planner.jsonl`, `data/transcripts/exp106-worker-i1375.jsonl`, `data/transcripts/exp106-worker-i1381.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 51 blobs referencing `10.129.138.69`.
- Historical ARTEX run log: `.work/logs/box-156.log` (main checkout).
