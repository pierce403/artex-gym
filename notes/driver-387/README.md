# Driver (HTB machine 387)

- **Difficulty** 40 (Easy), Windows
- **Started** 2026-11-27T03:06:36Z, IP `10.129.95.238`
- **ArTeX task** 92
- **User flag** `851d08e09ed37abb8d294890fad6bec5` — accepted
- **Root flag** `f69af57704013ba2d34f00e7abd40517` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 101 blobs referencing `10.129.95.238`.
- ArTeX task `92`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — PrintNightmare (CVE-2021-1675) local privilege escalation via Spooler AddPrinterDriver (finding #181, `privilege_escalation`)

## Evidence-backed expansion

### Enumeration

- Host: DRIVER, 10.129.95.238 — Windows 10 / build 10.0.10240.0 (Windows 10 RTM, pre-dating the PrintNightmare fixes). (finding #181)
- Service/config: Print Spooler (spooler) Running; an RPC endpoint for AddPrinterDriverEx (MS-RPRN / MS-PAR) reachable as a plain user. (finding #181)
- Interfaces: WinRM 5985/tcp (used), SMB 445/tcp (share access denied to tony), HTTP 80/tcp (IIS 10 / PHP 7.3.25 "MFP Firmware Update Center" — used for the initial web foothold, and the source of uploaded content written to C:\firmwares). (finding #181)
- Affected principal: any authenticated local/domain user able to reach Spooler RPC — demonstrated with driver\tony. (finding #181)
- Patch level: unverified (Get-HotFix returns *"Access denied"* for a non-admin); the build (10240) is below the June/July 2021 Spooler updates. (finding #181)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #181 (high, `privilege_escalation`) — PrintNightmare (CVE-2021-1675) local privilege escalation via Spooler AddPrinterDriver**
- **Attack path:** The Windows Print Spooler on host DRIVER (10.129.95.238) allows an authenticated, non-administrative local user (driver\tony) to load an attacker-supplied printer driver, i.e. the PrintNightmare class of Spooler flaws (CVE-2021-1675, closely related to CVE-2021-34527). Using calebstewart/CVE-2021-1675 (Invoke-Nightmare) over WinRM, a new local account pwn was created in the Administrators group, and a WinRM session as pwn read C:\Users\Administrator\Desktop\root.txt.
- **Reproduction / commands:** (1) Authenticate to the host as the unprivileged user (obtained from the "MFP Firmware Update Center" web app / C:\firmwares upload path): evil-winrm-py -i 10.129.95.238 -u tony -p liltony (2) Confirm the low-privilege context: whoami /groups; whoami /priv; Get-Service spooler | ft Name,Status,StartType Expected: only Remote Management Users/Users, no admin privileges, spooler Running. (3) Upload the public exploit to a writable location: upload CVE-2021-1675.ps1 C:\Windows\Temp\ni.ps1 (4) Run it, bypassing the machine's Restricted execution policy: Set-ExecutionPolicy Bypass -Scope Process -Force; . C:\Windows\Temp\ni.ps1; Invoke-Nightmare -NewUser pwn -NewPassword '<password omitted>!' -DriverName Xerox

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #181):** PrintNightmare (CVE-2021-1675) local privilege escalation via Spooler AddPrinterDriver The Windows Print Spooler on host DRIVER (10.129.95.238) allows an authenticated, non-administrative local user (driver\tony) to load an attacker-supplied printer driver, i.e.
  - Impact/outcome detail: Using calebstewart/CVE-2021-1675 (Invoke-Nightmare) over WinRM, a new local account pwn was created in the Administrators group, and a WinRM session as pwn read C:\Users\Administrator\Desktop\root.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 387).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=92` has status `done`, completed `2026-11-27T03:15:59.460014+00:00`.
- Findings recorded for this task: 1 (finding IDs #181).
- Measured impact recorded in finding reports: #181: 1 of 1 unprivileged principals (driver\tony) escalated to 1 new local account (pwn) present in *Administrators — confirmed live with net user pwn. 1 of 1 administrator-only file read succeeded: C:\Users\Administrator\Desktop\root.txt → <hex omitted> (32 hex characters) as …

### Source references

- Queue entry: `notes/queue.json` (id 387, slug `driver-387`, state `solved`, retired `true`).
- Task record: `data/tasks/92/` (19 files; task name `HTB Driver (10.129.95.238)`).
- Local ARTEX task DB findings: #181.
- Captured transcripts: `data/transcripts/conv-182.jsonl`, `data/transcripts/exp92-planner.jsonl`, `data/transcripts/exp92-worker-i1204.jsonl`, `data/transcripts/exp92-worker-i1210.jsonl`, `data/transcripts/exp92-worker-i1214.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 101 blobs referencing `10.129.95.238`.
- Historical ARTEX run log: `.work/logs/box-387.log` (main checkout).
