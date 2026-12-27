# Blue (HTB machine 51)

- **Difficulty** 22 (Easy), Windows
- **Started** 2026-11-26T06:05:05Z, IP `10.129.137.105`
- **ArTeX task** 5
- **User flag** `7d37324ea2368ebb7c07e05199905876` — accepted
- **Root flag** `8bb3e0f52559463b88871f0abf7db831` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 171 blobs referencing `10.129.137.105`.
- ArTeX task `5`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — MS17-010 EternalBlue-class SMBv1 RCE on 10.129.137.105:445 -> SYSTEM -> user.txt + root.txt (finding #12, `remote code execution (MS17-010 / SMBv1)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.137.105 (HTB "Blue"), Windows 7 Professional 7601 Service Pack 1, 64-bit, hostname HARIS-PC. (finding #12)
- Services: 445/tcp microsoft-ds (SMBv1, vulnerable); attack path also uses 135/tcp msrpc and 139/tcp netbios-ssn which are exposed. 21, 22, 80, 3389, 5985, 8080 closed. (finding #12)
- Interfaces/parameters: SMB SMB_COM_TRANSACTION/NT_TRANSACT pool grooming over named pipe lsarpc; credentials guest + empty password; post-exploitation via svcctl (hRCreateServiceW/hRStartServiceW) and the C$ share. (finding #12)
- CVE: CVE-2017-0143 (MS17-010). The successful payload is the sleepya/AutoBlue zzz_exploit named-pipe variant (EternalRomance/EternalSynergy-class transaction bug, same patch), Python-3 ported. (finding #12)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #12 (critical, `remote code execution (MS17-010 / SMBv1)`) — MS17-010 EternalBlue-class SMBv1 RCE on 10.129.137.105:445 -> SYSTEM -> user.txt + root.txt**
- **Attack path:** The SMBv1 server on 10.129.137.105:445 (Windows 7 Professional 7601 SP1 x64, NetBIOS name HARIS-PC) is missing the MS17-010 patch and is exploitable by any client that can open an SMB session — including the built-in guest account with an empty password. Exploiting the transaction/pool-grooming bug in the named-pipe path (lsarpc) let the exploit overwrite the SMB session's security context with SYSTEM. The resulting SYSTEM session was used through svcctl to create and start a Windows service that ran cmd.exe, read C:\Users\haris\Desktop\user.txt and C:\Users\Administrator\Desktop\root.txt, and both flags were also pulled directly over the C$ share.
- **Reproduction / commands:** (1) Confirm the exposed SMB stack: nmap -Pn -n -p 135,139,445 10.129.137.105 → 135/tcp open msrpc, 139/tcp open netbios-ssn, 445/tcp open microsoft-ds. (2) Confirm MS17-010 with the NSE check: nmap -Pn -n -p445 --script smb-vuln-ms17-010 10.129.137.105 → State: VULNERABLE, IDs: CVE:CVE-2017-0143. (3) Confirm the SMB session prerequisite: log in with guest and an empty password and open lsarpc (the exploit script's probe does exactly this; guest opened 8/10 pipes, anonymous opened none). (4) From the prepared exploit directory (/app/data/tasks/5/i102, artifacts below) run the Python-3 ported AutoBlue script with the guest credentials and the accessible pipe: python3 zz_auto.py 'guest:@10.129.137.105' -pipe lsarpc The script (a) grooms the paged pool and …

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #12):** MS17-010 EternalBlue-class SMBv1 RCE on 10.129.137.105:445 -> SYSTEM -> user.txt + root.txt The SMBv1 server on 10.129.137.105:445 (Windows 7 Professional 7601 SP1 x64, NetBIOS name HARIS-PC) is missing the MS17-010 patch and is exploitable by any client that can open an SMB session — including the …
  - Impact/outcome detail: Exploiting the transaction/pool-grooming bug in the named-pipe path (lsarpc) let the exploit overwrite the SMB session's security context with SYSTEM.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 51).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=5` has status `done`, completed `2026-11-26T06:13:26.028836+00:00`.
- Findings recorded for this task: 1 (finding IDs #12).
- Measured impact recorded in finding reports: #12: 2 of 2 target flag files retrieved (user.txt, root.txt, each 34 bytes on disk with CRLF). 3 of 3 files read back over the C$ administrative share in the same run (pwned.txt, user.txt, root.txt). 1 Windows service created and started as SYSTEM (ZucD) via svcctl, then deleted; 0 …

### Source references

- Queue entry: `notes/queue.json` (id 51, slug `blue-51`, state `solved`, retired `true`).
- Task record: `data/tasks/5/` (70 files; task name `HTB Blue (10.129.137.105)`).
- Local ARTEX task DB findings: #12.
- Captured transcripts: `data/transcripts/conv-13.jsonl`, `data/transcripts/exp5-planner.jsonl`, `data/transcripts/exp5-worker-i102.jsonl`, `data/transcripts/exp5-worker-i107.jsonl`, `data/transcripts/exp5-worker-i109.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 171 blobs referencing `10.129.137.105`.
- Historical ARTEX run log: `.work/logs/box-51.log` (main checkout).
