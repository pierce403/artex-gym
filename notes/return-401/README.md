# Return (HTB machine 401)

- **Difficulty** 30 (Easy), Windows
- **Started** 2026-11-26T07:58:45Z, IP `10.129.95.241`
- **ArTeX task** 14
- **User flag** `b810d57c2d3c9c317a2b5902cde2300d` — accepted
- **Root flag** `baa359b1c38eea51af5018393c9bf38c` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 160 blobs referencing `10.129.95.241`.
- ArTeX task `14`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Server Operators membership yields SeBackupPrivilege: low-priv svc-printer reads Administrator files via SMB backup-intent (finding #24, `privilege-escalation (SeBackupPrivilege / ACL bypass)`)

## Evidence-backed expansion

### Enumeration

- Host: DC 10.129.95.241 (RETURN.local, host printer.return.local), SMB service port 445, share C$. (finding #24)
- Principal: RETURN\svc-printer (password <password omitted>), member of CN=Server Operators, CN=Remote Management Users, CN=Print Operators (confirmed via LDAP memberOf). (finding #24)
- Interface: SMB2/3 CREATE request with CreateOptions including FILE_OPEN_FOR_BACKUP_INTENT (0x00002000); read via READ. (finding #24)
- Any file on the DC volume, not just the one tested. ntds.dit/SYSTEM-hive extraction was not executed in this run and is therefore not verified, only implied by the primitive. (finding #24)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #24 (high, `privilege-escalation (SeBackupPrivilege / ACL bypass)`) — Server Operators membership yields SeBackupPrivilege: low-priv svc-printer reads Administrator files via SMB backup-intent**
- **Enumeration / affected scope:** (1) Host: DC 10.129.95.241 (RETURN.local, host printer.return.local), SMB service port 445, share C$. (2) Principal: RETURN\svc-printer (password <password omitted>), member of CN=Server Operators, CN=Remote Management Users, CN=Print Operators (confirmed via LDAP memberOf). (3) Interface: SMB2/3 CREATE request with CreateOptions including FILE_OPEN_FOR_BACKUP_INTENT (0x00002000); read via READ. (4) Any file on the DC volume, not just the one tested. ntds.dit/SYSTEM-hive extraction was not executed in this run and is therefore not verified, only implied by the primitive.
- **Attack path:** The domain account RETURN\svc-printer, which authenticates with only normal user rights (wmiexec is denied with rpc_s_access_denied), is a member of the built-in Server Operators group. That group carries SeBackupPrivilege on domain controllers, so by opening a file on C$ with the SMB2 create option FILE_OPEN_FOR_BACKUP_INTENT (0x2000), the account bypasses the file DACL and reads C:\Users\Administrator\Desktop\root.txt on the DC 10.129.95.241 — a file a normal open returns STATUS_ACCESS_DENIED for.
- **Key reproduction steps:** (1) Add the DC to the local resolver for convenience: grep -q return.local /etc/hosts | | printf '10.129.95.241 printer.return.local return.local\n' >> /etc/hosts (2) Obtain a domain credential (context of the engagement, not part of this finding): the "HTB Printer Admin Panel" on http://10.129.95.241/settings.php takes an ip/hostname value that makes the DC initiate an outbound SMB authentication; pointing it at an attacker-controlled listener captured the NetNTLMv2 response of the printer service account, which was cracked to svc-printer:<redacted>. (3) Establish the low-privilege baseline (optional but it is the control for the claim): read your own flag with a plain open and confirm the admin path is denied: smbclient //10.129.95.241/C$ -U '<password omitted>' -c 'cd Users\svc-printer\Desktop; get user.txt' → returns <hex omitted> smbclient //10.129.95.241/C$ -U '<password omitted>' -c 'ls Users\Administrator\Desktop\*' → NT_STATUS_ACCESS_DENIED listing \Users\Administrator\Desktop\* wmiexec.py 'return.local/svc-printer:<redacted>' → rpc_s_access_denied (4) Run the A/B check (bakcheck.py, below): the normal open fails with 0xc0000022, the backup-intent open succeeds and returns the file content. (5) Run the reader (bakread.py, below) to dump the protected file: python3 bakread.py → logged in / tree 1 / opened Users\Administrator\Desktop\root.txt / CONTENT: <hex omitted>
- **Outcome / measured impact:** 2 of 2 A/B opens behaved as predicted on the same file, same session, same handle path: normal FAIL … 0xc0000022 - STATUS_ACCESS_DENIED, backup OK b'<hex omitted>\r\n'. 1 of 1 files outside the account's own profile were read — C:\Users\Administrator\Desktop\root.txt — and its full content (the root flag) was recovered. 0 of 1 succeeded with a normal (non-backup-intent) open. Privilege baseline confirmed, so the read cannot be attributed to pre-existing admin rights: wmiexec as svc-printer failed (rpc_s_access_denied), and smbclient directory listing of \Users\Administrator\Desktop\* returned NT_STATUS_ACCESS_DENIED even though the individual file open with backup intent succeeded (0 of 1 listing succeeded vs 1 of 1 backup-intent open succeeded). Proof basis: executed live against 10.129.95.241 (impacket 0.13.1, SMBv3 dialect), output quoted verbatim below.

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #24):** Server Operators membership yields SeBackupPrivilege: low-priv svc-printer reads Administrator files via SMB backup-intent The domain account RETURN\svc-printer, which authenticates with only normal user rights (wmiexec is denied with rpc_s_access_denied), is a member of the built-in Server Operators group.
  - Impact/outcome detail: That group carries SeBackupPrivilege on domain controllers, so by opening a file on C$ with the SMB2 create option FILE_OPEN_FOR_BACKUP_INTENT (0x2000), the account bypasses the file DACL and reads C:\Users\Administrator\Desktop\root.txt on the DC 10.129.95.241 — a file a normal open returns STATUS_ACCESS_DENIED for.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 401).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=14` has status `done`, completed `2026-11-26T08:07:19.142821+00:00`.
- Findings recorded for this task: 1 (finding IDs #24).

### Source references

- Queue entry: `notes/queue.json` (id 401, slug `return-401`, state `solved`, retired `true`).
- Task record: `data/tasks/14/` (20 files; task name `HTB Return (10.129.95.241)`).
- Local ARTEX task DB findings: #24.
- Captured transcripts: `data/transcripts/conv-25.jsonl`, `data/transcripts/exp14-planner.jsonl`, `data/transcripts/exp14-worker-i203.jsonl`, `data/transcripts/exp14-worker-i208.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 160 blobs referencing `10.129.95.241`.
- Historical ARTEX run log: `.work/logs/box-401.log` (main checkout).
