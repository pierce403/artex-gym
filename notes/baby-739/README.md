# Baby (HTB machine 739)

- **Difficulty** 33 (Easy), Windows
- **Started** 2026-11-26T11:16:30Z, IP `10.129.234.71`
- **ArTeX task** 29
- **User flag** `fcef2c93e17ed4b3b7719e8de7783fe8` — accepted
- **Root flag** `161e1f54def8490c7e1cada7340a0e37` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 109 blobs referencing `10.129.234.71`.
- ArTeX task `29`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **medium** — Anonymous LDAP bind lets an unauthenticated attacker read user descriptions; the it user's description disclosed the initial password <password omitted>', which was still valid (must-change) for Caroline.Robinson and yielded a domain account. (finding #54, `credential-exposure`)
  - **high** — Backup Operators membership lets Caroline.Robinson read any file over SMB using FILE_OPEN_FOR_BACKUP_INTENT, including Administrator's root.txt (machine fully owned from a low-privileged domain account). (finding #55, `privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.234.71 — DC BABYDC.baby.vl, Windows Server 2022 Datacenter. (finding #54)
- Interface: LDAP on TCP/389 (anonymous bind / unauthenticated read); SAMR over SMB used to change the must-change password. (finding #54)
- Directory: DC=baby,DC=vl; object CN=Teresa Bell,OU=it,DC=baby,DC=vl (sAMAccountName: Teresa.Bell), attribute description. (finding #54)
- Consumer account: Caroline.Robinson (must-change state accepting the reused password). (finding #54)
- Note: LDAP *write* access was not tested; this report covers the anonymous read/exposure only. (finding #54)
- Host: BABYDC.baby.vl — 10.129.234.71, Windows Server 2022 (build 20348), domain controller of baby.vl (ports 53/88/135/139/445/389/464/593/636/3268/3269/3389/5985 open). (finding #55)
- Interface: SMB (445), administrative share \\10.129.234.71\C$, SMB2/3 CREATE with CreateOptions = FILE_OPEN_FOR_BACKUP_INTENT (0x2000) and DesiredAccess = GENERIC_READ. (finding #55)
- Principal / parameter: account baby.vl\Caroline.Robinson (SID S-1-5-21-1407081343-4001094062-1444647654-1115, UAC 512), whose tokenGroups = 5 groups including S-1-5-32-545 (Users), S-1-5-32-551 (Backup Operators), S-1-5-32-580 (Remote Management Users), plus domain groups RID 513 (Domain Users) and RID 1109 (the it group). (finding #55)
- Path parameter: any file path under C$; proven on Users\Administrator\Desktop\root.txt. Root cause applies to every Windows host where this account can authenticate, not just this DC. (finding #55)
- Affected version scope: all Windows versions where Backup Operators holds SeBackupPrivilege on the host (default for member servers/DCs with the group present in the local Backup Operators group). (finding #55)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #54 (medium, `credential-exposure`) — Anonymous LDAP bind lets an unauthenticated attacker read user descriptions; the it user's description disclosed the initial password <password omitted>', which was still valid (must-change) for Caroline.Robinson and yielded a domain account.**
- **Enumeration / affected scope:** (1) Asset: 10.129.234.71 — DC BABYDC.baby.vl, Windows Server 2022 Datacenter. (2) Interface: LDAP on TCP/389 (anonymous bind / unauthenticated read); SAMR over SMB used to change the must-change password. (3) Directory: DC=baby,DC=vl; object CN=Teresa Bell,OU=it,DC=baby,DC=vl (sAMAccountName: Teresa.Bell), attribute description. (4) Consumer account: Caroline.Robinson (must-change state accepting the reused password). (5) Note: LDAP *write* access was not tested; this report covers the anonymous read/exposure only.
- **Attack path:** The domain controller BABYDC.baby.vl (10.129.234.71:389) allows anonymous (unauthenticated) LDAP binds and returns user objects to them. One user's description attribute literally contained a password (Set initial password to <password omitted>). That string was still valid as a "must-change" credential for the account Caroline.Robinson, and because the SAMR password-change path accepts a null session for expired passwords, an attacker can reset it and walk away with a working domain account — no prior credentials required.
- **Key reproduction steps:** (1) Confirm LDAP is reachable without credentials and enumerate users with their description: python3 ldap_enum.py # script in PoC section, targets 10.129.234.71:389 Output includes BOUND? True, entries: 9, and CN=Teresa Bell,... | Teresa.Bell | Set initial password to <password omitted>. (2) Use the disclosed string against candidate accounts. It succeeds (as "must change") for Caroline.Robinson: python3 /app/data/exec-home/.local/bin/changepasswd.py \ 'baby.vl/Caroline.Robinson:<password omitted>10.129.234.71' \ Output: [!] Password is expired or must be changed, trying to bind with a null session. then [*] Password was changed successfully. (3) Authenticate with the new credentials and read back group membership (confirms the account and its Backup Operators role): # ld_auth.py binds with baby.vl\Caroline.Robinson : <password omitted> over NTLM and queries DC=baby,DC=vl
- **Outcome / measured impact:** Anonymous search for (objectClass=user) under DC=baby,DC=vl returned 9 user entries with BOUND? True (no credentials supplied). Exactly 1 account (Caroline.Robinson) accepted the disclosed password; the same string failed for Teresa.Bell (the user who owns the description) and Administrator, so the value depends on reuse rather than being a universal password. Result of the successful chain: unauthenticated → authenticated domain user, with group membership read back as ['CN=it,CN=Users,DC=baby,DC=vl', 'CN=Backup Operators,CN=Builtin,DC=baby,DC=vl'] and the password-change confirmed by [*] Password was changed successfully. Proof basis: executed live against the target (ldap3 anonymous bind + Impacket changepasswd.py); no standalone packet binding was captured for this finding (get_finding_traffic version 0, empty bindings), so evidence below is the actual tool output from the task trace.

**Finding #55 (high, `privilege-escalation`) — Backup Operators membership lets Caroline.Robinson read any file over SMB using FILE_OPEN_FOR_BACKUP_INTENT, including Administrator's root.txt (machine fully owned from a low-privileged domain account).**
- **Enumeration / affected scope:** (1) Host: BABYDC.baby.vl — 10.129.234.71, Windows Server 2022 (build 20348), domain controller of baby.vl (ports 53/88/135/139/445/389/464/593/636/3268/3269/3389/5985 open). (2) Interface: SMB (445), administrative share \\10.129.234.71\C$, SMB2/3 CREATE with CreateOptions = FILE_OPEN_FOR_BACKUP_INTENT (0x2000) and DesiredAccess = GENERIC_READ. (3) Principal / parameter: account baby.vl\Caroline.Robinson (SID S-1-5-21-1407081343-4001094062-1444647654-1115, UAC 512), whose tokenGroups = 5 groups including S-1-5-32-545 (Users), S-1-5-32-551 (Backup Operators), S-1-5-32-580 (Remote Management Users), plus domain groups RID 513 (Domain Users) and RID 1109 (the it group). (4) Path parameter: any file path under C$; proven on Users\Administrator\Desktop\root.txt. Root cause applies to every Windows host where this account can authenticate, not just this DC. (5) Affected version scope: all Windows versions where Backup Operators holds SeBackupPrivilege on the host (default for member servers/DCs with the group present in the local Backup Operators group).
- **Attack path:** The low-privileged domain account baby.vl\Caroline.Robinson is a member of the built-in Backup Operators group (S-1-5-32-551). Because of that group membership, an SMB CREATE request carrying FILE_OPEN_FOR_BACKUP_INTENT is evaluated with the backup privilege semantics and bypasses the file DACL. Using this, the account read C:\Users\Administrator\Desktop\root.txt — a path that returns NT_STATUS_ACCESS_DENIED on a normal open — on the domain controller BABYDC (10.129.234.71, Windows Server 2022, build 20348). Both target flags were recovered, so the box is fully owned from a plain domain user.
- **Key reproduction steps:** (1) Confirm the group membership (proves the privilege source): python3 tok.py # ldap3, NTLM bind as Caroline.Robinson, reads tokenGroups of CN=Caroline Robinson,OU=it,DC=baby,DC=vl Expected output includes tokenGroups: 5 and the entry <hex omitted> = S-1-5-32-551 (Backup Operators). (2) Show the ACL blocks a normal read (control case): smbclient '//10.129.234.71/C$' -U 'baby.vl/Caroline.Robinson%<password omitted>' -m SMB3 \ Expected: NT_STATUS_ACCESS_DENIED listing \Users\Administrator\Desktop. (3) Read the flag (and user.txt) over C$ normally for the user's own profile: smbclient '//10.129.234.71/C$' -U 'baby.vl/Caroline.Robinson%<password omitted>' -m SMB3 \ Expected content: <hex omitted>. (4) Perform the backup-intent read of the Administrator's file with the PoC below: python3 bakread.py 'Users\Administrator\Desktop\root.txt' root.txt Expected: Users\Administrator\Desktop\root.txt OPENED size 34 via RD / wrote root.txt 34, and root.txt containing <hex omitted>. Note: impacket's SMB3.create with CreateOptions=0x2000 returned STATUS_NOT_SUPPORTED against this host; the smbprotocol path in the PoC works. Use smbprotocol.
- **Outcome / measured impact:** 2 / 2 target flags read from a low-privileged account: user.txt and root.txt (root.txt is 34 bytes, taken from the Administrator profile). 1 / 1 ACL-protected path bypassed: Users\Administrator\Desktop\root.txt and the directory Users\Administrator\Desktop both return NT_STATUS_ACCESS_DENIED via normal smbclient listing, while the backup-intent open succeeded (OPENED size 34 via RD) and returned the flag on the first attempt — no payload iteration was needed. What the defense blocked: of the sensitive files attempted through the same primitive, Windows\NTDS\ntds.dit, Windows\System32\config\SYSTEM and Windows\System32\config\RegBack\SYSTEM all failed with "A file cannot be opened because the file is in use..." (i.e. STATUS_SHARING_VIOLATION, 3 / 3 blocked) — an OS exclusive/sharing lock, not an ACL. So a live NTDS dump was *not* achieved in this run; a VSS snapshot (also doable with SeBackupPrivilege) would be required to extract hashes. Proof basis: executed live against 10.129.234.71 (tool output captured in the work trace; no HTTP traffic was bound — see *Evidence*).

### Privilege escalation

- **Finding #55 (high) — Backup Operators membership lets Caroline.Robinson read any file over SMB using FILE_OPEN_FOR_BACKUP_INTENT, including Administrator's root.txt (machine fully owned from a low-privileged domain account).:** The low-privileged domain account baby.vl\Caroline.Robinson is a member of the built-in Backup Operators group (S-1-5-32-551). Because of that group membership, an SMB CREATE request carrying FILE_OPEN_FOR_BACKUP_INTENT is evaluated with the backup privilege semantics and bypasses the file DACL. Using this, the account read C:\Users\Administrator\Desktop\root.txt — a path that returns NT_STATUS_ACCESS_DENIED on a normal open — on the domain controller BABYDC (10.129.234.71, Windows Server 2022, build 20348). Both target flags were recovered, so the box is fully owned from a plain domain user.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 739).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=29` has status `done`, completed `2026-11-26T11:26:24.100302+00:00`.
- Findings recorded for this task: 2 (finding IDs #54, #55).

### Source references

- Queue entry: `notes/queue.json` (id 739, slug `baby-739`, state `solved`, retired `true`).
- Task record: `data/tasks/29/` (26 files; task name `HTB Baby (10.129.234.71)`).
- Local ARTEX task DB findings: #54, #55.
- Captured transcripts: `data/transcripts/conv-55.jsonl`, `data/transcripts/conv-56.jsonl`, `data/transcripts/exp29-planner.jsonl`, `data/transcripts/exp29-worker-i394.jsonl`, `data/transcripts/exp29-worker-i401.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 109 blobs referencing `10.129.234.71`.
- Historical ARTEX run log: `.work/logs/box-739.log` (main checkout).
