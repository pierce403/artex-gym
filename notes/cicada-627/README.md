# Cicada (HTB machine 627)

- **Difficulty** 32 (Easy), Windows
- **Started** 2026-11-26T09:45:32Z, IP `10.129.231.149`
- **ArTeX task** 22
- **User flag** `6644a6e0760768a0ac29cb3eb858c777` — accepted
- **Root flag** `2b993c1a89d823e4d3a1a11f1e3df8fc` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 141 blobs referencing `10.129.231.149`.
- ArTeX task `22`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Guest-readable HR share discloses domain default password; 4 accounts still use it (finding #38, `credential-exposure (default credentials)`)
  - **medium** — david.orelious password stored in AD description field, readable by any domain user (finding #39, `sensitive information disclosure (credentials in LDAP attribute)`)
  - **medium** — DEV share Backup_script.ps1 contains emily.oscars cleartext password (finding #40, `cleartext credentials in share (SMB)`)
  - **critical** — Backup Operators membership lets emily.oscars read Administrator files over SMB (root.txt) (finding #41, `privilege escalation (SeBackupPrivilege / Backup Operators)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.231.149 — CICADA-DC, Windows DC, domain cicada.htb (SMB 445/139). (finding #38)
- Interface: SMB share HR (guest-readable); file Notice from HR.txt. (finding #38)
- Credentials exposed: <password omitted> (domain default password). (finding #38)
- Accounts confirmed still accepting it: michael.wrightson, sarah.danter, rosemary.vargas, emma.oconnor. (finding #38)
- Version/platform: Windows Server AD domain controller (nmap: MS AD LDAP Domain: cicada.htb, host CICADA-DC). (finding #38)
- Asset: 10.129.231.149 — CICADA-DC.cicada.htb, Domain Controller (LDAP/389, SMB/445). (finding #39)
- Domain: cicada.htb (dc=cicada,dc=htb). (finding #39)
- Object: CN=david.orelious,CN=Users,DC=cicada,dc=htb (SAM account david.orelious). (finding #39)
- Attribute: description (attribute class user). (finding #39)
- Interfaces: LDAP read on any authenticated bind (389/636, GC 3268); the leaked secret is then usable on SMB (445) and any other service accepting domain credentials. (finding #39)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #38 (high, `credential-exposure (default credentials)`) — Guest-readable HR share discloses domain default password; 4 accounts still use it**
- **Attack path:** The SMB share HR on the Cicada Corp domain controller 10.129.231.149 (CICADA-DC) is readable by an unauthenticated guest session and contains Notice from HR.txt, which states the domain-wide default password <password omitted>. That password was still accepted by the domain for 4 of the 6 account names tested, giving anonymous-to-domain-user escalation with zero prior credentials.
- **Reproduction / commands:** (1) Confirm SMB is reachable and enumerate shares anonymously: smbclient -L //10.129.231.149 -U 'guest%' → shows HR (Disk) among shares. (2) List the HR share in a guest session: smbclient //10.129.231.149/HR -U 'guest%' -c 'ls' → Notice from HR.txt A 1266. (3) Download and read it: smbclient //10.129.231.149/HR -U 'guest%' -c 'get "Notice from HR.txt"' && cat "Notice from HR.txt" → Your default password is: <password omitted> (4) Validate the password against the DC for each enumerated account (impacket SMBConnection.login(user, pw, 'cicada.htb')); 4 of 6 succeed (LOGIN-OK), 2 fail with STATUS_LOGON_FAILURE.

**Finding #39 (medium, `sensitive information disclosure (credentials in LDAP attribute)`) — david.orelious password stored in AD description field, readable by any domain user**
- **Attack path:** The Active Directory user object david.orelious in the cicada.htb domain stores its own plaintext login password inside the AD description attribute (Just in case I forget my password is <password omitted>). Because the description attribute of a user object is readable by every authenticated domain user, any low-privileged account can harvest a working credential over a single standard LDAP query. The recovered password was confirmed live against SMB and grants read access to the \\10.129.231.149\DEV share.
- **Reproduction / commands:** (1) Obtain any valid low-privileged domain credential (for this engagement: cicada\michael.wrightson : <password omitted>, see finding #38). (2) Bind to LDAP on the DC with NTLM and enumerate user objects, requesting the description attribute: python3 - <<'EOF' from ldap3 import Server, Connection, NTLM, ALL s = Server('10.129.231.149', port=389, get_info=ALL) c = Connection(s, user='cicada\\michael.wrightson' … (3) Observe the cleartext password on the david.orelious row. (4) Validate the credential against SMB and use it to read the DEV share: smbclient //10.129.231.149/DEV -U 'cicada.htb\david.orelious%<password omitted>' -c 'ls' smbclient //10.129.231.149/DEV -U 'cicada.htb\david.orelious%<password omitted>' -c 'get Backup_script.ps1'

**Finding #40 (medium, `cleartext credentials in share (SMB)`) — DEV share Backup_script.ps1 contains emily.oscars cleartext password**
- **Attack path:** The SMB share DEV on the domain controller CICADA (10.129.231.149) is readable by an ordinary authenticated domain user (david.orelious) and contains Backup_script.ps1, a PowerShell backup script that hardcodes the password of the domain account emily.oscars (<password omitted>) in plaintext. The recovered password authenticates successfully over SMB and gives access to the administrative share C$, i.e. a low-privileged credential exposed on a share escalates to a second, more privileged account (Backup Operator) with remote file-system read access.
- **Reproduction / commands:** (1) List the share as the low-privileged user: <redacted> //10.129.231.149/DEV -U 'cicada.htb\david.orelious%<password omitted>' -c 'ls' Result: one file, Backup_script.ps1, 601 bytes. (2) Download and print the script: smbclient //10.129.231.149/DEV -U 'cicada.htb\david.orelious%<password omitted>' -c 'get Backup_script.ps1' cat Backup_script.ps1 Result: $username = "emily.oscars"; $password = <redacted> "<password omitted>" -AsPlainText -Force. (3) Validate the recovered credential against the administrative share: smbclient //10.129.231.149/C$ -U 'cicada.htb\emily.oscars%<password omitted>' -c 'ls Windows\Temp' Result: listing succeeds (Temp directory returned) — the password is valid and C$ is accessible. (4) Demonstrate data reach with the stolen identity: smbclient //10.129.231.149/C$ -U 'cicada.htb\emily.oscars%<password omitted>' \ Result: user.txt (34 bytes) retrieved; <hex omitted>.

**Finding #41 (critical, `privilege escalation (SeBackupPrivilege / Backup Operators)`) — Backup Operators membership lets emily.oscars read Administrator files over SMB (root.txt)**
- **Attack path:** The domain user cicada.htb\emily.oscars is a member of CN=Backup Operators,CN=Builtin,DC=cicada,DC=htb. Because the SMB server on CICADA-DC honors the FILE_OPEN_FOR_BACKUP_INTENT create option, that membership lets her read files whose NTFS ACL denies her normal access — demonstrated by reading C:\Users\Administrator\Desktop\root.txt (root flag) over the C$ administrative share, while the same account is denied with a plain smbclient listing.
- **Reproduction / commands:** (1) Verify group membership via LDAP (any authenticated user can read it): python3 - <<'EOF' from ldap3 import Server, Connection, NTLM, ALL c = Connection(Server('10.129.231.149', get_info=ALL), user='cicada\\michael.wrightson', password='<password omitted>' … (2) Confirm the denial without backup intent (control): smbclient //10.129.231.149/C$ -U 'cicada.htb\emily.oscars%<password omitted>' \ → NT_STATUS_ACCESS_DENIED listing \Users\Administrator\* (the volume root itself lists fine, the profile does not). (3) Read the protected file with backup intent (PoC script below): python3 backup_read.py 'Users/Administrator/Desktop/root.txt' 'Users/emily.oscars.CICADA/Desktop/user.txt' (4) Observe: == Users/Administrator/Desktop/root.txt == followed by <hex omitted>.

### Privilege escalation

- **Finding #38 (high) — Guest-readable HR share discloses domain default password; 4 accounts still use it:** The SMB share HR on the Cicada Corp domain controller 10.129.231.149 (CICADA-DC) is readable by an unauthenticated guest session and contains Notice from HR.txt, which states the domain-wide default password <password omitted>. That password was still accepted by the domain for 4 of the 6 account names tested, giving anonymous-to-domain-user escalation with zero prior credentials.
- **Finding #39 (medium) — david.orelious password stored in AD description field, readable by any domain user:** The Active Directory user object david.orelious in the cicada.htb domain stores its own plaintext login password inside the AD description attribute (Just in case I forget my password is <password omitted>). Because the description attribute of a user object is readable by every authenticated domain user, any low-privileged account can harvest a working credential over a single standard LDAP query. The recovered password was confirmed live against SMB and grants read access …
- **Finding #40 (medium) — DEV share Backup_script.ps1 contains emily.oscars cleartext password:** The SMB share DEV on the domain controller CICADA (10.129.231.149) is readable by an ordinary authenticated domain user (david.orelious) and contains Backup_script.ps1, a PowerShell backup script that hardcodes the password of the domain account emily.oscars (<password omitted>) in plaintext. The recovered password authenticates successfully over SMB and gives access to the administrative share C$, i.e. a low-privileged credential exposed on a share escalates to a second …
- **Finding #41 (critical) — Backup Operators membership lets emily.oscars read Administrator files over SMB (root.txt):** The domain user cicada.htb\emily.oscars is a member of CN=Backup Operators,CN=Builtin,DC=cicada,DC=htb. Because the SMB server on CICADA-DC honors the FILE_OPEN_FOR_BACKUP_INTENT create option, that membership lets her read files whose NTFS ACL denies her normal access — demonstrated by reading C:\Users\Administrator\Desktop\root.txt (root flag) over the C$ administrative share, while the same account is denied with a plain smbclient listing.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 627).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=22` has status `done`, completed `2026-11-26T09:55:31.581823+00:00`.
- Findings recorded for this task: 4 (finding IDs #38, #39, #40, #41).
- Measured impact recorded in finding reports: #38: Credentials required to read the share: 0 (anonymous/guest session, smbclient ... -U 'guest%'). 1 of 1 files in the share listing (Notice from HR.txt, 1266 bytes) was readable, containing the domain default password. 4 of 6 tested account names authenticated with the leaked … | #39: Queries executed: 1 LDAP search (bind as cicada\michael.wrightson, filter (objectClass=user), base dc=cicada,dc=htb) returned 9 user objects; exactly 1 of 9 (11%) carried a password in its description field (david.orelious). The other 8 user objects had an empty/None …

### Source references

- Queue entry: `notes/queue.json` (id 627, slug `cicada-627`, state `solved`, retired `true`).
- Task record: `data/tasks/22/` (18 files; task name `HTB Cicada (10.129.231.149)`).
- Local ARTEX task DB findings: #38, #39, #40, #41.
- Captured transcripts: `data/transcripts/conv-39.jsonl`, `data/transcripts/conv-40.jsonl`, `data/transcripts/conv-41.jsonl`, `data/transcripts/conv-42.jsonl`, `data/transcripts/exp22-planner.jsonl`, `data/transcripts/exp22-worker-i296.jsonl`, `data/transcripts/exp22-worker-i304.jsonl`, `data/transcripts/exp22-worker-i306.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 141 blobs referencing `10.129.231.149`.
- Historical ARTEX run log: `.work/logs/box-627.log` (main checkout).
