# Breach (HTB machine 766)

- **Difficulty** 37 (Medium), Windows
- **Started** 2026-12-26T22:34:42Z, IP `10.129.160.192`
- **ArTeX task** 158
- **User flag** `55d33e52bc5fa7a687b9f0dcfa103dda` — accepted
- **Root flag** `fc98f418f94f8cdb9a30ef026fe64345` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261226T213525Z-3a6ce8cb` — 126 blobs referencing `10.129.160.192`.
- ArTeX task `158`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Kerberoastable svc_mssql with weak password -> forged Silver Ticket -> MSSQL sysadmin RCE -> SYSTEM (finding #310, `kerberos-silver-ticket`)
  - **medium** — Weak domain user password julia.wong:<password omitted> grants SMB access to user.txt and full LDAP enumeration (finding #311, `weak-credentials`)

## Evidence-backed expansion

### Enumeration

- Host / DC: 10.129.160.192 — BREACHDC.breach.vl (Windows Server 2022 Datacenter) (finding #310)
- Domain / SID: breach.vl — S-1-5-21-2330692793-3312915120-706255856 (finding #310)
- SQL instance: BREACHDC\SQLEXPRESS, Microsoft SQL Server 2019 RTM (15.0.2000), TCP 1433 (finding #310)
- Service account: svc_mssql (SPN MSSQLSvc/breachdc.breach.vl:1433), password <password omitted>, NT hash <hex omitted> (finding #310)
- Impersonated identity: Administrator (RID 500), Domain Admins / Enterprise Admins / Schema Admins member (finding #310)
- Identities/constraints: Ticket rejected unless SPN includes :1433 and -user-id 500 was used (finding #310)
- Pre-requisite: Finding #311 (julia.wong:<password omitted>) for LDAP read of the SPN; also obtainable via classic Kerberoasting of the SPN (finding #310)
- Host: 10.129.160.192 / breachdc.breach.vl / breach.vl (Windows Server 2022 Datacenter DC) (finding #311)
- Services: TCP/445 SMB, TCP/389 LDAP (NTLM) (finding #311)
- Vulnerable account: BREACH\julia.wong (member of staff and Print Operators) (finding #311)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #310 (critical, `kerberos-silver-ticket`) — Kerberoastable svc_mssql with weak password -> forged Silver Ticket -> MSSQL sysadmin RCE -> SYSTEM**
- **Attack path:** The domain controller BREACHDC.breach.vl (10.129.160.192, Windows Server 2022, domain breach.vl) exposes a SQL Server 2019 instance (BREACHDC\SQLEXPRESS, port 1433) whose service account svc_mssql has the SPN MSSQLSvc/breachdc.breach.vl:1433 and the weak password <password omitted>. Knowing the account's NT hash (<hex omitted>), an attacker can forge a Kerberos Silver Ticket for the MSSQL SPN that impersonates Administrator (RID 500 + domain-admin group SIDs) in the PAC. MSSQL accepts the ticket as BREACH\Administrator with sysadmin role, xp_cmdshell yields code execution as breach\svc_mssql, and GodPotato (SeImpersonate) escalates to NT AUTHORITY\SYSTEM, giving read access to the …
- **Reproduction / commands:** (1) Enumerate the domain and the SPN (e.g. LDAP as the domain user from finding #311, or a Kerberoast TGS request): python3 - <<'EOF' from ldap3 import Server, Connection s = Server('10.129.160.192', port=389) c = Connection(s, user='BREACH\\julia.wong' … (2) Validate the weak password <password omitted> (e.g. SMB logon svc_mssql:<redacted> → LOGIN OK). (3) Derive the NT hash (needed to sign the Silver Ticket): python3 -c "from impacket import ntlm; print(ntlm.compute_nthash('<password omitted>').hex())" # -> <hex omitted> (4) Forge the Silver Ticket impersonating Administrator (RID 500) for the MSSQL SPN: python3 ticketer.py -spn "MSSQLSvc/breachdc.breach.vl:1433" \ # -> saving/updating ticket in Administrator.ccache

**Finding #311 (medium, `weak-credentials`) — Weak domain user password julia.wong:<password omitted> grants SMB access to user.txt and full LDAP enumeration**
- **Attack path:** The domain controller BREACHDC.breach.vl (10.129.160.192, Windows Server 2022 Datacenter, domain breach.vl) hosts a domain user account BREACH\julia.wong protected by the weak, guessable password <password omitted>. The credential authenticates live over SMB (NTLM) and LDAP (NTLM bind), yielding read access to the user flag at \\10.129.160.192\share\transfer\julia.wong\user.txt and full domain LDAP enumeration, which reveals the kerberoastable svc_mssql SPN (MSSQLSvc/breachdc.breach.vl:1433) that drives the privilege-escalation chain. > Evidence basis: executed-live. No HTTP traffic was captured for this finding (protocols involved are SMB/445 and LDAP/389, non-HTTP); standalone finding 311 …
- **Reproduction / commands:** (1) Point name resolution at the target (the container /etc/hosts is writable, no HTB DNS): echo "10.129.160.192 breachdc.breach.vl breach.vl" >> /etc/hosts (2) Validate the SMB credential and list shares (use --noproxy '*'/unset proxy env): from impacket.smbconnection import SMBConnection c = SMBConnection('10.129.160.192', '10.129.160.192', sess_port=445, timeout=10) c.login('julia.wong', '<password omitted>', 'BREACH') # … (3) Read the user flag from the share share: smbclient.register_session("10.129.160.192", username=r"BREACH\julia.wong", password="<password omitted>", port=445) print(smbclient.listdir(r"\\10.129.160.192\share\transfer\julia.wong")) with … (4) Bind to LDAP with NTLM and enumerate users/SPNs: from ldap3 import Server, Connection, ALL s = Server('10.129.160.192', port=389, get_info=ALL) c = Connection(s, user='BREACH\\julia.wong', password='<password omitted>', authentication='NTLM', auto_bind=True) …

### Privilege escalation

- **Finding #310 (critical) — Kerberoastable svc_mssql with weak password -> forged Silver Ticket -> MSSQL sysadmin RCE -> SYSTEM:** The domain controller BREACHDC.breach.vl (10.129.160.192, Windows Server 2022, domain breach.vl) exposes a SQL Server 2019 instance (BREACHDC\SQLEXPRESS, port 1433) whose service account svc_mssql has the SPN MSSQLSvc/breachdc.breach.vl:1433 and the weak password <password omitted>. Knowing the account's NT hash (<hex omitted>), an attacker can forge a Kerberos Silver Ticket for the MSSQL SPN that impersonates Administrator (RID 500 + domain-admin group SIDs) in the PAC. …
- **Finding #311 (medium) — Weak domain user password julia.wong:<password omitted> grants SMB access to user.txt and full LDAP enumeration:** The domain controller BREACHDC.breach.vl (10.129.160.192, Windows Server 2022 Datacenter, domain breach.vl) hosts a domain user account BREACH\julia.wong protected by the weak, guessable password <password omitted>. The credential authenticates live over SMB (NTLM) and LDAP (NTLM bind), yielding read access to the user flag at \\10.129.160.192\share\transfer\julia.wong\user.txt and full domain LDAP enumeration, which reveals the kerberoastable svc_mssql SPN …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 766).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=158` has status `done`, completed `2026-12-26T22:44:56.354914+00:00`.
- Findings recorded for this task: 2 (finding IDs #310, #311).
- Measured impact recorded in finding reports: #310: Born from 1 target service account (svc_mssql with 1 SPN) and 1 guessed password (<password omitted>): the password was validated on 1/1 SMB logon attempt, and its NT hash (independently recomputed locally: impacket.ntlm.compute_nthash('<password omitted>') = <hex omitted>) … | #311: Credential validation: 1 of 1 tested julia.wong password pairs (<password omitted>) authenticated over SMB; the same credential bound over LDAP NTLM with bound: True. Both protocols accepted the password. SMB exposure: 7 shares enumerated (ADMIN$, C$, IPC$, NETLOGON, share …

### Source references

- Queue entry: `notes/queue.json` (id 766, slug `breach-766`, state `solved`, retired `true`).
- Task record: `data/tasks/158/` (19 files; task name `HTB Breach (10.129.160.192)`).
- Local ARTEX task DB findings: #310, #311.
- Captured transcripts: `data/transcripts/conv-311.jsonl`, `data/transcripts/conv-312.jsonl`, `data/transcripts/exp158-planner.jsonl`, `data/transcripts/exp158-worker-i1996.jsonl`, `data/transcripts/exp158-worker-i2002.jsonl`, `data/transcripts/exp158-worker-i2005.jsonl`.
- Collector LLM blobs: run `20261226T213525Z-3a6ce8cb` — 126 blobs referencing `10.129.160.192`.
