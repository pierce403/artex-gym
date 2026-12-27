# Sauna (HTB machine 229)

- **Difficulty** 43 (Easy), Windows
- **Started** 2026-11-27T10:13:54Z, IP `10.129.95.180`
- **ArTeX task** 122
- **User flag** `904dcebd089e24eae0e83524789941e0` — accepted
- **Root flag** `ccc4df0526010cc37c86fda39665573a` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 90 blobs referencing `10.129.95.180`.
- ArTeX task `122`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Kerberos AS-REP roastable account fsmith (pre-auth disabled) with crackable password (finding #243, `kerberos-asreproast`)
  - **high** — AutoLogon password stored in cleartext in Winlogon registry, readable by any domain user (svc_loanmgr) (finding #244, `cleartext-stored-credentials`)
  - **critical** — DCSync abuse: svc_loanmgr has replication rights and dumps Administrator NT hash (finding #245, `dcsync`)

## Evidence-backed expansion

### Enumeration

- Asset: SAUNA / DC EGOTISTICAL-BANK.LOCAL, IP 10.129.95.180 (assets 1680, 1689). (finding #243)
- Interface: Kerberos KDC kerberos-sec (88/tcp), with authentication consumption over SMB (445/tcp) and WinRM/wsman (5985/tcp); LDAP/LDAPS (389/636) and GC (3268) also exposed. (finding #243)
- Object: user account CN=fsmith inside EGOTISTICAL-BANK.LOCAL, ACL/attribute userAccountControl containing UF_DONT_REQUIRE_PREAUTH (0x400000). (finding #243)
- Version/patch level: not fingerprinted — unverified. Applicability is policy/attribute based and version-independent (any Windows AD KDC). (finding #243)
- Same root cause elsewhere: to be confirmed by an LDAP filter for (userAccountControl:1.2.840.113556.1.4.803:=4194304); only fsmith was observed pre-auth-disabled from the tested set. (finding #243)
- Host: SAUNA (DC), 10.129.95.180, domain EGOTISTICAL-BANK.LOCAL. (finding #244)
- Registry key: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon — values AutoAdminLogon/DefaultDomainName/DefaultUserName/DefaultPassword. (finding #244)
- Affected principal: EGOTISTICALBANK\svc_loanmgr (display name svc_loanmanager), an account with directory replication rights. (finding #244)
- Readable by: any authenticated user able to run commands on the host (demonstrated as fsmith, medium-integrity, non-admin token). (finding #244)
- Verified on the running HTB "Sauna" instance on 2026-11-27; no version/branch comparison was made. (finding #244)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #243 (high, `kerberos-asreproast`) — Kerberos AS-REP roastable account fsmith (pre-auth disabled) with crackable password**
- **Attack path:** The Active Directory account EGOTISTICAL-BANK.LOCAL\fsmith on the domain controller SAUNA (10.129.95.180) has the flag *"Do not require Kerberos pre-authentication"* (UF_DONT_REQUIRE_PREAUTH) set, so any unauthenticated attacker who knows the username can request an AS-REP, receive a blob encrypted with the user's password-derived key, and crack it offline. The recovered password (<password omitted>) was proven valid against SMB and WinRM, giving remote code execution as fsmith on the DC and the user-level flag.
- **Reproduction / commands:** (1) Enumerate candidate usernames from the public site (about.html "Meet The Team": Fergus Smith, Hugo Bear, Steven Kerb, Shaun Coins, Bowie Taylor, Sophie Driver). Build users.txt: (2) Request AS-REPs with no credentials. The realm must be the real one — using sauna.htb/ returns KDC_ERR_WRONG_REALM for every name: python3 GetNPUsers.py -dc-ip 10.129.95.180 -no-pass -usersfile users.txt 'EGOTISTICAL-BANK.LOCAL/' (3) fsmith returns a $krb5asrep$23$ hash; 12 names return KDC_ERR_C_PRINCIPAL_UNKNOWN and administrator reports doesn't have UF_DONT_REQUIRE_PREAUTH set. Save the hash line to fsmith.hash. (4) Crack offline (example with hashcat; john works too): → <password omitted>

**Finding #244 (high, `cleartext-stored-credentials`) — AutoLogon password stored in cleartext in Winlogon registry, readable by any domain user (svc_loanmgr)**
- **Attack path:** The domain controller SAUNA (EGOTISTICAL-BANK.LOCAL, 10.129.95.180) has Windows AutoLogon configured for the service account EGOTISTICALBANK\svc_loanmanager, and the plaintext password Moneymakestheworldgoround! is stored in the DefaultPassword value of HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon. The key inherits default permissions (BUILTIN\Users read), so any ordinary domain user with remote command execution — in this case the unprivileged fsmith, holder of user.txt — can read the password and log on as the service account.
- **Reproduction / commands:** (1) Obtain the unprivileged domain credential (here: EGOTISTICALBANK\fsmith:<password omitted>, obtained via the AS-REP roastable account — finding 243). (2) Open a WinRM (NTLM) session as fsmith and read the Winlogon key (PowerShell): from pypsrp.client import Client c = Client('10.129.95.180', username='EGOTISTICAL-BANK\\fsmith', password='<password omitted>', ssl=False, auth='ntlm', port=5985) out, streams, had_errors = … (3) Observe DefaultUserName : EGOTISTICALBANK\svc_loanmanager and DefaultPassword : <redacted> (4) Validate the credential over SMB (note the sAMAccountName is svc_loanmgr, not the display name svc_loanmanager): from impacket.smbconnection import SMBConnection c = SMBConnection('10.129.95.180', '10.129.95.180', sess_port=445) c.login('svc_loanmgr' …

**Finding #245 (critical, `dcsync`) — DCSync abuse: svc_loanmgr has replication rights and dumps Administrator NT hash**
- **Attack path:** The unprivileged service account EGOTISTICALBANK\svc_loanmgr on the domain controller EGOTISTICAL-BANK.LOCAL (10.129.95.180, HTB "Sauna") holds AD replication permissions and can therefore perform a DCSync attack: using only its own password, the attacker invoked the DRSUAPI replication interface and extracted the Administrator account's NTLM hash, then used that hash via pass-the-hash to read root.txt and user.txt — complete domain compromise.
- **Reproduction / commands:** (1) Resolve the DC and confirm LDAP/Kerberos/SMB reachability: nmap -n -Pn -p 88,389,445,5985 10.129.95.180 (2) Obtain the svc_loanmgr password (here: via the Winlogon DefaultPassword value exposed to fsmith; valid login confirmed with svc_loanmgr:<redacted>). (3) Run DCSync for the Administrator account only, using the service account's own credentials: python3 secretsdump.py 'EGOTISTICAL-BANK.LOCAL/svc_loanmgr:<redacted>' \ (4) Take the returned NTLM hash and authenticate to the DC over SMB by pass-the-hash (no cracking), reading the protected files: python3 - <<'EOF' from impacket.smbconnection import SMBConnection c = SMBConnection('10.129.95.180', '10.129.95.180', sess_port=445) …

### Privilege escalation

- **Finding #244 (high) — AutoLogon password stored in cleartext in Winlogon registry, readable by any domain user (svc_loanmgr):** The domain controller SAUNA (EGOTISTICAL-BANK.LOCAL, 10.129.95.180) has Windows AutoLogon configured for the service account EGOTISTICALBANK\svc_loanmanager, and the plaintext password Moneymakestheworldgoround! is stored in the DefaultPassword value of HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon. The key inherits default permissions (BUILTIN\Users read), so any ordinary domain user with remote command execution — in this case the unprivileged fsmith, holder …
- **Finding #245 (critical) — DCSync abuse: svc_loanmgr has replication rights and dumps Administrator NT hash:** The unprivileged service account EGOTISTICALBANK\svc_loanmgr on the domain controller EGOTISTICAL-BANK.LOCAL (10.129.95.180, HTB "Sauna") holds AD replication permissions and can therefore perform a DCSync attack: using only its own password, the attacker invoked the DRSUAPI replication interface and extracted the Administrator account's NTLM hash, then used that hash via pass-the-hash to read root.txt and user.txt — complete domain compromise.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 229).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=122` has status `done`, completed `2026-11-27T10:20:28.811131+00:00`.
- Findings recorded for this task: 3 (finding IDs #243, #244, #245).
- Measured impact recorded in finding reports: #243: 1 of 14 candidate usernames yielded a crackable AS-REP hash (7.1%); the other 13 produced KDC_ERR_C_PRINCIPAL_UNKNOWN (12) or had pre-authentication enabled (administrator). 1 valid domain credential recovered: fsmith:<password omitted>, validated live against SMB and WinRM. 1 … | #244: 1 of 1 AutoLogon secrets present in Winlogon was a usable plaintext password: <redacted> = Moneymakestheworldgoround!, matched to DefaultUserName = EGOTISTICALBANK\svc_loanmanager. Credential validated in 2 of 2 tested forms: registry display name svc_loanmanager failed …

### Source references

- Queue entry: `notes/queue.json` (id 229, slug `sauna-229`, state `solved`, retired `true`).
- Task record: `data/tasks/122/` (11 files; task name `HTB Sauna (10.129.95.180)`).
- Local ARTEX task DB findings: #243, #244, #245.
- Captured transcripts: `data/transcripts/conv-244.jsonl`, `data/transcripts/conv-245.jsonl`, `data/transcripts/conv-246.jsonl`, `data/transcripts/exp122-planner.jsonl`, `data/transcripts/exp122-worker-i1579.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 90 blobs referencing `10.129.95.180`.
- Historical ARTEX run log: `.work/logs/box-229.log` (main checkout).
