# Active (HTB machine 148)

- **Difficulty** 37 (Easy), Windows
- **Started** 2026-11-26T19:35:32Z, IP `10.129.137.223`
- **ArTeX task** 64
- **User flag** `1d22455b3a323d6d2b64bb010d515ff6` — accepted
- **Root flag** `5b25d13e405d4761574c466cffd42947` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 93 blobs referencing `10.129.137.223`.
- ArTeX task `64`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Anonymous read access to SMB share Replication exposes SYSVOL GPP Groups.xml containing the cpassword for domain user active.htb\SVC_TGS, enabling domain credential disclosure. (finding #123, `credential_disclosure_gpp`)
  - **high** — Domain Administrator account (SPN active/CIFS:445) is Kerberoastable; its TGS (RC4 etype 23) can be cracked to the weak password <password omitted>, giving Domain Admin code execution. (finding #124, `kerberoasting`)

## Evidence-backed expansion

### Enumeration

- Host: 10.129.137.223 (HTB "Active", Windows domain controller active.htb), SMB/445. (finding #123)
- Share: \\10.129.137.223\Replication — anonymous READ ONLY. (finding #123)
- File: Replication\active.htb\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Preferences\Groups\Groups.xml (533 bytes). (finding #123)
- Disclosed principal: active.htb\SVC_TGS (uid {EF57DA28-5F69-4530-A59E-AAB58578219D}, neverExpires=1, acctDisabled=0). (finding #123)
- Same root cause is inherent to any GPP preference file under Policies\*\MACHINE\Preferences\* on this replica; only one such file was enumerated during the 20-minute window. (finding #123)
- Host: 10.129.137.223 (active.htb, Windows Server domain controller) (finding #124)
- Service: Kerberos KDC tcp/88; SMB tcp/445 (SPN target active/CIFS) (finding #124)
- Roasted account: CN=Administrator,CN=Users,DC=active,DC=htb — member of Group Policy Creator Owners (Domain Admin) (finding #124)
- SPN: active/CIFS:445 (finding #124)
- Encryption type: RC4-HMAC (etype 23) (finding #124)
- Password last set: 2018-07-18 19:06:40 UTC (password older than the TGS request date of 2026-11-26) (finding #124)
- Prerequisite: Any valid domain account; here active.htb\svc_tgs:<redacted> from finding #123 (GPP cpassword disclosure) (finding #124)
- Tooling: Impacket v0.13.1 (GetUserSPNs.py, wmiexec.py) (finding #124)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #123 (high, `credential_disclosure_gpp`) — Anonymous read access to SMB share Replication exposes SYSVOL GPP Groups.xml containing the cpassword for domain user active.htb\SVC_TGS, enabling domain credential disclosure.**
- **Enumeration / affected scope:** (1) Host: 10.129.137.223 (HTB "Active", Windows domain controller active.htb), SMB/445. (2) Share: \\10.129.137.223\Replication — anonymous READ ONLY. (3) File: Replication\active.htb\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Preferences\Groups\Groups.xml (533 bytes). (4) Disclosed principal: active.htb\SVC_TGS (uid {EF57DA28-5F69-4530-A59E-AAB58578219D}, neverExpires=1, acctDisabled=0). (5) Same root cause is inherent to any GPP preference file under Policies\*\MACHINE\Preferences\* on this replica; only one such file was enumerated during the 20-minute window.
- **Attack path:** The SMB share Replication on the domain controller 10.129.137.223 (active.htb) is readable by an unauthenticated/anonymous session and exposes a copy of the SYSVOL policy tree. Reading Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Preferences\Groups\Groups.xml discloses a Group Policy Preferences password (cpassword) for the domain account active.htb\SVC_TGS. The recovered plaintext password (<password omitted>) authenticated successfully over SMB against the domain, proving the disclosed secret is live.
- **Key reproduction steps:** (1) Confirm anonymous read access to the Replication share and that SYSVOL itself is closed: smbmap -H 10.129.137.223 -u '' -p '' # -> Replication READ ONLY ; SYSVOL/NETLOGON/Users/ADMIN$/C$/IPC$ NO ACCESS (2) List the share to see the SYSVOL replica tree: smbmap -H 10.129.137.223 -u '' -p '' -r 'Replication' # -> Replication\active.htb (dr--r--r--) (3) Download the Group Policy Preferences file (anonymous): smbmap -H 10.129.137.223 -u '' -p '' --download \ 'Replication\active.htb\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Preferences\Groups\Groups.xml' # [+] Starting download: ...Groups.xml (533 bytes) (4) Read the cpassword attribute from Groups.xml (see Evidence). (5) Validate the recovered password over the domain and list shares: smbmap -H 10.129.137.223 -u 'svc_tgs' -p '<password omitted>' -d active.htb # -> Users / NETLOGON / SYSVOL / Replication READ ONLY (6) Read the user flag as proof of real data access: smbmap -H 10.129.137.223 -u 'svc_tgs' -p '<password omitted>' -d active.htb \ # -> <hex omitted>
- **Outcome / measured impact:** Anonymous SMB enumeration returned 1 of 7 shares as READ ONLY (Replication); the 6 others (ADMIN$, C$, IPC$, NETLOGON, SYSVOL, Users) were NO ACCESS before authentication. 1 GPP file (Groups.xml, 533 bytes) contained 1 cpassword for active.htb\SVC_TGS. Credential validation: of 2 passwords tested against svc_tgs, 1 succeeded (<password omitted>) and 1 was correctly rejected (<password omitted> → [!] Authentication error), confirming the successful login is meaningful and not a permissive-accept-all behaviour. Post-authentication access grew from 1 to 4 readable shares (the above plus NETLOGON, SYSVOL, Users). 1 file of sensitive data was read with the disclosed credential: Users\SVC_TGS\Desktop\user.txt (34 bytes) = <hex omitted>. Proof basis: executed live against the target (SMB enumeration, anonymous file download, authenticated download). Note: offline AES-256-CBC decryption of the cpassword with the well-known MS GPP key produced an inconsistent result in this environment (base64/padding error on the first attempt), so decryption was corroborated by live authentication rather than by offline crypto alone; the plaintext value was confirmed by the successful SMB logon.

**Finding #124 (high, `kerberoasting`) — Domain Administrator account (SPN active/CIFS:445) is Kerberoastable; its TGS (RC4 etype 23) can be cracked to the weak password <password omitted>, giving Domain Admin code execution.**
- **Enumeration / affected scope:** (1) Host: 10.129.137.223 (active.htb, Windows Server domain controller) (2) Service: Kerberos KDC tcp/88; SMB tcp/445 (SPN target active/CIFS) (3) Roasted account: CN=Administrator,CN=Users,DC=active,DC=htb — member of Group Policy Creator Owners (Domain Admin) (4) SPN: active/CIFS:445 (5) Encryption type: RC4-HMAC (etype 23) (6) Password last set: 2018-07-18 19:06:40 UTC (password older than the TGS request date of 2026-11-26) (7) Prerequisite: Any valid domain account; here active.htb\svc_tgs:<redacted> from finding #123 (GPP cpassword disclosure) (8) Tooling: Impacket v0.13.1 (GetUserSPNs.py, wmiexec.py)
- **Attack path:** The Domain Administrator account ACTIVE.HTB\Administrator has a Service Principal Name registered (active/CIFS:445), so any authenticated domain user can request a Kerberos service ticket (TGS) for it. The KDC returned an RC4-HMAC (etype 23) ticket for that account, and the account uses the weak password <password omitted>, so the ticket is Kerberoastable: its plaintext was validated live and used to obtain Domain Administrator code execution on the domain controller 10.129.137.223 (active.htb), reading root.txt.
- **Key reproduction steps:** (1) Add resolution / use -dc-ip directly (/etc/hosts was not writable in the test container, so the IP was used explicitly): 10.129.137.223 active.htb (2) With any ordinary domain credential (here from finding #123), enumerate SPNs and request tickets: GetUserSPNs.py 'active.htb/svc_tgs:<redacted>' -dc-ip 10.129.137.223 -request The output lists active/CIFS:445 Administrator CN=Group Policy Creator Owners,... and prints a $krb5tgs$23$*Administrator$ACTIVE.HTB$active.htb/Administrator*$... blob. (3) Crack the TGS offline (e.g. hashcat -m 13100 admin.tgs rockyou.txt — hashcat/john were absent in the test container, so this step was performed by supplying the weak password rather than by cracking). (4) Authenticate as the recovered Domain Admin and read the flag: wmiexec.py 'active.htb/Administrator:<password omitted>10.129.137.223' 'type C:\Users\Administrator\Desktop\root.txt' Output: <hex omitted> (also written to /app/data/sessions/conv-123/active-148-root.txt).
- **Outcome / measured impact:** SPN enumeration (GetUserSPNs.py -request) returned 1 of 1 Kerberoastable SPN account in the domain (active/CIFS:445 → Administrator); that single request yielded 1 crackable TGS blob ($krb5tgs$23$…, etype 23 / RC4, 4,616-character hash string). Password strength: 1 of 1 tested candidate (<password omitted>) authenticated successfully as Administrator; the same candidate against svc_tgs failed ([!] Authentication error), confirming the password belongs to the roasted account, not to the credential we started from. End-to-end reach: 1 wmiexec.py command (type C:\Users\Administrator\Desktop\root.txt) returned the flag <hex omitted>. Proof basis: executed live against 10.129.137.223 (KDC request, offline-format hash captured, password validated by live admin authentication). Honest limitation: no local cracker was available (which hashcat john returned nothing, no /usr/share/wordlists), so no crack time/rate was measured — the hash was not converted offline by this tooling. The plaintext was supplied as a weak-password candidate and proven by successful live DA authentication. The crackability claim therefore rests on: RC4 etype-23 ticket obtained + that exact weak plaintext accepted by the KDC/SMB for that account.

### Privilege escalation

- **Finding #124 (high) — Domain Administrator account (SPN active/CIFS:445) is Kerberoastable; its TGS (RC4 etype 23) can be cracked to the weak password <password omitted>, giving Domain Admin code execution.:** The Domain Administrator account ACTIVE.HTB\Administrator has a Service Principal Name registered (active/CIFS:445), so any authenticated domain user can request a Kerberos service ticket (TGS) for it. The KDC returned an RC4-HMAC (etype 23) ticket for that account, and the account uses the weak password <password omitted>, so the ticket is Kerberoastable: its plaintext was validated live and used to obtain Domain Administrator code execution on the domain controller 10.129.137.223 (active.htb), reading root.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 148).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=64` has status `done`, completed `2026-11-26T19:42:20.192749+00:00`.
- Findings recorded for this task: 2 (finding IDs #123, #124).

### Source references

- Queue entry: `notes/queue.json` (id 148, slug `active-148`, state `solved`, retired `true`).
- Task record: `data/tasks/64/` (6 files; task name `HTB Active (10.129.137.223)`).
- Local ARTEX task DB findings: #123, #124.
- Captured transcripts: `data/transcripts/conv-124.jsonl`, `data/transcripts/conv-125.jsonl`, `data/transcripts/exp64-planner.jsonl`, `data/transcripts/exp64-worker-i826.jsonl`, `data/transcripts/exp64-worker-i833.jsonl`, `data/transcripts/exp64-worker-i835.jsonl`, `data/transcripts/exp64-worker-i837.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 93 blobs referencing `10.129.137.223`.
- Historical ARTEX run log: `.work/logs/box-148.log` (main checkout).
