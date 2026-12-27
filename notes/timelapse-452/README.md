# Timelapse (HTB machine 452)

- **Difficulty** 39 (Easy), Windows
- **Started** 2026-11-27T02:49:02Z, IP `10.129.227.113`
- **ArTeX task** 90
- **User flag** `634e6a2eb5feaacd5e171369e43a18de` — accepted
- **Root flag** `1687bff4436d6163414802666da6de39` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 127 blobs referencing `10.129.227.113`.
- ArTeX task `90`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Guest-readable SMB share 'Shares/Dev' exposes a weakly-encrypted backup (winrm_backup.zip, password 'supremelegacy') containing the WinRM client certificate … (finding #177, `credential-exposure`)
  - **critical** — Plaintext svc_deploy credentials stored in legacyy's PowerShell PSReadLine history, combined with svc_deploy's LAPS_Readers permission, let an attacker read … (finding #178, `privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.227.113 — dc01.timelapse.htb, Windows Server Active Directory domain controller (timelapse.htb). (finding #177)
- Interface: SMB (445/tcp) — share Shares, path Shares\Dev\winrm_backup.zip; and WinRM over TLS (5986/tcp, /wsman). (finding #177)
- Credential artifact: legacyy_dev_auth.pfx (cert subject CN=Legacyy, SAN othername: UPN::legacyy@timelapse.htb), valid 2021-10-25 → 2031-10-25. (finding #177)
- Account exposed: TIMELAPSE\legacyy (domain user). (finding #177)
- Note: plain WinRM 5985 was filtered from the tester's position; only 5986 (TLS) was reachable, so a client certificate is genuinely required, not optional. (finding #177)
- Host: DC01 / 10.129.227.113 / dc01.timelapse.htb (Windows Server, domain controller for timelapse.htb). (finding #178)
- Interfaces: WinRM over TLS 5986 (used for all post-auth steps); SMB 445 (guest enumeration, stage 0); LDAP/Kerberos 88/389/636/3268/3269 present; 5985 filtered. (finding #178)
- Accounts affected: timelapse\legacyy (history file at C:\Users\legacyy\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt), timelapse\svc_deploy (LAPS read delegation), DC01 local Administrator (LAPS-managed password). (finding #178)
- SMB shares observed: \\10.129.227.113\Shares\Dev\winrm_backup.zip (2611 bytes) and \\10.129.227.113\Shares\HelpDesk\ (LAPS.x64.msi, LAPS_Datasheet.docx, LAPS_OperationsGuide.docx, LAPS_TechnicalSpecification.docx — confirms LAPS is deployed and documented on this host). (finding #178)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #177 (high, `credential-exposure`) — Guest-readable SMB share 'Shares/Dev' exposes a weakly-encrypted backup (winrm_backup.zip, password 'supremelegacy') containing the WinRM client certificate for user legacyy …**
- **Attack path:** The SMB share \\10.129.227.113\Shares is readable with a guest/null session and exposes Dev\winrm_backup.zip, a password-protected archive (password supremelegacy) that bundles the WinRM client certificate of the domain user legacyy (legacyy_dev_auth.pfx). The PFX is protected only by a weak, guessable password (thuglegacy) and uses legacy <token omitted>. Extracting the certificate/key and authenticating with it over TLS WinRM (5986) yields an authenticated PowerShell session as timelapse\legacyy, from which user.txt was read end-to-end.
- **Reproduction / commands:** (1) Enumerate SMB with a guest/null session and list the world-readable share: smbmap -H 10.129.227.113 -u guest -p '' -r Shares smbmap -H 10.129.227.113 -u guest -p '' -r 'Shares/Dev' (2) Download the backup archive: smbmap -H 10.129.227.113 -u guest -p '' --download 'Shares/Dev/winrm_backup.zip' (3) Recover the zip password (supremelegacy) with a short wordlist, then extract: unzip -o -P supremelegacy winrm_backup.zip → legacyy_dev_auth.pfx (4) Recover the PFX password (thuglegacy) and export cert and key: openssl pkcs12 -in legacyy_dev_auth.pfx -clcerts -nokeys -passin pass:<redacted> -out cert.pem openssl pkcs12 -in legacyy_dev_auth.pfx -nocerts -nodes -passin pass:<redacted> -out key.pem

**Finding #178 (critical, `privilege-escalation`) — Plaintext svc_deploy credentials stored in legacyy's PowerShell PSReadLine history, combined with svc_deploy's LAPS_Readers permission, let an attacker read the DC01 local …**
- **Attack path:** On the domain controller DC01 (10.129.227.113, dc01.timelapse.htb, domain timelapse.htb) the PowerShell readline history of the service account owner timelapse\legacyy contains the plaintext password of the LAPS-delegated service account svc_deploy; that account can read the LAPS attribute ms-mcs-admpwd of DC01, which yields the local Administrator password and full Domain Administrator access to the host (root.txt).
- **Reproduction / commands:** (1) Enumerate and pull the backup from the guest-readable share: smbclient //10.129.227.113/Shares -N -m SMB3 -c 'recurse; ls' smbmap -H 10.129.227.113 -u guest -p '' --download 'Shares/Dev/winrm_backup.zip' (2) Crack/open the ZIP (winrm_backup.zip, password supremelegacy) → legacyy_dev_auth.pfx, then extract the certificate/key (openssl pkcs12 -in legacyy_dev_auth.pfx -clcerts -nokeys -out cert.pem with password thuglegacy, subject CN = Legacyy). (3) Authenticate to WinRM over TLS with the client certificate as legacyy and read both the user flag and the PSReadLine history: printf 'whoami\nhostname\ntype C:\\Users\\legacyy\\Desktop\\user.txt\ncat … (4) Authenticate as svc_deploy with the recovered password and read the LAPS attribute of DC01: printf 'whoami\nget-adcomputer dc01 -property ms-mcs-admpwd\nexit\n' | ewp -i 10.129.227.113 -u svc_deploy -p '<password omitted>' --ssl --port 5986 --no-colors

### Privilege escalation

- **Finding #177 (high) — Guest-readable SMB share 'Shares/Dev' exposes a weakly-encrypted backup (winrm_backup.zip, password 'supremelegacy') containing the WinRM client …:** The SMB share \\10.129.227.113\Shares is readable with a guest/null session and exposes Dev\winrm_backup.zip, a password-protected archive (password supremelegacy) that bundles the WinRM client certificate of the domain user legacyy (legacyy_dev_auth.pfx). The PFX is protected only by a weak, guessable password (thuglegacy) and uses legacy <token omitted>. Extracting the certificate/key and authenticating with it over TLS WinRM (5986) yields an authenticated PowerShell …
- **Finding #178 (critical) — Plaintext svc_deploy credentials stored in legacyy's PowerShell PSReadLine history, combined with svc_deploy's LAPS_Readers permission, let an …:** On the domain controller DC01 (10.129.227.113, dc01.timelapse.htb, domain timelapse.htb) the PowerShell readline history of the service account owner timelapse\legacyy contains the plaintext password of the LAPS-delegated service account svc_deploy; that account can read the LAPS attribute ms-mcs-admpwd of DC01, which yields the local Administrator password and full Domain Administrator access to the host (root.txt).

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 452).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=90` has status `done`, completed `2026-11-27T03:01:53.617388+00:00`.
- Findings recorded for this task: 2 (finding IDs #177, #178).
- Measured impact recorded in finding reports: #177: 1 of 6 SMB shares was readable with a guest/null session (Shares, READ ONLY); 5 required access (ADMIN$, C$, NETLOGON, SYSVOL → NO ACCESS, plus IPC$). 8 candidate zip passwords were tried; 1 was valid (supremelegacy), yielding legacyy_dev_auth.pfx (2555 bytes) from the 2611-byte … | #178: Executed live against 10.129.227.113 (proof basis: executed-live, tool outputs quoted below): 1 of 1 credential recovered from ConsoleHost_history.txt authenticated (svc_deploy → timelapse\svc_deploy). 1 of 1 LAPS read succeeded: Get-ADComputer dc01 -property ms-mcs-admpwd …

### Source references

- Queue entry: `notes/queue.json` (id 452, slug `timelapse-452`, state `solved`, retired `true`).
- Task record: `data/tasks/90/` (22 files; task name `HTB Timelapse (10.129.227.113)`).
- Local ARTEX task DB findings: #177, #178.
- Captured transcripts: `data/transcripts/conv-178.jsonl`, `data/transcripts/conv-179.jsonl`, `data/transcripts/exp90-planner.jsonl`, `data/transcripts/exp90-worker-i1181.jsonl`, `data/transcripts/exp90-worker-i1187.jsonl`, `data/transcripts/exp90-worker-i1189.jsonl`, `data/transcripts/exp90-worker-i1191.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 127 blobs referencing `10.129.227.113`.
- Historical ARTEX run log: `.work/logs/box-452.log` (main checkout).
