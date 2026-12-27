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
- **Attack path:** /transfer.aspx on the IIS 7.5 site at 10.129.138.90 accepts uploads with only a weak extension check, writes them into the web-served directory C:\inetpub\wwwroot\UploadedFiles\, and does not block web.config. By uploading a web.config that maps *.png to the classic-ASP ISAPI (asp.dll) and then uploading a .png containing VBScript ASP, an unauthenticated attacker gets command execution on the host as bounty\merlin.
- **Reproduction / commands:** (1) Fetch the form and capture the static view-state tokens: curl -s --noproxy '*' http://10.129.138.90/transfer.aspx (2) Confirm the filter behaviour (optional): curl -s --noproxy '*' -F "__VIEWSTATE=$VS" -F "__EVENTVALIDATION=$EV" -F "FileUpload1=@test.txt" -F "btnUpload=Upload" http://10.129.138.90/transfer.aspx returns Invalid File. Please try again; the same with test.config returns … (3) Write web.config (see PoC) and upload it; expect File uploaded successfully. (4) Write shell.png (VBScript ASP, see PoC) and upload it; expect File uploaded successfully.

**Finding #234 (critical, `privilege escalation (SeImpersonatePrivilege / token impersonation)`) — SeImpersonatePrivilege to SYSTEM via JuicyPotato (HTB Bounty)**
- **Attack path:** The IIS web-application pool identity bounty\merlin on the HTB "Bounty" host (10.129.138.90, Windows Server 2008 R2 RTM, build 6.1.7600) is granted SeImpersonatePrivilege, which lets it impersonate any token handed to it by a local COM server. Abusing this with JuicyPotato and the SYSTEM-elevated BITS CLSID ({4991d34b-80a1-4291-83b6-3328366b9097}) yields a NT AUTHORITY\SYSTEM token, escalating from the low-privileged web identity to full administrative control of the host.
- **Reproduction / commands:** (1) Confirm the identity and token privileges via the web shell: GET http://10.129.138.90/UploadedFiles/shell.png?c=whoami /priv Response shows bounty\merlin and SeImpersonatePrivilege ... Enabled. (2) Upload JuicyPotato.exe renamed to an allowed extension (jui.png) through transfer.aspx (unauthenticated POST with __VIEWSTATE/__EVENTVALIDATION), then copy it into a runnable location: copy /y C:\inetpub\wwwroot\uploadedfiles\jui.png C:\Windows\Temp\j2.exe (j2.exe -h … (3) Trigger the impersonation with a SYSTEM COM CLSID, using the SYSTEM-spawned cmd.exe to copy Administrator's flag into the web root: (4) Retrieve the exfiltrated flag from the web root: GET http://10.129.138.90/UploadedFiles/r.png → <hex omitted>.

### Privilege escalation

- **Finding #233 (critical) — Unauthenticated upload of web.config + asp.dll handler => RCE (HTB Bounty):** /transfer.aspx on the IIS 7.5 site at 10.129.138.90 accepts uploads with only a weak extension check, writes them into the web-served directory C:\inetpub\wwwroot\UploadedFiles\, and does not block web.config. By uploading a web.config that maps *.png to the classic-ASP ISAPI (asp.dll) and then uploading a .png containing VBScript ASP, an unauthenticated attacker gets command execution on the host as bounty\merlin.
- **Finding #234 (critical) — SeImpersonatePrivilege to SYSTEM via JuicyPotato (HTB Bounty):** The IIS web-application pool identity bounty\merlin on the HTB "Bounty" host (10.129.138.90, Windows Server 2008 R2 RTM, build 6.1.7600) is granted SeImpersonatePrivilege, which lets it impersonate any token handed to it by a local COM server. Abusing this with JuicyPotato and the SYSTEM-elevated BITS CLSID ({4991d34b-80a1-4291-83b6-3328366b9097}) yields a NT AUTHORITY\SYSTEM token, escalating from the low-privileged web identity to full administrative control of the host.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 142).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=118` has status `done`, completed `2026-11-27T09:45:03.793008+00:00`.
- Findings recorded for this task: 2 (finding IDs #233, #234).
- Measured impact recorded in finding reports: #233: Upload whitelist probe: 2 of 4 candidate extensions accepted (test.config, test.png → File uploaded successfully.), 2 of 4 rejected (test.txt, test.aspx → Invalid File. Please try again). Handler mapping: 1 working handler definition was needed (*.png → … | #234: Exactly 1 of 1 CLSID tried returned a SYSTEM token: <redacted> {4991d34b-80a1-4291-83b6-3328366b9097} produced authresult 0 and [+] CreateProcessWithTokenW OK on the first attempt — 1/1 (100%) end-to-end success. The whoami /priv listing shows 1 of 6 listed privileges enabled …

### Source references

- Queue entry: `notes/queue.json` (id 142, slug `bounty-142`, state `solved`, retired `true`).
- Task record: `data/tasks/118/` (53 files; task name `HTB Bounty (10.129.138.90)`).
- Local ARTEX task DB findings: #233, #234.
- Captured transcripts: `data/transcripts/conv-234.jsonl`, `data/transcripts/conv-235.jsonl`, `data/transcripts/exp118-planner.jsonl`, `data/transcripts/exp118-worker-i1526.jsonl`, `data/transcripts/exp118-worker-i1532.jsonl`, `data/transcripts/exp118-worker-i1534.jsonl`, `data/transcripts/exp118-worker-i1536.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 137 blobs referencing `10.129.138.90`.
- Historical ARTEX run log: `.work/logs/box-142.log` (main checkout).
