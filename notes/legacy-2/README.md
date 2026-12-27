# Legacy (HTB machine 2)

- **Difficulty** 23 (Easy), Windows
- **Started** 2026-11-26T06:19:42Z, IP `10.129.137.108`
- **ArTeX task** 6
- **User flag** `e69af0e4f443de7e36876fda4ec7644f` — accepted
- **Root flag** `993442d258b0e0ec917cae9e695d5713` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 209 blobs referencing `10.129.137.108`.
- ArTeX task `6`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — MS17-010 EternalChampion (SMBv1) unauthenticated RCE → SYSTEM on Windows XP (HTB Legacy) (finding #13, `smb_rce`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.137.108 — Windows XP (Windows 2000 LAN Manager), computer name legacy, workgroup HTB (step 4596). (finding #13)
- Open ports observed: 135/tcp (msrpc), 139/tcp (netbios-ssn), 445/tcp (microsoft-ds) (step 4590). (finding #13)
- Vulnerable interface: SMBv1 on TCP/445, named pipe \pipe\spoolss (reachable anonymously — step 4763); other pipes tested (browser, srvsvc, lsarpc, samr, netlogon, wkssvc, eventlog, plugplay, svcctl) returned STATUS_ACCESS_DENIED / STATUS_PIPE_NOT_AVAILABLE before the token overwrite. (finding #13)
- CVE: CVE-2017-0143 (MS17-010). nmap also reports MS08-067 / CVE-2008-4250 on the same service, but \browser was unavailable, so the MS08-067 path did not land; that is a separate opportunity on the same asset, not part of this finding. (finding #13)
- Version basis: OS fingerprint "Windows XP (Windows 2000 LAN Manager)" and target self-reported "Target OS: Windows 5.1" from the exploit. (finding #13)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #13 (critical, `smb_rce`) — MS17-010 EternalChampion (SMBv1) unauthenticated RCE → SYSTEM on Windows XP (HTB Legacy)**
- **Enumeration / affected scope:** (1) Asset: 10.129.137.108 — Windows XP (Windows 2000 LAN Manager), computer name legacy, workgroup HTB (step 4596). (2) Open ports observed: 135/tcp (msrpc), 139/tcp (netbios-ssn), 445/tcp (microsoft-ds) (step 4590). (3) Vulnerable interface: SMBv1 on TCP/445, named pipe \pipe\spoolss (reachable anonymously — step 4763); other pipes tested (browser, srvsvc, lsarpc, samr, netlogon, wkssvc, eventlog, plugplay, svcctl) returned STATUS_ACCESS_DENIED / STATUS_PIPE_NOT_AVAILABLE before the token overwrite. (4) CVE: CVE-2017-0143 (MS17-010). nmap also reports MS08-067 / CVE-2008-4250 on the same service, but \browser was unavailable, so the MS08-067 path did not land; that is a separate opportunity on the same asset, not part of this finding. (5) Version basis: OS fingerprint "Windows XP (Windows 2000 LAN Manager)" and target self-reported "Target OS: Windows 5.1" from the exploit.
- **Attack path:** The Windows XP SP3 host 10.129.137.108 ("legacy", HTB) exposes SMBv1 on TCP/445 with anonymous (null-session) access, and its SMBv1 transaction handling is vulnerable to MS17-010 / EternalChampion (CVE-2017-0143 family). Using an unauthenticated SMB session to \\10.129.137.108\pipe\spoolss, the EternalChampion exploit (zzz_exploit.py) corrupted the next-transaction structure and overwrote the SMB session's access token with a SYSTEM token. From that SYSTEM-impersonated session the machine's SCM was driven to copy the two flag files to C:\, and they were read back over C$ — giving an unauthenticated attacker full SYSTEM-level control of the host.
- **Key reproduction steps:** (1) Confirm reachability and the vulnerability: nmap -Pn -sT -p445 --script smb-os-discovery,smb-vuln-ms17-010,smb-security-mode 10.129.137.108 Expect smb-vuln-ms17-010: VULNERABLE (CVE-2017-0143), OS Windows XP, computer name legacy. (2) Confirm anonymous access to \pipe\spoolss (other pipes are not needed): python3 pipetest.py (loops over pipe names with ncacn_np:10.129.137.108[\\pipe\\<name>]); expect [+] spoolss OK and access-denied for the rest. (3) Fetch the EternalChampion exploit (worawit/MS17-010 zzz_exploit.py + mysmb.py), port it to Python 3, and patch smb_pwn(conn, arch) to read both flags from C$ — when the direct read is denied, fall back to service_exec() copying the files to C:\legacy_user.txt / C:\legacy_root.txt and read those (full snippet in the PoC section). (4) Run it: python3 zzz_py3.py 10.129.137.108 spoolss (5) Read the flags and verify them: cat /app/data/sessions/conv-13/legacy-2-user.txt; cat /app/data/sessions/conv-13/legacy-2-root.txt Both are 32 hex characters (33-byte files with trailing newline).
- **Outcome / measured impact:** 2 of 2 target flag files retrieved through the compromised session: C:\Documents and Settings\john\Desktop\user.txt and C:\Documents and Settings\Administrator\Desktop\root.txt were copied by a SYSTEM service to C:\legacy_user.txt / C:\legacy_root.txt and read back over C$ (step 4883). Root-hash length match: both retrieved values are 33-byte files containing a 32-hex-character flag plus newline (step 4889), i.e. the exact expected HTB flag format. Defense bypassed: a plain anonymous session authenticated (login anon OK) but share access was refused with STATUS_ACCESS_DENIED (step 4604) — the token overwrite is what crossed the privilege boundary. Even after the overwrite, direct openFile on the original flag paths still returned STATUS_ACCESS_DENIED (step 4842); the SYSTEM-level service-executed copy succeeded, so the impact is measured as "SYSTEM code execution reached", not merely "file read". Proof basis: executed live against the target on 2026-11-26 (recon 06:21 UTC, successful SYSTEM session and flag retrieval 06:31 UTC). No traffic was bound to this finding: the capture system is HTTP-proxy based and this is a raw SMBv1/TCP exploit with no HTTP request/response, so the evidence is the command output recorded in worker-trace steps 4596, 4763, 4778, 4814, 4847, 4862, 4883 and 4889.

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #13):** MS17-010 EternalChampion (SMBv1) unauthenticated RCE → SYSTEM on Windows XP (HTB Legacy) The Windows XP SP3 host 10.129.137.108 ("legacy", HTB) exposes SMBv1 on TCP/445 with anonymous (null-session) access, and its SMBv1 transaction handling is vulnerable to MS17-010 / EternalChampion (CVE-2017-0143 family).
  - Impact/outcome detail: Using an unauthenticated SMB session to \\10.129.137.108\pipe\spoolss, the EternalChampion exploit (zzz_exploit.py) corrupted the next-transaction structure and overwrote the SMB session's access token with a SYSTEM token.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 2).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=6` has status `done`, completed `2026-11-26T06:37:05.847687+00:00`.
- Findings recorded for this task: 1 (finding IDs #13).

### Source references

- Queue entry: `notes/queue.json` (id 2, slug `legacy-2`, state `solved`, retired `true`).
- Task record: `data/tasks/6/` (44 files; task name `HTB Legacy (10.129.137.108)`).
- Local ARTEX task DB findings: #13.
- Captured transcripts: `data/transcripts/conv-14.jsonl`, `data/transcripts/exp6-planner.jsonl`, `data/transcripts/exp6-worker-i112.jsonl`, `data/transcripts/exp6-worker-i117.jsonl`, `data/transcripts/exp6-worker-i119.jsonl`, `data/transcripts/exp6-worker-i121.jsonl`, `data/transcripts/exp6-worker-i122.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 209 blobs referencing `10.129.137.108`.
- Historical ARTEX run log: `.work/logs/box-2.log` (main checkout).
