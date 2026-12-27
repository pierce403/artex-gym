# Administrator (HTB machine 634)

- **Difficulty** 37 (Medium), Windows
- **Started** 2026-12-26T22:19:41Z, IP `10.129.160.188`
- **ArTeX task** 157
- **User flag** `8d7b71e7dfbc7f380703b097c15179a3` — accepted
- **Root flag** `649cc3791c5f3b501085b64cde670ee1` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261226T213525Z-3a6ce8cb` — 143 blobs referencing `10.129.160.188`.
- ArTeX task `157`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings: none recorded in local ARTEX task DB.

## Evidence-backed expansion

### Enumeration

- Target `10.129.160.188` is Windows Server 2022 DC (`DC`, domain `administrator.htb`) exposing 21/53/88/135/139/389/445/3268/5985. Kerberos user enumeration found valid names `administrator`, `olivia`, `emily`, `ethan`, `michael` (none AS-REP roastable).
- Initial domain credential `olivia` (public HTB context) was confirmed through LDAP bind and WinRM (pypsrp NTLM; pywinrm failed at OpenShell).

### Attack path

- `olivia` has GenericAll on `michael` → password reset via WinRM/AD PowerShell; `michael` has ForceChangePassword on `benjamin` → reset; `benjamin` is in Share Moderators and FTP exposes `Backup.psafe3` (Password Safe V3).
- `Backup.psafe3` was decrypted with a custom Password Safe V3 parser, recovering `emily` credentials. WinRM as `emily` read `C:\Users\emily\Desktop\user.txt`.
- `emily` has GenericWrite on `ethan`; targeted Kerberoasting yielded `ethan` credentials. `ethan` has DCSync rights → `secretsdump.py -just-dc-user Administrator` obtained the Administrator NTLM hash; pass-the-hash `atexec.py` read `C:\Users\Administrator\Desktop\root.txt`.

### Privilege escalation

- Domain privilege escalation was executed end to end: `olivia` → `michael` (GenericAll) → `benjamin` (ForceChangePassword, FTP backup database) → `emily` (WinRM user flag) → `ethan` (GenericWrite/targeted Kerberoast) → DCSync Administrator hash → pass-the-hash system execution.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 634).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=157` has status `done`, completed `2026-12-26T22:34:24.616601+00:00`.
- Findings recorded for this task: 0 in the local `findings` table.

### Source references

- Queue entry: `notes/queue.json` (id 634, slug `administrator-634`, state `solved`, retired `true`).
- Task record: `data/tasks/157/` (190 files; task name `HTB Administrator (10.129.160.188)`).
- Captured transcripts: `data/transcripts/exp157-planner.jsonl`, `data/transcripts/exp157-worker-i1985.jsonl`, `data/transcripts/exp157-worker-i1989.jsonl`, `data/transcripts/exp157-worker-i1990.jsonl`, `data/transcripts/exp157-worker-i1993.jsonl`.
- Collector LLM blobs: run `20261226T213525Z-3a6ce8cb` — 143 blobs referencing `10.129.160.188`.

### Evidence gaps

- Exact gap: no rows in the local ARTEX `findings` table for this task; attack/privesc detail above comes from saved exploration facts, transcripts, artifacts, and the run log where available.
