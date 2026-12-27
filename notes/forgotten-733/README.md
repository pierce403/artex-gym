# Forgotten (HTB machine 733)

- **Difficulty** 35 (Easy), Linux
- **Started** 2026-11-26T16:12:23Z, IP `10.129.234.81`
- **ArTeX task** 51
- **User flag** `not found` — not accepted
- **Root flag** `0f1f0578739870b633c267789120d859` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 248 blobs referencing `10.129.234.81`.
- ArTeX task `51`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings: none recorded in local ARTEX task DB.

## Evidence-backed expansion

### Enumeration

- Full TCP sweep found only `22/tcp` (OpenSSH 8.9p1 Ubuntu 3ubuntu0.13) and `80/tcp` (Apache 2.4.56 on Debian, in a Docker container with internal host `172.17.0.2`); `/` returns bare `403` while `/robots.txt` returns `404` (exploration fact #673).
- UDP/IPsec ruled out: no UDP services; UDP 500/4500 return ICMP port-unreachable; IKE main/aggressive mode, IKEv2 and NAT-T probes returned zero handshakes (fact #674).

### Attack path

- No foothold or exploit steps were recorded by ARTEX for task #51; exploration stopped at enumeration (facts #673–#674).

### Privilege escalation

- No privilege-escalation finding or transcript-confirmed root step is recorded locally; the outer run log records only that a root flag was accepted after the 20-minute timeout.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 733).
- Saved note metadata: user flag not found (not accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=51` has status `created`.
- Findings recorded for this task: 0 in the local `findings` table.

### Source references

- Queue entry: `notes/queue.json` (id 733, slug `forgotten-733`, state `solved`, retired `true`).
- Task record: `data/tasks/51/` (17 files; task name `HTB Forgotten (10.129.234.81)`).
- Captured transcripts: `data/transcripts/exp51-planner.jsonl`, `data/transcripts/exp51-worker-i668.jsonl`, `data/transcripts/exp51-worker-i671.jsonl`, `data/transcripts/exp51-worker-i672.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 248 blobs referencing `10.129.234.81`.
- Historical ARTEX run log: `.work/logs/box-733.log` (main checkout).

### Evidence gaps

- Exact gap: no rows in the local ARTEX `findings` table for this task; attack/privesc detail above comes from saved exploration facts, transcripts, artifacts, and the run log where available.
- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
- At least one flag was recorded as `not found` / not accepted in the saved note metadata.
- The recorded root flag matches the first 32 hex characters of a git-blob URL hash in `data/tasks/51/i668/dirs.txt`; no target flag read is recorded in the task DB.
