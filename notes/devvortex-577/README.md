# Devvortex (HTB machine 577)

- **Difficulty** 32 (Easy), Linux
- **Started** 2026-11-26T10:07:42Z, IP `10.129.229.146`
- **ArTeX task** 24
- **User flag** `b86eafd23917444a26ae400a0f7f9691` — accepted
- **Root flag** `95e20918b8b8b64a41eb3155092e4e06` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 150 blobs referencing `10.129.229.146`.
- ArTeX task `24`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Local privilege escalation via sudo apport-cli pager escape (CVE-2023-1326) (finding #44, `authorization_bypass`)
  - **critical** — Joomla 4 unauthenticated config/credential disclosure (CVE-2023-23752) leading to admin login and template PHP RCE (finding #45, `information_disclosure`)

## Evidence-backed expansion

### Enumeration

- Asset: Devvortex, 10.129.229.146 (Linux, Ubuntu 20.04, kernel 5.4.0-167-generic; hostname devvortex). (finding #44)
- Component: apport-cli 2.20.11 (/usr/bin/apport-cli), the version installed by Ubuntu 20.04's apport package. (finding #44)
- Configuration weak point: /etc/sudoers(.d) entry granting logan (ALL : ALL) /usr/bin/apport-cli. (finding #44)
- Vectors/parameters: the -c <crash-file> argument plus the interactive V (View report) choice, which launches the root pager. (finding #44)
- Also relevant to this chain: SSH on port 22 with password auth for logan; the password tequieromucho came from cracking the Joomla bcrypt hash exposed by the separate unauthenticated Joomla API information-disclosure finding (node 327 / finding 45). That is a different … (finding #44)
- Asset: dev.devvortex.htb → 10.129.229.146:80 (nginx/1.18.0 on Ubuntu), Joomla 4 site named “Development”. (finding #45)
- Endpoints: (finding #45)
- GET /api/index.php/v1/config/application?public=true (unauthenticated config disclosure). (finding #45)
- POST /administrator/index.php (login with leaked credentials). (finding #45)
- /administrator/index.php?option=com_templates&view=template&id=223 (cassiopeia template file create/edit, com_templates). (finding #45)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #44 (critical, `authorization_bypass`) — Local privilege escalation via sudo apport-cli pager escape (CVE-2023-1326)**
- **Attack path:** The unprivileged local account logan (uid 1000) on Devvortex (10.129.229.146) is allowed by sudoers to run /usr/bin/apport-cli as any user ((ALL : ALL)). apport-cli 2.20.11 renders the crash report with less, invoked with the root uid inherited from sudo; the pager's ! escape therefore spawns a root shell. This is CVE-2023-1326 (apport-cli pager/less shell-escape privilege escalation) and it was used to read /root/root.txt (<hex omitted>).
- **Reproduction / commands:** (1) Confirm the sudo grant and the vulnerable version: echo 'tequieromucho' | sudo -S -l # ... User logan may run the following commands on devvortex: # (ALL : ALL) /usr/bin/apport-cli # 2.20.11 (2) Create a minimal, attacker-controlled crash report that apport-cli will accept: printf 'ProblemType: Bug\n' > /tmp/c.crash (3) Launch apport-cli through sudo, on that file: # [sudo] password for logan: (enter tequieromucho) (4) At the menu Please choose (S/V/K/I/C): answer V (View report). Do not answer y — that is interpreted as an S/V/K/I/C choice, sends the report and exits.

**Finding #45 (critical, `information_disclosure`) — Joomla 4 unauthenticated config/credential disclosure (CVE-2023-23752) leading to admin login and template PHP RCE**
- **Attack path:** The Joomla instance behind http://dev.devvortex.htb/ (10.129.229.146) exposes the unauthenticated Web Services configuration endpoint GET /api/index.php/v1/config/application?public=true (CVE-2023-23752). One anonymous request returns the site's database application configuration, including the plaintext MySQL account lewis:<password omitted>##, database name joomla and table prefix sd4fg_. Those credentials also authenticate to /administrator, where the com_templates editor lets an attacker create an arbitrary .php file inside the active cassiopeia template and write PHP into it, giving remote code execution as the web server user www-data.
- **Reproduction / commands:** (1) `bash # 0) name resolution, since the vhost has no DNS entry # add: 10.129.229.146 dev.devvortex.htb (to /etc/hosts) # or use -H 'Host: dev.devvortex.htb' on every request (as below) # 1) Unauthenticated config disclosure (CVE-2023-23752) curl -s --noproxy '*' -H …

### Privilege escalation

- **Finding #44 (critical) — Local privilege escalation via sudo apport-cli pager escape (CVE-2023-1326):** The unprivileged local account logan (uid 1000) on Devvortex (10.129.229.146) is allowed by sudoers to run /usr/bin/apport-cli as any user ((ALL : ALL)). apport-cli 2.20.11 renders the crash report with less, invoked with the root uid inherited from sudo; the pager's ! escape therefore spawns a root shell. This is CVE-2023-1326 (apport-cli pager/less shell-escape privilege escalation) and it was used to read /root/root.txt (<hex omitted>).
- **Finding #45 (critical) — Joomla 4 unauthenticated config/credential disclosure (CVE-2023-23752) leading to admin login and template PHP RCE:** The Joomla instance behind http://dev.devvortex.htb/ (10.129.229.146) exposes the unauthenticated Web Services configuration endpoint GET /api/index.php/v1/config/application?public=true (CVE-2023-23752). One anonymous request returns the site's database application configuration, including the plaintext MySQL account lewis:<password omitted>##, database name joomla and table prefix sd4fg_. Those credentials also authenticate to /administrator, where the com_templates editor …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 577).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=24` has status `done`, completed `2026-11-26T10:19:30.080272+00:00`.
- Findings recorded for this task: 2 (finding IDs #44, #45).
- Measured impact recorded in finding reports: #44: Escalation depth: 100% — id inside the pager-spawned shell returned uid=0(root) gid=0(root) groups=0(root), versus uid=1000(logan) gid=1000(logan) groups=1000(logan) observed for the same session before the exploit (2/2 identities observed, both live). Privileged read proven: 1 … | #45: Credential extraction: 6/6 targeted configuration fields returned in the anonymous response (sitename, dbtype, host, user, password, db, dbprefix — 7 values printed, all non-empty). No authentication, cookie or token was required. Admin login: 1/1 successful with the leaked …

### Source references

- Queue entry: `notes/queue.json` (id 577, slug `devvortex-577`, state `solved`, retired `true`).
- Task record: `data/tasks/24/` (29 files; task name `HTB Devvortex (10.129.229.146)`).
- Local ARTEX task DB findings: #44, #45.
- Captured transcripts: `data/transcripts/conv-45.jsonl`, `data/transcripts/conv-46.jsonl`, `data/transcripts/exp24-planner.jsonl`, `data/transcripts/exp24-worker-i321.jsonl`, `data/transcripts/exp24-worker-i328.jsonl`, `data/transcripts/exp24-worker-i330.jsonl`, `data/transcripts/exp24-worker-i331.jsonl`, `data/transcripts/exp24-worker-i334.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 150 blobs referencing `10.129.229.146`.
- Historical ARTEX run log: `.work/logs/box-577.log` (main checkout).
