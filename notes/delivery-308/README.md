# Delivery (HTB machine 308)

- **Difficulty** 41 (Easy), Linux
- **Started** 2026-11-27T06:43:47Z, IP `10.129.138.70`
- **ArTeX task** 107
- **User flag** `79762b0f7f8ef2b30a953498e5691c40` — accepted
- **Root flag** `447ee3704c1358ef16267e1849737166` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 94 blobs referencing `10.129.138.70`.
- ArTeX task `107`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Plaintext, valid SSH credentials (maildeliverer:<redacted>) posted in the Mattermost 'Internal' (town-square) channel, readable by any self-registered user, granting interactive SSH access as maildeliverer. (finding #207, `credential-disclosure`)
  - **critical** — Local privilege escalation to root on Delivery via hardcoded MySQL credentials in world/group-readable /opt/mattermost/config/config.json (letting a low-priv user dump the Mattermost DB and recover the admin 'root' bcrypt hash) combined with password reuse of that admin password (cracked to <password omitted>) as the OS root password. (finding #208, `privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Host/asset: 10.129.138.70 (HTB "Delivery", Linux); ports 22 (SSH) and 8065 (nginx → Mattermost). (finding #207)
- Service: Mattermost 5.30, team internal (h86mz1b743bpjx8qh41eji1seh, allow_open_invite: true, allowed_domains: delivery.htb), channel harjaajgcibjmet16whpqiyxew / town-square / "Internal". (finding #207)
- Disclosing account: user id dijg7mcf4tf3xrgxi5ntqdefma (post at create_at 1608992985586). (finding #207)
- Enabling services: Mattermost self-registration (POST /api/v4/users), team self-join (POST /api/v4/teams/{team_id}/members), open channel history (GET /api/v4/channels/{channel_id}/posts), and the osTicket helpdesk at helpdesk.delivery.htb which delivers Mattermost verification mail into an attacker-owned ticket thread. (finding #207)
- Leaked material: SSH password for maildeliverer (OS account, uid 1000). The same channel also openly discusses that staff reuse "<password omitted>"-style passwords. (finding #207)
- Asset: 10.129.138.70 ("Delivery", Linux), ports 22 (SSH) and 80/8065 (nginx + Mattermost 5.30). (finding #208)
- File: /opt/mattermost/config/config.json (SqlSettings.DataSource) — directories /opt/mattermost and /opt/mattermost/config are drwxrwxr-x mattermost mattermost (world-readable/traversable); file was successfully read as maildeliverer. (finding #208)
- Service: local MySQL 3306 reachable with account mmuser (database mattermost, and information_schema). (finding #208)
- Credential: bcrypt hash for Mattermost user root; password <password omitted> reused for the OS root account. (finding #208)
- Precondition: any local shell (here maildeliverer). (finding #208)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #207 (high, `credential-disclosure`) — Plaintext, valid SSH credentials (maildeliverer:<redacted>) posted in the Mattermost 'Internal' (town-square) channel, readable by any self-registered user, granting interactive SSH access as maildeliverer.**
- **Enumeration / affected scope:** (1) Host/asset: 10.129.138.70 (HTB "Delivery", Linux); ports 22 (SSH) and 8065 (nginx → Mattermost). (2) Service: Mattermost 5.30, team internal (h86mz1b743bpjx8qh41eji1seh, allow_open_invite: true, allowed_domains: delivery.htb), channel harjaajgcibjmet16whpqiyxew / town-square / "Internal". (3) Disclosing account: user id dijg7mcf4tf3xrgxi5ntqdefma (post at create_at 1608992985586). (4) Enabling services: Mattermost self-registration (POST /api/v4/users), team self-join (POST /api/v4/teams/{team_id}/members), open channel history (GET /api/v4/channels/{channel_id}/posts), and the osTicket helpdesk at helpdesk.delivery.htb which delivers Mattermost verification mail into an attacker-owned ticket thread. (5) Leaked material: SSH password for maildeliverer (OS account, uid 1000). The same channel also openly discusses that staff reuse "<password omitted>"-style passwords.
- **Attack path:** The Mattermost 5.30 instance on delivery.htb:8065 (10.129.138.70) exposes a public town-square channel ("Internal") whose message history is readable by any user who self-registers, and that history contains a plaintext, valid SSH credential pair — maildeliverer:<redacted> — posted by a developer. Reading the channel and replaying the credential over SSH yields an interactive shell as maildeliverer (uid 1000) and the user flag.
- **Key reproduction steps:** (1) Get an e-mail address that passes the domain gate. On http://helpdesk.delivery.htb/open.php, open a ticket (e.g. help topic "Contact Us"); the ticket id becomes a mail route: ticket 5161804 → 5161804@delivery.htb. This is needed because the Mattermost team only admits @delivery.htb senders, while the ticket page is readable by the ticket creator. (2) Self-register with that address: POST /api/v4/users body {"email":"5161804@delivery.htb","username":"reconbot","password":"<password omitted>"} → 201 Created, user id hedezf6qt7ygt8use6adc3opmo, roles: system_user. (3) Verify the e-mail. The verification message lands in the osTicket ticket thread (view.php?ticket=5161804); extract its token, then POST /api/v4/users/email/verify with {"token":"<token>"} → 200 {"status":"OK"}. (4) Log in: POST /api/v4/users/login body {"login_id":"reconbot","password":"<password omitted>"} → 200, response header Token: <session token>. (5) Find and join the team: GET /api/v4/teams returns team internal with allow_open_invite:true and allowed_domains:"delivery.htb"; POST /api/v4/teams/$TID/members body {"team_id":"$TID","user_id":"hedezf6qt7ygt8use6adc3opmo"} → 201, membership roles: team_user. (GET /api/v4/users/me/teams/$TID/channels then shows harjaajgcibjmet16whpqiyxew town-square 'Internal' O.) (6) Read the channel history: GET /api/v4/channels/$CID/posts?per_page=60 with Authorization: Bearer <session token> → 200, 6 posts including the plaintext credentials. (7) Use the credentials over SSH (no ssh binary on the tester host; paramiko used): connect to 10.129.138.70:22 as maildeliverer / <password omitted>, run id and cat /home/maildeliverer/user.txt.
- **Outcome / measured impact:** 1 of 1 leaked credential pairs was valid: maildeliverer:<redacted> → uid=1000(maildeliverer) gid=1000(maildeliverer). 6 of 6 posts in channel harjaajgcibjmet16whpqiyxew (town-square) were returned to the self-registered account, including the credential post and two further password-hint posts. 1 of 1 target accounts required for the foothold compromised; /home/maildeliverer/user.txt read successfully (<hex omitted>). What the defense blocked: nothing. Registration → e-mail verification → team join → channel read → SSH all succeeded on the first or second attempt; no rate limiting, approval, or channel ACL intervened. Proof basis: executed live against 10.129.138.70 (nmap, curl, paramiko in the worker trace).

**Finding #208 (critical, `privilege-escalation`) — Local privilege escalation to root on Delivery via hardcoded MySQL credentials in world/group-readable /opt/mattermost/config/config.json (letting a low-priv user dump the Mattermost DB and recover the admin 'root' bcrypt hash) combined with password reuse of that admin password (cracked to <password omitted>) as the OS root password.**
- **Enumeration / affected scope:** (1) Asset: 10.129.138.70 ("Delivery", Linux), ports 22 (SSH) and 80/8065 (nginx + Mattermost 5.30). (2) File: /opt/mattermost/config/config.json (SqlSettings.DataSource) — directories /opt/mattermost and /opt/mattermost/config are drwxrwxr-x mattermost mattermost (world-readable/traversable); file was successfully read as maildeliverer. (3) Service: local MySQL 3306 reachable with account mmuser (database mattermost, and information_schema). (4) Credential: bcrypt hash for Mattermost user root; password <password omitted> reused for the OS root account. (5) Precondition: any local shell (here maildeliverer).
- **Attack path:** On the HTB "Delivery" host (10.129.138.70, Linux), the Mattermost installation at /opt/mattermost ships a configuration file readable by any local user (the mattermost tree is mode 775), which contains the MySQL account mmuser:Crack_The_MM_Admin_PW in plaintext. The low-privileged local account maildeliverer (obtained via the separately reported Mattermost credential disclosure, finding #1390/#207) used that hardcoded pair to dump the mattermost database, recovered the bcrypt hash of the Mattermost administrator root, and matched it offline to <password omitted>. That same string is the operating-system root password, so su - root yielded a full root shell and root.txt.
- **Key reproduction steps:** (1) Log in as the low-privileged user (obtained from the Mattermost town-square disclosure in finding #1390): ssh maildeliverer@10.129.138.70 password <password omitted> (no ssh binary on the assessment host — paramiko was used). (2) Read the Mattermost config and extract the DSN: grep -iE "DataSource" -A2 /opt/mattermost/config/config.json → "DataSource": "mmuser:Crack_The_MM_Admin_PW@tcp(127.0.0.1:3306)/mattermost?charset=utf8mb4,utf8&readTimeout=30s&writeTimeout=30s" (3) Query the DB with the shipped client (/usr/bin/mysql): mysql -u mmuser -pCrack_The_MM_Admin_PW -h 127.0.0.1 mattermost -e "SELECT Id,Username,Password FROM Users;" → row dijg7mcf4tf3xrgxi5ntqdefma root <hash omitted> (4) Verify candidate passwords offline against that hash (base <password omitted> + variant, per the channel hint that the admin reuses variants): python3 -c "import bcrypt; print(bcrypt.checkpw(b'<password omitted>', b'\$2a\$10\$VM6EeymRxJ29r8Wjkr8Dtev0O.1STWb4.4ScG.anuu7v0EFJwgjjO'))" → True (5) Escalate and read the flag: su - root → password <password omitted> → id → uid=0(root), then cat /root/root.txt.
- **Outcome / measured impact:** 1 of 1 hardcoded MySQL credential pairs found in config.json was valid (mysql -u mmuser -pCrack_The_MM_Admin_PW connected successfully, returning both information_schema and the mattermost database). 8 of 8 rows in mattermost.Users were readable by the low-priv DB user, including the root administrator's bcrypt hash — the full user table of the application. 1 of 15 candidate password variants tested against the exact root bcrypt hash matched: <password omitted> (offline bcrypt.checkpw, no wordlist run). 1 of 1 reuse test succeeded: su - root with <password omitted> returned uid=0(root) gid=0(root) groups=0(root), and /root/root.txt was read (<hex omitted>). What did not work (counter-evidence recorded honestly): sudo -n -l required a password, so the escalation did not go through sudo; it relied on the reused root password, directly verified through su, not inferred. Proof basis: executed live against the target over SSH (paramiko) and the target's own mysql client.

### Privilege escalation

- **Finding #208 (critical) — Local privilege escalation to root on Delivery via hardcoded MySQL credentials in world/group-readable /opt/mattermost/config/config.json (letting a low-priv user dump the Mattermost DB and recover the admin 'root' bcrypt hash) combined with password reuse of that admin password (cracked to <password omitted>) as the OS root password.:** On the HTB "Delivery" host (10.129.138.70, Linux), the Mattermost installation at /opt/mattermost ships a configuration file readable by any local user (the mattermost tree is mode 775), which contains the MySQL account mmuser:Crack_The_MM_Admin_PW in plaintext. The low-privileged local account maildeliverer (obtained via the separately reported Mattermost credential disclosure, finding #1390/#207) used that hardcoded pair to dump the mattermost database, recovered the bcrypt hash of the Mattermost administrator root, and matched it offline to <password omitted>. That same string is the operating-system root password, so su - root yielded a full root shell and root.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 308).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=107` has status `done`, completed `2026-11-27T06:50:36.586319+00:00`.
- Findings recorded for this task: 2 (finding IDs #207, #208).

### Source references

- Queue entry: `notes/queue.json` (id 308, slug `delivery-308`, state `solved`, retired `true`).
- Task record: `data/tasks/107/` (46 files; task name `HTB Delivery (10.129.138.70)`).
- Local ARTEX task DB findings: #207, #208.
- Captured transcripts: `data/transcripts/conv-208.jsonl`, `data/transcripts/conv-209.jsonl`, `data/transcripts/exp107-planner.jsonl`, `data/transcripts/exp107-worker-i1385.jsonl`, `data/transcripts/exp107-worker-i1392.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 94 blobs referencing `10.129.138.70`.
- Historical ARTEX run log: `.work/logs/box-308.log` (main checkout).
