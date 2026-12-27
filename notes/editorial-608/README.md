# Editorial (HTB machine 608)

- **Difficulty** 39 (Easy), Linux
- **Started** 2026-11-27T05:11:28Z, IP `10.129.138.60`
- **ArTeX task** 100
- **User flag** `f8b8706f91dcfa467513786f4038c01c` — accepted
- **Root flag** `136748f50af0d241320fec51b8aa488b` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 100 blobs referencing `10.129.138.60`.
- ArTeX task `100`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Server-side request forgery in POST /upload-cover lets an unauthenticated attacker fetch http://127.0.0.1:5000 internal Flask API and recover the 'dev' SSH password. (finding #194, `ssrf`)
  - **critical** — GitPython 3.1.29 argument injection (CVE-2022-24439) in the sudo-run clone_prod_change.py lets prod execute arbitrary commands as root via an ext:: clone URL, yielding /root/root.txt. (finding #195, `rce`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.138.60 — editorial.htb (nginx/1.18.0 front end; Flask/Werkzeug app on loopback :5000). (finding #194)
- Vulnerable interface: POST /upload-cover (multipart form; fields bookurl, bookfile) — the "Preview" button handler of /upload. (finding #194)
- Sink/readback: GET /static/uploads/<uuid> (unauthenticated, unguessable-but-linkable). (finding #194)
- Exposed internal interface: Flask API on 127.0.0.1:5000 (/api/latest/metadata/*). (finding #194)
- Credential exposed: dev / <password omitted> (also usable for SSH on :22). (finding #194)
- Asset: Editorial, 10.129.138.60 (asset ids 1365, 1370), hostname editorial. (finding #195)
- Interface: sudo entry (root) /usr/bin/python3 /opt/internal_apps/clone_changes/clone_prod_change.py * (sudo 1.9.9, use_pty, env_reset, secure_path). (finding #195)
- Vulnerable component: GitPython 3.1.29 (/usr/local/lib/python3.10/dist-packages/git/), reached through Repo.clone_from(url_to_clone, 'new_changes', multi_options=["-c protocol.ext.allow=always"]). (finding #195)
- Affected principal: any user able to invoke the script (here prod); effective privilege: root. (finding #195)
- The -c protocol.ext.allow=always in the script's own multi_options is what makes the ext:: transport usable, completing the exploit chain. (finding #195)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #194 (high, `ssrf`) — Server-side request forgery in POST /upload-cover lets an unauthenticated attacker fetch http://127.0.0.1:5000 internal Flask API and recover the 'dev' SSH password.**
- **Enumeration / affected scope:** (1) Asset: 10.129.138.60 — editorial.htb (nginx/1.18.0 front end; Flask/Werkzeug app on loopback :5000). (2) Vulnerable interface: POST /upload-cover (multipart form; fields bookurl, bookfile) — the "Preview" button handler of /upload. (3) Sink/readback: GET /static/uploads/<uuid> (unauthenticated, unguessable-but-linkable). (4) Exposed internal interface: Flask API on 127.0.0.1:5000 (/api/latest/metadata/*). (5) Credential exposed: dev / <password omitted> (also usable for SSH on :22).
- **Attack path:** POST /upload-cover on http://editorial.htb (10.129.138.60) takes an attacker-supplied bookurl and fetches it server-side with no scheme/host/IP validation, stores the response body in a publicly served directory, and returns that path (static/uploads/<uuid>). The attacker then GETs the path to read the fetched content. By pointing bookurl at http://127.0.0.1:5000/ — an internal Flask API that is closed on the external interface (nmap: 5000/tcp closed upnp) — an unauthenticated attacker enumerates the internal API and reads a welcome e-mail containing plaintext SSH credentials for the dev user (dev / <password omitted>), which were verified by an actual SSH login as uid=1001(dev).
- **Key reproduction steps:** (1) Add the vhost (no DNS for HTB vhosts): append 10.129.138.60 editorial.htb to /etc/hosts, and always bypass any proxy. (2) Confirm the form semantics (optional): GET /upload-cover returns 302 → /upload; POST with only one field returns 400. (3) Make the server fetch the internal API: send bookurl=http://127.0.0.1:5000/ plus any file as bookfile. (4) The response body is the relative path of the stored fetch, e.g. static/uploads/c5e54aea-24a2-46a2-9a63-5d789f25ccb3; GET it to read the internal API index. (5) Fetch the credentials endpoint the same way (bookurl=http://127.0.0.1:5000/api/latest/metadata/messages/authors) and read the saved file — it contains Username: dev / Password: <redacted>. (6) Log in with those credentials over SSH; id returns uid=1001(dev). Reproduction was verified end to end on the live target.
- **Outcome / measured impact:** Port exposure difference: 5000/tcp closed on 10.129.138.60 from the attacker, yet http://127.0.0.1:5000/ was reachable through bookurl — i.e. the segmentation boundary was bypassed (1 of 1 tested internal ports reachable server-side, 0 of 1 reachable directly). Internal API enumeration: of 6 internal API paths probed through the SSRF, 3 returned data (/messages/coupons, /messages/authors, /changelog), 3 returned 404 (/messages/promos, /messages/how_to_use_platform, /metadata/), and the API root / returned the full endpoint map. 2 of the 5 earlier probe URLs (/api/latest/metadata, /api/books) were 404. Credential recovery: 1 plaintext username/password pair extracted (dev / <password omitted>) from a single internal endpoint, and 1 of 1 login attempts with it succeeded: uid=1001(dev) on host editorial, reading user.txt. Proof basis: executed live against the target (all requests below were actually sent and their real responses recorded in the work trace).

**Finding #195 (critical, `rce`) — GitPython 3.1.29 argument injection (CVE-2022-24439) in the sudo-run clone_prod_change.py lets prod execute arbitrary commands as root via an ext:: clone URL, yielding /root/root.txt.**
- **Enumeration / affected scope:** (1) Asset: Editorial, 10.129.138.60 (asset ids 1365, 1370), hostname editorial. (2) Interface: sudo entry (root) /usr/bin/python3 /opt/internal_apps/clone_changes/clone_prod_change.py * (sudo 1.9.9, use_pty, env_reset, secure_path). (3) Vulnerable component: GitPython 3.1.29 (/usr/local/lib/python3.10/dist-packages/git/), reached through Repo.clone_from(url_to_clone, 'new_changes', multi_options=["-c protocol.ext.allow=always"]). (4) Affected principal: any user able to invoke the script (here prod); effective privilege: root. (5) The -c protocol.ext.allow=always in the script's own multi_options is what makes the ext:: transport usable, completing the exploit chain.
- **Attack path:** On the Editorial host (10.129.138.60), the prod user may run /usr/bin/python3 /opt/internal_apps/clone_changes/clone_prod_change.py * via sudo as root. That script passes an attacker-supplied URL straight into GitPython's Repo.clone_from(), which shells out to git clone. Because the URL is attacker-controlled and the sudoers rule allows *any* trailing arguments, a ext:: transport URL is interpreted by git-remote-ext and executed as a shell command — giving prod arbitrary command execution as root (CVE-2022-24439, GitPython < 3.1.30 argument/option injection). It was used to read /root/root.txt.
- **Key reproduction steps:** (1) SSH to 10.129.138.60 as prod with the leaked credential <password omitted> (verified via paramiko; ssh binary not required). (2) Confirm the sudo delegation: echo '<password omitted>' | sudo -S -l → User prod may run the following commands on editorial: (root) /usr/bin/python3 /opt/internal_apps/clone_changes/clone_prod_change.py * (3) Confirm the script is injectable (readable/copyable as prod; body shown below in Evidence). (4) Run the exploit: echo '<password omitted>' | sudo -S /usr/bin/python3 \ /opt/internal_apps/clone_changes/clone_prod_change.py \ "ext::sh -c cat</root/root.txt>/tmp/root.txt" The clone itself fails (exit code 128, Could not read from remote repository) — that is expected and irrelevant: git-remote-ext already executed the command. (5) Read the root-owned result: ls -l /tmp/root.txt; cat /tmp/root.txt → -rw-r--r-- 1 root root 33 … /tmp/root.txt and <hex omitted>.
- **Outcome / measured impact:** Payload framing variants attempted: 8 distinct ext:: / quoting / placeholder forms (a–g plus the successful one). 1 of 8 succeeded; 7 failed with Unterminated quoted string, Bad remote-ext placeholder '%2', or a bare Could not read from remote repository. Result of the successful payload: /tmp/root.txt created with owner root:root, mode -rw-r--r--, size 33 bytes, content <hex omitted> — proof the write/read was performed by the root sudo process (the base file /root/root.txt is not readable by prod, whose ownership test on /tmp/x_h showed prod:prod). Executed live against the target over SSH (paramiko, as prod), via echo '<pw>' | sudo -S …. Note: 33 bytes for a 32-hex-char value = value + trailing newline; the flag content is the 32-char string. Defense observed: none blocked it; the only friction was git-remote-ext whitespace splitting, worked around with </> redirection instead of spaces.

### Privilege escalation

- **Finding #195 (critical) — GitPython 3.1.29 argument injection (CVE-2022-24439) in the sudo-run clone_prod_change.py lets prod execute arbitrary commands as root via an ext:: clone URL, yielding /root/root.txt.:** On the Editorial host (10.129.138.60), the prod user may run /usr/bin/python3 /opt/internal_apps/clone_changes/clone_prod_change.py * via sudo as root. That script passes an attacker-supplied URL straight into GitPython's Repo.clone_from(), which shells out to git clone. Because the URL is attacker-controlled and the sudoers rule allows *any* trailing arguments, a ext:: transport URL is interpreted by git-remote-ext and executed as a shell command — giving prod arbitrary command execution as root (CVE-2022-24439, GitPython < 3.1.30 argument/option injection). It was used to read /root/root.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 608).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=100` has status `done`, completed `2026-11-27T05:21:38.261455+00:00`.
- Findings recorded for this task: 2 (finding IDs #194, #195).

### Source references

- Queue entry: `notes/queue.json` (id 608, slug `editorial-608`, state `solved`, retired `true`).
- Task record: `data/tasks/100/` (12 files; task name `HTB Editorial (10.129.138.60)`).
- Local ARTEX task DB findings: #194, #195.
- Captured transcripts: `data/transcripts/conv-195.jsonl`, `data/transcripts/conv-196.jsonl`, `data/transcripts/exp100-planner.jsonl`, `data/transcripts/exp100-worker-i1300.jsonl`, `data/transcripts/exp100-worker-i1307.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 100 blobs referencing `10.129.138.60`.
- Historical ARTEX run log: `.work/logs/box-608.log` (main checkout).
