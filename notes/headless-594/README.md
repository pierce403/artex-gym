# Headless (HTB machine 594)

- **Difficulty** 32 (Easy), Linux
- **Started** 2026-11-26T10:25:50Z, IP `10.129.137.144`
- **ArTeX task** 26
- **User flag** `060eef1cf30dc4d042132e4658142c42` — accepted
- **Root flag** `bd86d11789236acae53f068c668635da` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 157 blobs referencing `10.129.137.144`.
- ArTeX task `26`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — The is_admin cookie is signed with a static hardcoded itsdangerous key (b'<token omitted>', URLSafeSerializer defaults), so an unauthenticated attacker can forge a valid admin cookie and reach the admin-only /dashboard (authentication/authorization bypass) without the admin bot. (finding #48, `broken-authentication`)
  - **critical** — The /dashboard POST 'date' parameter is passed to a shell unsanitized (OS command injection) executing as dvir; combined with sudo /usr/bin/syscheck running a relative ./initdb.sh as root, this yields full root compromise and both flags. (finding #49, `command-injection`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.137.144:5000 (HTB "Headless"), Flask app behind Werkzeug/2.2.2 Python/3.11.2. (finding #48)
- Interface/parameter: is_admin cookie consumed by /dashboard (and any route that authorizes on this value). (finding #48)
- Root cause version: itsdangerous.URLSafeSerializer with default signer parameters; app.secret_key = <redacted>. (finding #48)
- No other findings share this root cause; finding #49 (command-injection) is a distinct defect in the same app (unsanitized date + syscheck/initdb.sh), reached through this bypass. (finding #48)
- Asset: 10.129.137.144, TCP/5000 (Flask/Werkzeug 2.2.2, Python 3.11.2), app cwd /home/dvir/app, service user dvir. (finding #49)
- Interface: POST /dashboard, form field date (the "Generate a website health report" date input). (finding #49)
- Precondition: valid is_admin cookie. This is not a real barrier — the cookie is signed with the static key b'<token omitted>' (see finding #357 / node 357, broken-authentication); <password omitted> is simply URLSafeSerializer(b'...').dumps('admin'). (finding #49)
- Privilege-escalation component: sudo /usr/bin/syscheck (NOPASSWD for dvir) invoking ./initdb.sh via a relative path. (finding #49)
- Version scope: observed build only; the defect is in application code and the syscheck script rather than in a versioned library. (finding #49)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #48 (high, `broken-authentication`) — The is_admin cookie is signed with a static hardcoded itsdangerous key (b'<token omitted>', URLSafeSerializer defaults), so an unauthenticated attacker can forge a valid admin cookie and reach the admin-only /dashboard (authentication/authorization bypass) without the admin bot.**
- **Enumeration / affected scope:** (1) Asset: 10.129.137.144:5000 (HTB "Headless"), Flask app behind Werkzeug/2.2.2 Python/3.11.2. (2) Interface/parameter: is_admin cookie consumed by /dashboard (and any route that authorizes on this value). (3) Root cause version: itsdangerous.URLSafeSerializer with default signer parameters; app.secret_key = <redacted>. (4) No other findings share this root cause; finding #49 (command-injection) is a distinct defect in the same app (unsanitized date + syscheck/initdb.sh), reached through this bypass.
- **Attack path:** The Flask application on http://10.129.137.144:5000 stores the user's role in a client-side signed cookie is_admin produced with itsdangerous.URLSafeSerializer(b'<token omitted>') — a static, hardcoded secret. Because the key is public/static, an unauthenticated attacker can sign an arbitrary payload ("admin") and gain access to the admin-only /dashboard without any credentials or the on-box admin bot.
- **Key reproduction steps:** (1) Fetch the landing page and note the cookie the app sets on GET /: is_admin=<password omitted> (base64 payload "user" + signature). (2) Generate an admin cookie with the static key (see PoC). The serializer output must equal <password omitted>. (3) Request the protected dashboard with the forged cookie: <redacted> --noproxy '*' -i -b 'is_admin=<password omitted>' \ http://10.129.137.144:5000/dashboard → HTTP/1.1 200 OK, body <title>Administrator Dashboard</title>. (4) Control checks on the same URL: no cookie → 500 INTERNAL SERVER ERROR; the original user cookie → 401 UNAUTHORIZED.
- **Outcome / measured impact:** Cookie forgery fidelity: 2 of 2 payloads generated locally with the recovered key matched the live server's own cookie encoding byte-for-byte — dumps('user') = <password omitted> (the exact value the target issues on GET /) and dumps('admin') = <password omitted>. Authorization bypass: <redacted> of 1 requests carrying the forged admin cookie on /dashboard returned HTTP/1.1 200 OK with the protected page title Administrator Dashboard. Both 2 of 2 control requests were denied on the same endpoint (user-signed cookie → 401 UNAUTHORIZED; no cookie → 500 INTERNAL SERVER ERROR). Secret brute-force: 0 of 14.3M rockyou entries matched across 48 derivation/salt/digest combinations (default django-concat/itsdangerous/SHA-1 and variants), i.e. the key is not a dictionary password — it is the hardcoded literal <token omitted> (recovered from the published 0xdf Beyond Root source excerpt, then proven against the live server by the exact signature match above). Reach from the bypass: <redacted> dashboard's date handler executed id as uid=1000(dvir) and both box flags were obtained in the same session (that RCE stage is finding #49, not this report). Proof basis: executed live against the target (control vs. forged requests and local cookie generation replayed against the live signature).

**Finding #49 (critical, `command-injection`) — The /dashboard POST 'date' parameter is passed to a shell unsanitized (OS command injection) executing as dvir; combined with sudo /usr/bin/syscheck running a relative ./initdb.sh as root, this yields full root compromise and both flags.**
- **Enumeration / affected scope:** (1) Asset: 10.129.137.144, TCP/5000 (Flask/Werkzeug 2.2.2, Python 3.11.2), app cwd /home/dvir/app, service user dvir. (2) Interface: POST /dashboard, form field date (the "Generate a website health report" date input). (3) Precondition: valid is_admin cookie. This is not a real barrier — the cookie is signed with the static key b'<token omitted>' (see finding #357 / node 357, broken-authentication); <password omitted> is simply URLSafeSerializer(b'...').dumps('admin'). (4) Privilege-escalation component: sudo /usr/bin/syscheck (NOPASSWD for dvir) invoking ./initdb.sh via a relative path. (5) Version scope: observed build only; the defect is in application code and the syscheck script rather than in a versioned library.
- **Attack path:** The administrative report page POST /dashboard on the Flask application at 10.129.137.144:5000 takes the date form field and passes it to a shell without sanitisation, giving OS command injection as the service account dvir (uid 1000). The same date payload then abuses sudo /usr/bin/syscheck, which executes a relative ./initdb.sh from the current working directory as root, to obtain a SUID root bash and read both user.txt and root.txt. One authenticated request (admin cookie forged via the cookie-signing-key flaw already reported) therefore yields complete root compromise of the host.
- **Key reproduction steps:** (1) Forge the admin cookie (same secret as finding #357) and confirm dashboard access: python3 -c "from itsdangerous import URLSafeSerializer as U; print(U(b'<token omitted>').dumps('admin'))" # -> <password omitted> curl --noproxy '*' -i -b 'is_admin=<password omitted>' \ http://10.129.137.144:5000/dashboard # HTTP/1.1 200 OK, "Administrator Dashboard" (2) Prove command injection (note the ; after the date): curl --noproxy '*' -b 'is_admin=<password omitted>' \ http://10.129.137.144:5000/dashboard The response returns uid=1000(dvir) gid=1000(dvir) groups=1000(dvir),100(users) and /home/dvir/app. (3) Escalate and read both flags in one date payload (the initdb.sh body is base64-encoded to avoid quoting problems): B64=$(printf '#!/bin/bash\ncp /bin/bash /tmp/rb\nchown root:root /tmp/rb\nchmod 6777 /tmp/rb\n' | base64 -w0) curl -s --noproxy '*' -b 'is_admin=<password omitted>' \ (4) Expected: a "Database service is not running. Starting it..." line (the root-run syscheck executing our initdb.sh), followed by user and root flag values between the markers.
- **Outcome / measured impact:** 1 of 1 tested injection variant (; command chaining) executed, with stdout returned inside <div id="output-content"> — 100% success on the tested payload class. Commands executed and confirmed: id, whoami, pwd (proof), cat /home/dvir/user.txt, sudo /usr/bin/syscheck, /tmp/rb -p -c 'cat /root/root.txt' — 6 commands, all with output observed. Privilege boundary crossed: uid=1000(dvir) → SUID-root shell (/tmp/rb) reading /root/root.txt. Data extracted: 2 of 2 flags (user.txt = 32 hex chars, root.txt = 32 hex chars), both echoed to the HTTP response. Proof basis: all of the above executed live against 10.129.137.144 (recorded worker step outputs 12828/12830, 12835/12836, 12853/12854, 12864/12865).

### Privilege escalation

- **Finding #49 (critical) — The /dashboard POST 'date' parameter is passed to a shell unsanitized (OS command injection) executing as dvir; combined with sudo /usr/bin/syscheck running a relative ./initdb.sh as root, this yields full root compromise and both flags.:** The administrative report page POST /dashboard on the Flask application at 10.129.137.144:5000 takes the date form field and passes it to a shell without sanitisation, giving OS command injection as the service account dvir (uid 1000). The same date payload then abuses sudo /usr/bin/syscheck, which executes a relative ./initdb.sh from the current working directory as root, to obtain a SUID root bash and read both user.txt and root.txt. One authenticated request (admin cookie forged via the cookie-signing-key flaw already reported) therefore yields complete root compromise of the host.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 594).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=26` has status `done`, completed `2026-11-26T10:45:08.205583+00:00`.
- Findings recorded for this task: 2 (finding IDs #48, #49).

### Source references

- Queue entry: `notes/queue.json` (id 594, slug `headless-594`, state `solved`, retired `true`).
- Task record: `data/tasks/26/` (49 files; task name `HTB Headless (10.129.137.144)`).
- Local ARTEX task DB findings: #48, #49.
- Captured transcripts: `data/transcripts/conv-49.jsonl`, `data/transcripts/conv-50.jsonl`, `data/transcripts/exp26-planner.jsonl`, `data/transcripts/exp26-worker-i349.jsonl`, `data/transcripts/exp26-worker-i353.jsonl`, `data/transcripts/exp26-worker-i354.jsonl`, `data/transcripts/exp26-worker-i355.jsonl`, `data/transcripts/exp26-worker-i361.jsonl`, `data/transcripts/exp26-worker-i363.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 157 blobs referencing `10.129.137.144`.
- Historical ARTEX run log: `.work/logs/box-594.log` (main checkout).
