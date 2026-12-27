# UnderPass (HTB machine 641)

- **Difficulty** 32 (Easy), Linux
- **Started** 2026-11-26T10:54:43Z, IP `10.129.231.213`
- **ArTeX task** 28
- **User flag** `a6fed770e3751a75e485f12bc053eb13` — accepted
- **Root flag** `657a4bb12857ecc5befea583fc07e4ff` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 146 blobs referencing `10.129.231.213`.
- ArTeX task `28`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Local user svcMosh can execute arbitrary commands as root via sudo NOPASSWD /usr/bin/mosh-server; a root mosh-server was started and connected to with mosh-client, giving a uid=0 shell and root.txt (finding #52, `privilege_escalation`)
  - **high** — daloRADIUS at /daloradius/ logs in with default administrator:radius and discloses RADIUS user svcMosh's MD5-Password <hex omitted>, which cracked to '<password omitted>' and gave a valid SSH account (user.txt) (finding #53, `default_credentials`)

## Evidence-backed expansion

### Enumeration

- Asset: UnderPass, 10.129.231.213 (SSH 22/tcp), asset ids 280 and 284. (finding #52)
- Interface: sudo policy for local user svcMosh — /etc/sudoers.d/* entry granting (ALL) NOPASSWD: /usr/bin/mosh-server. (finding #52)
- Binary: /usr/bin/mosh-server, mosh 1.3.2 (build mosh 1.3.2), Debian/Ubuntu package path /usr/bin. (finding #52)
- Affected principals: every account able to authenticate as svcMosh (and, if the rule is granted to a group, every member of that group). (finding #52)
- Host: 10.129.231.213 (hostname underpass), TCP/80, Apache/2.4.52 (Ubuntu). (finding #53)
- Application: daloRADIUS under /daloradius/. (finding #53)
- Endpoints: app/operators/login.php, app/operators/dologin.php, app/operators/home-main.php, app/operators/mng-list-all.php?type=user, app/operators/mng-edit.php?username=svcMosh. (finding #53)
- Account: operator administrator with default password radius. (finding #53)
- Disclosed data: RADIUS user svcMosh (ID 6), radcheck attribute MD5-Password :<redacted> <hex omitted>. (finding #53)
- Secondary surface: SSH on TCP/22 with the reused credential svcMosh:<redacted>. (finding #53)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #52 (high, `privilege_escalation`) — Local user svcMosh can execute arbitrary commands as root via sudo NOPASSWD /usr/bin/mosh-server; a root mosh-server was started and connected to with mosh-client, giving a uid=0 shell and root.txt**
- **Enumeration / affected scope:** (1) Asset: UnderPass, 10.129.231.213 (SSH 22/tcp), asset ids 280 and 284. (2) Interface: sudo policy for local user svcMosh — /etc/sudoers.d/* entry granting (ALL) NOPASSWD: /usr/bin/mosh-server. (3) Binary: /usr/bin/mosh-server, mosh 1.3.2 (build mosh 1.3.2), Debian/Ubuntu package path /usr/bin. (4) Affected principals: every account able to authenticate as svcMosh (and, if the rule is granted to a group, every member of that group).
- **Attack path:** The local account svcMosh (uid 1002) on UnderPass (10.129.231.213) may run /usr/bin/mosh-server as root without a password ((ALL) NOPASSWD: /usr/bin/mosh-server). Because mosh-server spawns the user's login shell with the privileges of the process that started it, the sudo rule is equivalent to a passwordless root shell: a sudo mosh-server instance was started and joined with mosh-client, yielding a live uid=0 session from which /root/root.txt was read.
- **Key reproduction steps:** (1) Authenticate over SSH as the low-privileged user (password obtained from the daloRADIUS disclosure in finding #53): ssh svcMosh@10.129.231.213 (password <password omitted>). (2) Confirm the rule: sudo -n -l (3) Start a root mosh-server bound to loopback and capture the printed connection string: sudo -n /usr/bin/mosh-server new -p 46861 -i 127.0.0.1 2>&1 → MOSH CONNECT 46861 <password omitted> (4) From a PTY session as svcMosh (a PTY is required by mosh-client), connect to it with the printed key: TERM=xterm MOSH_KEY=<password omitted> /usr/bin/mosh-client 127.0.0.1 46861 (5) In the resulting mosh session (banner [mosh] root@underpass: <redacted>) run: id; cat /root/root.txt > /tmp/rootflag.txt; chmod 644 /tmp/rootflag.txt; echo MARKER_OK Then, back in the normal SSH session: cat /tmp/rootflag.txt → <hex omitted>. Steps 3–5 are automated end-to-end by the script in the PoC section (reproduced on 2026-11-26 with the values shown).
- **Outcome / measured impact:** 1 of 1 command sets executed through the escalated session ran as root; the session reported uid=0(root) gid=0(root) groups=0(root). The executed command created /tmp/rootflag.txt owned by root root (mode -rw-r--r--, 33 bytes) from /root/root.txt, and it was then read back as the unprivileged user — proof the write happened with root's own identity, not via a pre-existing world-readable copy. Escalation cost: one sudo invocation plus one mosh-client connection; no password prompt occurred (sudo -n succeeded), and sudo -n -l listed the rule verbatim. Proof basis: executed live on the target; mosh-server (mosh 1.3.2), binary mode -rwxr-xr-x root root (not setuid), so the effect is entirely attributable to the sudoers rule.

**Finding #53 (high, `default_credentials`) — daloRADIUS at /daloradius/ logs in with default administrator:radius and discloses RADIUS user svcMosh's MD5-Password <hex omitted>, which cracked to '<password omitted>' and gave a valid SSH account (user.txt)**
- **Enumeration / affected scope:** (1) Host: 10.129.231.213 (hostname underpass), TCP/80, Apache/2.4.52 (Ubuntu). (2) Application: daloRADIUS under /daloradius/. (3) Endpoints: app/operators/login.php, app/operators/dologin.php, app/operators/home-main.php, app/operators/mng-list-all.php?type=user, app/operators/mng-edit.php?username=svcMosh. (4) Account: operator administrator with default password radius. (5) Disclosed data: RADIUS user svcMosh (ID 6), radcheck attribute MD5-Password :<redacted> <hex omitted>. (6) Secondary surface: SSH on TCP/22 with the reused credential svcMosh:<redacted>.
- **Attack path:** The daloRADIUS management interface exposed at http://10.129.231.213/daloradius/ accepts the product's shipped default operator credentials administrator:radius, and after login renders RADIUS user svcMosh's password as an unsalted MD5 hash (<hex omitted>) in clear text on the user list and edit pages. That hash cracks to <password omitted>, which is also the valid SSH password for the local OS account svcMosh — giving an unauthenticated attacker an OS shell and user.txt.
- **Key reproduction steps:** (1) Fetch the operator login page and extract the CSRF token: <redacted> -s --noproxy '*' -c cj.txt http://10.129.231.213/daloradius/app/operators/login.php -o l.html TOK=$(grep -o 'name="csrf_token" type="hidden" value="[a-f0-9]*' l.html | sed 's/.*value="//') (2) Log in with the default credentials: curl -s --noproxy '*' -b cj.txt -c cj.txt -i -X POST http://10.129.231.213/daloradius/app/operators/dologin.php --data-urlencode operator_user=administrator --data-urlencode operator_pass=<redacted> --data-urlencode csrf_token=<redacted> A 302 Found with Location: index.php indicates success. (3) Confirm the authenticated session: curl -s --noproxy '*' -b cj.txt http://10.129.231.213/daloradius/app/operators/home-main.php → page title Dashboard :: daloRADIUS. (4) Dump the user list (contains the password hash): curl -s --noproxy '*' -b cj.txt "http://10.129.231.213/daloradius/app/operators/mng-list-all.php?type=user" The row for svcMosh (ID 6) shows <hex omitted>; the same value appears in mng-edit.php?username=svcMosh under MD5-Password. (5) Crack the unsalted MD5 against rockyou.txt: <password omitted> (entry 2,983,952). (6) Authenticate to SSH with the cracked password (ssh binary absent in the test container, so paramiko was used): python3 ssh_try.py svcMosh <password omitted> → SUCCESS svcMosh <password omitted>, uid=1002(svcMosh), then read /home/svcMosh/user.txt.
- **Outcome / measured impact:** Default operator login: 1 of 1 attempts authenticated (administrator:radius). RADIUS user records disclosed: 1 (svcMosh, ID 6) with its full MD5 password hash displayed. Hash cracking: 1 of 1 hashes cracked — <password omitted> found at wordlist entry 2,983,952 of rockyou.txt in ~2.5 s (offline, unsalted MD5). SSH authentication: 1 of 1 attempts with the cracked password succeeded, yielding uid=1002(svcMosh) and read access to /home/svcMosh/user.txt (<hex omitted>). Defenses encountered: a CSRF token was present and correctly submitted (so CSRF protection worked as designed), but there was no rate limiting, lockout, or MFA on the login form, and no salting/key stretching on the stored password. Proof basis: executed live against 10.129.231.213 (all steps below ran end-to-end during this task).

### Privilege escalation

- **Finding #52 (high) — Local user svcMosh can execute arbitrary commands as root via sudo NOPASSWD /usr/bin/mosh-server; a root mosh-server was started and connected to with mosh-client, giving a uid=0 shell and root.txt:** The local account svcMosh (uid 1002) on UnderPass (10.129.231.213) may run /usr/bin/mosh-server as root without a password ((ALL) NOPASSWD: /usr/bin/mosh-server). Because mosh-server spawns the user's login shell with the privileges of the process that started it, the sudo rule is equivalent to a passwordless root shell: a sudo mosh-server instance was started and joined with mosh-client, yielding a live uid=0 session from which /root/root.txt was read.
- **Finding #53 (high) — daloRADIUS at /daloradius/ logs in with default administrator:radius and discloses RADIUS user svcMosh's MD5-Password <hex omitted>, which cracked to '<password omitted>' and gave a valid SSH account (user.txt):** The daloRADIUS management interface exposed at http://10.129.231.213/daloradius/ accepts the product's shipped default operator credentials administrator:radius, and after login renders RADIUS user svcMosh's password as an unsalted MD5 hash (<hex omitted>) in clear text on the user list and edit pages. That hash cracks to <password omitted>, which is also the valid SSH password for the local OS account svcMosh — giving an unauthenticated attacker an OS shell and user.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 641).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=28` has status `created`.
- Findings recorded for this task: 2 (finding IDs #52, #53).

### Source references

- Queue entry: `notes/queue.json` (id 641, slug `underpass-641`, state `solved`, retired `true`).
- Task record: `data/tasks/28/` (58 files; task name `HTB UnderPass (10.129.231.213)`).
- Local ARTEX task DB findings: #52, #53.
- Captured transcripts: `data/transcripts/conv-53.jsonl`, `data/transcripts/conv-54.jsonl`, `data/transcripts/exp28-planner.jsonl`, `data/transcripts/exp28-worker-i378.jsonl`, `data/transcripts/exp28-worker-i381.jsonl`, `data/transcripts/exp28-worker-i389.jsonl`, `data/transcripts/exp28-worker-i392.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 146 blobs referencing `10.129.231.213`.
- Historical ARTEX run log: `.work/logs/box-641.log` (main checkout).

### Evidence gaps

- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
