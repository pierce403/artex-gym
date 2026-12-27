# Spectra (HTB machine 317)

- **Difficulty** 41 (Easy), Other
- **Started** 2026-11-27T08:06:48Z, IP `10.129.138.83`
- **ArTeX task** 113
- **User flag** `e89d27fe195e9114ffa72ba8913a6130` — accepted
- **Root flag** `d44519713b889d5e1f9e536d0c6df2fc` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 211 blobs referencing `10.129.138.83`.
- ArTeX task `113`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — World-readable WordPress backup config /testing/wp-config.php.save leaks DB creds devtest:devteam01, and the same password is reused for the WordPress … (finding #222, `sensitive-file-exposure / credential-reuse leading to RCE`)
  - **high** — World-readable /etc/autologin/passwd leaks katie's plaintext OS password (user pivot) (finding #223, `sensitive-file-exposure`)
  - **high** — User katie (member of the 'developers' group) can escalate to root on Spectra: the upstart jobs /etc/init/test*.conf execute /srv/nodetest.js as root … (finding #224, `local-privilege-escalation (insecure permissions + sudo NOPASSWD)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.138.83 (spectra.htb), HTTP/80, nginx 1.17.4, PHP 5.6.40. (finding #222)
- Interfaces: (finding #222)
- http://spectra.htb/testing/ — autoindex enabled, exposes wp-config.php.save. (finding #222)
- http://spectra.htb/main/ — WordPress 5.4.2 (<meta name="generator" content="WordPress 5.4.2" />), wp-login.php, wp-admin/plugin-install.php, wp-admin/update.php?action=upload-plugin, wp-admin/theme-editor.php. (finding #222)
- Affected parameters/artifacts: /testing/wp-config.php.save (file), WordPress login log/pwd, upload field pluginzip + _wpnonce. (finding #222)
- Same root cause, additional location: /main/wp-config.php also exposes dev:development01 (read through the webshell; DB user dev with GRANT ALL ON dev.* at localhost). Recorded here, not a separate finding. (finding #222)
- Version context: WordPress 5.4.2 (outdated), X-Powered-By: PHP/5.6.40 (EOL). (finding #222)
- Asset: Spectra / 10.129.138.83 (spectra.htb) — ChromeOS-derived Linux (Chromium OS autologin init script present). (finding #223)
- File: /etc/autologin/passwd (19 bytes, -rw-r--r-- 1 root root), read through the nginx webshell at http://spectra.htb/main/wp-content/plugins/x/x.php?c=<cmd> (asset 1583). (finding #223)
- Related but distinct config seen readable on the host: /opt/autologin.conf.orig (same autologin mechanism, world-readable) and /etc/chrome_dev.conf (-rw-r--r-- root:root). (finding #223)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #222 (high, `sensitive-file-exposure / credential-reuse leading to RCE`) — World-readable WordPress backup config /testing/wp-config.php.save leaks DB creds devtest:devteam01, and the same password is reused for the WordPress administrator account on …**
- **Attack path:** The testing vhost of Spectra (10.129.138.83, WordPress, nginx/1.17.4) has directory listing enabled and ships a world-readable WordPress configuration backup, http://spectra.htb/testing/wp-config.php.save, which discloses the database credentials devtest:devteam01. The same password was reused for the WordPress administrator on the production site http://spectra.htb/main (administrator:<redacted>), so an unauthenticated attacker turns the file disclosure into an admin session, uploads a PHP plugin and executes arbitrary commands as the web user nginx.
- **Reproduction / commands:** (1) All requests use --noproxy '*'; add the vhost mapping first (no DNS for HTB vhosts). `bash # 0) map vhost grep -q spectra.htb /etc/hosts | | echo "10.129.138.83 spectra.htb testing.spectra.htb" >> /etc/hosts # 1) confirm directory listing curl -s -o /dev/null -w …

**Finding #223 (high, `sensitive-file-exposure`) — World-readable /etc/autologin/passwd leaks katie's plaintext OS password (user pivot)**
- **Attack path:** On the HTB host Spectra (10.129.138.83, spectra.htb), the autologin secret file /etc/autologin/passwd is owned by root:root with mode 0644, so any local user — including the unprivileged nginx web account (uid 20155) — can read it. The file contains the plaintext login password SummerHereWeCome!! for the interactive user katie (uid 20156, member of developers). Reusing that password over SSH from the attacker host authenticates as katie and yields /home/katie/user.txt.
- **Reproduction / commands:** (1) As nginx, inspect the autologin mechanism and the file permissions: cat /etc/init/autologin.conf # shows: passwd="$(cat /etc/autologin/passwd)" then inject-keys.py -s "$passwd" -k enter Observed: /etc/autologin = drwxr-xr-x root root; passwd = <redacted> 1 root root 19. (2) Read the secret through the existing webshell: curl --noproxy '*' --resolve spectra.htb:80:10.129.138.83 -G \ 'http://spectra.htb/main/wp-content/plugins/x/x.php' \ → SummerHereWeCome!! (verified byte-exact with od -c: S u m m e r H e r e W e C o m e ! ! \n, 0000023 … (3) From the attacker host, log in as katie over SSH with that password and read the flag (no ssh binary in the container, so paramiko): Output: uid=20156(katie) gid=20157(katie) groups=20157(katie),20158(developers) and cat /home/katie/user.txt → <hex omitted>. (4) Flag saved to /app/data/sessions/conv-223/spectra-317-user.txt (and conv-222/).

**Finding #224 (high, `local-privilege-escalation (insecure permissions + sudo NOPASSWD)`) — User katie (member of the 'developers' group) can escalate to root on Spectra: the upstart jobs /etc/init/test*.conf execute /srv/nodetest.js as root, /srv/nodetest.js is …**
- **Attack path:** The low-privileged user katie can become root because three controls compose badly: the upstart job /etc/init/test.conf (and its identical clones test1.conf–test10.conf) executes /srv/nodetest.js as uid 0; /srv/nodetest.js is mode 0775 root:<redacted> and katie is in group developers; and katie's sudoers entry is (ALL) SETENV: NOPASSWD: <redacted> Overwriting the Node.js script with an attacker payload and running sudo -n /sbin/initctl start test runs that payload as root. Related but distinct findings (no duplicate of this defect): #222 (world-readable WordPress backup config → credential reuse → web RCE) and #223 (/etc/autologin/passwd world-readable → katie's plaintext password, the …
- **Reproduction / commands:** (1) Obtain katie's plaintext password from the world-readable /etc/autologin/passwd (see finding #223), e.g. through the WordPress webshell: cat /etc/autologin/passwd → SummerHereWeCome!!. (2) SSH to the host as katie and confirm the group membership: id # uid=20156(katie) gid=20157(katie) groups=20157(katie),20158(developers) (3) Confirm the vulnerable configuration: echo "SummerHereWeCome!!" | sudo -S -l Expect -rwxrwxr-x 1 root developers 251, the exec ... node /srv/nodetest.js script stanza, and (ALL) SETENV: NOPASSWD: <redacted> (4) Back up the original and overwrite the script with a Node.js payload (file is group-writable; srv dir is not, so use a redirect into the existing file): base64 -w0 /srv/nodetest.js > nodetest.orig.b64 # write payload.js (see PoC) and copy it in: base64 -d payload.b64 > …

### Privilege escalation

- **Finding #222 (high) — World-readable WordPress backup config /testing/wp-config.php.save leaks DB creds devtest:devteam01, and the same password is reused for the …:** The testing vhost of Spectra (10.129.138.83, WordPress, nginx/1.17.4) has directory listing enabled and ships a world-readable WordPress configuration backup, http://spectra.htb/testing/wp-config.php.save, which discloses the database credentials devtest:devteam01. The same password was reused for the WordPress administrator on the production site http://spectra.htb/main (administrator:<redacted>), so an unauthenticated attacker turns the file disclosure into an admin …
- **Finding #223 (high) — World-readable /etc/autologin/passwd leaks katie's plaintext OS password (user pivot):** On the HTB host Spectra (10.129.138.83, spectra.htb), the autologin secret file /etc/autologin/passwd is owned by root:root with mode 0644, so any local user — including the unprivileged nginx web account (uid 20155) — can read it. The file contains the plaintext login password SummerHereWeCome!! for the interactive user katie (uid 20156, member of developers). Reusing that password over SSH from the attacker host authenticates as katie and yields /home/katie/user.txt.
- **Finding #224 (high) — User katie (member of the 'developers' group) can escalate to root on Spectra: the upstart jobs /etc/init/test*.conf execute /srv/nodetest.js as …:** The low-privileged user katie can become root because three controls compose badly: the upstart job /etc/init/test.conf (and its identical clones test1.conf–test10.conf) executes /srv/nodetest.js as uid 0; /srv/nodetest.js is mode 0775 root:<redacted> and katie is in group developers; and katie's sudoers entry is (ALL) SETENV: NOPASSWD: <redacted> Overwriting the Node.js script with an attacker payload and running sudo -n /sbin/initctl start test runs that payload as root. …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 317).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=113` has status `created`.
- Findings recorded for this task: 3 (finding IDs #222, #223, #224).
- Measured impact recorded in finding reports: #222: Measurement | Result | Basis | --- | --- | --- | Backup-config filenames probed | 1 of 6 returned 200 (wp-config.php.save, 2888 bytes); wp-config.php.bak, ~, wp-config.bak, .old, .disabled all 404 | live, 2026-11-27 | Directory index | GET /testing/ → 200, 2514 bytes (listing … | #223: 1 of 1 plaintext credentials recovered from the file (SummerHereWeCome!!, 19 bytes incl. newline, confirmed by od -c). 1 of 1 SSH login attempts succeeded (katie@10.129.138.83:22) — no failures, no brute force. 1 flag file read as a consequence: /home/katie/user.txt → <hex …

### Source references

- Queue entry: `notes/queue.json` (id 317, slug `spectra-317`, state `solved`, retired `true`).
- Task record: `data/tasks/113/` (40 files; task name `HTB Spectra (10.129.138.83)`).
- Local ARTEX task DB findings: #222, #223, #224.
- Captured transcripts: `data/transcripts/conv-223.jsonl`, `data/transcripts/conv-224.jsonl`, `data/transcripts/conv-225.jsonl`, `data/transcripts/exp113-planner.jsonl`, `data/transcripts/exp113-worker-i1466.jsonl`, `data/transcripts/exp113-worker-i1471.jsonl`, `data/transcripts/exp113-worker-i1472.jsonl`, `data/transcripts/exp113-worker-i1477.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 211 blobs referencing `10.129.138.83`.
- Historical ARTEX run log: `.work/logs/box-317.log` (main checkout).

### Evidence gaps

- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
