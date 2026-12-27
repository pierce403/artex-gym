# Dog (HTB machine 651)

- **Difficulty** 34 (Easy), Linux
- **Started** 2026-11-26T13:55:58Z, IP `10.129.231.223`
- **ArTeX task** 41
- **User flag** `48ba719e99448085ae05c56f172fa291` — accepted
- **Root flag** `a356067c7ec56eb22b2888133537bea4` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 97 blobs referencing `10.129.231.223`.
- ArTeX task `41`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Unauthenticated exposure of the Backdrop CMS .git repository (including Apache directory listing of .git/objects/) leaks an untracked settings.php blob … (finding #79, `information_disclosure / exposed_git_repository`)
  - **high** — Authenticated Backdrop CMS administrator can upload an arbitrary module archive via /?q=admin/installer/manual; enabling it executes attacker PHP on the … (finding #80, `authenticated_arbitrary_module_upload_rce`)
  - **high** — User johncusack has NOPASSWD sudo rights on /usr/local/bin/bee, a PHP CLI exposing an 'eval' command; 'sudo bee eval' executes arbitrary PHP as root (full root … (finding #81, `privilege_escalation / sudo_php_eval`)

## Evidence-backed expansion

### Enumeration

- Asset: http://10.129.231.223 / vhost dog.htb (also www.dog.htb), port 80 (finding #79)
- Server: Apache/2.4.41 (Ubuntu) with mod_autoindex enabled; Backdrop CMS 1.27.1 (BACKDROP_VERSION) (finding #79)
- Endpoints: /.git/HEAD, /.git/config, /.git/index, /.git/logs/HEAD, /.git/refs/heads/master, /.git/objects/<fanout>/<rest> and the autoindex of /.git/objects/ (finding #79)
- Parameters: none — plain unauthenticated GET (finding #79)
- Secondary exposure (same docroot misconfiguration, reported here as context only): GET /files/config_83dddd18e1ec67fd8ff5bba2453c7fb3/active/ returns an Apache listing of all Backdrop active config JSON (system.core.json, user.role.*.json, etc.) (finding #79)
- Secret leaked: $database = 'mysql://root:<redacted>/backdrop' in blob <hex omitted> (finding #79)
- Asset: http://10.129.231.223 / vhost dog.htb, Backdrop CMS 1.27.1 on Apache (PHP), webroot /var/www/html writable by www-data. (finding #80)
- Interfaces: POST /?q=admin/installer/manual (form installer_manager_install_form, file field files[project_upload], plus project_url, form_build_id, form_token), POST /?q=admin/modules (form system_modules, modules[<group>][<module>][enable] checkboxes), and the … (finding #80)
- Prerequisite: an authenticated account with module-administration rights (tiffany@dog.htb / BackDropJ2024DS2024, recovered from the exposed .git repository, finding #79). (finding #80)
- Asset: dog / dog.htb — 10.129.231.223 (asset ids 449, 454). (finding #81)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #79 (critical, `information_disclosure / exposed_git_repository`) — Unauthenticated exposure of the Backdrop CMS .git repository (including Apache directory listing of .git/objects/) leaks an untracked settings.php blob containing MySQL root …**
- **Attack path:** The Backdrop CMS document root on http://10.129.231.223 (dog.htb, Apache/2.4.41 on Ubuntu, Backdrop 1.27.1) serves its .git directory to anonymous users — including HEAD, config, index, logs/HEAD, refs/heads/master and, critically, an Apache autoindex of /.git/objects/. Walking the exposed loose objects yields an untracked (dangling) settings.php blob that contains the MySQL root URI including a plaintext password. That same password authenticates as the CMS administrator, turning an unauthenticated information disclosure into full CMS administrator takeover.
- **Reproduction / commands:** (1) Confirm the repository is served: curl -s --noproxy '*' -H 'Host: dog.htb' -o /dev/null -w '%{http_code} %{size_download}\n' \ http://10.129.231.223/.git/HEAD # => 200 23 curl -s --noproxy '*' -H 'Host: dog.htb' http://10.129.231.223/.git/HEAD # => ref … (2) Confirm autoindex on the object store (this is what makes the dangling objects reachable): curl -s --noproxy '*' -H 'Host: dog.htb' http://10.129.231.223/.git/objects/ | head -20 # => <title>Index of /.git/objects</title> ... links 0a/ 0b/ 0c/ ... (256 fanout dirs) (3) Enumerate and download every loose object, decompress it and grep for credentials (this is the exact walk performed in the engagement): python3 gitdump.py # see PoC section Result: objects 3239, hits 126, and the credential-bearing hit <hex omitted> 21732. (4) Read the blob content: python3 - <<'EOF' import zlib,glob p=glob.glob('repo/objects/51/<hex omitted>')[0] print(zlib.decompress(open(p,'rb').read()).decode()) # => ... $database = 'mysql://root:<redacted>/backdrop';

**Finding #80 (high, `authenticated_arbitrary_module_upload_rce`) — Authenticated Backdrop CMS administrator can upload an arbitrary module archive via /?q=admin/installer/manual; enabling it executes attacker PHP on the server, giving remote code …**
- **Attack path:** The Backdrop CMS 1.27.1 instance on dog.htb (10.129.231.223) lets any user with the *administer modules* permission upload an arbitrary module archive at /?q=admin/installer/manual and then enable it at /?q=admin/modules; the uploaded module's .module PHP file is executed by the server, which yields arbitrary command execution as www-data (uid 33).
- **Reproduction / commands:** (1) Log in as an administrator and keep the session cookie: (2) Build the malicious module (must contain a pod/ directory with pod.info and pod.module): (3) GET /?q=admin/installer/manual, extract form_build_id and form_token, then POST the same URL as multipart/form-data with project_url=, form_id=installer_manager_install_form, op=Install, and files[project_upload] = pod.tar.gz. Response: Installing pod | Dog maintenance … (4) Drive the batch to completion: repeat GET /core/authorize.php?batch=1&id=<N>&op=do_nojs until the batch finishes (JSON status:false / final HTML), then GET /?q=admin/modules and confirm modules[Other][pod][enable] exists.

**Finding #81 (high, `privilege_escalation / sudo_php_eval`) — User johncusack has NOPASSWD sudo rights on /usr/local/bin/bee, a PHP CLI exposing an 'eval' command; 'sudo bee eval' executes arbitrary PHP as root (full root compromise).**
- **Attack path:** Local user johncusack on the HackTheBox host dog (10.129.231.223) is allowed by sudoers to run /usr/local/bin/bee — the Backdrop CMS command-line tool — as any user. bee shipped with a built-in eval command (/backdrop_tool/bee/commands/php.bee.inc, callback eval_bee_callback) that passes its argument straight into PHP eval(). Running sudo bee eval 'system("...");' therefore executes arbitrary PHP as root, giving full control of the box.
- **Reproduction / commands:** (1) Set up name resolution (no DNS for HTB vhosts) — /etc/hosts was not writable in the attacker container here, so --resolve/Host: headers were used for web steps; SSH does not need it. (2) Obtain the johncusack credential. In this run it came from the chain: exposed .git (finding #79) → settings.php blob with MySQL root password → same string accepted for johncusack over SSH. (3) Log in and confirm the account: ssh johncusack@10.129.231.223 → password BackDropJ2024DS2024 → id → uid=1001(johncusack) gid=1001(johncusack) groups=1001(johncusack); cat ~/user.txt → <hex omitted>. (4) Enumerate sudo rights: echo '<redacted>' | sudo -S -l → User johncusack may run the following commands on dog: (ALL : ALL) /usr/local/bin/bee.

### Privilege escalation

- **Finding #79 (critical) — Unauthenticated exposure of the Backdrop CMS .git repository (including Apache directory listing of .git/objects/) leaks an untracked settings.php …:** The Backdrop CMS document root on http://10.129.231.223 (dog.htb, Apache/2.4.41 on Ubuntu, Backdrop 1.27.1) serves its .git directory to anonymous users — including HEAD, config, index, logs/HEAD, refs/heads/master and, critically, an Apache autoindex of /.git/objects/. Walking the exposed loose objects yields an untracked (dangling) settings.php blob that contains the MySQL root URI including a plaintext password. That same password authenticates as the CMS administrator …
- **Finding #80 (high) — Authenticated Backdrop CMS administrator can upload an arbitrary module archive via /?q=admin/installer/manual; enabling it executes attacker PHP on …:** The Backdrop CMS 1.27.1 instance on dog.htb (10.129.231.223) lets any user with the *administer modules* permission upload an arbitrary module archive at /?q=admin/installer/manual and then enable it at /?q=admin/modules; the uploaded module's .module PHP file is executed by the server, which yields arbitrary command execution as www-data (uid 33).
- **Finding #81 (high) — User johncusack has NOPASSWD sudo rights on /usr/local/bin/bee, a PHP CLI exposing an 'eval' command; 'sudo bee eval' executes arbitrary PHP as root …:** Local user johncusack on the HackTheBox host dog (10.129.231.223) is allowed by sudoers to run /usr/local/bin/bee — the Backdrop CMS command-line tool — as any user. bee shipped with a built-in eval command (/backdrop_tool/bee/commands/php.bee.inc, callback eval_bee_callback) that passes its argument straight into PHP eval(). Running sudo bee eval 'system("...");' therefore executes arbitrary PHP as root, giving full control of the box.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 651).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=41` has status `created`.
- Findings recorded for this task: 3 (finding IDs #79, #80, #81).
- Measured impact recorded in finding reports: #79: Anonymously fetched git metadata: 3 of 3 probed core files returned HTTP 200 (.git/HEAD = 23 bytes ref: refs/heads/master; .git/config = 92 bytes; .git/index = 344,667 bytes). packed-refs returned 404 — smart-HTTP (git ls-remote) fails, so the dumb protocol was used, which is … | #80: 1 of 1 uploaded module archives executed: pod.tar.gz (358 bytes, plain .tar.gz, no signature/allowlist validation) produced the batch install page Installing pod | Dog and a pod checkbox in admin/modules. Command execution verified with 2 of 2 test commands returning output: id …

### Source references

- Queue entry: `notes/queue.json` (id 651, slug `dog-651`, state `solved`, retired `true`).
- Task record: `data/tasks/41/` (3351 files; task name `HTB Dog (10.129.231.223)`).
- Local ARTEX task DB findings: #79, #80, #81.
- Captured transcripts: `data/transcripts/conv-80.jsonl`, `data/transcripts/conv-81.jsonl`, `data/transcripts/conv-82.jsonl`, `data/transcripts/exp41-planner.jsonl`, `data/transcripts/exp41-worker-i551.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 97 blobs referencing `10.129.231.223`.
- Historical ARTEX run log: `.work/logs/box-651.log` (main checkout).

### Evidence gaps

- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
