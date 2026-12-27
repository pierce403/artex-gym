# SwagShop (HTB machine 188)

- **Difficulty** 41 (Easy), Linux
- **Started** 2026-11-27T08:28:01Z, IP `10.129.138.86`
- **ArTeX task** 114
- **User flag** `e78d4844edfd4b84a8fb1e2b208ffad6` — accepted
- **Root flag** `8668d5d660d04dfa76cd7c2c99873da3` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 151 blobs referencing `10.129.138.86`.
- ArTeX task `114`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Magento Shoplift SQL injection (CVE-2015-1397) — unauthenticated admin account creation (finding #225, `sqli`)
  - **high** — Authenticated Magento CMS template path-traversal include -> PHP session poisoning -> www-data RCE (finding #226, `rce`)
  - **high** — Sudo NOPASSWD /usr/bin/vi allows www-data to escape to root (finding #227, `privilege_escalation`)
  - **critical** — Magento 1.9 Cms_Wysiwyg block directive + directory traversal into PHP-poisoned /var/session/ gives a www-data (uid=33) RCE on swagshop.htb; the box's sudoers … (finding #228, `rce`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.138.86:80, vhost swagshop.htb — Magento 1.x storefront (1.9.x family; exact patch level not verified), Apache/2.4.29. (finding #225)
- Endpoint: POST /index.php/admin/Cms_Wysiwyg/directive/index/ (additionally reachable in the frontend-context route form, same controller). (finding #225)
- Vulnerable parameters: ___directive (chooses Adminhtml/report_search_grid + output=getCsvFile) and filter → popularity[field_expr] (SQL sink). forwarded=1 is sent along with them. (finding #225)
- Backend: MySQL accessed as root with dbname=swagshop (per leaked local.xml); MySQL 3306 is closed externally, so the injection is the external path to that DB. (finding #225)
- Same root cause elsewhere: the directive controller's other output=/type= block choices resolve through the same unescaped filter parsing; any block whose collection calls addFieldToFilter with an attacker-controlled field_expr-style key is affected. (finding #225)
- Asset: swagshop.htb / 10.129.138.86, Magento 1.9 CE (install date Wed, 08 May 2019 per app/etc/local.xml), Apache + PHP. (finding #226)
- Interface: Magento admin CMS page editor — POST /index.php/admin/cms_page/save/key/<key>/ and its public render GET /index.php/<identifier>?<param>. (finding #226)
- Parameter: the CMS page content field, specifically {{block type="core/template" template="<relative path>"}} → Mage_Core_Block_Template::setTemplate()/fetchView(). (finding #226)
- Session store exposed under the web path: GET /var/session/sess_<sid> returned 200 / 2540 bytes. (finding #226)
- Same root cause also present via the Shoplift entry point (Cms_Wysiwyg/directive) recorded by a parallel work item; see "Related findings". (finding #226)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #225 (critical, `sqli`) — Magento Shoplift SQL injection (CVE-2015-1397) — unauthenticated admin account creation**
- **Attack path:** The Magento 1.x admin route /index.php/admin/Cms_Wysiwyg/directive/index/ is reachable without any session or admin authentication. It base64-decodes a ___directive parameter and renders a block named inside it; when the block is Adminhtml/report_search_grid with output=getCsvFile, a second base64 parameter filter is parsed into the report collection's WHERE clause, and the popularity[field_expr] component is interpolated into SQL unescaped. Supplying popularity[field_expr]=0);<statement>; terminates the WHERE clause and stacks arbitrary SQL on the store database, which runs as root (credentials leaked separately by the web-readable /app/etc/local.xml). Using this, arbitrary INSERTs were …
- **Reproduction / commands:** (1) Set up name resolution (no DNS for the vhost): 1. Confirm the endpoint is unauthenticated and reachable (returns Magento's 2177-byte placeholder PNG, HTTP 200): (The ___directive value above is base64 of {{block type=Adminhtml/report_search_grid output=getCsvFile}} …

**Finding #226 (high, `rce`) — Authenticated Magento CMS template path-traversal include -> PHP session poisoning -> www-data RCE**
- **Attack path:** On the Magento 1.9 store at http://swagshop.htb (10.129.138.86), an administrator can place a {{block type="core/template" template="../../../../../../var/session/sess_<id>"}} directive in a CMS page. The block's template argument is resolved without path confinement, so the page controller includes a Magento session file whose content is attacker-influenced (User-Agent), and any PHP embedded in it executes. Result: arbitrary command execution as www-data, which on this host was then escalated to root via a NOPASSWD vi.
- **Reproduction / commands:** (1) Poison a frontend session with PHP. Obtain a frontend session id from a normal GET / (Set-Cookie: <redacted> then issue a request carrying the payload in the User-Agent so Magento persists it into the session: curl -s --noproxy '*' -A '<?php … (2) Verify the poison is stored in the readable session file: curl -s --noproxy '*' --resolve swagshop.htb:80:10.129.138.86 \ http://swagshop.htb/var/session/sess_fi7dp9926a65m11hj5hdosr337 -o sess.txt -w '%{http_code} %{size_download}\n' Expected 200 2540 and … (3) Log in to the admin panel (GET /index.php/admin/ to obtain form_key, then POST /index.php/admin/index/index/ with login[username]=haxor, login[password]=<password omitted>!). (4) Create the CMS page through the admin grid/new-page form (use the form_key and the edit_form action discovered on /index.php/admin/cms_page/new/key/<key>/), with:

**Finding #227 (high, `privilege_escalation`) — Sudo NOPASSWD /usr/bin/vi allows www-data to escape to root**
- **Attack path:** The sudoers policy on SwagShop (swagshop / 10.129.138.86) grants the web user www-data the right to run /usr/bin/vi with root privileges and no password ((root) NOPASSWD: <redacted> /var/www/html/*). Because Vim's :! ex command spawns a shell, any process running as www-data — in this engagement, the Magento template-include RCE shell (finding #226) — can execute arbitrary commands as root. This was used live to read /root/root.txt (<hex omitted>).
- **Reproduction / commands:** (1) Enumerate the sudo policy without a password: <redacted> -n -l Expected: one entry, (root) NOPASSWD: <redacted> /var/www/html/*. (2) Run vi as root on any file matching the allowed wildcard (the file is only a pretext — its content is irrelevant), feeding ex commands on stdin so no TTY is needed: printf ':!cat /root/root.txt\n:q!\n' | TERM=dumb sudo -n /usr/bin/vi /var/www/html/index.php (3) The :! command executes /bin/sh -c 'cat /root/root.txt' as root; the flag appears between the :! echo and the Press ENTER prompt. Vim prints Vim: Warning: Output is not to a terminal / Input is not from a terminal, but the shell escape still runs. (4) (Generic escalation) replace the command with /bin/sh -i, id, cat /etc/shadow, or a reverse shell — all run as root.

**Finding #228 (critical, `rce`) — Magento 1.9 Cms_Wysiwyg block directive + directory traversal into PHP-poisoned /var/session/ gives a www-data (uid=33) RCE on swagshop.htb; the box's sudoers NOPASSWD /usr/bin/vi …**
- **Attack path:** On the Magento 1.9 storefront http://swagshop.htb (10.129.138.86), the unauthenticated Cms_Wysiwyg/directive endpoint renders an attacker-supplied {{block type="core/template" template="..."}} directive; with dev/template/allow_symlink=1 set, a directory-traversal template value escapes the design directory and includes the web-readable, attacker-poisoned session file /var/session/sess_<SID>, so the PHP stored in it executes as www-data (uid=33). The box's (root) NOPASSWD: <redacted> /var/www/html/* rule then gives root. Both user.txt and root.txt were read end-to-end through this chain.
- **Reproduction / commands:** (1) Precondition — admin session and allow_symlink=1. Log in to /index.php/admin/ with the admin account created via CVE-2015-1397 (haxor / <password omitted>!; finding 225), capture form_key from the Developer config page, and save: curl -s --noproxy '*' $R -b cja.txt -c … (2) Poison a session, unauthenticated. Send a request whose User-Agent is PHP code; the frontend cookie value is the session id: curl -s --noproxy '*' $R -c cj4.txt \ 'http://swagshop.htb/' SID=$(awk '/frontend/{print $7}' cj4.txt | tail -1) curl -s --noproxy '*' $R … (3) Render the poisoned session as a template (unauthenticated endpoint), with traversal depth 6: CMD='id; echo ===USER===; cat /home/haris/user.txt; echo ===SUDO===; sudo -n -l 2>&1; echo ===LS===; ls -la /home/haris/ 2>&1' B64=$(printf '%s' "$CMD" | base64 -w0 | tr '+/' … (4) Root via the sudoers vi rule (run through the same RCE payload, feeding ex commands on stdin to keep the single-argument sudo match): printf ':!cat /root/root.txt > /var/www/html/var/session/root.txt\n:q!\n' | \ sudo -n /usr/bin/vi /var/www/html/var/session/pwn2.txt …

### Privilege escalation

- **Finding #225 (critical) — Magento Shoplift SQL injection (CVE-2015-1397) — unauthenticated admin account creation:** The Magento 1.x admin route /index.php/admin/Cms_Wysiwyg/directive/index/ is reachable without any session or admin authentication. It base64-decodes a ___directive parameter and renders a block named inside it; when the block is Adminhtml/report_search_grid with output=getCsvFile, a second base64 parameter filter is parsed into the report collection's WHERE clause, and the popularity[field_expr] component is interpolated into SQL unescaped. Supplying …
- **Finding #226 (high) — Authenticated Magento CMS template path-traversal include -> PHP session poisoning -> www-data RCE:** On the Magento 1.9 store at http://swagshop.htb (10.129.138.86), an administrator can place a {{block type="core/template" template="../../../../../../var/session/sess_<id>"}} directive in a CMS page. The block's template argument is resolved without path confinement, so the page controller includes a Magento session file whose content is attacker-influenced (User-Agent), and any PHP embedded in it executes. Result: arbitrary command execution as www-data, which on this host …
- **Finding #227 (high) — Sudo NOPASSWD /usr/bin/vi allows www-data to escape to root:** The sudoers policy on SwagShop (swagshop / 10.129.138.86) grants the web user www-data the right to run /usr/bin/vi with root privileges and no password ((root) NOPASSWD: <redacted> /var/www/html/*). Because Vim's :! ex command spawns a shell, any process running as www-data — in this engagement, the Magento template-include RCE shell (finding #226) — can execute arbitrary commands as root. This was used live to read /root/root.txt (<hex omitted>).
- **Finding #228 (critical) — Magento 1.9 Cms_Wysiwyg block directive + directory traversal into PHP-poisoned /var/session/ gives a www-data (uid=33) RCE on swagshop.htb; the …:** On the Magento 1.9 storefront http://swagshop.htb (10.129.138.86), the unauthenticated Cms_Wysiwyg/directive endpoint renders an attacker-supplied {{block type="core/template" template="..."}} directive; with dev/template/allow_symlink=1 set, a directory-traversal template value escapes the design directory and includes the web-readable, attacker-poisoned session file /var/session/sess_<SID>, so the PHP stored in it executes as www-data (uid=33). The box's (root) NOPASSWD …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 188).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=114` has status `done`, completed `2026-11-27T08:43:58.238141+00:00`.
- Findings recorded for this task: 4 (finding IDs #225, #226, #227, #228).
- Measured impact recorded in finding reports: #225: 1 unauthenticated HTTP request (the stacked-INSERT payload) created 1 working admin account (admin_user + admin_role rows) — no other traffic or credentials were needed. Timing oracle on the same unauthenticated endpoint (executed live): SELECT SLEEP(0); → 0.23 s SELECT … | #226: 4 crafted CMS page variants were created and rendered; 2 produced arbitrary file include (1 rendered app/etc/local.xml — HIT True cfg True; 1 executed PHP — HIT True uid True), the other 2 returned the plain page. 3 of 3 commands executed through the shell page succeeded: id → …

### Source references

- Queue entry: `notes/queue.json` (id 188, slug `swagshop-188`, state `solved`, retired `true`).
- Task record: `data/tasks/114/` (68 files; task name `HTB SwagShop (10.129.138.86)`).
- Local ARTEX task DB findings: #225, #226, #227, #228.
- Captured transcripts: `data/transcripts/conv-226.jsonl`, `data/transcripts/conv-227.jsonl`, `data/transcripts/conv-228.jsonl`, `data/transcripts/conv-229.jsonl`, `data/transcripts/exp114-planner.jsonl`, `data/transcripts/exp114-worker-i1479.jsonl`, `data/transcripts/exp114-worker-i1486.jsonl`, `data/transcripts/exp114-worker-i1488.jsonl`, `data/transcripts/exp114-worker-i1489.jsonl`, `data/transcripts/exp114-worker-i1495.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 151 blobs referencing `10.129.138.86`.
- Historical ARTEX run log: `.work/logs/box-188.log` (main checkout).
