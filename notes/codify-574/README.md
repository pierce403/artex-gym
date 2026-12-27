# Codify (HTB machine 574)

- **Difficulty** 35 (Easy), Linux
- **Started** 2026-11-26T15:40:02Z, IP `10.129.137.185`
- **ArTeX task** 49
- **User flag** `2ad8b44945e188090b4eb0b70515d185` — accepted
- **Root flag** `e594482a67127fba5b816135ba566429` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 92 blobs referencing `10.129.137.185`.
- ArTeX task `49`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — vm2 3.9.16 sandbox escape (CVE-2023-30547) in Codify's POST /run gives unauthenticated RCE as the svc user. (finding #97, `rce`)
  - **high** — Sudo mysql-backup.sh compares the root DB password with an unquoted glob pattern, letting joshua brute-force /root/.creds; that password is reused for the system root account, giving root (root.txt read). (finding #98, `privilege-escalation`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.137.185, TCP/3000 (Express/Node.js "Codify" app). (finding #97)
- Endpoints: POST /run (JSON body {"code": "<base64 JS>"}); discovery surface includes /about, /editor, /limitations. (finding #97)
- Component/version: vm2 3.9.16 (explicitly linked from http://10.129.137.185:3000/about → https://github.com/patriksimek/vm2/releases/tag/3.9.16). (finding #97)
- Vulnerable class: sandbox escape (CVE-2023-30547); affects all vm2 < 3.9.17. (finding #97)
- Process context: runs as svc (uid 1001), owner of /var/www/contact (app source + tickets.db). (finding #97)
- Host: 10.129.137.185 ("Codify", Ubuntu 22.04, Linux) — registered assets 575 and 577. (finding #98)
- Vulnerable component: /opt/scripts/mysql-backup.sh (-rwxr-xr-x root root, 928 bytes, dated 2023-11-02). (finding #98)
- Attack surface entry point: sudo rule (root) /opt/scripts/mysql-backup.sh for user joshua. (finding #98)
- Secrets involved: /root/.creds (plaintext MariaDB root password, drwx------ root root), which doubles as the OS root password. (finding #98)
- Related (non-exploited) observations: mysqldump is called with -p"$DB_PASS" (secret on the process command line, readable via ps//proc while the run lasts), and the backup directory is created 774 root:sys-adm (sys-adm currently has no members). (finding #98)
- Environment details: client mysql Ver 8.0.35-0ubuntu0.22.04.1; server 10.10.3-MariaDB-1:10.10.3+maria~ubu2204 in container f88b314ed6a4. (finding #98)
- Not a duplicate: finding 97 covers the vm2 3.9.16 sandbox escape on POST /run (foothold, RCE as svc); this finding is the distinct root escalation step. (finding #98)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #97 (high, `rce`) — vm2 3.9.16 sandbox escape (CVE-2023-30547) in Codify's POST /run gives unauthenticated RCE as the svc user.**
- **Enumeration / affected scope:** (1) Asset: 10.129.137.185, TCP/3000 (Express/Node.js "Codify" app). (2) Endpoints: POST /run (JSON body {"code": "<base64 JS>"}); discovery surface includes /about, /editor, /limitations. (3) Component/version: vm2 3.9.16 (explicitly linked from http://10.129.137.185:3000/about → https://github.com/patriksimek/vm2/releases/tag/3.9.16). (4) Vulnerable class: sandbox escape (CVE-2023-30547); affects all vm2 < 3.9.17. (5) Process context: runs as svc (uid 1001), owner of /var/www/contact (app source + tickets.db).
- **Attack path:** The Codify web application on http://10.129.137.185:3000 exposes an unauthenticated code-execution endpoint, POST /run, that evaluates user-supplied JavaScript inside the vm2 3.9.16 sandbox. That version is vulnerable to the public sandbox escape CVE-2023-30547; a crafted Proxy/getPrototypeOf stack-overflow payload climbs out of the sandbox, reaches the host process object and gives arbitrary OS command execution as the service account svc (uid 1001).
- **Key reproduction steps:** (1) Confirm the app and its vm2 version: curl -s --noproxy '*' http://10.129.137.185:3000/about | grep -i vm2 → the page links releases/tag/3.9.16. (2) Confirm the endpoint contract from /editor, whose client script is btoa(code) then fetch('/run', {body: JSON.stringify({code: encodedCode})}). (3) Build the escape payload (declares c from a thrown Proxy, then calls process.mainModule.require('child_process').execSync(...)), base64 it, and POST it as {"code": ...} to /run. (4) The response body {"output":"uid=1001(svc) gid=1001(svc) groups=1001(svc)\ncodify\nsvc"} proves execution as svc on host codify. (5) Reuse the same script with a different command, e.g. cd /var/www/contact && sqlite3 tickets.db "select * from users;", to dump the credential table.
- **Outcome / measured impact:** Payloads: 2 crafted escape payloads were sent; 1 of 1 syntactically valid payloads executed (the other failed with c is not defined — a JavaScript scoping bug in the attacker's own snippet, not target-side filtering). 1 of 1 payloads reached process.mainModule.require('child_process'). Command execution: 3 distinct follow-up command batches were executed through the escaped sandbox and returned output: (id; hostname; whoami), directory listings of /home/svc, /home/joshua, /var/www/contact, and a sqlite3 dump of tickets.db. Every one returned stdout. Data reached: the users table of /var/www/contact/tickets.db yielded 1 user row (3 | joshua | <hash omitted> plus both ticket rows. The bcrypt hash matched 1 of 28 candidate passwords (<password omitted>), giving SSH as joshua and /home/joshua/user.txt (<hex omitted>). What the defense was supposed to do: the /limitations page states that Node modules are restricted. The escape bypassed this entirely — no allow-list was consulted because the payload never uses the sandbox's require; it walks from a thrown Proxy prototype to process.mainModule.require. Proof basis: executed live against the target (not lab, not static). No HTTP traffic was auto-bound (see Evidence), so quotes below come from the captured tool output of the exploitation session.

**Finding #98 (high, `privilege-escalation`) — Sudo mysql-backup.sh compares the root DB password with an unquoted glob pattern, letting joshua brute-force /root/.creds; that password is reused for the system root account, giving root (root.txt read).**
- **Enumeration / affected scope:** (1) Host: 10.129.137.185 ("Codify", Ubuntu 22.04, Linux) — registered assets 575 and 577. (2) Vulnerable component: /opt/scripts/mysql-backup.sh (-rwxr-xr-x root root, 928 bytes, dated 2023-11-02). (3) Attack surface entry point: sudo rule (root) /opt/scripts/mysql-backup.sh for user joshua. (4) Secrets involved: /root/.creds (plaintext MariaDB root password, drwx------ root root), which doubles as the OS root password. (5) Related (non-exploited) observations: mysqldump is called with -p"$DB_PASS" (secret on the process command line, readable via ps//proc while the run lasts), and the backup directory is created 774 root:sys-adm (sys-adm currently has no members). (6) Environment details: client mysql Ver 8.0.35-0ubuntu0.22.04.1; server 10.10.3-MariaDB-1:10.10.3+maria~ubu2204 in container f88b314ed6a4. (7) Not a duplicate: finding 97 covers the vm2 3.9.16 sandbox escape on POST /run (foothold, RCE as svc); this finding is the distinct root escalation step.
- **Attack path:** The sudo-executable script /opt/scripts/mysql-backup.sh (runnable as root by the unprivileged user joshua) reads the MariaDB root password from /root/.creds and compares it to the operator-supplied password using an unquoted right-hand side inside [[ ... == ... ]]. Because the RHS is interpreted as a glob pattern, a user-supplied * matches any secret, and a user-supplied prefix (PREFIX*) matches whenever the secret starts with PREFIX. This turns the script into a password-comparison oracle that let the tester recover the full 21-character MariaDB root password from an unprivileged shell; that same string was reused as the OS root account password, yielding a root shell and /root/root.txt.
- **Key reproduction steps:** (1) Confirm the delegation and read the script (it is world-readable and does not need sudo to read): ssh joshua@10.129.137.185 'sudo -l; cat /opt/scripts/mysql-backup.sh' # -> (root) /opt/scripts/mysql-backup.sh Relevant lines of the script: DB_USER="root" DB_PASS=$(/usr/bin/cat /root/.creds) read -s -p "Enter MySQL password for $DB_USER: " USER_PASS if [[ $DB_PASS =<redacted> $USER_PASS ]]; then # <-- RHS unquoted => glob match /usr/bin/echo "Password confirmed!" /usr/bin/echo "Password confirmation failed!"; exit 1 (2) Prove the glob injection — a bare * confirms the secret immediately (first line of stdin is joshua's sudo password, second is the probe). -k discards cached sudo credentials so the sudo password is always read from the pipe: printf '<password omitted>\n*\n' | sudo -k -S /opt/scripts/mysql-backup.sh (3) Recover the real value with a per-position prefix oracle: for each position send PREFIX + candidate + "*"; the only candidate that prints Password confirmed! is the true next character. Upload brute.sh (see PoC) and run it as joshua: # POS 1 = [k] ... POS 21 = [3] FULLPW=[<password omitted>] (4) Use the recovered string against the OS root account (password reuse) and read the flag: printf '<password omitted>\n' | su root -c 'id; hostname; cat /root/root.txt' Result: uid=0(root) gid=0(root) groups=0(root) / codify / <hex omitted>.
- **Outcome / measured impact:** Credential recovery: 21 of 21 characters recovered, one position at a time. The scan space per position was the 79-character alphabet declared in brute.sh; across 21 positions that is at most 21 × 79 = 1,659 oracle invocations, executed in parallel per position. Exactly one candidate per position produced Password confirmed!, so 0 false positives, and the concatenated string was accepted on the first full-string attempt (FULLPW=[<password omitted>]). Escalation: 1 of 1 attempts succeeded. printf '<password omitted>\n' | su root -c "id; hostname; cat /root/root.txt" returned uid=0(root) gid=0(root) groups=0(root), hostname codify, and the 32-character root flag <hex omitted>. What the defense blocked: nothing. The script has no attempt counter, no delay, no logging of failures and no lockout; the only cost of a probe is one sudo invocation. A single wildcard probe (*) confirmed the entire secret at once — the brute force was only needed to *learn the value*, not to pass the check. Proof basis: executed live against 10.129.137.185 over SSH (paramiko), with the raw command output quoted below. Counter-evidence checked: reading the flag through the database was attempted and failed — select load_file("/root/root.txt") returned NULL because MariaDB 10.10.3 runs in a container (@@hostname = f88b314ed6a4, @@datadir=/var/lib/mysql/, only 127.0.0.1:3306 published) whose filesystem has no /root/root.txt. This rules out "it was only a DB file read" and confirms the escalation came from password reuse onto the OS root account.

### Privilege escalation

- **Finding #98 (high) — Sudo mysql-backup.sh compares the root DB password with an unquoted glob pattern, letting joshua brute-force /root/.creds; that password is reused for the system root account, giving root (root.txt read).:** The sudo-executable script /opt/scripts/mysql-backup.sh (runnable as root by the unprivileged user joshua) reads the MariaDB root password from /root/.creds and compares it to the operator-supplied password using an unquoted right-hand side inside [[ ... == ... ]]. Because the RHS is interpreted as a glob pattern, a user-supplied * matches any secret, and a user-supplied prefix (PREFIX*) matches whenever the secret starts with PREFIX. This turns the script into a password-comparison oracle that let the tester recover the full 21-character MariaDB root password from an unprivileged shell; that same string was reused as the OS root account password, yielding a root shell and /root/root.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 574).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=49` has status `done`, completed `2026-11-26T15:51:02.744926+00:00`.
- Findings recorded for this task: 2 (finding IDs #97, #98).

### Source references

- Queue entry: `notes/queue.json` (id 574, slug `codify-574`, state `solved`, retired `true`).
- Task record: `data/tasks/49/` (19 files; task name `HTB Codify (10.129.137.185)`).
- Local ARTEX task DB findings: #97, #98.
- Captured transcripts: `data/transcripts/conv-98.jsonl`, `data/transcripts/conv-99.jsonl`, `data/transcripts/exp49-planner.jsonl`, `data/transcripts/exp49-worker-i642.jsonl`, `data/transcripts/exp49-worker-i648.jsonl`, `data/transcripts/exp49-worker-i650.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 92 blobs referencing `10.129.137.185`.
- Historical ARTEX run log: `.work/logs/box-574.log` (main checkout).
