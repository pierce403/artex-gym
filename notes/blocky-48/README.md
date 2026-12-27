# Blocky (HTB machine 48)

- **Difficulty** 31 (Easy), Linux
- **Started** 2026-11-26T08:40:00Z, IP `10.129.137.127`
- **ArTeX task** 17
- **User flag** `f2bdb409303e8bf94cea6bc8434048a3` — accepted
- **Root flag** `b6122e6a6798339e0a8876a21ead000d` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 102 blobs referencing `10.129.137.127`.
- ArTeX task `17`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Unauthenticated users can download /plugins/files/BlockyCore.jar, whose BlockyCore.class contains hardcoded MySQL/root credentials root:<redacted>; the same password authenticates SSH user notch, giving user-level access and user.txt. (finding #30, `sensitive-information-disclosure / credential-reuse`)
  - **high** — User notch can run '(ALL : ALL) ALL' via sudo with the same password disclosed in BlockyCore.jar, allowing direct escalation to root and read of /root/root.txt. (finding #31, `privilege-escalation / sudo-misconfiguration`)

## Evidence-backed expansion

### Enumeration

- Host: 10.129.137.127 (HTB "Blocky", Linux), vhost blocky.htb. (finding #30)
- Web interface: GET http://10.129.137.127/plugins/ (Cute file browser; unauthenticated, HTTP 200, 745 bytes HTML) and GET /plugins/scan.php (unauthenticated JSON directory index, HTTP 200, 268 bytes). (finding #30)
- Disclosed file: GET /plugins/files/BlockyCore.jar (883 bytes) → com/myfirstplugin/BlockyCore.class. (finding #30)
- Data in the class: sqlHost = localhost, sqlUser = root, sqlPass = <redacted>. (finding #30)
- Downstream systems reachable with that secret: <redacted> on localhost (root) and SSH on port 22 (account notch, uid 1000, groups adm, sudo, dip, plugdev, lxd, lpadmin, sambashare). (finding #30)
- Host: Blocky, 10.129.137.127 (Linux, hostname Blocky). (finding #31)
- Service: SSH on 22/TCP (paramiko client), plus local sudo. (finding #31)
- Account: notch (uid 1000; member of groups adm, cdrom, sudo, dip, plugdev, lxd, lpadmin, sambashare). (finding #31)
- Misconfigured control: sudoers entry granting (ALL : ALL) ALL for notch (file location not inspected — unverified whether /etc/sudoers or a drop-in under /etc/sudoers.d/). (finding #31)
- Credential source (precondition): /plugins/files/BlockyCore.jar on http://blocky.htb (see finding 30). (finding #31)
- Exact sudo version not collected — unverified. (finding #31)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #30 (high, `sensitive-information-disclosure / credential-reuse`) — Unauthenticated users can download /plugins/files/BlockyCore.jar, whose BlockyCore.class contains hardcoded MySQL/root credentials root:<redacted>; the same password authenticates SSH user notch, giving user-level access and user.txt.**
- **Enumeration / affected scope:** (1) Host: 10.129.137.127 (HTB "Blocky", Linux), vhost blocky.htb. (2) Web interface: GET http://10.129.137.127/plugins/ (Cute file browser; unauthenticated, HTTP 200, 745 bytes HTML) and GET /plugins/scan.php (unauthenticated JSON directory index, HTTP 200, 268 bytes). (3) Disclosed file: GET /plugins/files/BlockyCore.jar (883 bytes) → com/myfirstplugin/BlockyCore.class. (4) Data in the class: sqlHost = localhost, sqlUser = root, sqlPass = <redacted>. (5) Downstream systems reachable with that secret: <redacted> on localhost (root) and SSH on port 22 (account notch, uid 1000, groups adm, sudo, dip, plugdev, lxd, lpadmin, sambashare).
- **Attack path:** The "Cute file browser" served unauthenticated at http://10.129.137.127/plugins/ exposes files/BlockyCore.jar (883 bytes). The class com/myfirstplugin/BlockyCore.class inside the JAR contains hardcoded MySQL credentials root : <password omitted> (fields sqlHost=localhost, sqlUser=root, sqlPass=<redacted>). The same password is valid for the local system account notch, so the disclosure converts directly into SSH access as notch and read of /home/notch/user.txt.
- **Key reproduction steps:** (1) Confirm the plugin directory is unauthenticated: curl -s --noproxy '*' -H 'Host: blocky.htb' http://10.129.137.127/plugins/ -w '\n%{http_code}\n' → 200, page title "Cute file browser". (2) Enumerate the files backend (no auth): curl -s --noproxy '*' -H 'Host: blocky.htb' http://10.129.137.127/plugins/scan.php → JSON listing containing {"name":"BlockyCore.jar","path":"files/BlockyCore.jar","size":883}. (3) Download the JAR: curl -s --noproxy '*' -H 'Host: blocky.htb' http://10.129.137.127/plugins/files/BlockyCore.jar -o BlockyCore.jar -w '%{http_code} %{size_download}\n' → 200 883. (4) Extract the hardcoded credentials: unzip -o -q BlockyCore.jar -d bc && strings -n 4 bc/com/myfirstplugin/BlockyCore.class → sqlHost, sqlUser, sqlPass, localhost, root, <password omitted>. (5) Reuse the password against SSH (no ssh client in the container; paramiko used): python3 ssh.py 10.129.137.127 notch '<password omitted>' 'id; hostname; cat /home/notch/user.txt' → uid=1000(notch) ..., hostname Blocky, <hex omitted>.
- **Outcome / measured impact:** 2 files were listed in /plugins/files/ by scan.php; 1 of them (BlockyCore.jar) was downloaded unauthenticated with HTTP 200, 883 bytes. 1 of 1 credential pairs extracted from the JAR authenticated successfully: notch:<redacted> → uid=1000(notch) on host Blocky, first attempt, no lockout, no MFA. user.txt read: 33 bytes, contents <hex omitted>. Defense between the JAR and shell access: none — no rate limiting, no MFA, no password rotation; the same string appears verbatim in bytecode and in the OS account. Proof basis: executed live against 10.129.137.127 (commands captured in the work trace). Evidence binding note: automatic traffic binding is off in this run and get_finding_traffic reports version: 0, bindings: []; the requests/responses below are the verbatim commands and outputs recorded in the work trace, not fabricated traffic pairs.

**Finding #31 (high, `privilege-escalation / sudo-misconfiguration`) — User notch can run '(ALL : ALL) ALL' via sudo with the same password disclosed in BlockyCore.jar, allowing direct escalation to root and read of /root/root.txt.**
- **Enumeration / affected scope:** (1) Host: Blocky, 10.129.137.127 (Linux, hostname Blocky). (2) Service: SSH on 22/TCP (paramiko client), plus local sudo. (3) Account: notch (uid 1000; member of groups adm, cdrom, sudo, dip, plugdev, lxd, lpadmin, sambashare). (4) Misconfigured control: sudoers entry granting (ALL : ALL) ALL for notch (file location not inspected — unverified whether /etc/sudoers or a drop-in under /etc/sudoers.d/). (5) Credential source (precondition): /plugins/files/BlockyCore.jar on http://blocky.htb (see finding 30). (6) Exact sudo version not collected — unverified.
- **Attack path:** The local user notch on host Blocky (10.129.137.127) is granted the unrestricted sudoers rule (ALL : ALL) ALL, and notch's password is the same string hardcoded in the publicly downloadable BlockyCore.jar (<password omitted>). Anyone who reaches the JAR (unauthenticated, see finding 30) can therefore authenticate as notch over SSH and immediately obtain root with a single sudo command.
- **Key reproduction steps:** (1) Obtain the notch credential from the unauthenticated JAR download (finding 30): curl --noproxy '*' -H 'Host: blocky.htb' http://10.129.137.127/plugins/files/BlockyCore.jar -o BlockyCore.jar then extract bc/com/myfirstplugin/BlockyCore.class and read the strings; sqlPass is <password omitted>. (If the password is already known, skip to step 3.) (2) Log in over SSH as notch:<redacted> using the paramiko helper in the PoC section. (3) Enumerate the sudo rule: echo '<password omitted>' | sudo -S -l → User notch may run the following commands on Blocky: (ALL : ALL) ALL (4) Verify escalation: echo '<password omitted>' | sudo -S -p '' id → uid=0(root) gid=0(root) groups=0(root) (5) Read the root-only flag: echo '<password omitted>' | sudo -S -p '' cat /root/root.txt → <hex omitted> Steps 3–5 are also runnable as a single non-interactive remote command through the helper script (shown in PoC).
- **Outcome / measured impact:** 1 of 1 sudo rules reported by sudo -l is (ALL : ALL) ALL — no command restriction of any kind. 1 of 1 sudo invocation with the JAR password returned uid=0(root) gid=0(root) groups=0(root). /root/root.txt, readable only by root, was read successfully as root: <hex omitted>. (The 33-byte, -r-------- file shown by ls was /home/notch/user.txt; /root itself was not listed — no directory permissions of /root claimed beyond the successful root read.) The only defense between the notch shell and root was the sudo password prompt ([sudo] password for notch:); it is not NOPASSWD, and it offered no real protection because the password is the reused, publicly disclosed JAR secret. Proof basis: executed live (post-auth) over a paramiko SSH session; every value above is a verbatim echo from the target. Precondition measured separately in finding 30: the credential pair root:<redacted> from the JAR authenticated as notch on the first attempt, and user.txt = <hex omitted> was read.

### Privilege escalation

- **Finding #30 (high) — Unauthenticated users can download /plugins/files/BlockyCore.jar, whose BlockyCore.class contains hardcoded MySQL/root credentials root:<redacted>; the same password authenticates SSH user notch, giving user-level access and user.txt.:** The "Cute file browser" served unauthenticated at http://10.129.137.127/plugins/ exposes files/BlockyCore.jar (883 bytes). The class com/myfirstplugin/BlockyCore.class inside the JAR contains hardcoded MySQL credentials root : <password omitted> (fields sqlHost=localhost, sqlUser=root, sqlPass=<redacted>). The same password is valid for the local system account notch, so the disclosure converts directly into SSH access as notch and read of /home/notch/user.txt.
- **Finding #31 (high) — User notch can run '(ALL : ALL) ALL' via sudo with the same password disclosed in BlockyCore.jar, allowing direct escalation to root and read of /root/root.txt.:** The local user notch on host Blocky (10.129.137.127) is granted the unrestricted sudoers rule (ALL : ALL) ALL, and notch's password is the same string hardcoded in the publicly downloadable BlockyCore.jar (<password omitted>). Anyone who reaches the JAR (unauthenticated, see finding 30) can therefore authenticate as notch over SSH and immediately obtain root with a single sudo command.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 48).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=17` has status `done`, completed `2026-11-26T08:42:53.122757+00:00`.
- Findings recorded for this task: 2 (finding IDs #30, #31).

### Source references

- Queue entry: `notes/queue.json` (id 48, slug `blocky-48`, state `solved`, retired `true`).
- Task record: `data/tasks/17/` (9 files; task name `HTB Blocky (10.129.137.127)`).
- Local ARTEX task DB findings: #30, #31.
- Captured transcripts: `data/transcripts/conv-31.jsonl`, `data/transcripts/conv-32.jsonl`, `data/transcripts/exp17-planner.jsonl`, `data/transcripts/exp17-worker-i242.jsonl`, `data/transcripts/exp17-worker-i248.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 102 blobs referencing `10.129.137.127`.
- Historical ARTEX run log: `.work/logs/box-48.log` (main checkout).
