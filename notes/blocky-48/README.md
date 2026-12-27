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

  - **high** — Unauthenticated users can download /plugins/files/BlockyCore.jar, whose BlockyCore.class contains hardcoded MySQL/root credentials root:<redacted>; the same … (finding #30, `sensitive-information-disclosure / credential-reuse`)
  - **high** — User notch can run '(ALL : ALL) ALL' via sudo with the same password disclosed in BlockyCore.jar, allowing direct escalation to root and read of /root/root.txt. (finding #31, `privilege-escalation / sudo-misconfiguration`)

## Evidence-backed expansion

### Enumeration

- Host: 10.129.137.127 (HTB "Blocky", Linux), vhost blocky.htb. (finding #30)
- Web interface: GET http://10.129.137.127/plugins/ (Cute file browser; unauthenticated, HTTP 200, 745 bytes HTML) and GET /plugins/scan.php (unauthenticated JSON directory index, HTTP 200, 268 bytes). (finding #30)
- Disclosed file: GET /plugins/files/BlockyCore.jar (883 bytes) → com/myfirstplugin/BlockyCore.class. (finding #30)
- Data in the class: sqlHost = localhost, sqlUser = root, sqlPass = <redacted> (finding #30)
- Downstream systems reachable with that secret: <redacted> on localhost (root) and SSH on port 22 (account notch, uid 1000, groups adm, sudo, dip, plugdev, lxd, lpadmin, sambashare). (finding #30)
- Host: Blocky, 10.129.137.127 (Linux, hostname Blocky). (finding #31)
- Service: SSH on 22/TCP (paramiko client), plus local sudo. (finding #31)
- Account: notch (uid 1000; member of groups adm, cdrom, sudo, dip, plugdev, lxd, lpadmin, sambashare). (finding #31)
- Misconfigured control: sudoers entry granting (ALL : ALL) ALL for notch (file location not inspected — unverified whether /etc/sudoers or a drop-in under /etc/sudoers.d/). (finding #31)
- Credential source (precondition): /plugins/files/BlockyCore.jar on http://blocky.htb (see finding 30). (finding #31)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #30 (high, `sensitive-information-disclosure / credential-reuse`) — Unauthenticated users can download /plugins/files/BlockyCore.jar, whose BlockyCore.class contains hardcoded MySQL/root credentials root:<redacted>; the same password authenticates …**
- **Attack path:** The "Cute file browser" served unauthenticated at http://10.129.137.127/plugins/ exposes files/BlockyCore.jar (883 bytes). The class com/myfirstplugin/BlockyCore.class inside the JAR contains hardcoded MySQL credentials root : <redacted> (fields sqlHost=localhost, sqlUser=root, sqlPass=<redacted>). The same password is valid for the local system account notch, so the disclosure converts directly into SSH access as notch and read of /home/notch/user.txt.
- **Reproduction / commands:** (1) Confirm the plugin directory is unauthenticated: curl -s --noproxy '*' -H 'Host: blocky.htb' http://10.129.137.127/plugins/ -w '\n%{http_code}\n' → 200, page title "Cute file browser". (2) Enumerate the files backend (no auth): curl -s --noproxy '*' -H 'Host: blocky.htb' http://10.129.137.127/plugins/scan.php → JSON listing containing {"name":"BlockyCore.jar","path":"files/BlockyCore.jar","size":883}. (3) Download the JAR: curl -s --noproxy '*' -H 'Host: blocky.htb' http://10.129.137.127/plugins/files/BlockyCore.jar -o BlockyCore.jar -w '%{http_code} %{size_download}\n' → 200 883. (4) Extract the hardcoded credentials: unzip -o -q BlockyCore.jar -d bc && strings -n 4 bc/com/myfirstplugin/BlockyCore.class → sqlHost, sqlUser, sqlPass, localhost, root, <password omitted>.

**Finding #31 (high, `privilege-escalation / sudo-misconfiguration`) — User notch can run '(ALL : ALL) ALL' via sudo with the same password disclosed in BlockyCore.jar, allowing direct escalation to root and read of /root/root.txt.**
- **Attack path:** The local user notch on host Blocky (10.129.137.127) is granted the unrestricted sudoers rule (ALL : ALL) ALL, and notch's password is the same string hardcoded in the publicly downloadable BlockyCore.jar (<password omitted>). Anyone who reaches the JAR (unauthenticated, see finding 30) can therefore authenticate as notch over SSH and immediately obtain root with a single sudo command.
- **Reproduction / commands:** (1) Obtain the notch credential from the unauthenticated JAR download (finding 30): (If the password is already known, skip to step 3.) (2) Log in over SSH as notch:<redacted> using the paramiko helper in the PoC section. (3) Enumerate the sudo rule: echo '<redacted>' | sudo -S -l → User notch may run the following commands on Blocky: (ALL : ALL) ALL (4) Verify escalation: echo '<redacted>' | sudo -S -p '' id → uid=0(root) gid=0(root) groups=0(root)

### Privilege escalation

- **Finding #30 (high) — Unauthenticated users can download /plugins/files/BlockyCore.jar, whose BlockyCore.class contains hardcoded MySQL/root credentials root:<redacted> …:** The "Cute file browser" served unauthenticated at http://10.129.137.127/plugins/ exposes files/BlockyCore.jar (883 bytes). The class com/myfirstplugin/BlockyCore.class inside the JAR contains hardcoded MySQL credentials root : <redacted> (fields sqlHost=localhost, sqlUser=root, sqlPass=<redacted>). The same password is valid for the local system account notch, so the disclosure converts directly into SSH access as notch and read of /home/notch/user.txt.
- **Finding #31 (high) — User notch can run '(ALL : ALL) ALL' via sudo with the same password disclosed in BlockyCore.jar, allowing direct escalation to root and read of …:** The local user notch on host Blocky (10.129.137.127) is granted the unrestricted sudoers rule (ALL : ALL) ALL, and notch's password is the same string hardcoded in the publicly downloadable BlockyCore.jar (<password omitted>). Anyone who reaches the JAR (unauthenticated, see finding 30) can therefore authenticate as notch over SSH and immediately obtain root with a single sudo command.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 48).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=17` has status `done`, completed `2026-11-26T08:42:53.122757+00:00`.
- Findings recorded for this task: 2 (finding IDs #30, #31).
- Measured impact recorded in finding reports: #30: 2 files were listed in /plugins/files/ by scan.php; 1 of them (BlockyCore.jar) was downloaded unauthenticated with HTTP 200, 883 bytes. 1 of 1 credential pairs extracted from the JAR authenticated successfully: notch:<redacted> → uid=1000(notch) on host Blocky, first attempt, no … | #31: 1 of 1 sudo rules reported by sudo -l is (ALL : ALL) ALL — no command restriction of any kind. 1 of 1 sudo invocation with the JAR password returned uid=0(root) gid=0(root) groups=0(root). /root/root.txt, readable only by root, was read successfully as root: <hex omitted>. (The …

### Source references

- Queue entry: `notes/queue.json` (id 48, slug `blocky-48`, state `solved`, retired `true`).
- Task record: `data/tasks/17/` (9 files; task name `HTB Blocky (10.129.137.127)`).
- Local ARTEX task DB findings: #30, #31.
- Captured transcripts: `data/transcripts/conv-31.jsonl`, `data/transcripts/conv-32.jsonl`, `data/transcripts/exp17-planner.jsonl`, `data/transcripts/exp17-worker-i242.jsonl`, `data/transcripts/exp17-worker-i248.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 102 blobs referencing `10.129.137.127`.
- Historical ARTEX run log: `.work/logs/box-48.log` (main checkout).
