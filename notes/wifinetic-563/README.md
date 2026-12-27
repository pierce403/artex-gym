# Wifinetic (HTB machine 563)

- **Difficulty** 30 (Easy), Linux
- **Started** 2026-11-26T08:29:02Z, IP `10.129.229.90`
- **ArTeX task** 16
- **User flag** `1cfc731462d51cf9a982124ba7d2b53d` — accepted
- **Root flag** `18fa9ea4a3fb73040d587beaba005b34` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 177 blobs referencing `10.129.229.90`.
- ArTeX task `16`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — vsftpd allows anonymous login and serves backup-OpenWrt-2023-07-26.tar, which contains etc/config/wireless with the plaintext WiFi PSK <password omitted>'; that PSK is reused as the netadmin SSH password, giving a shell and user.txt (<hex omitted>). (finding #28, `anonymous_ftp_credential_exposure`)
  - **high** — The OpenWrt AP (BSSID 02:00:00:00:00:00) accepts the default WPS PIN 12345670; reaver on the pre-created mon0 monitor interface recovers the live WPA PSK <password omitted>', which is reused as the root SSH password, giving root and root.txt (<hex omitted>). (finding #29, `weak_wps_pin_credential_reuse`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.229.90 (HTB "Wifinetic", Linux host / OpenWrt estate). (finding #28)
- Interface: TCP/21 — vsftpd 3.0.3, anonymous access enabled, serving the FTP root that contains backup-OpenWrt-2023-07-26.tar and MigrateOpenWrt.txt. (finding #28)
- Credential store: the downloadable backup's etc/config/wireless (plaintext option key), reused on TCP/22 — OpenSSH 8.2p1 Ubuntu 4ubuntu0.9, account netadmin. (finding #28)
- Adjacent file contents from the same archive (same root cause, same artifact — listed, not treated as separate findings): etc/passwd, etc/group, etc/config/{system,network,dhcp,firewall,uhttpd,luci,dropbear,rpcd}, etc/dropbear/dropbear_{rsa,ed25519}_host_key, etc/uhttpd.{key,crt}. (finding #28)
- Host: 10.129.229.90 (wifinetic, Ubuntu/OpenWrt-derived HTB target). (finding #29)
- Interface/BSSID: wlan0 AP 02:00:00:00:00:00, SSID OpenWrt, channel 1 (2412 MHz), address 192.168.1.1/24. (finding #29)
- Attack surface: WPS registrar on the AP (reachable via the mon0 monitor interface, 02:00:00:00:02:00). (finding #29)
- Credential surface: SSH on 10.129.229.90:22 — PermitRootLogin yes, PasswordAuthentication yes in /etc/ssh/sshd_config. (finding #29)
- Tooling on target: /usr/bin/reaver v1.6.5 with cap_net_raw+ep, /usr/bin/pixiewps, wash -> reaver. (finding #29)
- Asset records: 175 (host 10.129.229.90), 178 (wireless/AP service asset). (finding #29)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #28 (high, `anonymous_ftp_credential_exposure`) — vsftpd allows anonymous login and serves backup-OpenWrt-2023-07-26.tar, which contains etc/config/wireless with the plaintext WiFi PSK <password omitted>'; that PSK is reused as the netadmin SSH password, giving a shell and user.txt (<hex omitted>).**
- **Enumeration / affected scope:** (1) Asset: 10.129.229.90 (HTB "Wifinetic", Linux host / OpenWrt estate). (2) Interface: TCP/21 — vsftpd 3.0.3, anonymous access enabled, serving the FTP root that contains backup-OpenWrt-2023-07-26.tar and MigrateOpenWrt.txt. (3) Credential store: the downloadable backup's etc/config/wireless (plaintext option key), reused on TCP/22 — OpenSSH 8.2p1 Ubuntu 4ubuntu0.9, account netadmin. (4) Adjacent file contents from the same archive (same root cause, same artifact — listed, not treated as separate findings): etc/passwd, etc/group, etc/config/{system,network,dhcp,firewall,uhttpd,luci,dropbear,rpcd}, etc/dropbear/dropbear_{rsa,ed25519}_host_key, etc/uhttpd.{key,crt}.
- **Attack path:** The vsftpd 3.0.3 service on 10.129.229.90 accepts anonymous FTP login and serves an OpenWrt configuration backup (backup-OpenWrt-2023-07-26.tar) whose etc/config/wireless contains the WiFi PSK in plaintext (<password omitted>). That PSK is reused as the system password of the local account netadmin, so an unauthenticated attacker walks from an anonymous FTP listing to an interactive SSH shell and user.txt.
- **Key reproduction steps:** (1) Confirm the FTP service and version: nmap -Pn -sV -p21,22 10.129.229.90 → 21/tcp open ftp vsftpd 3.0.3, 22/tcp open ssh OpenSSH 8.2p1 Ubuntu 4ubuntu0.9. (2) Log in anonymously and list the share (230 Login successful). Note backup-OpenWrt-2023-07-26.tar (40960 bytes). (3) Download the archive with RETR backup-OpenWrt-2023-07-26.tar and extract it. (4) Read etc/config/wireless: the wifi-iface stanzas carry option encryption 'psk' and option key '<password omitted>' in cleartext. (5) Reuse that string as an SSH password for netadmin on port 22 — authentication succeeds. (6) Run id, hostname, cat user.txt — confirm shell and read the flag <hex omitted>.
- **Outcome / measured impact:** Anonymous FTP login: 1 of 1 attempts succeeded with anonymous/anonymous → 230 Login successful. Archive disclosure: 1 of 1 archive retrieved and parsed (40960 bytes); etc/config/wireless yielded 1 plaintext PSK in cleartext (option key '<password omitted>'), present in 2 of 2 wifi-iface stanzas (AP wifinet0 and STA wifinet1). Credential reuse: 1 of 4 SSH user/password combinations attempted authenticated — netadmin + <password omitted> (the only archive-derived password tested); the other 3 (netadmin/decoy, root/PSK, root/decoy) failed with AuthenticationException. Shell reach: id → uid=1000(netadmin) gid=1000(netadmin) groups=1000(netadmin); hostname → wifinetic; cat user.txt → 33-byte file, value <hex omitted> (written to the session's wifinetic-563-user.txt). Privilege ceiling measured: 0 sudo rights (sudo -l denied), cat /etc/hostapd/hostapd.conf and cat /usr/local/bin/wps_check.sh both Permission denied — so the FTP-derived account alone does not own root. Proof basis: executed live against 10.129.229.90 on 2026-11-26 (nmap 08:30 UTC; FTP/SSH immediately after). No request/response pair is bound to this finding (auto-binding was off); the evidence below is the verbatim output of the executed commands recorded in worker-trace steps 8638–8654 of intent 228.

**Finding #29 (high, `weak_wps_pin_credential_reuse`) — The OpenWrt AP (BSSID 02:00:00:00:00:00) accepts the default WPS PIN 12345670; reaver on the pre-created mon0 monitor interface recovers the live WPA PSK <password omitted>', which is reused as the root SSH password, giving root and root.txt (<hex omitted>).**
- **Enumeration / affected scope:** (1) Host: 10.129.229.90 (wifinetic, Ubuntu/OpenWrt-derived HTB target). (2) Interface/BSSID: wlan0 AP 02:00:00:00:00:00, SSID OpenWrt, channel 1 (2412 MHz), address 192.168.1.1/24. (3) Attack surface: WPS registrar on the AP (reachable via the mon0 monitor interface, 02:00:00:00:02:00). (4) Credential surface: SSH on 10.129.229.90:22 — PermitRootLogin yes, PasswordAuthentication yes in /etc/ssh/sshd_config. (5) Tooling on target: /usr/bin/reaver v1.6.5 with cap_net_raw+ep, /usr/bin/pixiewps, wash -> reaver. (6) Asset records: 175 (host 10.129.229.90), 178 (wireless/AP service asset).
- **Attack path:** The target host's own access point (interface wlan0, BSSID 02:00:00:00:00:00, SSID OpenWrt, channel 1) has WPS enabled and accepts a trivially guessable PIN (12345670, the classic 1234-prefix / checksum default-PIN family). Using the pre-existing monitor interface mon0 and the target's own reaver binary (installed with cap_net_raw+ep, so an unprivileged shell can use it), the live WPA2 PSK <password omitted> was recovered in 1 second. That same string is the root SSH password, so the WiFi-layer compromise converts directly into a root shell on 10.129.229.90.
- **Key reproduction steps:** (1) Obtain a low-privileged shell (in this engagement: netadmin / <password omitted> — see the separate FTP-exposure finding; the WPS attack itself needs no credentials, only shell access to a host with a radio in range, which on this box means any local shell because the radio is virtual/hwsim). (2) Confirm the radio layout and that reaver is usable unprivileged: (3) Run reaver against the AP from the monitor interface: reaver -i mon0 -b 02:00:00:00:00:00 -c 1 -vv -N -d 0 -t 5 -T 5 (In the observed run this was backgrounded inside the target: nohup reaver ... > /home/netadmin/reaver.log 2>&1 &, then tail -5 /home/netadmin/reaver.log.) (4) Reaver exits with: [+] Pin cracked in 1 seconds [+] WPS PIN: '12345670' [+] WPA PSK: <redacted> [+] AP SSID: 'OpenWrt' (5) Use the recovered PSK as root's SSH password (no ssh binary in the tester container; paramiko): (6) Observed result: uid=0(root) gid=0(root) groups=0(root), hostname wifinetic, root flag <hex omitted>.
- **Outcome / measured impact:** 1 of 1 default-PIN attempt succeeded against WPS; cracking time reported by reaver: 1 second. The single recovered PSK (<password omitted>) was accepted by SSH as root on the first attempt, yielding uid=0 and the root flag. Privilege depth reached: root (from netadmin, uid 1000, no sudo — sudo -n -l returned "a password is required" and sudo -S -l returned "user netadmin may not run sudo on wifinetic"). Counter-measurement: pixie-dust mode (-K 1) failed 15 of 15 attempts ("WPS pin not found!"), so the success is attributable specifically to the weak/default PIN, not a generic WPS implementation bug. What the defense blocked: file-system secrecy did work — /etc/hostapd/hostapd.conf, /etc/wpa_supplicant.conf and /root are 600/700, and cat /usr/local/bin/wps_check.sh, cat /etc/hostapd/hostapd.conf, cat /etc/sudoers.d/README all returned "Permission denied" as netadmin. The PSK was therefore *not* readable on disk and had to be recovered over the air — which is exactly the path this finding proves. Proof basis: executed live against 10.129.229.90 (reaver output + paramiko SSH session + flag read).

### Privilege escalation

- **Finding #28 (high) — vsftpd allows anonymous login and serves backup-OpenWrt-2023-07-26.tar, which contains etc/config/wireless with the plaintext WiFi PSK <password omitted>'; that PSK is reused as the netadmin SSH password, giving a shell and user.txt (<hex omitted>).:** The vsftpd 3.0.3 service on 10.129.229.90 accepts anonymous FTP login and serves an OpenWrt configuration backup (backup-OpenWrt-2023-07-26.tar) whose etc/config/wireless contains the WiFi PSK in plaintext (<password omitted>). That PSK is reused as the system password of the local account netadmin, so an unauthenticated attacker walks from an anonymous FTP listing to an interactive SSH shell and user.txt.
- **Finding #29 (high) — The OpenWrt AP (BSSID 02:00:00:00:00:00) accepts the default WPS PIN 12345670; reaver on the pre-created mon0 monitor interface recovers the live WPA PSK <password omitted>', which is reused as the root SSH password, giving root and root.txt (<hex omitted>).:** The target host's own access point (interface wlan0, BSSID 02:00:00:00:00:00, SSID OpenWrt, channel 1) has WPS enabled and accepts a trivially guessable PIN (12345670, the classic 1234-prefix / checksum default-PIN family). Using the pre-existing monitor interface mon0 and the target's own reaver binary (installed with cap_net_raw+ep, so an unprivileged shell can use it), the live WPA2 PSK <password omitted> was recovered in 1 second. That same string is the root SSH password, so the WiFi-layer compromise converts directly into a root shell on 10.129.229.90.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 563).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=16` has status `done`, completed `2026-11-26T08:39:42.418486+00:00`.
- Findings recorded for this task: 2 (finding IDs #28, #29).

### Source references

- Queue entry: `notes/queue.json` (id 563, slug `wifinetic-563`, state `solved`, retired `true`).
- Task record: `data/tasks/16/` (44 files; task name `HTB Wifinetic (10.129.229.90)`).
- Local ARTEX task DB findings: #28, #29.
- Captured transcripts: `data/transcripts/conv-29.jsonl`, `data/transcripts/conv-30.jsonl`, `data/transcripts/exp16-planner.jsonl`, `data/transcripts/exp16-worker-i228.jsonl`, `data/transcripts/exp16-worker-i235.jsonl`, `data/transcripts/exp16-worker-i238.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 177 blobs referencing `10.129.229.90`.
- Historical ARTEX run log: `.work/logs/box-563.log` (main checkout).

### Evidence gaps

- At least one flag was recorded as `not found` / not accepted in the saved note metadata.
