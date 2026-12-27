# Mirai (HTB machine 64)

- **Difficulty** 34 (Easy), Linux
- **Started** 2026-11-26T14:50:59Z, IP `10.129.137.174`
- **ArTeX task** 44
- **User flag** `ff837707441b257a20e32199d7c8838d` — accepted
- **Root flag** `3d3e483143ff12ec505d026fa13e020b` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 56 blobs referencing `10.129.137.174`.
- ArTeX task `44`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Default Raspberry Pi SSH credentials pi:raspberry grant shell access (finding #85, `default_credentials`)
  - **high** — pi user has passwordless sudo (ALL) leading to full root (finding #86, `sudo_misconfiguration`)

## Evidence-backed expansion

### Enumeration

- Host: 10.129.137.174 (HTB "Mirai"), Linux; tcp/22 SSH OpenSSH 6.7p1 Debian 5+deb8u3, protocol 2.0, password auth enabled, no key required. (finding #85)
- Account/parameter: username pi, password raspberry (uid 1000, group 27(sudo)). (finding #85)
- Same host exposes tcp/53 dnsmasq 2.76 and tcp/80 lighttpd 1.4.35 with X-Pi-hole header (Pi-hole on a stock Raspbian image) — evidence the default OS image was deployed unhardened. (finding #85)
- Readable with these credentials: /home/pi/Desktop/user.txt; with the chained sudo rule, all of /root and the USB mount /media/usbstick. (finding #85)
- No duplicate: existing finding #86 covers the *sudoers* misconfiguration (different root cause/parameter); finding #85 covers the default SSH credential itself. (finding #85)
- Host: 10.129.137.174 (HTB "Mirai", Debian jessie Raspberry Pi image, Pi-hole host), sshd OpenSSH 6.7p1 Debian 5+deb8u3 on 22/tcp. (finding #86)
- Account: pi (uid 1000, group sudo). (finding #86)
- Configuration: /etc/sudoers and/or /etc/sudoers.d/* containing pi ALL=(ALL : ALL) NOPASSWD: <redacted> (finding #86)
- Blast radius: entire host (root), including /root, /media/usbstick, /dev/sda, /dev/sda1, /dev/sda2, /dev/sdb. (finding #86)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #85 (high, `default_credentials`) — Default Raspberry Pi SSH credentials pi:raspberry grant shell access**
- **Attack path:** The SSH service on 10.129.137.174 (OpenSSH 6.7p1 Debian 5+deb8u3, password authentication enabled) accepts the stock Raspbian default account pi:raspberry. Any host that can reach tcp/22 obtains an interactive shell as uid 1000(pi) and can read /home/pi/Desktop/user.txt (flag <hex omitted>).
- **Reproduction / commands:** (1) Discover the service: nmap -sV -p22 10.129.137.174 → 22/tcp open ssh OpenSSH 6.7p1 Debian 5+deb8u3. (2) Authenticate with the vendor default (paramiko is used because the container has no ssh binary): c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy()) c.connect("10.129.137.174", 22, username="pi", password="raspberry", timeout=8 … (3) Observe uid 1000(pi), hostname raspberrypi, and the user flag. (4) Verify the credential is specific/default: repeat with pi:raspberrypi, root:<redacted>, admin:<redacted> → all Authentication failed.

**Finding #86 (high, `sudo_misconfiguration`) — pi user has passwordless sudo (ALL) leading to full root**
- **Attack path:** The pi account on the Raspberry Pi (Raspbian/Debian jessie) host at 10.129.137.174 is granted the sudoers rule (ALL : ALL) NOPASSWD: <redacted>, so any party holding the low-privileged pi:raspberry credential obtains an unrestricted root shell without knowing the root password, with no TTY or password prompt required.
- **Reproduction / commands:** (1) Confirm the sudoers grant without supplying a password (proves NOPASSWD, works without a TTY): sudo -n -l (2) Confirm non-interactive privilege escalation: sudo -n -S id → expect uid=0(root) gid=0(root) groups=0(root) (3) Confirm unprivileged access is denied for contrast: ls -la /root → Permission denied, then sudo ls -la /root succeeds. (4) Read root-only paths as root: sudo cat /root/root.txt; sudo ls -la /media/usbstick

### Privilege escalation

- **Finding #86 (high) — pi user has passwordless sudo (ALL) leading to full root:** The pi account on the Raspberry Pi (Raspbian/Debian jessie) host at 10.129.137.174 is granted the sudoers rule (ALL : ALL) NOPASSWD: <redacted>, so any party holding the low-privileged pi:raspberry credential obtains an unrestricted root shell without knowing the root password, with no TTY or password prompt required.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 64).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=44` has status `done`, completed `2026-11-26T14:56:20.48742+00:00`.
- Findings recorded for this task: 2 (finding IDs #85, #86).
- Measured impact recorded in finding reports: #85: Credential test: 1 of 4 attempted pairs accepted (25%); pi:raspberrypi, root:<redacted>, admin:<redacted> each returned AuthenticationException: Authentication failed. (pi:raspberry succeeded on the first attempt). Data reached: 1 of 1 user flag read — /home/pi/Desktop/user.txt … | #86: Executed live against the target over SSH (paramiko, from the assessment container): sudo -n -l (no password, no TTY) succeeded and listed 2 of 2 sudoers entries as unrestricted: (ALL : ALL) ALL plus (ALL) NOPASSWD: <redacted> sudo -n true echoed SUDO_NOPASS_OK — the NOPASSWD …

### Source references

- Queue entry: `notes/queue.json` (id 64, slug `mirai-64`, state `solved`, retired `true`).
- Task record: `data/tasks/44/` (3 files; task name `HTB Mirai (10.129.137.174)`).
- Local ARTEX task DB findings: #85, #86.
- Captured transcripts: `data/transcripts/conv-86.jsonl`, `data/transcripts/conv-87.jsonl`, `data/transcripts/exp44-planner.jsonl`, `data/transcripts/exp44-worker-i582.jsonl`, `data/transcripts/exp44-worker-i588.jsonl`, `data/transcripts/exp44-worker-i591.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 56 blobs referencing `10.129.137.174`.
- Historical ARTEX run log: `.work/logs/box-64.log` (main checkout).
