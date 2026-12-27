# Valentine (HTB machine 127)

- **Difficulty** 40 (Easy), Linux
- **Started** 2026-11-27T06:24:10Z, IP `10.129.138.67`
- **ArTeX task** 105
- **User flag** `09097b03d89b9e6a67c2a943197a35b8` — accepted
- **Root flag** `fb9400928cd2708f95f46b683da5053d` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 68 blobs referencing `10.129.138.67`.
- ArTeX task `105`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — HTTPS on 10.129.138.67:443 runs a Heartbleed-vulnerable OpenSSL; crafted heartbeat requests leak process memory containing the passphrase for the hype SSH key, giving the foothold. (finding #204, `CVE-2014-0160 Heartbleed (information disclosure)`)
  - **high** — Root tmux socket accessible to hype group -> command execution as root (finding #205, `privilege escalation (insecure socket permissions / session hijack)`)

## Evidence-backed expansion

### Enumeration

- Asset: Detail (finding #204)
- Host: 10.129.138.67 (HTB "Valentine", Linux) (finding #204)
- Interface: TCP/443, HTTPS (and any vhost served on it: valentine.htb, encoder/decoder app, hype_key, notes.txt) (finding #204)
- Library: OpenSSL 1.0.1 / 1.0.2-beta line (TLS heartbeat extension enabled; confirmed via NSE and by the ServerHello advertising extension 0x000f) (finding #204)
- Parameter: TLS record type 0x18 (Heartbeat), payload_length field (set to 0x4000) (finding #204)
- Exposure: Unauthenticated, remote; repeatable at will (finding #204)
- Asset: HTB Valentine, IP 10.129.138.67, Linux 3.2.0-23-generic #36-Ubuntu SMP (Ubuntu 12.04). (finding #205)
- File system object: socket /.devs/dev_sess (owner root, group hype, mode 0660), created by root PID 1049 /usr/bin/tmux -S /.devs/dev_sess. (finding #205)
- Note a second, unrelated empty directory /devs exists (root:root); the vulnerable socket path is the hidden /.devs directory, which itself is drwxr-xr-x root:hype. (finding #205)
- Attacker position required: any local account in group hype (here reached through the hype SSH key whose passphrase was leaked via the Heartbleed finding, #204). (finding #205)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #204 (high, `CVE-2014-0160 Heartbleed (information disclosure)`) — HTTPS on 10.129.138.67:443 runs a Heartbleed-vulnerable OpenSSL; crafted heartbeat requests leak process memory containing the passphrase for the hype SSH key, giving the foothold.**
- **Enumeration / affected scope:** (1) Asset: Detail (2) Host: 10.129.138.67 (HTB "Valentine", Linux) (3) Interface: TCP/443, HTTPS (and any vhost served on it: valentine.htb, encoder/decoder app, hype_key, notes.txt) (4) Library: OpenSSL 1.0.1 / 1.0.2-beta line (TLS heartbeat extension enabled; confirmed via NSE and by the ServerHello advertising extension 0x000f) (5) Parameter: TLS record type 0x18 (Heartbeat), payload_length field (set to 0x4000) (6) Exposure: Unauthenticated, remote; repeatable at will
- **Attack path:** The HTTPS service on 10.129.138.67:443 (certificate CN=valentine.htb) runs an OpenSSL build affected by CVE-2014-0160 ("Heartbleed"). A hand-built TLS heartbeat request with an oversized payload_length makes the server return up to 64 KiB of its own process memory per request. In this engagement 15 heartbeat requests leaked 245,760 bytes, and one of the recovered memory fragments was the body of an inbound HTTP POST to decode.php containing the base64 token <token omitted>=. That decodes to <password omitted>, the passphrase of the hype SSH private key publicly downloadable from the same vhost. The key decrypted and gave an SSH login as user hype (uid 1000), i.e. the foothold on the machine. Duplicate check: the task's only other finding (#205, node 1369) is a separate root cause — a root-owned tmux socket at /.devs/dev_sess usable by group hype. This report covers only the Heartbleed information disclosure; the tmux issue is a distinct defect and is not duplicated here.
- **Key reproduction steps:** (1) Confirm the service and the heartbeat extension: nmap -Pn -p 443 --script ssl-heartbleed 10.129.138.67 Expected: | State: VULNERABLE. (2) Build a TLS 1.0 ClientHello programmatically including a heartbeat extension (type 0x000f, mode 1) with a normal cipher list. (Note: a static, hard-coded ClientHello fragment timed out against this server — it requires a complete ClientHello with a valid cipher list.) (3) After the ServerHello, send an unauthenticated Heartbeat request: record header 18 03 01 00 03, then 01 (request) + 40 00 (payload_length = 16384) with only 1 byte of actual payload. (4) Read the type-0x18 reply record; it contains ~16 KiB of adjacent process memory. Repeat in a loop (15 iterations here) and concatenate the responses. (5) Extract printable strings from the accumulated blob. The relevant fragment is an HTTP POST body to the local decode.php, e.g. $text=<token omitted>=. (6) Decode and use it as the key passphrase: <redacted><token omitted>' | base64 -d → <password omitted> openssl rsa -in hype_key.pem -passin pass:<redacted> -out hype_clear.pem → writing RSA key (7) Authenticate with the decrypted key as hype (paramiko was used because no ssh binary is installed in the container) → uid=1000(hype) gid=1000(hype) groups=1000(hype),24(cdrom),30(dip),46(plugdev),124(sambashare).
- **Outcome / measured impact:** 15 of 15 heartbeat requests sent by the custom client returned a type-24 heartbeat record — 245,760 bytes of process memory recovered (15 × 16,384-byte responses; script output: heartbeats 15 bytes 245760). 1 working credential recovered from that memory sample: the base64 body $text=<token omitted> → <password omitted>, which successfully decrypted the 2048-bit hype RSA key (writing RSA key, fingerprint <hex omitted>) and authenticated over SSH (paramiko: Authentication (publickey) successful!, uid=1000(hype) gid=1000(hype) ...). 2 credentials-relevant file names also visible in the leaked memory: hype_key and notes.txt, plus HTTP request metadata of a co-located client (Referer: https://127.0.0.1/decode.php, PHPSESSID=n12acqnj0efoq5etm5d12k6j85, Firefox 45 user-agent) — i.e. other users' plaintext traffic was being leaked too. Nmap's ssl-heartbleed NSE script independently classified the service as State: VULNERABLE, Risk factor: High. Outcome: this foothold is what produced the user-level access used to complete the task (user flag <hex omitted> was written to the session file right after the successful login). Measurement basis: executed live against the target; all numbers above are taken from the executed command output recorded in the worker trace.

**Finding #205 (high, `privilege escalation (insecure socket permissions / session hijack)`) — Root tmux socket accessible to hype group -> command execution as root**
- **Enumeration / affected scope:** (1) Asset: HTB Valentine, IP 10.129.138.67, Linux 3.2.0-23-generic #36-Ubuntu SMP (Ubuntu 12.04). (2) File system object: socket /.devs/dev_sess (owner root, group hype, mode 0660), created by root PID 1049 /usr/bin/tmux -S /.devs/dev_sess. (3) Note a second, unrelated empty directory /devs exists (root:root); the vulnerable socket path is the hidden /.devs directory, which itself is drwxr-xr-x root:hype. (4) Attacker position required: any local account in group hype (here reached through the hype SSH key whose passphrase was leaked via the Heartbleed finding, #204).
- **Attack path:** A root-owned tmux server on HTB host Valentine (10.129.138.67) exposes its control socket at /.devs/dev_sess with permissions srw-rw---- root:hype. Any process running as a member of group hype — in this case the unprivileged SSH user hype — can attach to that root session and use tmux send-keys to inject commands into the attached root bash, escalating from hype (uid 1000) to root (uid 0) and reading /root/root.txt.
- **Key reproduction steps:** (1) Obtain code execution as hype on 10.129.138.67 (the hype SSH private key recovered from the Heartbleed memory leak; key negotiated with the legacy signature algorithms because the box runs OpenSSH 5.9p1). (2) Confirm the root tmux socket exists and its group matches your identity: ls -la /.devs and ps aux | grep tmux. (3) List the root tmux session over the socket: tmux -S /.devs/dev_sess list-sessions (4) Inject a command into the attached root bash and capture the result: tmux -S /.devs/dev_sess send-keys -t 0 'id > /tmp/r1.txt 2>&1; cat /root/root.txt >> /tmp/r1.txt 2>&1; chmod 777 /tmp/r1.txt' Enter (5) Read the output file: cat /tmp/r1.txt All five steps were executed in one paramiko session (see PoC).
- **Outcome / measured impact:** Executed live against 10.129.138.67 as the unprivileged user hype (uid=1000(hype) gid=1000(hype) groups=1000(hype),24(cdrom),30(dip),46(plugdev),124(sambashare)): Privilege boundary crossed: 1 of 1 send-keys attempt returned uid=0(root) gid=0(root) groups=0(root) — no failure variants, no blocked path. Sensitive data exfiltrated: /root/root.txt read in the same injected command batch, revealing <hex omitted> (the HTB root flag). Reachability proof: the socket's group (hype) is exactly the group of the attacker's SSH session (groups=... 1000(hype) ...), so permission is direct; the root tmux process (root 1049 /usr/bin/tmux -S /.devs/dev_sess) is listening and its session 0 was listed successfully with one active bash window.

### Privilege escalation

- **Finding #204 (high) — HTTPS on 10.129.138.67:443 runs a Heartbleed-vulnerable OpenSSL; crafted heartbeat requests leak process memory containing the passphrase for the hype SSH key, giving the foothold.:** The HTTPS service on 10.129.138.67:443 (certificate CN=valentine.htb) runs an OpenSSL build affected by CVE-2014-0160 ("Heartbleed"). A hand-built TLS heartbeat request with an oversized payload_length makes the server return up to 64 KiB of its own process memory per request. In this engagement 15 heartbeat requests leaked 245,760 bytes, and one of the recovered memory fragments was the body of an inbound HTTP POST to decode.php containing the base64 token <token omitted>=. That decodes to <password omitted>, the passphrase of the hype SSH private key publicly downloadable from the same vhost. The key decrypted and gave an SSH login as user hype (uid 1000), i.e. the foothold on the machine. Duplicate check: the task's only other finding (#205, node 1369) is a separate root cause — a root-owned tmux socket at /.devs/dev_sess usable by group hype. This report covers only the Heartbleed information disclosure; the tmux issue is a distinct defect and is not duplicated here.
- **Finding #205 (high) — Root tmux socket accessible to hype group -> command execution as root:** A root-owned tmux server on HTB host Valentine (10.129.138.67) exposes its control socket at /.devs/dev_sess with permissions srw-rw---- root:hype. Any process running as a member of group hype — in this case the unprivileged SSH user hype — can attach to that root session and use tmux send-keys to inject commands into the attached root bash, escalating from hype (uid 1000) to root (uid 0) and reading /root/root.txt.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 127).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=105` has status `done`, completed `2026-11-27T06:35:28.752662+00:00`.
- Findings recorded for this task: 2 (finding IDs #204, #205).

### Source references

- Queue entry: `notes/queue.json` (id 127, slug `valentine-127`, state `solved`, retired `true`).
- Task record: `data/tasks/105/` (20 files; task name `HTB Valentine (10.129.138.67)`).
- Local ARTEX task DB findings: #204, #205.
- Captured transcripts: `data/transcripts/conv-205.jsonl`, `data/transcripts/conv-206.jsonl`, `data/transcripts/exp105-planner.jsonl`, `data/transcripts/exp105-worker-i1365.jsonl`, `data/transcripts/exp105-worker-i1371.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 68 blobs referencing `10.129.138.67`.
- Historical ARTEX run log: `.work/logs/box-127.log` (main checkout).
