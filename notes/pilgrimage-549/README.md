# Pilgrimage (HTB machine 549)

- **Difficulty** 39 (Easy), Linux
- **Started** 2026-11-27T01:40:07Z, IP `10.129.138.27`
- **ArTeX task** 86
- **User flag** `f19b539adb8152a9ad9bbb473ad62633` — accepted
- **Root flag** `ebaedaaa3f2b8cd0fa08c9540c744adc` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 86 blobs referencing `10.129.138.27`.
- ArTeX task `86`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — binwalk 2.3.2 PFS extraction as root overwrites /root/.ssh/authorized_keys (finding #168, `path traversal / arbitrary file write to root (CVE-2022-4510)`)
  - **high** — ImageMagick PNG profile arbitrary file read via upload → plaintext DB creds (finding #169, `arbitrary file read (ImageMagick CVE-2022-44268)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.138.27 (pilgrimage), services 22/SSH and 80/HTTP (nginx + php-fpm), image-shrink app at pilgrimage.htb. (finding #168)
- Component: /usr/local/lib/python3.9/dist-packages/binwalk/plugins/unpfs.py in binwalk v2.3.2 (/usr/local/bin/binwalk → Binwalk v2.3.2). (finding #168)
- Trigger: root-run unit /etc/systemd/system/malwarescan.service (User=root, WorkingDirectory=/root/quarantine, ExecStart=/usr/sbin/malwarescan.sh, enabled in multi-user.target.wants, Restart=always) → /usr/sbin/malwarescan.sh → /usr/local/bin/binwalk -e "$filename". (finding #168)
- Affected interface/parameter: any file created in /var/www/pilgrimage.htb/shrunk/ (world-writable, also the destination of uploads processed by /index.php); the attacker-controlled parameter is the PFS entry filename (128-byte field, \ normalized to /). (finding #168)
- Asset: 10.129.138.27, HTTP port 80, vhost pilgrimage.htb (10.129.138.27 added to /etc/hosts; no DNS for HTB vhosts). (finding #169)
- Endpoint: POST / (form field toConvert, multipart/form-data, image/png/image/jpeg, size 100 B–4 MB), and the generated static path GET /shrunk/<name>.png. (finding #169)
- Component: bundled ImageMagick binary /var/www/pilgrimage.htb/magick used by index.php via exec(). Any file readable by the PHP/web user is disclosable (including /var/db/pilgrimage). (finding #169)
- Attack prerequisites: none (endpoint is unauthenticated). (finding #169)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #168 (critical, `path traversal / arbitrary file write to root (CVE-2022-4510)`) — binwalk 2.3.2 PFS extraction as root overwrites /root/.ssh/authorized_keys**
- **Attack path:** The target runs a systemd service, malwarescan.service, that watches /var/www/pilgrimage.htb/shrunk (mode 0777) with inotifywait and executes binwalk -e as root on every file created there. The bundled binwalk 2.3.2 unpfs extractor builds the output path with os.path.join(out_dir, entry.fname) and only checks the *unnormalized* string outfile_path.startswith(out_dir). A PFS/0.9 image containing an entry named ../../../../../../root/.ssh/authorized_keys therefore passes the traversal check, and binwalk (as root, with WorkingDirectory=/root/quarantine) creates/truncates and writes /root/.ssh/authorized_keys with attacker-controlled content. A 546-byte PFS file dropped into the world-writable …
- **Reproduction / commands:** (1) Generate an RSA key pair and build the PFS/0.9 image whose single entry name is ../../../../../../root/.ssh/authorized_keys and whose data is the public key (16-byte header + 128-byte name field + 12-byte node + payload = 546 bytes). (2) Upload it as emily via SFTP into /var/www/pilgrimage.htb/shrunk/pfs2.bin (also copy to /tmp/p2.bin for a local sanity check). (3) Sanity check: binwalk /tmp/p2.bin on the target returns 0 0x0 PFS filesystem, version 0.9, 1 files and 156 0x9C OpenSSH RSA public key. (4) Wait ~10 s (the inotifywait loop picks up the CREATE event and root's binwalk extracts it; out_dir is a pfs-root directory next to the extracted file, and the six ../ components land exactly in /root).

**Finding #169 (high, `arbitrary file read (ImageMagick CVE-2022-44268)`) — ImageMagick PNG profile arbitrary file read via upload → plaintext DB creds**
- **Attack path:** The unauthenticated image upload endpoint POST / of pilgrimage.htb (10.129.138.27) pipes the uploaded PNG through a bundled, vulnerable ImageMagick (/var/www/pilgrimage.htb/magick convert ... -resize 50% ...). A crafted PNG carrying a tEXt chunk with the keyword profile makes ImageMagick read the referenced file on the server and embed its contents (hex-encoded, zlib-compressed) into the returned "shrunk" image. Reading /var/db/pilgrimage (the SQLite DB used by login.php, passwords stored in plaintext) yielded emily:<redacted>, which authenticated over SSH and gave user.txt.
- **Reproduction / commands:** (1) Point the hostname at the target: echo "10.129.138.27 pilgrimage.htb" >> /etc/hosts. (2) Build a valid PNG that satisfies the uploader's checks (real PNG structure for mime_content_type, ≥100 bytes, png MIME) and add a tEXt chunk profile\0<absolute path>. (3) Upload it: curl -s -i --noproxy '*' -H 'Host: pilgrimage.htb' -F 'toConvert=@evil_passwd.png;type=image/png' http://10.129.138.27/ → HTTP/1.1 302 Found with Location: /?message=http://pilgrimage.htb/shrunk/<newname>.png&status=success. (4) Download the generated image: curl -s --noproxy '*' -H 'Host: pilgrimage.htb' http://10.129.138.27/shrunk/<newname>.png -o shrunk_passwd.png. (Observed: 200, 1363 bytes, 32x32 = 64x64 resized 50%, containing a zTXt chunk with keyword Raw profile type.)

### Privilege escalation

- **Finding #168 (critical) — binwalk 2.3.2 PFS extraction as root overwrites /root/.ssh/authorized_keys:** The target runs a systemd service, malwarescan.service, that watches /var/www/pilgrimage.htb/shrunk (mode 0777) with inotifywait and executes binwalk -e as root on every file created there. The bundled binwalk 2.3.2 unpfs extractor builds the output path with os.path.join(out_dir, entry.fname) and only checks the *unnormalized* string outfile_path.startswith(out_dir). A PFS/0.9 image containing an entry named ../../../../../../root/.ssh/authorized_keys therefore passes the …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 549).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=86` has status `done`, completed `2026-11-27T01:49:53.071185+00:00`.
- Findings recorded for this task: 2 (finding IDs #168, #169).
- Measured impact recorded in finding reports: #168: 2 payload header variants were tried: the first (PFS/ + NUL padding) was not recognized as a PFS image (binwalk reported only the embedded OpenSSH key, and the dropped file produced no write); the second (PFS/0.9) was recognized — 1 of 2 variants (50%) succeeded. 1 crafted file … | #169: 2 of 4 crafted uploads returned the exact requested file bytes; the other 2 failed only because the payload PNG was below the application's 100-byte minimum (setSize(100, 4000000)), not because of the bug. /etc/passwd was recovered in full (26 lines, including …

### Source references

- Queue entry: `notes/queue.json` (id 549, slug `pilgrimage-549`, state `solved`, retired `true`).
- Task record: `data/tasks/86/` (39 files; task name `HTB Pilgrimage (10.129.138.27)`).
- Local ARTEX task DB findings: #168, #169.
- Captured transcripts: `data/transcripts/conv-169.jsonl`, `data/transcripts/conv-170.jsonl`, `data/transcripts/exp86-planner.jsonl`, `data/transcripts/exp86-worker-i1120.jsonl`, `data/transcripts/exp86-worker-i1128.jsonl`, `data/transcripts/exp86-worker-i1129.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 86 blobs referencing `10.129.138.27`.
- Historical ARTEX run log: `.work/logs/box-549.log` (main checkout).
