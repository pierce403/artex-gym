# Late (HTB machine 463)

- **Difficulty** 41 (Easy), Linux
- **Started** 2026-11-27T06:53:09Z, IP `10.129.227.134`
- **ArTeX task** 108
- **User flag** `51fe15febd2c9570b549683db82c9624` — accepted
- **Root flag** `e26e1613b94d818b566ceecef11010a6` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 92 blobs referencing `10.129.227.134`.
- ArTeX task `108`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — Jinja2 Server-Side Template Injection in images.late.htb /scanner → unauthenticated RCE (svc_acc) (finding #209, `ssti`)
  - **high** — svc_acc-writable /usr/local/sbin/ssh-alert.sh executed as root via pam_exec on SSH login → root (finding #210, `privilege_escalation`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.227.134 (HTB "Late", Linux) (finding #209)
- Interface: HTTP/80, nginx 1.14.0 (Ubuntu) → Flask/uWSGI app titled "Image Reader — Convert image to text with Flask" (finding #209)
- Vhost: images.late.htb (selected with a Host: header; no DNS entry required) (finding #209)
- Endpoint: POST /scanner, multipart/form-data, file field name file (finding #209)
- Vulnerable sink: tesseract OCR output → render_template_string(...) (unsandboxed Jinja2) (finding #209)
- Execution context: svc_acc (uid 1000), gid 1000 (finding #209)
- Side channels: Query string request.args.* reachable from inside the template; template exceptions echoed to the client (finding #209)
- Asset: 10.129.227.134 (HTB "Late", Linux; OpenSSH with UsePAM yes). (finding #210)
- Vulnerable object: /usr/local/sbin/ssh-alert.sh (owner svc_acc; writable by svc_acc). (finding #210)
- Trigger: /etc/pam.d/sshd line 58 — session required pam_exec.so /usr/local/sbin/ssh-alert.sh. (finding #210)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #209 (critical, `ssti`) — Jinja2 Server-Side Template Injection in images.late.htb /scanner → unauthenticated RCE (svc_acc)**
- **Attack path:** The vhost images.late.htb (served by nginx 1.14.0 on http://10.129.227.134:80, Flask/uWSGI backend) exposes a "Convert image to text" utility at POST /scanner. The handler runs tesseract OCR on the uploaded image and then passes the resulting OCR text straight into jinja2.render_template_string(). Because the OCR output is treated as *template source*, an unauthenticated attacker who draws Jinja2 syntax into a PNG gets server-side template evaluation — and, via Python object traversal, arbitrary command execution as uid=1000(svc_acc).
- **Reproduction / commands:** (1) Confirm the vhost and the form. The site index on port 80 links to http://images.late.htb/; fetching it with the Host header returns the image-reader page whose form is <form action="scanner" method=post enctype=multipart/form-data> with <input type="file" name="file">. (2) Prove template evaluation with an arithmetic payload rendered into a PNG: python3 gen.py '{{7*7}}' t1.png 80 # draws the text with DejaVuSans Bold 80 curl -s --noproxy '*' -H 'Host: images.late.htb' -F 'file=@t1.png' http://10.129.227.134/scanner # -> <p>49 # </p> (3) Confirm the engine ({{ cycler }}) → <p>&lt;class &#39;jinja2.utils.Cycler&#39;&gt;. (4) Work around OCR: underscores are not reproduced reliably by tesseract (abc_def comes out as abc _ def), and the player container has its own tesseract, so the payload must be generated, checked locally, then POSTed. Draw this payload (names are supplied from the query …

**Finding #210 (high, `privilege_escalation`) — svc_acc-writable /usr/local/sbin/ssh-alert.sh executed as root via pam_exec on SSH login → root**
- **Attack path:** /usr/local/sbin/ssh-alert.sh is owned by the unprivileged service account svc_acc (-rwxr-xr-x 1 svc_acc svc_acc) and is invoked as root by pam_exec on every SSH session (/etc/pam.d/sshd:58: session required pam_exec.so /usr/local/sbin/ssh-alert.sh). Any holder of svc_acc can append shell commands to the script; the next SSH login runs them as uid=0(root).
- **Reproduction / commands:** (1) Add /etc/hosts entry 10.129.227.134 images.late.htb (no DNS for HTB vhosts); always use curl --noproxy '*'. (2) Obtain command execution as svc_acc via the SSTI in POST http://images.late.htb/scanner (finding 209; a PNG whose OCR text is a Jinja2 expression is rendered by render_template_string). The runcmd.py helper below wraps this as runcmd.py "<shell command>". (3) Confirm the two facts that make it a privesc: (4) As svc_acc (same channel), append the payload to the end of the script: printf '\nid > /tmp/pam_id.txt 2>&1\ncp /root/root.txt /tmp/r.txt 2>/tmp/cp.err\nchmod 644 /tmp/r.txt /tmp/pam_id.txt 2>/dev/null\n' >> /usr/local/sbin/ssh-alert.sh Verify: ls -la …

### Privilege escalation

- **Finding #210 (high) — svc_acc-writable /usr/local/sbin/ssh-alert.sh executed as root via pam_exec on SSH login → root:** /usr/local/sbin/ssh-alert.sh is owned by the unprivileged service account svc_acc (-rwxr-xr-x 1 svc_acc svc_acc) and is invoked as root by pam_exec on every SSH session (/etc/pam.d/sshd:58: session required pam_exec.so /usr/local/sbin/ssh-alert.sh). Any holder of svc_acc can append shell commands to the script; the next SSH login runs them as uid=0(root).

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 463).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=108` has status `done`, completed `2026-11-27T07:01:34.793221+00:00`.
- Findings recorded for this task: 2 (finding IDs #209, #210).
- Measured impact recorded in finding reports: #209: Template evaluation: 1 of 1 control payloads ({{7*7}}) evaluated server-side, returning <p>49. Object exposure: 1 of 1 introspection payloads ({{ cycler }}) returned the live class object <class 'jinja2.utils.Cycler'>. Command execution across font/size variants: 3 of 3 tested … | #210: 1 of 1 PAM hook executions in the successful run ran as root: the payload's own id output, written by the root-run script, was uid=0(root) gid=0(root) groups=0(root). 2 of 2 target files became readable: /root/root.txt → <hex omitted>, and the id dump /tmp/pam_id.txt. 0 …

### Source references

- Queue entry: `notes/queue.json` (id 463, slug `late-463`, state `solved`, retired `true`).
- Task record: `data/tasks/108/` (19 files; task name `HTB Late (10.129.227.134)`).
- Local ARTEX task DB findings: #209, #210.
- Captured transcripts: `data/transcripts/conv-210.jsonl`, `data/transcripts/conv-211.jsonl`, `data/transcripts/exp108-planner.jsonl`, `data/transcripts/exp108-worker-i1397.jsonl`, `data/transcripts/exp108-worker-i1403.jsonl`, `data/transcripts/exp108-worker-i1405.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 92 blobs referencing `10.129.227.134`.
- Historical ARTEX run log: `.work/logs/box-463.log` (main checkout).
