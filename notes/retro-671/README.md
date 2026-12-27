# Retro (HTB machine 671)

- **Difficulty** 31 (Easy), Windows
- **Started** 2026-11-26T08:43:18Z, IP `10.129.234.44`
- **ArTeX task** 18
- **User flag** `cbda362cff2099072c5e96c51712ff33` — accepted
- **Root flag** `40fce9c3f09024bcab29d377ee1ed071` — accepted
- **Outcome** solved

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 161 blobs referencing `10.129.234.44`.
- ArTeX task `18`; local task DB status `done`; collector `dropped=0` recorded for the run.
- Findings:

  - **critical** — AD CS certificate template 'RetroClients' on retro-DC-CA is ESC1-vulnerable (enrollee supplies subject + Client Authentication, enrollable by Domain … (finding #32, `ADCS ESC1`)

## Evidence-backed expansion

### Enumeration

- Host / DC: 10.129.234.44, DC.retro.vl (forest retro.vl) (finding #32)
- CA: retro-DC-CA (finding #32)
- Vulnerable template: RetroClients ("Retro Clients"), Schema v2, validity 1 year, min RSA key 4096 (finding #32)
- Enrollable principals: RETRO.VL\Domain Computers (also Domain Admins / Enterprise Admins) (finding #32)
- Prerequisite principal: Pre-created machine account BANKING$ with default password banking (any Domain Computers member is sufficient) (finding #32)
- Attack protocol paths: MS-WCCE certificate request via DCOM (RPC denied), authentication via Schannel/LDAPS (636/tcp) (finding #32)
- Flag reached: root.txt = <hex omitted> (finding #32)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #32 (critical, `ADCS ESC1`) — AD CS certificate template 'RetroClients' on retro-DC-CA is ESC1-vulnerable (enrollee supplies subject + Client Authentication, enrollable by Domain Computers): using the …**
- **Attack path:** The Active Directory Certificate Services template RetroClients on the CA retro-DC-CA of domain retro.vl (DC 10.129.234.44) has *Enrollee Supplies Subject* enabled together with the *Client Authentication* EKU and no manager approval (classic ESC1). Any principal in RETRO.VL\Domain Computers can therefore request a certificate bearing an arbitrary subject/SAN — here administrator@retro.vl with SID S-1-5-21-2983547755-698260136-4283918172-500. Using the pre-created machine account BANKING$ (default password banking, which is a Domain Computer), the attacker obtained such a certificate, authenticated to LDAPS as RETRO\Administrator, reset the Domain Administrator password, and read root.txt.
- **Reproduction / commands:** (1) Enumerate the CA from any domain credential (here trainee:trainee, recovered from an SMB share in the foothold phase): certipy find -u 'trainee@retro.vl' -p 'trainee' -dc-ip 10.129.234.44 -vulnerable -stdout -enabled (2) Obtain a Kerberos TGT for the pre-created computer account using its default password (short computer name, lower-case): getTGT.py retro.vl/'BANKING$':banking -dc-ip 10.129.234.44 # → BANKING$.ccache (3) Request a certificate with an attacker-chosen subject and the Domain Administrator's SID. DCOM transport and a 4096-bit key are required (RPC returns rpc_s_access_denied; 2048-bit keys return CERTSRV_E_KEY_LENGTH; omitting -sid yields Object SID mismatch) … (4) Authenticate the certificate over LDAP/Schannel and drop into the LDAP shell: (PKINIT may be unavailable — KDC_ERR_PADATA_TYPE_NOSUPP — in which case Schannel/LDAPS is the working path.)

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #32):** Using the pre-created machine account BANKING$ (default password banking, which is a Domain Computer), the attacker obtained such a certificate, authenticated to LDAPS as RETRO\Administrator, reset the Domain Administrator password, and read root.txt.
  - Impact/outcome detail: The ESC1 certificate yields an identity that is indistinguishable from the built-in Domain Administrator to AD-integrated services (LDAPS/Schannel, and normally PKINIT), so an unprivileged foothold — merely membership of Domain Computers, which every machine account has by default — escalates to …

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 671).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=18` has status `done`, completed `2026-11-26T08:55:11.613025+00:00`.
- Findings recorded for this task: 1 (finding IDs #32).
- Measured impact recorded in finding reports: #32: Certificate enrollment requests made: 3. Failures: the first DCOM request returned CERTSRV_E_KEY_LENGTH (default 2048-bit key vs. template minimum 4096), and an initial certificate issued *without* -sid was rejected by LDAP/PKINIT (Object SID mismatch …

### Source references

- Queue entry: `notes/queue.json` (id 671, slug `retro-671`, state `solved`, retired `true`).
- Task record: `data/tasks/18/` (21 files; task name `HTB Retro (10.129.234.44)`).
- Local ARTEX task DB findings: #32.
- Captured transcripts: `data/transcripts/conv-33.jsonl`, `data/transcripts/exp18-planner.jsonl`, `data/transcripts/exp18-worker-i252.jsonl`, `data/transcripts/exp18-worker-i257.jsonl`, `data/transcripts/exp18-worker-i259.jsonl`, `data/transcripts/exp18-worker-i261.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 161 blobs referencing `10.129.234.44`.
- Historical ARTEX run log: `.work/logs/box-671.log` (main checkout).
