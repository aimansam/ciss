# ciss — AI Agent Integration Guide

You are an AI agent using `ciss`, a binary vulnerability inspection & reverse engineering CLI for authorized security research (Microsoft Bug Bounty / MSRC). This document teaches you how to use the tool effectively within context window constraints.

## Quick Reference

```
ciss [--ai] [-b] [--min-severity LEVEL] <COMMAND>
```

**Always use `--ai` flag.** It outputs compact JSON to stdout with no banners, colors, progress bars, or noise. Findings are deduplicated, sorted by severity, and info-level findings are filtered out.

## Commands

### 1. Binary Info (Metadata + Checksec)

```bash
ciss --ai info target.dll
```

**Output:**
```json
{"file":"target.dll","format":"PE","arch":"x86_64","size":245760,"entry":4096,"sections":6,"checksec":{"nx":true,"pie":true,"canary":null,"relro":null,"fortify":null,"cfg":false,"gs":true,"safe_seh":false,"authenticode":true},"imports":142,"exports":23}
```

**Key for you:** `checksec` tells you the hardening posture. Missing `cfg`, `gs`, `safe_seh`, or `authenticode` on a PE binary is reportable to MSRC. For ELF, check `nx`, `pie`, `canary`, `relro`, `fortify`.

### 2. Scan Binary for Vulnerabilities

```bash
ciss --ai scan target.dll
```

**Output:**
```json
{
  "meta": {"file": "target.dll", "format": "PE", "arch": "x86_64", "size": 245760, "passes": 10},
  "total": 7,
  "severity": {"C": 1, "H": 3, "M": 2, "L": 1},
  "types": {"imports": 2, "xref": 3, "mitigations": 1, "driver": 1},
  "checksec": {"nx": true, "pie": true, "cfg": false, "gs": true},
  "findings": [
    {"s": "C", "r": "driver", "t": "IOCTL handler without input validation", "d": "Driver handles IOCTLs but does not import ProbeForRead/ProbeForWrite", "w": "CWE-20"},
    {"s": "H", "r": "xref", "t": "call to strcpy", "d": "call at 0x1a3f to strcpy", "w": "CWE-120", "loc": "0x1a3f", "sym": "strcpy"},
    {"s": "H", "r": "imports", "t": "dangerous import: system", "d": "system executes a shell; command injection risk", "w": "CWE-78"}
  ]
}
```

**Scope by pass:**
```bash
ciss --ai scan target.dll --only driver,mitigations,xref
```

### 3. Batch Scan Directory

```bash
ciss --ai batch C:\Windows\System32
```

**Output:**
```json
{
  "meta": {"dir": "C:\\Windows\\System32", "scanned": 582, "with_findings": 45},
  "total": 127,
  "severity": {"C": 8, "H": 42, "M": 51, "L": 26},
  "types": {"imports": 32, "xref": 45, "mitigations": 15, "driver": 5, "services": 10, "checksec": 20},
  "binaries": [
    {"file": "ntoskrnl.exe", "format": "PE", "arch": "x86_64", "findings": [...]},
    {"file": "win32k.sys", "format": "PE", "arch": "x86_64", "findings": [...]}
  ]
}
```

### 4. Snapshot + Diff (Patch Tuesday Workflow)

```bash
# Before patch
ciss snapshot C:\Windows\System32 --tag pre-patch -o pre.json

# After Windows Update
ciss snapshot C:\Windows\System32 --tag post-patch -o post.json

# Diff with scan
ciss --ai diff pre.json post.json --scan
```

**Output:**
```json
{
  "old_tag": "pre-patch",
  "new_tag": "post-patch",
  "added": 2,
  "removed": 0,
  "modified": 15,
  "changed_files": {
    "added": ["newdriver.sys"],
    "removed": [],
    "modified": ["ntdll.dll", "win32k.sys", "tcpip.sys"]
  },
  "scan": [
    {"file": "win32k.sys", "findings": [{"s": "C", "r": "driver", "t": "...", "d": "..."}]}
  ]
}
```

**Key for you:** Focus on `modified` binaries — these are the patched ones. The `scan` array shows findings on changed/added binaries. Cross-reference with MSRC advisory to find 1-day opportunities.

### 5. Disassemble

```bash
ciss disasm target.dll --addr 0x1a3f --count 64
ciss --ai disasm target.dll --addr 0x1a3f --count 64
ciss --ai disasm target.dll --functions
```

Disasm annotates RIP-relative operands with `import dll!func`, `string "..."`,
`symbol name`, or `code/data 0x...` automatically. `--functions` recovers
functions from symbols, the PE x64 exception directory (`.pdata`), and
recursive descent. `--ai` returns JSON with optional `comment`/`target`/`kind`.

### 6. Extract Strings

```bash
ciss strings target.dll --min-len 8
```

### 6b. Cross-references (imports, strings, addresses, GUIDs)

```bash
ciss --ai xrefs target.dll CreateProcessW -n 6     # call sites to an import
ciss --ai xrefs target.dll "rundll32.exe" -n 4     # LEA xrefs to UTF-16/ASCII strings
ciss --ai xrefs target.dll 0x14000f720             # callers, operand refs, vtable/data pointers
ciss --ai xrefs target.dll BC0EC710-A3ED-4F99-B14F-5FD59FDACEA3  # GUID locations + code refs
```

`xrefs` auto-detects the query type: GUID, hex address, import name, or string.
For addresses/GUIDs it returns direct calls, RIP-relative/absolute operand refs
and aligned data pointers (vtable slots, callback tables).

### 6c. IAT and VTables

```bash
ciss --ai iat target.dll        # IAT + PE delay-import slots with addresses
ciss --ai vtables target.dll    # candidate vtables (code-pointer arrays in data)
ciss --ai reparse target.dll    # CreateFileW/NtCreateFile reparse safety check
```

Use `iat` to resolve indirect calls, `vtables` to discover COM/C++ interfaces,
and `reparse` to find privileged file operations that follow junctions.

### 7. MSRC Report Generation

```bash
ciss report target.dll --format msrc -o report.md
ciss report target.dll --format html -o report.html
```

Generates a Markdown MSRC submission template or standalone HTML report with checksec table, findings by severity, and repro steps skeleton.

### 8. List Analysis Passes

```bash
ciss passes
```

## Analysis Passes (10 total)

| Pass | What it finds | Bounty value |
|------|--------------|-------------|
| `checksec` | Missing NX, PIE, canary, RELRO, FORTIFY | Medium — basic hardening gaps |
| `mitigations` | Missing CFG, /GS, SafeSEH, Authenticode on PE | **High — MSRC reportable** |
| `driver` | Dangerous kernel APIs, missing IOCTL validation, device exposure | **Critical — kernel bugs** |
| `services` | Windows services, COM servers, RPC interfaces, named pipes, ALPC | **High — privilege escalation surface** |
| `imports` | Dangerous imports: strcpy, gets, system, WinExec, etc. | High — potential RCE vectors |
| `xref` | Call sites to dangerous functions with addresses | **High — precise locations for exploitation** |
| `format-string` | Printf-family + input source correlation | **High — format string bugs** |
| `crypto` | Weak crypto: MD5, SHA1, RC4, DES, insecure random | Medium — crypto weakness |
| `strings` | Embedded URLs, IPs, shell commands, credentials | Medium — info disclosure |
| `hardcoded` | Hardcoded private keys and certificates | High — leaked secrets |

## Finding Fields

Each finding in `--ai` output:

| Key | Full name | Description |
|-----|-----------|-------------|
| `s` | severity | `C`ritical, `H`igh, `M`edium, `L`ow |
| `r` | rule | analysis pass that produced the finding |
| `t` | title | short finding title |
| `d` | description | evidence / longer description |
| `w` | cwe | CWE identifier (omitted if unmapped) |
| `loc` | location | address/offset (omitted if none) |
| `sym` | symbol | function/symbol name (omitted if none) |

## Recommended Agent Workflow

### Core Principle: RE First, Test Later

Never blind-test a target. Every binary goes through static RE with ciss before any live interaction. The agent reads ciss output, interprets it, and decides what is worth testing. ciss has zero AI — the agent is the reasoning layer.

### Phase 1: Enumerate and Pull

Enumerate services/processes on the remote target, identify SYSTEM-level services and their binaries, then pull them locally for analysis.

```bash
# Enumerate SYSTEM services on target
sshpass -p 'pass' ssh user@target "powershell -c \"Get-WmiObject Win32_Service | Where-Object {$_.StartName -like '*System*'} | Select Name,PathName,State\""

# Pull binary locally (small files via SCP)
sshpass -p 'pass' scp user@target:'C:/path/to/service.exe' .scratch/

# Large files (>200KB) — use base64 chunked transfer to avoid SCP truncation
sshpass -p 'pass' ssh user@target "powershell -c \"[Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\\path\\to\\large.exe'))\"" | base64 -d > .scratch/large.exe
```

### Phase 2: Triage with ciss

Run IAT and scan to decide if the binary is worth deep RE.

```bash
# Quick triage — what does it import?
ciss --ai iat .scratch/service.exe

# Full scan — all 10 passes
ciss --ai scan .scratch/service.exe

# Bounty mode — high+ severity only
ciss -b scan .scratch/service.exe
```

**Triage decision matrix:**

| IAT imports | Action |
|---|---|
| CreateProcessW/AsUserW, ShellExecuteW, WinExec | Deep RE — command injection / LPE vector |
| ImpersonateNamedPipeClient, DuplicateTokenEx | Deep RE — token impersonation chain |
| CopyFileW, MoveFileW, CreateFileW + junctions | Deep RE — arbitrary write / symlink attack |
| RpcServerRegisterIf, NdrServerCall | Deep RE — RPC interface with DACL check |
| LoadLibraryW from user-writable paths | Deep RE — DLL hijack |
| Only benign APIs (registry reads, logging) | Move to next target |

### Phase 3: Deep RE with ciss

For binaries that pass triage, recover functions, trace dangerous call chains, and map the attack surface.

```bash
# Recover all functions (symbols + .pdata)
ciss --ai disasm .scratch/service.exe --functions

# Find call sites to dangerous imports
ciss --ai xrefs .scratch/service.exe CreateProcessW -n 6
ciss --ai xrefs .scratch/service.exe ImpersonateNamedPipeClient -n 6

# Trace specific function bodies
ciss disasm .scratch/service.exe --addr 0x180017DA0 --count 200

# Find RPC/COM interface GUIDs
ciss --ai xrefs .scratch/service.exe CD9957F4-2BE8-4673-AF53-13E86D03D5D4

# String searches for paths, pipes, registry keys
ciss --ai xrefs .scratch/service.exe "\\.\pipe\\"
ciss --ai xrefs .scratch/service.exe "SOFTWARE\\ASUS"
```

**Key patterns to trace:**

1. **RPC dispatch tables** — vtable recovery → handler addresses → what each method does
2. **Named pipe creation** — SecurityDescriptor argument (NULL DACL = Everyone access)
3. **Token chain** — OpenProcessToken → DuplicateTokenEx → CreateProcessAsUserW
4. **File operations** — CopyFile/MoveFile with user-controlled source or destination
5. **Service config** — ChangeServiceConfigW with user-controlled binary path

### Phase 4: Document or Discard

After RE, either document the finding in FINDINGS.md or mark it negative.

**Positive result:** Document the full chain — vulnerability, trigger, impact, affected binary, CWE, remediation.

**Negative result:** Add to Section 15 (Analyzed & Clean) with a one-line reason why it's not exploitable (e.g., "all arguments hardcoded", "paths from DriverStore only", "pipe access denied for standard user").

### Phase 5: Live Validation (Only After RE Confirms a Vector)

Only test vectors that RE has confirmed as plausible. See the PoC Development workflow below for the full protocol.

### Pre-Auth Network Binary RE Workflow

Use this when hunting unauthenticated network → user/SYSTEM bugs. Stay static until a candidate has concrete evidence.

#### Step 1: Confirm target and reachability
```bash
ciss --ai info target.sys
ciss --ai scan target.sys --only driver,xref,mitigations
ciss strings target.sys --min-len 5   # also locate 10.0.x version strings
```
Reject targets without a plausible pre-auth packet path (raw socket, UDP/TCP listener, SMB/NetBIOS, HTTP/TLS).

#### Step 2: Recover the dispatch surface
```bash
ciss --ai disasm target.sys --functions > funcs.json
ciss --ai vtables target.sys
ciss --ai iat target.sys
```
Use `vtables` for handler/command tables (e.g. SMB2 command tables), and `iat` to find compression/crypto/parser imports.

#### Step 3: Cluster code by protocol source
```bash
ciss --ai xrefs target.sys "onecore\...\session.c"
ciss --ai xrefs target.sys "minio\...\hndlrs.c"
```
Source-file strings plus line numbers identify parser/handler clusters. Map each xref to the containing recovered function.

#### Step 4: Trace input-size invariants
```bash
ciss --ai xrefs target.sys <import-or-function-address> -n 6
ciss disasm target.sys --addr <handler-address> --count <N>
```
For every packet handler verify:
- minimum packet length before fixed-field reads;
- `count * element_size + header` overflow and upper bound before loops;
- `offset + length` overflow and `<= packet_len` before copies/dereferences;
- alignment before pointer arithmetic;
- value ranges before bit shifts/table indexing;
- pointer-base arithmetic: derive `remaining` from the exact pointer after fixed headers, not from a related record start;
- global constants: map every referenced VA to its PE section; if the RVA lies past `SizeOfRawData` in BSS, the runtime value is zero, not the bytes of the next raw section;
- authentication/state gates (node type, pending context, transaction ID, flags).

#### Step 5: Report the candidate before testing
Record exact addresses, packet layout, required state, why the gate is reachable, and impact (OOB read/write, leak, control flow, DoS). Only then propose a minimal dynamic test; do not test unreviewed candidates.

### PoC Development and Live Validation Workflow

Use this after static analysis identifies a candidate or the user asks to turn a primitive into a PoC. Stay read-only until a `-Check` passes.

#### Hard rules

- Do not reboot, restart a service, or restart a process without explicit user approval. Ask first and wait. If a check/stage does not require it, never do it.
- Before creating or modifying any PoC, update to the latest target version first: enumerate the installed product and service versions on the target, check/refresh to the latest available release where safe, and record the verified version, OS build, and timestamp in the finding/README. Do not create a PoC from stale version data.
- Test only on the standard user account `test`. Do not use admin credentials, admin tokens, or an elevated admin session for `-Check`, `-Shell`, validation, or cleanup; admin is only for setup/installation when explicitly approved by the user.
- Keep `-Check` read-only and limited to actual exploit requirements. Do not include unrelated OS/user/status checks or leftover-artifact/listener reporting.
- Never overwrite or delete an existing target file until you have backed it up and verified the backup. If the target is read-only, do not use `Copy-Item` as proof of overwrite; open it for write or inspect the ACL.
- Every staged artifact must have a deterministic cleanup path. Cleanup must remove files, directories, markers, listeners, and processes it created, restore backups, and verify the final state.
- Leave no temporary validation scripts or uploaded payloads on the target.

#### Step 1: Separate the primitive from the chain

Record what the vulnerability actually proves:

- **Write primitive:** a new file/directory can be created. This is not code execution.
- **Overwrite primitive:** an existing file can be opened for write, backed up, and restored. `COPYABLE`/backup-copy tests are not overwrite.
- **Load/trigger primitive:** a process actually loads the planted file. Prove this with a marker written from `DllMain`/payload, not only by planting the file.
- **Privilege context:** prove the executing token with `whoami` or a marker. A DLL loaded by a user-token process is not a SYSTEM shell.

If any link is unproven, mark the directory as a primitive-only finding or close it in `DONE-*`; do not claim LPE. A primitive-only result is not a completed PoC: after proving a write/log/config/injection primitive, `-Shell` must continue the chain in the same script run until it obtains actual command execution or a shell in the target privilege context. If an interactive shell is not feasible or not required, execute a deterministic command in the target privilege context in the same run (for example `cmd.exe /c whoami > proof.txt`) and verify its output; do not stop at `SYSTEM_WRITE`, `CONFIG_READ`, file ownership, or `PRIMITIVE_RESULT=CONFIRMED` and call the PoC complete.

#### Step 2: Follow the target lifecycle

1. **Static analysis** with `ciss --ai info`, `scan`, `xrefs`, `disasm`, and `iat` to recover the exact call chain, file paths, and trigger.
2. **Live `-Check`:** validate only required conditions and record evidence. Probe write access with a temporary file/directory that is removed in the same check.
3. **Non-destructive weapon test:** plant a marker-only payload or harmless shell and verify the token context. Do not trigger a reboot/service restart here.
4. **Full trigger:** only after the user approves any needed reboot/restart. Prefer a non-restart trigger when one exists.
5. **Cleanup and verification:** run `-Cleanup`, then re-run `-Check` and confirm the target is in its original state.

#### Step 3: Write the PoC script

Use one script per finding, normally `poc/<name>/system_poc.ps1` (or `poc.ps1` for a marker-only PoC), plus `README.md`.

Required modes (exactly three):

- `-Check` — read-only requirement validation, exit `0` only if all required conditions pass.
- `-Shell` — stage the payload, trigger execution, verify the token context, and continue in the same script run until command execution or a shell is obtained. Where an interactive shell is unnecessary or unavailable, the PoC must still execute a command in the target privilege context and verify its output in the same run. Do not stop at a write/config/log primitive or proof file; a primitive-only result is not `-Shell` success. Do not trigger a reboot/restart without approval.
- `-Cleanup` — remove everything created (files, directories, markers, listeners, processes) and restore backups.

Do not require separate stage/weaponize modes; `-Shell` must perform the full active path. Optional parameters such as `-Port` are allowed, but they are not modes.

Check output convention:

```text
CHECK=<requirement>|OK|detail
CHECK=<requirement>|FAIL|detail
EXPLOITABLE=YES
CHECK_RESULT=OK
```

On any failed requirement, print `EXPLOITABLE=NO` and `CHECK_RESULT=FAIL` and exit non-zero. A check must not report `EXPLOITABLE=YES` merely because a directory is writable; every required condition (write, load, token, trigger) must be proven.

Minimal structure:

```powershell
param([switch]$Check, [switch]$Shell, [switch]$Cleanup, [int]$Port = 4444)

function Test-Preconditions {
    $failed = $false
    # check each required condition; create/remove temporary probes
    # print CHECK=name|OK|detail or CHECK=name|FAIL|detail
    if ($failed) { Write-Output 'EXPLOITABLE=NO'; Write-Output 'CHECK_RESULT=FAIL'; exit 1 }
    Write-Output 'EXPLOITABLE=YES'; Write-Output 'CHECK_RESULT=OK'; exit 0
}

function Invoke-Shell {
    # backup existing files if writable; otherwise plant only new files
    # trigger the exploit path, verify the executing token, then open the shell
    # if execution needs reboot/restart: stop and ask the user first
}

function Invoke-Cleanup {
    # stop listener/process, remove staged files/dirs/markers, restore backups
    # verify backup hashes/absence and print final state
}

if ($Check) { Test-Preconditions }
if ($Cleanup) { Invoke-Cleanup; exit 0 }
Invoke-Shell
```

Validate PowerShell syntax before asking for a reboot:

```powershell
$tokens=$null; $errors=$null
[System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count) { $errors | ForEach-Object { $_.Message } }
```

#### Step 4: Document and close

- Put the exact chain, conditions, trigger, cleanup caveat, and observed output in the PoC `README.md`.
- Update `FINDINGS.md` with the status and link.
- When a path is proven with a working PoC, rename its directory to `poc/SUCCESS-<name>/` and mark the README as confirmed.
- Once confirmed, create a standalone repository for it: copy the PoC `README.md` and script(s) into `/DATA/Storage/workspace/<name>/`, `git init -b main`, commit them, and push a private GitHub repo with `gh repo create <owner>/<name> --private --source=. --remote=origin --description "<confirmed chain summary>"` (make it public only if the user asks). Keep the repo name as `<name>` unless the user specifies one; keep local drafts such as `blog.md` out of git via `.gitignore`. Do not include `FINDINGS.md` or unrelated workspace material unless requested.
- When a path is closed or found not exploitable/primitive-only, rename its directory to `poc/DONE-<name>/` and state **why** in the README/FINDINGS (for example: existing DLLs are `Users:RX`, planted DLL did not load, trigger runs as user).
- Do not leave misleading `COPYABLE`/`SUCCESS` claims in older write-ups; correct the source section or point to the DONE closure note.

### Patch Tuesday Workflow

#### Step 1: Snapshot before update
```bash
ciss snapshot C:\Windows\System32 --tag 2024-12-pre -o pre.json
```

#### Step 2: Apply Windows Update

#### Step 3: Snapshot after update
```bash
ciss snapshot C:\Windows\System32 --tag 2024-12-post -o post.json
```

#### Step 4: Diff and scan
```bash
ciss --ai diff pre.json post.json --scan
```
Focus on `modified` files in `scan` results — these are the patched binaries.

#### Step 5: Deep dive on changed binaries
```bash
ciss --ai scan <changed-binary> --only driver,xref,mitigations,services
ciss disasm <changed-binary> --addr <xref-address> --count 64
```

## Decision Rules for Agent

1. **Critical findings (C):** Always investigate. Kernel driver IOCTL without validation, hardcoded private keys, dangerous kernel APIs.
2. **High findings (H):** Report with evidence. Missing CFG/Authenticode, xref to strcpy/memcpy, format string + input source, RPC/COM exposure.
3. **Medium findings (M):** Report if confirmed. Weak crypto, missing stack canary, embedded IPs/URLs.
4. **Low findings (L):** Batch report. Missing FORTIFY, general import presence.
5. **False positive indicators:**
   - Findings on the ciss binary itself (it contains pass rule strings as data)
   - `hardcoded` findings where the string is a regex pattern or test data
   - `imports` findings for functions that are safely wrapped (verify with disasm)

## Flags Cheat Sheet

| Flag | Use when |
|------|----------|
| `--ai` | Always. Compact JSON output for agent context. |
| `-b` / `--bounty` | High+ severity only — skip noise (implies --ai) |
| `--min-severity high` | Same as `-b`, or use `medium`, `critical` |
| `--only driver,xref` | Run only specific passes |
| `-o findings.json` | Save output to file |

## Context Window Tips

- `--ai` deduplicates and filters info-level — output is typically 5-20x smaller than text mode
- Use `--only` to scope to relevant passes (e.g. `driver,mitigations,xref` for kernel targets)
- Use `-b` (bounty mode) to only see High+ findings — these are what matters for MSRC
- For large System32 scans, the batch JSON can be big — use `-b` to cut it down
- Run `scan` on individual binaries after batch identifies targets
- The `checksec` object is included in `scan` output — no need to run `info` separately

## Handling .NET Assemblies

ciss parses PE headers and native code. It does **not** parse .NET IL/metadata. For .NET binaries (single-file hosts, managed DLLs):

- `ciss --ai iat` still works — shows native P/Invoke and hosting imports
- `ciss strings` works — catches embedded paths, URLs, type names
- For IL disassembly and method enumeration, use Python `dnfile` or `monodis`
- For SignalR/WCF/gRPC service discovery, grep strings for hub paths, endpoint URLs, contract names

**Detection:** A .NET binary typically imports `mscoree.dll!_CorExeMain` or `hostfxr.dll`. ciss IAT will show this.

