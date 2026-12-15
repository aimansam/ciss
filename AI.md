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
```

Use this after finding a call site via `xref` to inspect the surrounding code.

### 6. Extract Strings

```bash
ciss strings target.dll --min-len 8
```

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

### MSRC Bug Bounty Research

#### Step 1: Batch scan target directory
```bash
ciss -b batch C:\Windows\System32
```
Parse JSON. Focus on `severity.C` and `severity.H`. The `types` summary tells you what classes of bugs exist.

#### Step 2: Identify high-value targets
From batch results, prioritize:
- **Kernel drivers** (`.sys`) — highest bounty, `driver` pass findings
- **Services** — `services` pass findings indicate privilege escalation surface
- **Missing mitigations** — `mitigations` pass findings are directly reportable

#### Step 3: Deep scan individual targets
```bash
ciss --ai scan target.sys --only driver,xref,mitigations
```

#### Step 4: Inspect call sites
```bash
ciss disasm target.sys --addr 0x1a3f --count 64
```
Use xref addresses to disassemble around dangerous function calls.

#### Step 5: Check mitigations
```bash
ciss --ai info target.sys
```
Verify checksec — missing CFG on a network-facing binary is a finding.

#### Step 6: Generate MSRC report
```bash
ciss report target.sys --format msrc -o submission.md
```
Review and fill in the repro steps, then submit.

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

## Combining with huss and zass

ciss analyzes compiled binaries. huss analyzes live web targets. zass analyzes source code. Together they cover the full attack surface:

```bash
# Binary analysis of installed software
ciss -b batch C:\Windows\System32

# Source code analysis (if source available)
zass --ai scan -p /path/to/source

# Web endpoint testing
huss --ai auto -d target.com
```
