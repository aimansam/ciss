# ciss

Binary vulnerability inspection & reverse engineering tool for MSRC bug bounty research. Single binary, 10 analysis passes, built in Rust.

**Field tested**: 150+ binaries analyzed across Windows Server 2022 DC and Windows 11 — 77 pulled binaries (incl. 2 kernel drivers), 186 scheduled tasks audited, 70+ SYSTEM services deep-dived, 20 named pipes tested from standard user, 70+ SYSTEM service paths audited for unquoted/writable, 11 localhost HTTP/gRPC ports probed, service failure commands audited, full LPE vector sweep (unquoted paths, writable binaries, registry keys, PATH hijacking, ProgramData ACLs, named pipes, AppInit/IFEO/AlwaysInstallElevated, kernel drivers, ServiceDll paths, COM elevation services, DCOM launch permissions, TypeLib hijacking, .NET hooks, PerfLib DLLs, MSI repair sources, WMI subscriptions, .local redirection). Vendors: ASUS/NVIDIA/Razer/Ubisoft/VMware/Valve/OpenVPN/Intel/Cloudflare/ProtonVPN/BlueStacks/EAC/McAfee/Epic/Riot/CPUID/Google/EA/Rockstar/TikTok/Docker/Mozilla/Oracle/Tailscale/Microsoft/OpenAI/Anthropic/Dolby/Realtek/Xbox. 6 confirmed exploitable chains (4 SYSTEM shell, 1 SYSTEM file write + RE-confirmed LPE execution chain, 1 domain admin), 19 attack surfaces documented, 82 sections.

## Install

**One-liner (Linux / macOS):**

```bash
curl -sSL https://raw.githubusercontent.com/aimansam/ciss/main/install.sh | sh
```

**Prebuilt binaries:**

Download from [GitHub Releases](https://github.com/aimansam/ciss/releases/latest) — available for Linux x86_64, macOS x86_64/aarch64, and Windows x86_64.

**From source:**

```bash
cargo install --path crates/ciss-cli
```

## Usage

```
ciss [OPTIONS] <COMMAND>
```

### Info

Show binary metadata and hardening posture (checksec).

```bash
ciss info target.dll
ciss --ai info target.dll              # JSON output for agents
```

### Scan

Run all 10 vulnerability analysis passes on a binary.

```bash
ciss scan target.dll
ciss scan target.dll --format json
ciss scan target.dll --only driver,xref,mitigations
ciss --ai scan target.dll              # Compact JSON, deduped, info filtered
ciss -b scan target.dll                # Bounty mode: high+ severity only
```

### Batch

Recursively scan a directory of binaries.

```bash
ciss batch C:\Windows\System32
ciss -b batch C:\Windows\System32      # High+ only
ciss --ai batch /usr/lib --dedup       # Deduped compact JSON
```

### Snapshot

Catalog a directory of binaries with SHA-256 hashes for later diffing.

```bash
ciss snapshot C:\Windows\System32 --tag pre-patch -o pre.json
```

### Diff

Compare two snapshots. Find what changed after a patch.

```bash
ciss diff pre.json post.json
ciss diff pre.json post.json --scan              # Also scan changed binaries
ciss --ai diff pre.json post.json --scan         # JSON output
```

### Disassemble

Linear sweep or function recovery via Capstone, with RIP-relative annotation
(resolved imports, strings, symbols, code/data targets).

```bash
ciss disasm target.dll
ciss disasm target.dll --addr 0x1a3f --count 64  # Specific address
ciss disasm target.dll --functions                # Recover all functions (.pdata + symbols)
ciss --ai disasm target.dll --addr 0x1a3f          # JSON with annotations
```

### Cross-References / IAT / Vtables / Reparse

```bash
ciss xrefs target.dll CreateProcessW -n 6          # import call sites + context
ciss xrefs target.dll "rundll32.exe"               # string xrefs (UTF-16 + ASCII)
ciss xrefs target.dll 0x14000f720                  # code refs + data pointers
ciss xrefs target.dll BC0EC710-A3ED-4F99-B14F-5FD59FDACEA3  # GUID locations + refs
ciss iat target.dll                                # IAT + delay-import slots
ciss vtables target.dll -n 2                       # candidate vtables
ciss reparse target.dll                            # junction/symlink safety
```

### Strings

Extract printable and wide strings.

```bash
ciss strings target.dll
ciss strings target.dll --min-len 10
ciss strings target.dll --wide                    # UTF-16 only
```

### Report

Generate MSRC submission template or HTML report.

```bash
ciss report target.dll --format msrc -o submission.md
ciss report target.dll --format html -o report.html
```

### Passes

List available analysis passes.

```bash
ciss passes
```

## Analysis Passes

| Pass | What it finds |
|------|--------------|
| `checksec` | Missing NX, PIE, canary, RELRO, FORTIFY |
| `mitigations` | Missing CFG, /GS, SafeSEH, Authenticode (PE) |
| `driver` | Dangerous kernel APIs, IOCTL without validation, device exposure |
| `services` | Windows services, COM servers, RPC interfaces, named pipes, ALPC |
| `imports` | Dangerous imports: strcpy, gets, system, WinExec, etc. |
| `xref` | Call sites to dangerous functions with addresses |
| `format-string` | Printf-family + input source correlation |
| `crypto` | Weak crypto: MD5, SHA1, RC4, DES, insecure random |
| `strings` | Embedded URLs, IPs, shell commands, credentials |
| `hardcoded` | Hardcoded private keys and certificates |

## Global Flags

| Flag | Description |
|------|-------------|
| `--ai` | Agent mode: compact JSON, no banners, deduped, info filtered |
| `-b, --bounty` | High+ severity only (implies `--ai`) |
| `--min-severity` | Filter: `info`, `low`, `medium`, `high`, `critical` |

## Agent Integration

ciss is designed as a **tool for AI agents**. The agent runs ciss, reads the structured JSON output, and does the reasoning.

See [AI.md](AI.md) for the full agent integration guide — commands, output format, workflow, decision rules.


## Architecture

```
ciss-core      Binary loading, checksec, disassembly, strings, xref, snapshot/diff
ciss-analyze   10 vulnerability detection passes (parallel via rayon)
ciss-cli       CLI entry point, 9 commands
```

Supported formats: PE (Windows), ELF (Linux), Mach-O (macOS).
Supported architectures: x86, x86_64, ARM, AArch64, MIPS.

## Patch Tuesday Workflow

```bash
# Before update
ciss snapshot C:\Windows\System32 --tag pre-patch -o pre.json

# After Windows Update
ciss snapshot C:\Windows\System32 --tag post-patch -o post.json

# What changed? Scan the diffs.
ciss --ai diff pre.json post.json --scan
```

## License

MIT
