# ciss Roadmap

Target: Microsoft Bug Bounty (MSRC) research. ciss is a **tool for agents** — an AI agent (Claude Code, etc.) invokes ciss commands, reads the structured output, and does the reasoning/triage/reporting. Same workflow as huss (web pentest) and zass (source code analysis).

---

## Phase 1 — Operational Foundation

Get ciss from "single binary analysis" to "bulk research workflow."

- [x] **Batch scanning mode** — `ciss batch <dir>` recursively scans a folder of binaries, aggregates findings into text/JSON/SARIF, with per-binary summaries and severity counts.
- [x] **Filtering and sorting** — `--min-severity high`, `--only imports,checksec` to cut noise when scanning hundreds of binaries.
- [x] **Diff-aware scanning** — `ciss diff <old.json> <new.json>` compares two snapshots and reports what changed; `--scan` runs analysis on modified/added binaries.
- [x] **Report deduplication** — `--dedup` flag suppresses identical findings across binaries.

## Phase 2 — Microsoft-Specific Mitigations

Microsoft's SDL enforces mitigations beyond standard checksec. Missing ones are reportable.

- [x] **CFG (Control Flow Guard)** — Detects `IMAGE_DLLCHARACTERISTICS_GUARD_CF` in PE DLL characteristics. Flags binaries that lack CFG via `mitigations` pass.
- [ ] **CET (Shadow Stack)** — Check for `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` in extended DLL characteristics (requires debug directory parsing).
- [x] **Authenticode signature validation** — Checks PE certificate table data directory; flags unsigned binaries.
- [x] **/GS (Buffer Security Check)** — Reads SecurityCookie pointer from PE load config; flags binaries missing /GS.
- [x] **SAFESEH / SEH protection** — Checks `IMAGE_DLLCHARACTERISTICS_NO_SEH`; flags 32-bit binaries using SEH without protection.

## Phase 3 — Attack Surface Mapping

Identify what is reachable from an attacker's perspective.

- [x] **Cross-reference analysis** — Byte-pattern scanning for `call` instructions targeting PLT entries (ELF) and IAT entries (PE); `xref` pass reports call sites to dangerous imports with addresses.
- [x] **Driver IOCTL analysis** — `driver` pass detects .sys files via exports/imports, flags dangerous kernel APIs (MmMapIoSpace, ExAllocatePool, etc.), finds device names, flags IOCTL handlers missing ProbeForRead/ProbeForWrite.
- [x] **COM/RPC surface enumeration** — `services` pass detects COM servers (DllGetClassObject exports), RPC servers (RpcServerRegisterIf imports), flags as privilege escalation surface.
- [x] **Service metadata extraction** — `services` pass identifies Windows service binaries via RegisterServiceCtrlHandler/StartServiceCtrlDispatcher imports.
- [x] **Named pipe / ALPC endpoint discovery** — `services` pass detects CreateNamedPipe/NtAlpcCreatePort imports and extracts pipe names from strings.

## Phase 4 — Data Flow & Taint Analysis

Move from "this binary uses strcpy" to "user input reaches strcpy."

- [x] **Format string analysis** — `format-string` pass detects printf-family imports and correlates with input sources (recv, ReadFile, etc.); elevates severity when both present.
- [ ] **Lightweight taint tracking** — Mark input sources and trace data flow through registers/stack to dangerous sinks. Report reachable paths.
- [ ] **Integer overflow detection** — Flag arithmetic on user-influenced sizes before allocation or memcpy calls.
- [ ] **Uninitialized memory pass** — Detect stack variables used before initialization in recovered functions.

## Phase 5 — Patch Tuesday Workflow

Automate the monthly research cycle.

- [x] **Binary snapshot tool** — `ciss snapshot --dir <path> --tag <name>` hashes and catalogs all binaries with format, arch, size into a JSON snapshot.
- [x] **Patch diff pipeline** — `ciss diff <old.json> <new.json>` identifies added/removed/modified binaries; `--scan` runs full analysis on changed files.
- [ ] **Function-level diffing** — Align recovered functions by name/address and highlight instruction-level changes (BinDiff-lite).
- [ ] **Prioritized diff report** — Rank changed binaries by attack surface (services > drivers > user-mode DLLs).

## Phase 6 — Agent-Friendly Output

ciss is a tool for agents. Output must be machine-readable so the agent can reason over it. Same pattern as huss `--ai` and zass `--ai`.

- [x] **`--ai` flag** — Global flag: compact JSON, no banners/colors/noise, deduplicated, info-level filtered, severity-sorted. Short keys (`s`, `r`, `t`, `d`, `w`, `loc`, `sym`) to save agent context window.
- [x] **`-b` / `--bounty` flag** — High+ severity only, implies `--ai`. Focus on what pays.
- [x] **`--ai` on `info`** — Structured JSON with checksec, format, arch, import/export counts.
- [x] **`--ai` on `scan`** — Compact findings with severity/type counts and checksec in one object.
- [x] **`--ai` on `batch`** — Per-binary compact findings grouped under `binaries` array.
- [x] **`--ai` on `diff`** — Changed files list + scan findings on modified binaries.
- [x] **`AI.md` agent guide** — Integration doc teaching agents how to use ciss (commands, output format, workflow, decision rules, flags). Same pattern as huss/zass `AI.md`.
- [x] **JSON output on scan/batch** — `--format json` for non-ai structured output.
- [x] **SARIF output** — Standard static analysis format for interop.
- [ ] **Exit codes by severity** — Non-zero exit when findings exceed a severity threshold, for agent control flow.
- [ ] **SARIF improvements** — Include disassembly snippets in SARIF regions for richer agent context.
- [ ] **Streaming JSON** — One JSON object per line (JSONL) for large batch scans, so agents can process incrementally.

## Phase 7 — Reporting & Integration

Streamline the path from finding to submission.

- [x] **MSRC submission template** — `ciss report <binary> --format msrc` generates Markdown with affected product, checksec table, findings by severity, repro steps skeleton.
- [x] **HTML report** — `ciss report <binary> --format html` generates a dark-themed standalone HTML report with severity summary cards, checksec table, and findings.

---

## Agent Workflow

The intended usage pattern (all commands use `--ai` for compact JSON):

```
Agent (Claude Code)
  │
  ├── ciss --ai batch C:\Windows\System32
  │   (find high-value targets: drivers, services, missing mitigations)
  │
  ├── ciss -b scan target.sys --only driver,xref,mitigations
  │   (deep scan on a specific target, bounty-mode)
  │
  ├── ciss --ai info target.sys
  │   (check hardening: CFG? /GS? Authenticode?)
  │
  ├── ciss disasm target.sys --addr 0x1a3f --count 64
  │   (inspect code around xref call site)
  │
  ├── ciss report target.sys --format msrc -o submission.md
  │   (generate MSRC template, agent fills repro steps)
  │
  │  Patch Tuesday:
  ├── ciss snapshot C:\Windows\System32 --tag pre-patch -o pre.json
  ├── [Windows Update]
  ├── ciss snapshot C:\Windows\System32 --tag post-patch -o post.json
  └── ciss --ai diff pre.json post.json --scan
      (which binaries changed? what findings on them?)
```

The agent does the reasoning. ciss does the binary analysis.

## Remaining Work

- CET shadow stack detection (PE debug directory parsing)
- Full taint tracking (register/stack dataflow)
- Integer overflow and uninitialized memory passes
- Function-level BinDiff-style diffing
- Exit codes by severity threshold
- JSONL streaming for large batch scans
