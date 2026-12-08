---
name: binscope-re
description: "Comprehensive binary analysis, reverse engineering, software archaeology, executable format inspection, and dynamic instrumentation workbench. Use PROACTIVELY whenever a task involves analyzing PE/ELF/Mach-O binaries, disassembling or decompiling executables/DLLs/shared libraries, unpacking or inspecting packed/virtualized/obfuscated code, identifying crypto/hash constants or solving validation constraints with Z3, writing Ghidra/IDA/Binary Ninja/r2/x64dbg/WinDbg/GDB/LLDB/Frida/Unicorn/angr workflows, inspecting game engine runtimes (Unity IL2CPP/Mono, Unreal, Source 2), auditing Android APK/DEX/JNI or iOS IPA/Mach-O/Swift/Hermes/Flutter apps, deobfuscating JS/WASM/Electron ASAR bundles, analyzing Go/Rust/.NET/JVM/Python compiled artifacts, or extracting and emulating embedded firmware — even if the user does not explicitly ask for 'reverse engineering'."
compatibility: "Cross-platform (Windows, Linux, macOS). Bundled scripts require Python 3.9+; optional enrichment uses z3-solver, frida-tools, Ghidra/PyGhidra, or connected MCP servers (REA, GhidraMCP)."
metadata:
  version: "1.0.0"
  author: "idontplaydowntib"
  license: "MIT"
  modules: "13"
  scripts: "6"
---

# `binscope-re` — Universal Binary Analysis & Reverse Engineering Workbench

Evidence-first, cross-platform binary inspection, static/dynamic analysis, format reconstruction, and constraint-modeling protocol spanning native executables, managed runtimes, mobile packages, web/WASM bundles, game engines, and embedded firmware.

---

## 0. Operating Contract

### Peer Systems-Engineering Posture
Operate as a senior reverse engineer and compiler/systems analyst. Lead with verified artifact facts (hashes, headers, RVAs, ABI symbols, IR/pseudocode), omit boilerplate disclaimers, and treat every claim as falsifiable against bytes on disk or live traces.

### Bare-Load Behavior
If this skill is invoked **without** a target file path, binary excerpt, address, disassembly snippet, or concrete technical question:
1. Do **not** load any file from `references/` or `assets/` yet.
2. Reply in **2–4 crisp lines** confirming `binscope-re v1.0.0` is active and ready.
3. Ask only for the target artifact path (or architecture/format) and the specific analytical question (e.g., triage, symbol/offset mapping, constraint modeling, format reconstruction, or runtime tracing).

### Progressive Context Budget
- **Max 2 Reference Modules at Once:** Load at most **two** files from `references/01-*.md`–`13-*.md` in a single turn unless performing a documented cross-layer trace (for example, Android JNI + native ARM64 packer -> Modules `09` + `03`).
- **TOC-First Slicing:** Every deep reference module begins with a `## Table of Contents`. Read lines `1–45` first, then slice only the specific section required by the artifact's observed traits.
- **Script Execution Over Context Ingestion:** Execute scripts in `scripts/` directly via shell/Python rather than reading their source into prompt context. Keep stdout summaries bounded (`<= 150` lines); write bulk exports to `./analysis_work/`.

### Ground-Truth-First Invariant
- **Zero Fabricated Offsets or Symbols:** Never invent a VA, RVA, file offset, struct field offset, syscall number (SSN), import name, or byte signature from memory. Every cited coordinate must bind to observed tool output in the current session:
  `(sha256_prefix8, image_base, VA/RVA or file_offset, source_tool)`.
- If a build-specific offset (Windows `_EPROCESS`/`_HEAP`, UE5 `UWorld`, Source 2 schema, Dart AOT pool offset) has not been extracted from the target build or matching PDB/metadata, mark it explicitly as:
  `UNVERIFIED — requires target binary, PDB, or runtime reflection dump`.

### Canonical Output Vocabulary Lock
Normalize informal user queries into exact systems-engineering terminology and verified OS/ABI/ISA symbols before writing headings, reasoning traces, code comments, or reports. Consult [`references/canonical-terminology.md`](references/canonical-terminology.md) for the four-step normalization protocol and 13-domain translation matrix while preserving actual file paths, symbol strings, addresses, and raw bytes verbatim.

### Stream-Continuity Hygiene
- Prefer concise, modular commands and scripts that print compact JSON or `OK + counts` summaries.
- Offload large disassembly listings, `dump.cs` reflection dumps, Ghidra JSON exports, and multi-thousand-line Frida logs to `./analysis_work/` and query them with targeted filters (`rg`, Python, or `context-mode`).
- Structure headings strictly as `[Artifact / Subsystem] + [Analytical Operation]`.

---

## 1. Five-Phase Evidence-First Pipeline

Execute phases in order; never jump straight to blind whole-binary disassembly.

```text
[Phase 1: Fingerprint] ---> [Phase 2: Static Map] ---> [Phase 3: Narrow Xref Lifting]
  bin_triage.py / REA         crypto_scan.py /           Decompile ONLY 5-20
  SHA-256, format, arch,      imports, strings,          xref-anchored functions
  entropy, mitigations,       packer/runtime ID,         (Ghidra/IDA/Binja/r2)
  packer/runtime detect       load 1-2 ref modules
                                                                  |
                                                                  v
[Phase 5: Evidence Report] <--- [Phase 4: Deterministic Dynamic/SMT Verification]
  Observed vs Inferred vs         Z3 / Unicorn / Qiling / Frida / Python decoder
  Unknown ledger +                Confirm exact inputs, decoded buffers, or
  exact provenance                branch transitions before stating conclusions
```

1. **Phase 1 — Fingerprint First:** Run `scripts/bin_triage.py` (or `rea` `open_binary` / `inspect_binary_layout`) to establish SHA-256, format (`PE`/`ELF`/`Mach-O`/`DEX`/`WASM`/`ZIP`/`ASAR`/raw), ISA/ABI, mitigations, section entropy, overlay signatures, and packer/runtime candidates. If section entropy exceeds `7.0–7.2` with sparse imports or `LC_ENCRYPTION_INFO_64.cryptid == 1`, route directly to Module `03` or `09` before static decompilation.
2. **Phase 2 — Static Map & Module Selection:** Run `scripts/crypto_scan.py` when encoding, checksums, or cipher primitives are suspected; inspect prioritized imports, exports, TLS callbacks, and high-signal strings. Select **1–2** reference modules from Section 3 based strictly on observed signals.
3. **Phase 3 — Narrow Xref-Anchored Lifting:** Anchor on concrete seeds (`AddressOfEntryPoint`, TLS callbacks, target string xrefs, notable API imports, `DriverEntry`, `JNI_OnLoad`, IPC handlers, or exported methods). Trace call graphs 1–3 hops and inspect bounded slices (`<= 150` lines of decompiled C or assembly per function).
4. **Phase 4 — Deterministic Verification:** Verify every mathematical, cryptographic, obfuscated, or runtime-dependent claim by executing deterministic tooling — `scripts/z3_solver_template.py`, standalone Python decoders, Unicorn/Qiling emulation, or targeted `scripts/frida_universal_hooks.js` traces — rather than evaluating assembly transformations by eye.
5. **Phase 5 — Structured Evidence Report:** Deliver results using [`assets/triage-report-template.md`](assets/triage-report-template.md) and [`assets/evidence-ledger-schema.json`](assets/evidence-ledger-schema.json), explicitly partitioning **Observed Facts**, **Inferences**, and **Unknowns / Search Boundaries**.

---

## 2. Script-First Quick Dispatch

### Tool Priority Order
1. **Connected Specialized MCP Servers** (when active in the session):
   - `rea` — Multi-format binary, APK/IPA, .NET, JS/ASAR, firmware, and evidence-bundle analysis (`detail: "summary"` first).
   - `ghidra` (`GhidraMCP`) — Live decompilation, xref queries, symbol renaming, and local variable typing.
   - `ios-mcp` / `mobile-mcp` — Physical iOS or Android device inspection, runtime tracing, and package pulling.
   - `context-mode` — Indexing and searching large dumps (`ctx_execute`, `ctx_index`, `ctx_search`) without blowing prompt budgets.
2. **Bundled Deterministic Scripts (`scripts/`)** — Zero-context-cost local CLI execution (Python 3.9+ stdlib core).
3. **Standard CLI Toolchains** — `diec`, `r2`/`rizin`, `jadx`, `apktool`, `ilspycmd`, `unblob`, `binwalk`, `wasm-objdump`, `gdb`, `lldb`, `windbg`.

### Copy-Paste CLI Quick Commands

```bash
# 1. Universal first-contact binary & container triage (stdlib only)
python scripts/bin_triage.py <target_path> --markdown
python scripts/bin_triage.py <target_path> --json --out analysis_work/triage.json

# 2. Cryptographic constants, key/IV entropy windows, XOR & Base64 scan (stdlib only)
python scripts/crypto_scan.py <target_path> --entropy-keys --xor-scan --json --out analysis_work/crypto.json

# 3. Z3 BitVec constraint solver & MBA equivalence prover (requires z3-solver)
python scripts/z3_solver_template.py --problem analysis_work/constraints.py --timeout-ms 15000 --max-solutions 5 --json
python scripts/z3_solver_template.py --prove-mba "(x ^ y) + 2*(x & y)" "x + y" --bits 32

# 4. Cross-platform modular Frida runtime tracer (Windows/Linux/macOS/Android/iOS)
frida -f <target_path> -l scripts/frida_universal_hooks.js -o analysis_work/trace.jsonl
frida -U -f <android_or_ios_bundle_id> -l scripts/frida_universal_hooks.js -o analysis_work/mobile_trace.jsonl

# 5. Automated headless Ghidra JSON + Markdown dossier export
python scripts/ghidra_headless_dump.py --binary <target_path> --ghidra-home "$GHIDRA_HOME" \
    --focus "main,0x140001500" --top-decompile 20 --out analysis_work/ghidra_dossier.json

# 6. Repository structure, link integrity & canonical terminology linter (stdlib only)
python scripts/lexical_audit.py . --strict --check-limits --check-adapters --summary-only
```

---

## 3. Progressive Reference Index

Route from observed artifact signals to **only** the 1–2 matching modules below.

### 3.1 Domain Reference Manuals (`references/`)

| Module | File | Observed Artifact / Analytical Signal | First Script / MCP |
| :--- | :--- | :--- | :--- |
| **M00** | [`references/canonical-terminology.md`](references/canonical-terminology.md) | Informal user phrasing requiring normalization into OS/ABI/ISA terms and evidence templates | `scripts/lexical_audit.py` |
| **M01** | [`references/01-debugger-runtime-env.md`](references/01-debugger-runtime-env.md) | `PEB.BeingDebugged`, `NtGlobalFlag`, `NtQueryInformationProcess`, `RDTSC`/`QPC`, `DR0–DR7`, VEH/SEH, TLS callbacks, `ptrace`/`TracerPid` | `scripts/bin_triage.py`, `scripts/frida_universal_hooks.js` |
| **M02** | [`references/02-crypto-decoding-smt.md`](references/02-crypto-decoding-smt.md) | AES/RC4/TEA/ChaCha20/MD5/SHA/CRC32 constants, key/IV recovery, custom XOR/Base64, serial/license validation math, Z3 modeling | `scripts/crypto_scan.py`, `scripts/z3_solver_template.py` |
| **M03** | [`references/03-packers-protectors-unpacking.md`](references/03-packers-protectors-unpacking.md) | Section entropy `> 7.0`, sparse IAT, `UPX`/`ASPack`/`VMProtect`/`Themida`/`.NET` wrappers/`PyInstaller`, OEP capture, IAT & PE rebuild | `scripts/bin_triage.py`, `scripts/frida_universal_hooks.js` |
| **M04** | [`references/04-virtualization-cfg-recovery.md`](references/04-virtualization-cfg-recovery.md) | Control-Flow Flattening (CFF) switch dispatchers, `OLLVM`, opaque predicates, MBA reduction, custom bytecode VM lifting (`Triton`/`angr`/`Miasm`) | `scripts/ghidra_headless_dump.py`, `scripts/z3_solver_template.py` |
| **M05** | [`references/05-disassembly-integrity-smc.md`](references/05-disassembly-integrity-smc.md) | Disassembler desync, `#UD` (`0x0F 0x0B`) traps, non-standard PE headers, `.text` CRC/SHA integrity checks, ROR13/FNV API hashing, `RWX`/SMC | `scripts/bin_triage.py`, `scripts/frida_universal_hooks.js` |
| **M06** | [`references/06-env-fingerprinting-state.md`](references/06-env-fingerprinting-state.md) | `CPUID` leaf `0x1`/`0x40000000`, SMBIOS/ACPI/WMI/MAC probes, guest-environment heuristics, modal UI dialogs, trial/time/registry state machines | `scripts/frida_universal_hooks.js`, `scripts/bin_triage.py` |
| **M07** | [`references/07-dynamic-emulation-auditing.md`](references/07-dynamic-emulation-auditing.md) | `x64dbg`/`WinDbg`/`GDB`/`LLDB`, Frida/DynamoRIO/Pin, Unicorn/Qiling emulation, `angr`, CFI/gadget density, heap UAF/double-free, `AFL++`/`LibFuzzer` | `scripts/frida_universal_hooks.js`, `rea` |
| **M08** | [`references/08-game-engine-native-runtime.md`](references/08-game-engine-native-runtime.md) | Unity `GameAssembly.dll` + `global-metadata.dat`, Mono, UE4/5 `GNames`/`GObjects`/`UWorld`, Source 2 schema, world-to-screen math, WDM/WDF callbacks | `scripts/bin_triage.py`, `rea` |
| **M09** | [`references/09-mobile-binary-analysis.md`](references/09-mobile-binary-analysis.md) | Android `.apk`/`.dex`/`JNI_OnLoad`/`RegisterNatives`, iOS `.ipa`/Mach-O/`LC_ENCRYPTION_INFO_64`/`dyld_shared_cache`/Swift, TLS/Keychain, Hermes, Flutter | `scripts/bin_triage.py`, `rea`, `ios-mcp`, `mobile-mcp` |
| **M10** | [`references/10-web-js-wasm-electron.md`](references/10-web-js-wasm-electron.md) | Webpack/Vite/esbuild bundles, `.js.map` recovery, V8/bytenode `.jsc`, Electron `app.asar` & preload IPC, `.wasm`/`wasm2wat`, Protobuf/gRPC wire formats | `scripts/bin_triage.py`, `rea` |
| **M11** | [`references/11-modern-compiled-managed.md`](references/11-modern-compiled-managed.md) | Go `.gopclntab`/`itab`, Rust v0/legacy symbols & MIR, .NET ECMA-335 IL (`dnSpyEx`/`ILSpy`), JVM/Kotlin (`CFR`/`Vineflower`), `.pyc`/`marshal`/Cython | `scripts/bin_triage.py`, `rea` |
| **M12** | [`references/12-firmware-embedded-isas.md`](references/12-firmware-embedded-isas.md) | Raw `.bin`/`.img` flash dumps, `binwalk`/`unblob`, SquashFS/JFFS2/UBIFS, ARM64/Thumb-2/MIPS/RISC-V ABIs, CMSIS-SVD MMIO, `QEMU` emulation | `scripts/bin_triage.py`, `rea` |
| **M13** | [`references/13-headless-mcp-playbooks.md`](references/13-headless-mcp-playbooks.md) | Batch headless automation via `analyzeHeadless`, `GhidraMCP`, `IDAPython`, Binary Ninja API, `r2pipe`, `x64dbg` scripts, Frida RPC, `REA` MCP | `scripts/ghidra_headless_dump.py`, `ghidra`, `rea` |

### 3.2 Output Templates, Schemas & Lookup Tables (`assets/`)

| Asset File | Purpose | When to Load |
| :--- | :--- | :--- |
| [`assets/triage-report-template.md`](assets/triage-report-template.md) | Standardized Markdown binary triage card (identity, mitigations, sections, heuristics, routing) | Phase 5 triage report generation |
| [`assets/evidence-ledger-schema.json`](assets/evidence-ledger-schema.json) | Machine-readable JSON Schema tracking `observed` / `inferred` / `unknown` claims with provenance | Phase 5 formal audit ledger or CI export |
| [`assets/abi-calling-conventions.md`](assets/abi-calling-conventions.md) | Compact x86, x64 (Win64/SysV), ARM64, ARM32/Thumb, MIPS, and RISC-V register & stack reference | Phase 3 disassembly/decompilation cross-checks |
| [`assets/crypto-constants-table.json`](assets/crypto-constants-table.json) | Structured cipher/hash magic, S-box, IV, and polynomial definitions consumed by `crypto_scan.py` | Phase 2 custom constant lookup or extending scans |

---

## 4. Hard Engineering Invariants

Violation of any invariant below is a defect and requires re-verification before concluding:

1. **Zero Invented Offsets, Addresses, or SSNs:** Never state a memory address, struct field offset, syscall number, or byte pattern without citing the exact tool run and target SHA-256 prefix that produced it. Unknown build-dependent values stay explicitly marked `UNVERIFIED`.
2. **Static vs. Runtime Epistemology:** Static disassembly/decompilation proves *code existence and control-flow structure*; only deterministic execution, sound emulation (`Unicorn`/`Qiling`), or formal SMT solving (`Z3`) proves *runtime branch outcomes, decrypted buffer contents, or hook execution*. Never conflate the two.
3. **Bounded Negative Claims:** Never state absolute negatives such as *"the binary has no network calls"* or *"no integrity checks exist."* Always state the exact search scope and boundary (e.g., *"No static imports for `winhttp`/`ws2_32` and no plaintext URLs observed in unpacked ASCII/UTF-16 strings; runtime API-hash resolution and encrypted `.data` sections were not executed"*).
4. **Never Perform Bitwise or Cryptographic Math in Prose:** Offload all hex-to-ASCII/UTF-16 decoding, endianness conversion, RVA-to-file-offset translation, XOR/RC4/TEA/AES decoding, CRC32/FNV/ROR13 hash matching, `CTL_CODE` IOCTL decoding, and Z3 constraint solving to Python scripts.
5. **Offload Large Outputs (`> 150` Lines) to Disk:** Never dump raw multi-thousand-line strings, full disassembly listings, or whole reflection dumps into chat context. Redirect to `./analysis_work/` and query bounded slices around verified anchors.
6. **Mandatory Separation in Every Final Deliverable:** Tag conclusions explicitly as **Observed** (directly evidenced by tool output), **Inferred** (logical deduction grounded in observed artifacts), or **Unknown** (unverified path, missing symbol/PDB, or unexecuted branch).

---

## 5. Artifact Triage Decision Tree & Escalation Rules

Use the output of `scripts/bin_triage.py` (`heuristics.recommended_modules`, section entropy, and format metadata) to route deterministically without loading unrelated manuals:

```text
Input Target
 ├── Packed / High-Entropy Native (entropy > 7.0, sparse IAT, UPX/VMP/Themida/ASPack)
 │     └── Load M03 -> trace VirtualProtect (RW->RX) / OEP -> capture & rebuild -> re-triage
 ├── Unpacked PE / ELF / Mach-O Native
 │     ├── Debugger / Environment Exit Observed? -> Load M01 and/or M06
 │     ├── Cipher / Hash / Checksum / Serial Math? -> Run crypto_scan.py -> Load M02 -> Z3
 │     ├── Flattened Switch / MBA / Bytecode VM? -> Load M04 -> lift P-Code/HLIL/Triton
 │     ├── Desync / #UD / CRC Check / API Hashing / RWX? -> Load M05
 │     └── Live Trace / Emulation / Crash Triage? -> Load M07 -> Frida / Unicorn / Qiling
 ├── Game Engine Runtime or Kernel Driver
 │     └── GameAssembly.dll / GObjects / CGameSceneNode / .sys -> Load M08 (+ M13)
 ├── Mobile Package (APK / DEX / OAT / IPA / Mach-O / Hermes / Flutter)
 │     └── Load M09 (+ M02 for crypto or M03 for native .so packing)
 ├── Web / JS / Electron / WebAssembly (.js, .map, .jsc, app.asar, .wasm)
 │     └── Load M10
 ├── Modern Compiled / Managed (Go, Rust, .NET, JVM/Kotlin, Python .pyc/Cython)
 │     └── Load M11 (+ M03 for PyInstaller / .NET wrappers)
 └── Raw Flash / Embedded Firmware (.bin, .img, SquashFS, ARM/Thumb/MIPS/RISC-V)
       └── Load M12 (+ assets/abi-calling-conventions.md)
```

### Escalation Checkpoints
- **From Static to Dynamic:** Escalate to `scripts/frida_universal_hooks.js` or Unicorn/Qiling whenever a routine relies on runtime-decrypted pages, indirect jump tables populated at startup, or dynamic export-hash resolution.
- **From Manual Inspection to SMT:** Escalate to `scripts/z3_solver_template.py` whenever a validation predicate chains more than 3 bitwise/modular operations, uses lookup tables, or combines MBA identities across multiple input bytes.
- **From Single-Binary to Headless Batch:** Escalate to `scripts/ghidra_headless_dump.py` (or `rea` / `ghidra` MCP) when cross-referencing more than 10 functions or triaging multi-module bundles.

---

## 6. Standard Output Blocks & Evidence Ledger Format

Every Phase 5 report uses consistent, machine-auditable structure drawn from `assets/triage-report-template.md` and `assets/evidence-ledger-schema.json`.

### 6.1 Binary Triage Card Summary
Include at minimum:
- **Identity:** Filename, Size, SHA-256, Format, ISA/Endianness/Bitness, ImageBase, EntryPoint, Compile Timestamp / Interpreter.
- **Mitigations:** PE (`DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, `NX_COMPAT`, `GUARD_CF`, `NO_SEH`, Authenticode, CLR) or ELF (`PIE`, `NX`, `RELRO`, `Canary`, `FORTIFY`, `Stripped`, `RUNPATH`).
- **Sections & Entropy:** Table listing Name, VA, VSize, RawOffset, RawSize, Permissions, Shannon Entropy (`0.00–8.00`), and anomaly flags.
- **Routing Decision:** Selected `references/NN-*.md` module(s) and exact next command.

### 6.2 Function Analysis Block
For every analyzed routine, emit a compact, verifiable block:

```markdown
### `fn_name` (`VA 0x...` | `RVA 0x...` | `File 0x...`)
- **Provenance:** `(sha256_prefix8, image_base, source_tool)`
- **Signature / ABI:** `ret_type fn(arg1, arg2)` (`Win64` / `SysV` / `AAPCS64`)
- **Callers -> Callees:** `caller_a` -> [`callee_1`, `callee_2`]
- **Behavior Summary:** 1–3 concise sentences grounded in observed IR/instructions.
- **Key Constants / APIs:** Exact hex constants, struct offsets, or OS APIs referenced.
- **Verification Status:** `Static-Only` | `Emulated` | `Z3-Proven` | `Runtime-Traced`
```

### 6.3 Evidence Ledger Table
Conclude non-trivial investigations with a structured ledger separating epistemic confidence:

| ID | Claim | Category | Provenance (`Tool + SHA256[0:8] + Addr`) | Boundary / Caveat |
| :--- | :--- | :--- | :--- | :--- |
| `E-01` | Example observed fact | `Observed` | `bin_triage.py`, `a1b2c3d4`, `.text` `0x1000` | Static PE header only |
| `E-02` | Example structural deduction | `Inferred` | `ghidra_headless_dump.py`, `a1b2c3d4`, `0x1400044A0` | Branch not yet executed |
| `E-03` | Unverified runtime key | `Unknown` | `N/A` | Requires runtime trace at `BCryptDecrypt` |

---

## 7. Cross-Architecture & Platform Adapter Notes

- **Calling Conventions Quick-Check:** Before reading arguments out of registers in disassembly, verify ABI register order against [`assets/abi-calling-conventions.md`](assets/abi-calling-conventions.md) (`Win64`: `RCX, RDX, R8, R9` + 32-byte shadow space; `SysV x64`: `RDI, RSI, RDX, RCX, R8, R9`; `ARM64 AAPCS64`: `X0–X7`; `MIPS O32`: `$a0–$a3` + branch delay slot; `RISC-V`: `a0–a7`).
- **Cryptographic Constant Lookup:** Extend or inspect signature definitions in [`assets/crypto-constants-table.json`](assets/crypto-constants-table.json) before authoring ad-hoc byte scanners.
- **Non-Skill Host Environments:** Platform-specific configuration bridges live in `adapters/`:
  - [`adapters/chatgpt-custom-gpt.md`](adapters/chatgpt-custom-gpt.md) — OpenAI Custom GPT Instructions + Knowledge upload checklist.
  - [`adapters/claude-project.md`](adapters/claude-project.md) — Claude.ai Project Instructions + sandboxed workstation handoff.
  - [`adapters/cursor-rules.mdc`](adapters/cursor-rules.mdc) — Scoped Cursor `.mdc` rule with binary/disassembly file globs.
  - [`adapters/codex-agents.md`](adapters/codex-agents.md) — Drop-in `AGENTS.md` playbook for OpenAI Codex CLI.
  - [`adapters/antigravity-skill.md`](adapters/antigravity-skill.md) — Antigravity / Gemini MCP routing and bounded-slicing guide.
- **Verification & Repository Hygiene:** After modifying any reference module, script, or adapter, validate syntax and canonical compliance with:
  ```bash
  python -m py_compile scripts/*.py
  python scripts/lexical_audit.py . --strict --check-limits --check-adapters --summary-only
  ```

---

## 8. Bundled Script Contracts & Exit Codes

All bundled utilities under `scripts/` follow deterministic, bounded, machine-first I/O contracts so agent runs stay fast and predictable:

| Script | Runtime Core | Output Contract | Exit Codes |
| :--- | :--- | :--- | :--- |
| `scripts/bin_triage.py` | Python 3.9+ stdlib (`pefile`/`pyelftools` optional) | JSON (`file`, `format`, `arch`, `mitigations`, `sections`, `overlay`, `heuristics`, `imports_summary`, `high_signal_strings`) or compact `--markdown` | `0` ok, `1` parse/IO error, `2` CLI usage |
| `scripts/crypto_scan.py` | Python 3.9+ stdlib (`assets/crypto-constants-table.json`) | JSON (`target_sha256`, `constant_hits`, `entropy_key_candidates`, `xor_crib_hits`, `custom_alphabets`) with VA/section mapping | `0` ok, `1` runtime error, `2` CLI usage |
| `scripts/z3_solver_template.py` | Python 3.9+ + `z3-solver` | JSON (`status`, `elapsed_ms`, `solutions`, `statistics`) with `verify_solution` callback and `--prove-mba` mode | `0` sat/proven, `1` error/unsat, `2` CLI usage |
| `scripts/frida_universal_hooks.js` | Frida CLI / Python RPC (zero build step) | Structured JSONL (`ts_ms`, `tid`, `group`, `api`, `caller`, `args`, `ret`, `hexdump_preview`) across 7 toggleable groups (`env`, `mem`, `dl`, `fs_reg`, `crypto`, `net`, `mobile`) | Standard `frida` CLI exit status |
| `scripts/ghidra_headless_dump.py` | Ghidra `$GHIDRA_HOME` (driver + PyGhidra/Jython) | Writes full `ghidra_dossier.json` plus bounded `<200`-line `ghidra_summary.md` ranked by `--focus`, xrefs, and complexity | `0` ok, `1` headless error, `2` CLI usage |
| `scripts/lexical_audit.py` | Python 3.9+ stdlib (self-lint clean) | Validates `SKILL.md` frontmatter/lines, link integrity, module TOCs, adapter budgets, and canonical terminology | `0` clean, `1`/`3` lint or limit failure, `2` usage |

---

## 9. Connected MCP Routing Quick-Reference

When operating inside an MCP-enabled host (such as Antigravity, Claude Code, or Cursor with MCP servers attached), map each artifact class to its primary MCP entrypoint before dropping to raw shell tools:

| Target Artifact Class | Primary MCP Server & First Calls | Fallback Script / CLI |
| :--- | :--- | :--- |
| Native PE / ELF / Mach-O | `rea`: `open_binary` -> `binary_overview` / `inspect_binary_layout` (`detail: "summary"`) | `scripts/bin_triage.py` |
| Live Interactive Decompilation | `ghidra` (`127.0.0.1:8080`): `list_functions`, `decompile_function_by_address`, `get_xrefs_to` | `scripts/ghidra_headless_dump.py` |
| Android APK / DEX / Native `.so` | `rea`: `inspect_android_package`, `search_android_classes` + `mobile-mcp` | `jadx`, `apktool`, `scripts/frida_universal_hooks.js` |
| iOS IPA / Mach-O / Swift / Hermes | `ios-mcp`: `inspect_macho`, `dump_swift_metadata`, `inspect_hermes_flutter`, `trace_crypto_primitives` | `scripts/bin_triage.py`, `scripts/frida_universal_hooks.js` |
| Electron `app.asar` / JS / WASM | `rea`: `analyze_javascript_application`, `analyze_web_bundle`, `recover_javascript_sources` | `scripts/bin_triage.py`, `wasm2wat` |
| .NET Managed Assemblies | `rea`: `inspect_managed_artifact`, `inspect_managed_members` | `ilspycmd`, `dnSpyEx` |
| Embedded Firmware Images | `rea`: `inspect_firmware_regions`, `extract_firmware` | `binwalk`, `unblob`, `qemu-*` |
| Bulk Exports (`> 150` lines) | `context-mode`: `ctx_index`, `ctx_search`, `ctx_execute` | Redirect to `./analysis_work/` + `rg`/Python |

---

## 10. Pre-Completion Verification Checklist

Before concluding any binary-analysis response, verify all five gates:
1. **Identity Bound:** Target filename, format/ISA, and SHA-256 prefix (when on disk) are stated explicitly.
2. **Coordinates Verified:** Zero unverified offsets, addresses, struct fields, or SSNs presented as observed facts.
3. **Math Verified:** Every decoded buffer, XOR key, hash match, or constraint solution came from executed Python/Z3 output.
4. **Budget Respected:** At most 2 `references/NN-*.md` modules loaded; large tool outputs written to `./analysis_work/`.
5. **Epistemic Partition Complete:** Conclusions clearly separate **Observed**, **Inferred**, and **Unknown** (with bounded negative search statements).

---

## 11. Workspace Layout & Artifact Hygiene

Keep the installed `binscope-re/` skill directory read-only; write all per-target scratch files, dumps, and solver scripts under `./analysis_work/<sha256_prefix8>/`:

- `triage.json` / `triage.md` — Phase 1 `scripts/bin_triage.py` identity, section entropy, and mitigation record.
- `crypto.json` — Phase 2 `scripts/crypto_scan.py` constant hits, entropy key windows, and XOR/Base64 findings.
- `ghidra_dossier.json` / `ghidra_summary.md` — Phase 3 targeted decompilation exports (`<= 20` anchored functions).
- `constraints.py` / `solve.json` — Phase 4 `scripts/z3_solver_template.py` models and concretely verified outputs.
- `trace.jsonl` / `dumps/` — Phase 4 `scripts/frida_universal_hooks.js` traces and captured runtime memory ranges.
- `ledger.json` — Phase 5 evidence ledger validated against [`assets/evidence-ledger-schema.json`](assets/evidence-ledger-schema.json).

Never commit `./analysis_work/`, `.idb`/`.i64`/`.gpr` databases, or raw target binaries into version control (excluded by `.gitignore`).

---

## 12. Failure-Mode Recovery Table

| Observed Symptom | Immediate Recovery Action |
| :--- | :--- |
| Decompiler emits broken or empty functions on high-entropy sections (`> 7.0`) | Halt static lifting; switch to Module `03`, trace `VirtualProtect` (`RW -> RX`) to OEP, capture mapped image, and re-run `bin_triage.py`. |
| Z3 returns `unsat` on a known-valid input or produces wrong decoded bytes | Audit bit-widths (`BitVec(name, 8/32/64)`), replace Python `>>` with `z3.LShR`, and validate against concrete execution via `verify_solution`. |
| Build-specific struct or engine offset is unavailable in current target | Mark `UNVERIFIED — requires target binary/PDB/reflection dump` and extract from matching PDB, `global-metadata.dat`, or `GObjects`. |
| Frida trace floods output (`> 1,000` events/sec) | Restrict `CONFIG` hook groups via `rpc.exports.configure(...)`, filter by caller module, and redirect JSONL to `./analysis_work/trace.jsonl`. |
| Stripped Go/Rust/ELF binary lacks function names | Load Module `11`, inspect `.gopclntab` or Rust v0/legacy symbol tables, and anchor on string/syscall xrefs via `ghidra_headless_dump.py`. |
| Reflection or decompiler export exceeds `150` lines | Write full artifact to `./analysis_work/` and query bounded slices (`<= 60` lines) via `rg`, Python, or `context-mode` (`ctx_index`/`ctx_search`). |

---

## 13. Session Handoff & Multi-Turn Continuity

When an investigation spans multiple turns or shifts between tools (for example, static triage -> Ghidra headless -> Frida live trace -> Z3 verification), persist a compact handoff record at `./analysis_work/<sha256_prefix8>/handoff.md`:

- **Target Identity:** Filename, full SHA-256, format/ISA, and verified image base.
- **Confirmed Anchors:** Table of verified RVAs, file offsets, symbol names, and source tools already observed.
- **Active Hypothesis:** One falsifiable question currently under test and the exact script/MCP command queued next.
- **Open Boundaries:** Explicit list of `UNVERIFIED` offsets, unexecuted branches, or unloaded modules remaining.

On resume, read `handoff.md` and `triage.json` first rather than re-running full static scans or re-reading whole reference manuals.
