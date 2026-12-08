# `binscope-re`

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Agent Skill Spec](https://img.shields.io/badge/Agent%20Skill-Open%20Spec-2ea44f.svg)](SKILL.md)
[![Python 3.9+ Stdlib Core](https://img.shields.io/badge/Python-3.9%2B%20Stdlib%20Core-3776ab.svg)](scripts/)
[![Modules: 13 RE Domains](https://img.shields.io/badge/Modules-13%20RE%20Domains-orange.svg)](references/)
[![Cross-Model Compatible](https://img.shields.io/badge/Models-Claude%20%7C%20GPT%20%7C%20Gemini%20%7C%20Cursor-6f42c1.svg)](adapters/)
[![Lexical & Structure Audit](https://github.com/idontplaydowntib/binscope-re/actions/workflows/lexical-audit.yml/badge.svg)](.github/workflows/lexical-audit.yml)

**Universal Binary Analysis, Software Archaeology & Executable Verification Agent Skill.**

`binscope-re` equips AI coding agents with an evidence-first, script-driven reverse-engineering workbench covering native binaries (`PE`, `ELF`, `Mach-O`), managed & modern compiled runtimes (`Go`, `Rust`, `.NET`, `JVM`, `Python`), mobile applications (`Android APK/DEX/JNI`, `iOS IPA/Swift/Hermes/Flutter`), web/desktop bundles (`JS`, `WASM`, `Electron ASAR`), game-engine runtimes (`Unity IL2CPP/Mono`, `Unreal`, `Source 2`), and embedded firmware (`ARM64`, `Thumb-2`, `MIPS`, `RISC-V`).

Built on the **Three-Tier Progressive Disclosure** architecture:
- **Tier 1 (Metadata):** High-recall, zero-friction YAML frontmatter in [`SKILL.md`](SKILL.md).
- **Tier 2 (Core Protocol):** Compact (<500 lines) 5-phase evidence-first router, hard zero-fabrication invariants, and script quick-dispatch.
- **Tier 3 (Deep Manuals, Scripts & Assets):** 14 on-demand reference manuals (`references/`), 6 deterministic CLI scripts (`scripts/`), and 4 standardized templates/schemas (`assets/`).

---

## Quick Install

### Agent Skills CLI (Recommended — Cross-Platform)

```bash
npx skills add idontplaydowntib/binscope-re
```

### Windows PowerShell (`install.ps1`)

```powershell
git clone https://github.com/idontplaydowntib/binscope-re.git
cd binscope-re

# Install to Claude Code, Antigravity, Cursor, Codex, or all
.\install.ps1 -Target all -Scope user -Mode copy

# Targeted install (e.g., Antigravity only, project scope)
.\install.ps1 -Target antigravity -Scope project -Mode copy
```

### macOS / Linux (`install.sh`)

```bash
git clone https://github.com/idontplaydowntib/binscope-re.git
cd binscope-re
chmod +x install.sh

# Install to ~/.claude/skills, ~/.gemini/config/skills, ~/.codex/skills, or .cursor/rules
./install.sh --target all --scope user --mode copy

# Symlink mode for live local editing on Unix
./install.sh --target claude --scope user --mode symlink
```

> **Note:** Neither installer modifies global `PATH` or installs system packages. Core scripts (`bin_triage.py`, `crypto_scan.py`, `lexical_audit.py`) run on **Python 3.9+ stdlib only**; optional enrichment uses `z3-solver`, `frida-tools`, `pefile`, `pyelftools`, or `capstone`.

---

## 14 Reference Modules (`references/`)

Each deep manual begins with a `## Table of Contents` so agents slice only the exact section required (maximum 2 modules loaded simultaneously).

| ID | Reference File | Domain Coverage & Exact Anchors |
| :--- | :--- | :--- |
| **M00** | [`references/canonical-terminology.md`](references/canonical-terminology.md) | Four-step terminology normalization, 13-domain OS/ABI/ISA vocabulary matrix, and evidence-first formatting templates |
| **M01** | [`references/01-debugger-runtime-env.md`](references/01-debugger-runtime-env.md) | `PEB.BeingDebugged`, `NtGlobalFlag`, `NtQueryInformationProcess`, `RDTSC`/`QPC`, `DR0–DR7`, VEH/SEH, TLS callbacks, Linux `ptrace`/`TracerPid` |
| **M02** | [`references/02-crypto-decoding-smt.md`](references/02-crypto-decoding-smt.md) | AES/RC4/TEA/XTEA/ChaCha20/MD5/SHA/CRC32 constant identification, key/IV recovery, custom encodings, Z3 `BitVec` constraint modeling |
| **M03** | [`references/03-packers-protectors-unpacking.md`](references/03-packers-protectors-unpacking.md) | Entropy profiling, `UPX`/`ASPack`/`VMProtect`/`Themida`/`.NET` wrappers/`PyInstaller`, OEP capture, memory dump & IAT/PE reconstruction |
| **M04** | [`references/04-virtualization-cfg-recovery.md`](references/04-virtualization-cfg-recovery.md) | Control-Flow Flattening (`OLLVM`), opaque-predicate pruning, MBA simplification, bytecode-VM lifting (`Triton`, `Miasm`, `angr`, P-Code, HLIL) |
| **M05** | [`references/05-disassembly-integrity-smc.md`](references/05-disassembly-integrity-smc.md) | Disassembler desynchronization, `#UD` (`0x0F 0x0B`) fault dispatch, non-standard PE headers, section CRC/SHA verifiers, ROR13/FNV API hashing, SMC |
| **M06** | [`references/06-env-fingerprinting-state.md`](references/06-env-fingerprinting-state.md) | `CPUID` leaves `0x1`/`0x40000000`, SMBIOS/ACPI/WMI/MAC probes, guest heuristics, modal UI dialogs, trial/time/registry state machines |
| **M07** | [`references/07-dynamic-emulation-auditing.md`](references/07-dynamic-emulation-auditing.md) | `x64dbg`/`WinDbg`/`GDB`/`LLDB`, Frida/DynamoRIO/Pin, Unicorn/Qiling emulation, `angr`, CFI/gadget auditing, heap UAF/double-free, `AFL++`/`LibFuzzer` |
| **M08** | [`references/08-game-engine-native-runtime.md`](references/08-game-engine-native-runtime.md) | Unity IL2CPP (`GameAssembly.dll` + `global-metadata.dat`), Mono, Unreal (`GNames`/`GObjects`/`UWorld`), Source 2 schema, WDM/WDF callbacks |
| **M09** | [`references/09-mobile-binary-analysis.md`](references/09-mobile-binary-analysis.md) | Android APK/DEX/OAT/`JNI_OnLoad`/`RegisterNatives`, iOS IPA/Mach-O/`LC_ENCRYPTION_INFO_64`/`dyld_shared_cache`/Swift, TLS/Keychain, Hermes, Flutter |
| **M10** | [`references/10-web-js-wasm-electron.md`](references/10-web-js-wasm-electron.md) | Webpack/Vite/esbuild AST normalization, `.js.map` recovery, V8/bytenode `.jsc`, Electron `app.asar` & preload IPC, `.wasm`/`wasm2wat`, Protobuf/gRPC |
| **M11** | [`references/11-modern-compiled-managed.md`](references/11-modern-compiled-managed.md) | Go `.gopclntab`/`itab`, Rust v0/legacy demangling & MIR, .NET ECMA-335 IL (`dnSpyEx`/`ILSpy`), JVM/Kotlin (`CFR`/`Vineflower`), Python `.pyc`/Cython |
| **M12** | [`references/12-firmware-embedded-isas.md`](references/12-firmware-embedded-isas.md) | Flash carving (`binwalk`/`unblob`), SquashFS/JFFS2/UBIFS, ARM64/Thumb-2/MIPS/RISC-V calling conventions, CMSIS-SVD MMIO, `QEMU` emulation |
| **M13** | [`references/13-headless-mcp-playbooks.md`](references/13-headless-mcp-playbooks.md) | Headless Ghidra (`analyzeHeadless`), `GhidraMCP`, `IDAPython`, Binary Ninja Python API, `r2pipe`, `x64dbg` scripts, Frida RPC, `REA` MCP |

---

## 6 Deterministic CLI Scripts (`scripts/`)

All scripts produce bounded, machine-readable JSON or compact Markdown summaries designed for zero-overflow agent execution.

| Script | Dependencies | Purpose & Quickstart |
| :--- | :--- | :--- |
| [`scripts/bin_triage.py`](scripts/bin_triage.py) | Python 3.9+ stdlib | First-contact PE/ELF/Mach-O/DEX/WASM/ZIP/ASAR/raw fingerprinter (hashes, mitigations, section entropy, overlay, packer/runtime heuristics) |
| [`scripts/crypto_scan.py`](scripts/crypto_scan.py) | Python 3.9+ stdlib | Endian-aware S-box/IV/polynomial constant scanner, sliding-window key/IV entropy detector, bounded XOR & custom Base64 crib scanner |
| [`scripts/z3_solver_template.py`](scripts/z3_solver_template.py) | `z3-solver` | Pitfall-proof Z3 `BitVec` constraint solver (`rol`/`ror`, unsigned `lshr`, `sbox_lookup`, multi-solution enumeration) & `--prove-mba` verifier |
| [`scripts/frida_universal_hooks.js`](scripts/frida_universal_hooks.js) | `frida-tools` | Modular cross-platform Frida JSONL tracer (`env`, `mem`, `dl`, `fs_reg`, `crypto`, `net`, `mobile` JNI/ObjC) + RPC exports |
| [`scripts/ghidra_headless_dump.py`](scripts/ghidra_headless_dump.py) | Ghidra (`$GHIDRA_HOME`) | Dual-mode driver + PyGhidra/Jython exporter emitting ranked function JSON dossier + compact Markdown summary |
| [`scripts/lexical_audit.py`](scripts/lexical_audit.py) | Python 3.9+ stdlib | CI & pre-release linter checking `SKILL.md` frontmatter/limits, broken links, module TOCs, adapter budgets, and canonical terminology |

```bash
# 1. Triage any unknown binary or archive
python scripts/bin_triage.py sample.exe --markdown

# 2. Scan for cryptographic constants, key windows, and XOR/Base64 encodings
python scripts/crypto_scan.py sample.exe --entropy-keys --xor-scan --json --out analysis_work/crypto.json

# 3. Verify MBA expression equivalence or solve custom BitVec constraints
python scripts/z3_solver_template.py --prove-mba "(x ^ y) + 2*(x & y)" "x + y" --bits 32
python scripts/z3_solver_template.py --problem analysis_work/constraints.py --max-solutions 5 --json

# 4. Run live Frida instrumentation with bounded JSONL output
frida -f sample.exe -l scripts/frida_universal_hooks.js -o analysis_work/trace.jsonl

# 5. Export targeted headless Ghidra decompilation dossier
python scripts/ghidra_headless_dump.py --binary sample.exe --ghidra-home "$GHIDRA_HOME" \
    --focus "main,0x140001500" --top-decompile 20 --out analysis_work/ghidra_dossier.json

# 6. Audit repository structure and terminology compliance
python scripts/lexical_audit.py . --strict --check-limits --check-adapters --summary-only
```

---

## Cross-Platform Adapters (`adapters/`)

| Platform | Adapter / Entrypoint | Setup Summary |
| :--- | :--- | :--- |
| **Claude Code** | Root [`SKILL.md`](SKILL.md) | `npx skills add idontplaydowntib/binscope-re` or `install.ps1` / `install.sh --target claude` |
| **Claude.ai Projects** | [`adapters/claude-project.md`](adapters/claude-project.md) | Paste Project Instructions; upload `canonical-terminology.md`, `assets/`, and 2–4 target `references/` |
| **ChatGPT Custom GPT** | [`adapters/chatgpt-custom-gpt.md`](adapters/chatgpt-custom-gpt.md) | Paste instructions (`< 8,000` chars); upload `references/` & `scripts/` to Knowledge; enable Code Interpreter |
| **OpenAI Codex CLI** | [`adapters/codex-agents.md`](adapters/codex-agents.md) | Install via `install.sh --target codex` or append drop-in block to `AGENTS.md` |
| **Antigravity / Gemini** | [`adapters/antigravity-skill.md`](adapters/antigravity-skill.md) | `install.ps1 -Target antigravity`; maps directly onto `rea`, `ghidra`, `ios-mcp`, `mobile-mcp`, and `context-mode` |
| **Cursor IDE** | [`adapters/cursor-rules.mdc`](adapters/cursor-rules.mdc) | Copy to `.cursor/rules/binscope-re.mdc` (`alwaysApply: false`, binary/RE file globs) |
| **OpenClaw / Agent Skills** | Root [`SKILL.md`](SKILL.md) | `npx skills add idontplaydowntib/binscope-re` or `--target agents` |

---

## Sample Engineering Workflows

- **Packed Windows PE Triage:** *"Triage `sample.exe` with `scripts/bin_triage.py`, inspect sections with Shannon entropy > 7.0, trace `VirtualProtect` (`RW -> RX`) transitions to locate the OEP, and rebuild the IAT."*
- **Validation Constraint Modeling:** *"Decompile the checksum routine at `0x4014A0`, extract its 32-bit bitvector operations, and solve for a verified input using `scripts/z3_solver_template.py`."*
- **Unity IL2CPP Metadata Recovery:** *"Inspect `GameAssembly.dll` and `global-metadata.dat` to recover class descriptors and verify the exact struct offsets of `PlayerController` against the target build."*
- **Android Native & Hermes Inspection:** *"Unpack `app.apk`, trace `JNI_OnLoad` / `RegisterNatives` bindings in `libnative.so`, and inspect the embedded Hermes `.hbc` bytecode bundle."*
- **Embedded Firmware Emulation:** *"Extract SquashFS from `router_fw.bin`, identify the MIPS O32 httpd binary, map MMIO registers, and launch under QEMU user-mode emulation."*

---

## Evaluation Suite & CI Hygiene

- **Benchmarks (`evals/`):** Includes 6 end-to-end tasks ([`evals/evals.json`](evals/evals.json)), a 20-query trigger accuracy set ([`evals/trigger-eval.json`](evals/trigger-eval.json)), and an objective grading specification ([`evals/grading-rubric.md`](evals/grading-rubric.md)).
- **Automated CI (`.github/workflows/lexical-audit.yml`):** Every push and pull request runs:
  ```bash
  python -m py_compile scripts/*.py
  python scripts/lexical_audit.py scripts/lexical_audit.py --strict --summary-only
  python scripts/lexical_audit.py . --strict --check-limits --check-adapters --summary-only
  ```

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 `idontplaydowntib`.
