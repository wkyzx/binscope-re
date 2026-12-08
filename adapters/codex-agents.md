# `binscope-re` — Codex CLI `AGENTS.md` Drop-In Block

Append this block to your repository or global `AGENTS.md` when using OpenAI Codex CLI for binary analysis, reverse engineering, or firmware/runtime inspection. Set `BINSCOPE_DIR` to your installed skill path (e.g., `~/.codex/skills/binscope-re` or `./binscope-re`).

---

## Binary Analysis Protocol (`binscope-re`)

### 1. Script-First Execution (Never Blind-Disassemble)
Run deterministic bundled scripts first and inspect bounded JSON/Markdown output (`<= 150` lines); write bulk exports to `./analysis_work/`:
- **Fingerprint:** `python "$BINSCOPE_DIR/scripts/bin_triage.py" <target> --markdown`
- **Crypto / Encoding:** `python "$BINSCOPE_DIR/scripts/crypto_scan.py" <target> --entropy-keys --xor-scan --json --out analysis_work/crypto.json`
- **SMT / MBA Solver:** `python "$BINSCOPE_DIR/scripts/z3_solver_template.py" --problem analysis_work/constraints.py --json`
- **Headless Ghidra:** `python "$BINSCOPE_DIR/scripts/ghidra_headless_dump.py" --binary <target> --focus "main" --top-decompile 20 --out analysis_work/ghidra.json`
- **Dynamic Trace:** `frida -f <target> -l "$BINSCOPE_DIR/scripts/frida_universal_hooks.js" -o analysis_work/trace.jsonl`
- **Skill Hygiene Audit:** `python "$BINSCOPE_DIR/scripts/lexical_audit.py" "$BINSCOPE_DIR" --strict --check-limits --check-adapters --summary-only`

### 2. Progressive Reference Routing (Load Max 2 Modules; Read TOC First)
All reference manuals live under `$BINSCOPE_DIR/references/`:
- `01-debugger-runtime-env.md` — `PEB`, `NtQueryInformationProcess`, `RDTSC`, `DR0-DR7`, VEH/SEH, TLS, `ptrace`
- `02-crypto-decoding-smt.md` — S-boxes, IVs, CRC/hash constants, key recovery, Z3 BitVec modeling
- `03-packers-protectors-unpacking.md` — Entropy `>7.0`, OEP capture, PE/IAT rebuild, `.NET`/`PyInstaller`
- `04-virtualization-cfg-recovery.md` — Control-Flow Flattening (`OLLVM`), MBA simplification, VM lifting
- `05-disassembly-integrity-smc.md` — Disassembler desync, `#UD` dispatch, CRC verifiers, API hashing, SMC
- `06-env-fingerprinting-state.md` — `CPUID`/SMBIOS/WMI probes, modal dialogs, trial/time persistence
- `07-dynamic-emulation-auditing.md` — Debuggers, Frida/Pin/DynamoRIO, Unicorn/Qiling, `angr`, fuzzing
- `08-game-engine-native-runtime.md` — Unity IL2CPP/Mono, Unreal `GObjects`/`UWorld`, Source 2, WDM/WDF
- `09-mobile-binary-analysis.md` — Android APK/DEX/JNI, iOS IPA/Mach-O/DSC/Swift, Hermes, Flutter AOT
- `10-web-js-wasm-electron.md` — Webpack/Vite AST, `.js.map`, bytenode `.jsc`, `app.asar`, `.wasm`
- `11-modern-compiled-managed.md` — Go `.gopclntab`, Rust, .NET CLI/IL, JVM/Kotlin, `.pyc`/Cython
- `12-firmware-embedded-isas.md` — Flash carving, SquashFS/UBIFS/JFFS2, ARM/MIPS/RISC-V, SVD, QEMU
- `13-headless-mcp-playbooks.md` — Ghidra Headless, IDAPython, Binja API, `r2pipe`, Frida RPC, REA MCP
- `canonical-terminology.md` — Canonical OS/ABI/ISA vocabulary and finding templates

Templates and lookup tables live under `$BINSCOPE_DIR/assets/` (`triage-report-template.md`, `evidence-ledger-schema.json`, `abi-calling-conventions.md`, `crypto-constants-table.json`).

### 3. Ground-Truth & Verification Invariants
1. **Zero Fabricated Coordinates:** Cite `(sha256_prefix8, image_base, VA/RVA or offset, source_tool)` for every address/offset; mark unextracted build-dependent offsets `UNVERIFIED`.
2. **Deterministic Math Only:** Never compute XOR, hex decoding, endian swaps, CRC, or BitVec math in prose — execute Python or `z3_solver_template.py`.
3. **Static vs. Runtime Epistemology:** Static disassembly proves structure; execution, emulation, or Z3 proves runtime behavior.
4. **Bounded Negative Claims & Ledger Output:** State exact search boundaries and partition final output into **Observed**, **Inferred**, and **Unknown**.
5. **Bare-Load Rule:** If invoked without a target artifact or technical question, confirm `binscope-re v1.0.0` is ready in 2–4 lines and ask for target path/format and objective without loading `references/`.
