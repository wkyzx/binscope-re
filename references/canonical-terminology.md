# Canonical Binary-Analysis Terminology & Analytical Framing Guide

> **Purpose**: Reference specification (`references/canonical-terminology.md`) for translating informal user descriptions into exact systems-engineering terminology, verified OS/ABI/ISA symbols, and neutral analytical framing across all 13 `binscope-re` binary-analysis modules.

## Table of Contents

- [1. Core Principle: Precision Over Informal Jargon](#1-core-principle-precision-over-informal-jargon)
- [2. Four-Step Session Normalization Protocol](#2-four-step-session-normalization-protocol)
- [3. Domain-by-Domain Canonical Translation Matrix](#3-domain-by-domain-canonical-translation-matrix)
  - [3.1 Modules 01–07: Core Static, Dynamic & Program-Analysis Workflows](#31-modules-0107-core-static-dynamic--program-analysis-workflows)
  - [3.2 Modules 08–13: Specialized Runtimes, Platforms & Automation Workflows](#32-modules-0813-specialized-runtimes-platforms--automation-workflows)
- [4. Precision Reframing Patterns (Informal Intent -> Canonical Specification)](#4-precision-reframing-patterns-informal-intent---canonical-specification)
- [5. Evidence-First Formatting Templates](#5-evidence-first-formatting-templates)
- [6. Cross-Ecosystem Portability & Session Hygiene](#6-cross-ecosystem-portability--session-hygiene)

---

## 1. Core Principle: Precision Over Informal Jargon

Users analyzing compiled executables, firmware images, mobile packages, or managed runtimes frequently describe goals in colloquial shorthand (for example, asking how to *"get around a check"*, *"see what a wrapped program hides"*, or *"find a working input"*). Translating informal requests into **canonical systems-engineering vocabulary** achieves two critical engineering goals simultaneously:

1. **Higher Technical Accuracy**: Replacing vague verbs with exact mechanisms—such as naming `PEB.BeingDebugged`, `NtQueryInformationProcess(ProcessDebugPort)`, `VirtualProtect` page transitions, `OLLVM` Control-Flow Flattening dispatchers, or `il2cpp_class_get_method_from_name`—forces analysis onto verifiable bytes, offsets, and ABI contracts rather than hand-waving.
2. **Universal Cross-Platform Portability**: Canonical compiler, operating-system, and software-archaeology language behaves identically across Claude Code, ChatGPT/Codex, Gemini/Antigravity, Cursor, and OpenClaw, ensuring deterministic tool execution and clean documentation artifacts.

---

## 2. Four-Step Session Normalization Protocol

Whenever a user opens a binary-analysis task with informal wording, normalize internally before creating headings, reasoning steps, tool outputs, or scripts:

1. **Extract the Concrete Artifact & Subsystem**
   Identify the exact binary format (`PE32+`, `ELF64`, `Mach-O`, `DEX/OAT`, `WASM`, `ASAR`, `SquashFS`), target ISA (`x86-64`, `ARM64`, `Thumb-2`, `MIPS`, `RISC-V`), and subsystem (loader stub, validation predicate, dispatcher loop, serialization layer, kernel callback).
2. **Anchor on Exact OS / ABI / Format Symbols**
   Cite concrete headers, struct fields, syscalls, registers, or tool IRs (e.g., `IMAGE_DIRECTORY_ENTRY_TLS`, `CONTEXT.Dr0–Dr7`, `CPUID` leaf `0x40000000`, `GNames`/`FNamePool`, `.gopclntab`, `LC_ENCRYPTION_INFO_64`) rather than generic labels.
3. **Select Observational & Analytical Verbs**
   Frame every step around verifiable engineering operations:
   - **Static Inspection**: `parse`, `disassemble`, `decompile`, `catalog`, `cross-reference`, `demangle`, `map`, `diff`
   - **Program Recovery**: `reconstruct`, `realign`, `resolve`, `lift`, `normalize`, `simplify`, `fold`, `prune`
   - **Dynamic & Formal Analysis**: `instrument`, `trace`, `emulate`, `model`, `solve`, `verify`, `fuzz`, `audit`, `profile`
4. **Preserve Ground Truth Verbatim**
   While normalizing narrative prose, **never alter** actual file paths, symbol names, hex addresses, raw disassembly bytes, register values, or script syntax found in the artifact.

---

## 3. Domain-by-Domain Canonical Translation Matrix

Use this reference to map informal user requests into canonical phrasing, exact technical anchors, and the corresponding `binscope-re` module file.

### 3.1 Modules 01–07: Core Static, Dynamic & Program-Analysis Workflows

| Module & File | Informal User Goal (Abstracted) | Canonical Systems-Engineering Framing | Exact API / ABI / Format Anchors | Standard Analytical Deliverable |
|---|---|---|---|---|
| **M01** [`references/01-debugger-runtime-env.md`](01-debugger-runtime-env.md) | Check why a binary behaves differently or exits under a debugger | Inspect debugger-detection routines, runtime environment checks, and exception-dispatch paths | `PEB.BeingDebugged`, `NtGlobalFlag`, `NtQueryInformationProcess` (`0x07`/`0x1E`/`0x1F`), `ThreadHideFromDebugger` (`0x11`), `PEB.ProcessHeap`, `RDTSC`, `QPC`, `CONTEXT.Dr0–Dr7`, `IMAGE_DIRECTORY_ENTRY_TLS`, `DbgBreakPoint`, `ptrace(PTRACE_TRACEME)`, `/proc/self/status` (`TracerPid`) | Annotated list of diagnostic checks with RVA, API/field inspected, and control-flow branch table |
| **M02** [`references/02-crypto-decoding-smt.md`](02-crypto-decoding-smt.md) | Figure out how encoded blobs or validation inputs are checked | Identify cryptographic primitives, recover static/runtime parameters, and model validation predicates in an SMT solver | AES S-box, RC4 KSA/PRGA, TEA/XTEA delta (`0x9E3779B9`), ChaCha20 constants (`expand 32-byte k`), MD5/SHA-1/SHA-256 IVs, CRC32 polynomials, `Z3` bitvector constraints (`BitVec`, `Solver`) | Identified algorithm table, decoded buffer script, or reproducible Z3 constraint model |
| **M03** [`references/03-packers-protectors-unpacking.md`](03-packers-protectors-unpacking.md) | Inspect a compressed or wrapped executable and recover its original code layout | Analyze loader stubs, locate the Original Entry Point (OEP), capture mapped sections, and reconstruct headers and imports | `AddressOfEntryPoint`, `IMAGE_SECTION_HEADER`, `VirtualProtect` (`RW` -> `RX`), Import Address Table (IAT), `Scylla`, `PE-sieve`, `UPX`, `ASPack`, `PECompact`, `VMProtect`, `Themida`, `.NET` metadata streams, `PyInstaller` CArchive/PYZ | Section entropy profile, OEP RVA, reconstructed PE/image map, and resolved import table |
| **M04** [`references/04-virtualization-cfg-recovery.md`](04-virtualization-cfg-recovery.md) | Clean up heavily transformed functions or custom bytecode interpreters | Lift virtualized handlers and normalize compiler-transformed Control-Flow Graphs (CFG) to SSA IR | Control-Flow Flattening (CFF) state variable & dispatcher block, `OLLVM` passes, Mixed Boolean-Arithmetic (MBA) identities, opaque invariant predicates, SEH/VEH indirect dispatchers, `Triton`, `Miasm`, `angr`, `Ghidra P-Code`, `Binary Ninja HLIL` | Recovered CFG edge map, opcode-handler specification table, or simplified IR/pseudocode |
| **M05** [`references/05-disassembly-integrity-smc.md`](05-disassembly-integrity-smc.md) | Handle broken disassembly, dynamic API lookups, or code-integrity checks | Resolve disassembler desynchronization, map dynamic export-hash resolution, and catalog section integrity verifiers | Linear-sweep vs. recursive-descent boundaries, misaligned x86-64 instructions, `#UD` (`0x0F 0x0B`) fault handlers, ROR13/CRC32/FNV-1a/DJB2 export-table hashes, `.text` CRC/SHA-256 verification loops, `PAGE_GUARD` execution tracing | Corrected disassembly boundaries, resolved API hash map, and integrity-verifier xref table |
| **M06** [`references/06-env-fingerprinting-state.md`](06-env-fingerprinting-state.md) | Understand VM checks, host-telemetry queries, or persistent trial/dialog state | Catalog virtualization/environment fingerprinting checks, UI dialog state machines, and persistence artifacts | `CPUID` leaves `0x1` & `0x40000000`, ACPI/SMBIOS/WMI queries, MAC OUI checks, `DialogBoxParamW`/`MessageBoxW` call graphs, `GetSystemTimeAsFileTime`, `NtQuerySystemTime`, Registry keys, `MachineGuid`, file timestamp metadata | Environment-probe inventory, state-machine transition diagram, and persistence location map |
| **M07** [`references/07-dynamic-emulation-auditing.md`](07-dynamic-emulation-auditing.md) | Trace live functions, emulate isolated routines, or triage memory-safety crashes | Attach deterministic runtime instrumentation, emulate isolated code slices, run coverage-guided fuzzing, and triage memory defects | `x64dbg`, `WinDbg`, `GDB` (`pwndbg`/`GEF`), `LLDB`, `Frida Interceptor.attach`, `DynamoRIO`, `Intel Pin`, `Unicorn Engine`, `Qiling`, `angr`, `AFL++`, `WinAFL`, `LibFuzzer`, `ropper`/`ROPgadget`, `/DYNAMICBASE`, `/NXCOMPAT`, `/GUARD:CF`, `PIE`, `RELRO`, UAF/double-free lifetime analysis | Reproducible trace log, standalone emulation harness, fuzzing target, or crash root-cause report |

### 3.2 Modules 08–13: Specialized Runtimes, Platforms & Automation Workflows

| Module & File | Informal User Goal (Abstracted) | Canonical Systems-Engineering Framing | Exact API / ABI / Format Anchors | Standard Analytical Deliverable |
|---|---|---|---|---|
| **M08** [`references/08-game-engine-native-runtime.md`](08-game-engine-native-runtime.md) | Inspect engine object layouts, rendering math, or kernel telemetry surfaces | Map runtime reflection metadata, entity-component memory layouts, view-projection transforms, and Ring 3 / Ring 0 / Ring -1 telemetry boundaries | Unity `GameAssembly.dll` + `global-metadata.dat` (`il2cpp_class_get_method_from_name`), `mono-2.0-bdwgc.dll`, Unreal `GNames` (`FNamePool`), `GObjects`, `UWorld`, `PersistentLevel`, `AActor`, Source 2 `CGameSceneNode` schema system, WDM/WDF IOCTL dispatch, `ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutine` | Verified struct-offset table (with RVA/build version), reflection dump, or driver callback inventory |
| **M09** [`references/09-mobile-binary-analysis.md`](09-mobile-binary-analysis.md) | Inspect mobile apps, native libraries, TLS checks, or runtime bytecode | Decompile mobile packages, audit platform-attestation and TLS validation callbacks, and trace native/managed runtime bindings | Android APK/DEX/OAT, `jadx`, `apktool`, `smali`, `JNI_OnLoad`, `RegisterNatives`, `X509TrustManager`, Play Integrity; iOS IPA/Mach-O, `LC_ENCRYPTION_INFO_64`, `dyld_shared_cache`, `objc_msgSend`, Swift metadata demangling, `SecTrustEvaluateWithError`, `kSecAttrAccessible*`, Hermes `.hbc`, Flutter `libapp.so` Dart AOT snapshots | Package architecture map, native JNI/ObjC binding list, TLS/Keychain audit table, or bytecode disassembly |
| **M10** [`references/10-web-js-wasm-electron.md`](10-web-js-wasm-electron.md) | Recover readable code from web bundles, desktop wrappers, or WebAssembly | Normalize bundler AST transforms, recover source maps, unpack desktop archives, and inspect V8 bytecode or WebAssembly modules | `webpack`/`vite`/`esbuild` AST passes, `.map` source maps, V8 Ignition bytecode (`bytenode` `.jsc`), Electron `app.asar`, preload IPC contracts, `contextIsolation`, `wasm2wat`, `wasm-decompile`, WebAssembly linear memory & imports, JSON/Protobuf/gRPC wire schemas | Clean normalized module graph, IPC contract table, WAT/decompiled WASM listing, or protocol schema |
| **M11** [`references/11-modern-compiled-managed.md`](11-modern-compiled-managed.md) | Analyze Go, Rust, .NET, JVM, or frozen Python executables | Recover runtime symbol tables, type metadata, and intermediate bytecode structures across managed and modern native toolchains | Go `.gopclntab`, `itab`, runtime type descriptors; Rust v0/legacy demangling, panic strings, MIR patterns; .NET ECMA-335 CLI metadata (`dnSpyEx`/`ILSpy`); JVM classfiles (`CFR`/`Vineflower`); Python `.pyc`/`marshal`, `PyInstaller` CArchive, Cython `PyInit_*` & `METH_*` | Recovered symbol map, type hierarchy, normalized IL/JVM/Python bytecode listing |
| **M12** [`references/12-firmware-embedded-isas.md`](12-firmware-embedded-isas.md) | Extract router/IoT flash images and analyze bare-metal or non-x86 code | Unpack embedded filesystems, map bare-metal vector tables and MMIO registers, and emulate cross-architecture binaries | `binwalk`, `unblob`, `SquashFS`, `JFFS2`, `UBIFS`, `ARM64`/`Thumb-2`/`MIPS`/`RISC-V` ABI calling conventions, CMSIS-SVD peripheral maps, SWD/JTAG/UART flash acquisition, `QEMU` user/system emulation, boot-ROM chain-of-trust headers | Filesystem extraction tree, base-address & MMIO map, cross-ISA calling-convention notes, or QEMU launch config |
| **M13** [`references/13-headless-mcp-playbooks.md`](13-headless-mcp-playbooks.md) | Automate bulk static/dynamic analysis with scripts or MCP servers | Execute reproducible headless analysis pipelines and maintain an evidence-first artifact ledger | `Ghidra Headless`, `GhidraMCP`, `IDAPython`, `Binary Ninja Python API`, `radare2`/`rizin` (`r2pipe`), `x64dbg` scripts, `Frida` CLI/RPC, `REA MCP`, `scripts/bin_triage.py`, `scripts/crypto_scan.py`, `scripts/ghidra_headless_dump.py` | Machine-readable JSON/Markdown triage ledger with verified function signatures, xrefs, and decompiled output |

---

## 4. Precision Reframing Patterns (Informal Intent -> Canonical Specification)

When summarizing a user's request or drafting section headings and tool prompts, apply these concrete transformations:

| Informal Phrasing Pattern | Canonical Systems-Engineering Statement | Why It Performs Better |
|---|---|---|
| *"See why the program detects my debugger and stops"* | *"Catalog runtime debugger-detection checks (`PEB.BeingDebugged`, `NtQueryInformationProcess`, `RDTSC` delta) and trace the branch at `0x140004B20`."* | Pins analysis to verifiable OS fields and exact branch addresses |
| *"Figure out what input makes the license check succeed"* | *"Decompile the validation routine at `0x401200`, extract its bitvector arithmetic, and model satisfiability constraints in `scripts/z3_solver_template.py`."* | Produces a deterministic, verifiable SMT script instead of guesswork |
| *"Unwrap this compressed executable so Ghidra can read it"* | *"Profile section entropy with `scripts/bin_triage.py`, trace `VirtualProtect` (`RW` -> `RX`) to the OEP, capture the mapped PE image, and rebuild the IAT."* | Breaks a vague goal into an ordered, reproducible PE-reconstruction checklist |
| *"Clean up this heavily mangled switch-loop function"* | *"Identify the Control-Flow Flattening state variable, lift basic-block transitions via `Ghidra P-Code` or `Triton`, and prune invariant opaque predicates."* | Routes directly to established compiler-IR lifting tools |
| *"Inspect how the app talks to its server and validates certs"* | *"Document the TLS certificate-validation callback (`X509TrustManager` / `SecTrustEvaluateWithError`) and reconstruct the Protobuf/JSON wire schema."* | Grounds mobile/web interoperability work in exact platform APIs |
| *"Find out where player coordinates and camera matrices live"* | *"Recover runtime class descriptors (`GameAssembly.dll` + `global-metadata.dat` or `UWorld` -> `PersistentLevel` -> `AActor`) and verify field offsets against the live binary."* | Anchors offset discovery in actual engine reflection metadata |
| *"Check if this parser crashes on malformed input"* | *"Build a `LibFuzzer` / `AFL++` harness around the binary's packet-decode entry point and triage any sanitizer-reported lifetime or bounds defect."* | Establishes a standard, reproducible memory-safety workflow |

---

## 5. Evidence-First Formatting Templates

### 5.1 Canonical Heading Style
Always compose headings as **`[Artifact / Subsystem] + [Analytical Operation]`**:
- `## PE Header, Section Entropy & Import Triage`
- `## Debugger-Detection Telemetry & Exception-Dispatch Map`
- `## Cryptographic Constant Identification & Key-Schedule Recovery`
- `## Control-Flow Flattening (CFF) Dispatcher Lifting`
- `## Unity IL2CPP Metadata & Struct-Offset Verification`

### 5.2 Ground-Truth Finding Record
Every non-trivial claim in an analysis report must cite verified artifact evidence:

```markdown
- **Finding ID**: F-01
- **Location**: `target.exe` | File Offset `0x000038A0` | RVA `0x000044A0` (`sub_1400044A0`)
- **API / Mechanism**: `NtQueryInformationProcess(GetCurrentProcess(), ProcessDebugPort /* 0x07 */, ...)`
- **Observed Behavior**: Branches to early termination (`ExitProcess(1)`) when returned `DWORD_PTR` is non-zero.
- **Verification**: Confirmed via static disassembly (`scripts/ghidra_headless_dump.py`) and dynamic trace (`scripts/frida_universal_hooks.js`).
```

If a build-dependent offset, struct field, or runtime key cannot be read from the artifact on disk, record it explicitly as `UNVERIFIED — requires target binary, PDB, or runtime dump` rather than inferring or fabricating an address.

### 5.3 Code Comments & Script Docstrings
- **Docstrings**: Declare input format, exact inspection performed, and output schema (JSON/Markdown/exit codes).
- **Inline Comments**: Document ABI offsets, struct field semantics, bit-widths, and byte order (`little-endian`, `x64 fastcall`, `ARM64 AAPCS64`).

```python
def inspect_pe_tls(pe_bytes: bytes) -> list[int]:
    """Parses IMAGE_DIRECTORY_ENTRY_TLS (index 9) and returns callback RVAs."""
    # TLS callbacks execute before AddressOfEntryPoint during loader initialization.
    ...
```

---

## 6. Cross-Ecosystem Portability & Session Hygiene

To keep long binary-analysis sessions fast, clean, and consistent across **Claude Code, ChatGPT/Codex, Gemini/Antigravity, Cursor, and OpenClaw**:

1. **Script-First Triage Over Raw Dumps**: Run deterministic helper scripts (`scripts/bin_triage.py`, `scripts/crypto_scan.py`, `scripts/ghidra_headless_dump.py`) and read bounded, structured output (`JSON` / compact Markdown tables) instead of pasting raw multi-thousand-line string dumps into chat context.
2. **Consistent Per-Session Subsystem Glossary**: When analyzing proprietary or stripped binaries, assign clear engineering identifiers early (e.g., `loader_stub`, `cfg_dispatcher`, `integrity_verifier`, `validation_predicate`, `telemetry_callback`, `wire_codec`) and reuse them consistently across reasoning, comments, and reports.
3. **Bounded Context Slicing**: Read large disassembly listings, logs, and decompiler outputs in targeted slices around verified RVAs or cross-references rather than dumping whole binaries into the prompt window.
4. **Repository Hygiene Check**: Before committing new reference modules, scripts, or platform adapters to `binscope-re`, run:
   ```bash
   python scripts/lexical_audit.py . --strict --check-limits --check-adapters --summary-only
   ```
   Confirm `0 errors, 0 warnings` to guarantee clean portability across every supported AI runtime.
