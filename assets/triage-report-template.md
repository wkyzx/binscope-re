# Binary Triage & Analysis Report Template

Use this standardized template to record deterministic static/dynamic analysis findings with strict provenance separation (`Observed` vs `Inferred` vs `Unknown`).

---

## 1. Binary Triage Card

| Field | Value |
|---|---|
| **Filename** | `<filename>` |
| **File Size** | `<bytes> bytes` |
| **MD5** | `<md5>` |
| **SHA-1** | `<sha1>` |
| **SHA-256** | `<sha256>` |
| **Format / Container** | `<PE32+ / ELF64 / Mach-O 64 / DEX / WASM / ...>` |
| **Architecture / ABI** | `<x86_64 Windows / x86_64 SysV / ARM64 AAPCS64 / ...>` |
| **Endianness / Bitness** | `<little / big> / <32-bit / 64-bit>` |
| **Image Base** | `0x<image_base>` |
| **Entry Point (VA / RVA)** | `0x<ep_va> (RVA 0x<ep_rva>)` |
| **Compile Timestamp / Build ID** | `<ISO-8601 UTC or GNU Build-ID>` |
| **Mitigations** | `[ASLR: <Y/N>] [DEP/NX: <Y/N>] [PIE: <Y/N>] [RELRO: <Full/Partial/None>] [Canary: <Y/N>] [CFG: <Y/N>] [Signed: <Y/N>]` |

### Section & Entropy Table

| Section | Virtual Addr | Virtual Size | Raw Offset | Raw Size | Perms | Entropy | Anomaly Flags |
|---|---|---|---|---|---|---|---|
| `.text` | `0x...` | `0x...` | `0x...` | `0x...` | `R-X` | `6.12` | `NONE` |
| `.rdata` | `0x...` | `0x...` | `0x...` | `0x...` | `R--` | `5.04` | `NONE` |
| `.data` | `0x...` | `0x...` | `0x...` | `0x...` | `RW-` | `3.18` | `NONE` |

### Packer, Runtime & Cryptographic Detections

- **Packer / Protector Candidates:** `<None | UPX | VMProtect | Themida | Custom (evidence: ...)>`
- **Runtime / Compiler Fingerprint:** `<MSVC / GCC / Clang / Go / Rust / .NET / Unity IL2CPP / Electron / Flutter>`
- **Overlay:** `<None | <N> bytes at offset 0x... (type: Authenticode / ZIP / PyInstaller / Unknown)>`
- **Cryptographic Constants (`crypto_scan.py`):** `<None | AES-SBox @ 0x... (.rdata), SHA-256 K @ 0x...>`

### Immediate Next-Step Routing Decision

- **Selected Reference Module(s):** `[Module XX: <name>]`
- **Exact Next Command:**
  ```bash
  python scripts/crypto_scan.py <target_path> --entropy-keys --xor-scan --json
  ```

---

## 2. Function Analysis Block

Repeat one block per analyzed function.

### Function: `<symbol_or_sub_addr>`

| Property | Value |
|---|---|
| **Recovered Signature** | `<return_type> <name>(<param_types>)` |
| **Virtual Address (VA)** | `0x<va>` |
| **RVA / File Offset** | `RVA 0x<rva> / File 0x<file_offset>` |
| **Calling Convention** | `<x64 Windows / SysV AMD64 / AAPCS64 / ...>` |
| **Callers (Xrefs To)** | `0x<caller1> (<name>), 0x<caller2> (<name>)` |
| **Callees (Xrefs From)** | `0x<callee1> (<api_or_func>), 0x<callee2> (<api_or_func>)` |
| **Verification Status** | `Static-Only` \| `Emulated` \| `Z3-Proven` \| `Runtime-Traced` |

**Verified Behavior Summary (1–3 sentences):**
`<Concise, evidence-grounded description of inputs, transformations, side effects, and return semantics.>`

**Key Data Structures, Constants & API Calls:**
- **Struct / Offset:** `<struct_name>+0x<off>` — `<field meaning>` *(Observed: `<tool>` @ `0x<va>`)*
- **Constant / Table:** `0x<const>` — `<algorithm or magic role>` *(Observed: `crypto_scan.py` @ `0x<offset>`)*
- **API / Syscall:** `<API_Name>` — `<observed argument values and return check>` *(Observed: `<tool>` @ `0x<va>`)*

---

## 3. Evidence Ledger Table

Every non-trivial claim in this report must map to an entry conforming to `assets/evidence-ledger-schema.json`.

| ID | Claim | Category (`Observed` / `Inferred` / `Unknown`) | Provenance (`Tool` + `SHA-256` prefix + `Address/Offset`) | Boundary / Caveat |
|---|---|---|---|---|
| `EV-001` | `<Exact observed fact>` | `Observed` | `bin_triage.py \| sha256:<12hex> \| file:0x00000200` | `Header fields parsed statically; runtime relocation not observed.` |
| `EV-002` | `<Hypothesis grounded in EV-001>` | `Inferred` | `ghidra_headless_dump.py \| sha256:<12hex> \| va:0x140001420` | `Assumes standard AES-128 key schedule; round count verified statically.` |
| `EV-003` | `<Open question / unverified branch>` | `Unknown` | `static-boundary \| sha256:<12hex> \| va:0x140002890` | `Indirect call target resolved dynamically at runtime; requires dynamic trace.` |
