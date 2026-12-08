# Disassembly Resilience, Integrity Verification & Self-Modifying Code

> **Scope**: Reference specification for diagnosing disassembler-desynchronization patterns (junk bytes, impossible branch pairs, misaligned x86-64 instructions), non-standard PE/ELF headers, `.text` CRC/hash integrity verifiers, PEB export-directory API hashing resolution, and runtime-decrypted / self-modifying code (SMC) capture via `VirtualProtect`, `mprotect`, and `PAGE_GUARD`.

## Table of Contents

1. [Signature & Detection Matrix](#1-signature--detection-matrix)
2. [Disassembly Desynchronization & Linear vs Recursive Divergence](#2-disassembly-desynchronization--linear-vs-recursive-divergence)
3. [Non-Standard PE & ELF Header Normalization](#3-non-standard-pe--elf-header-normalization)
4. [Code-Integrity Verification & Dual-View Disk Comparison](#4-code-integrity-verification--dual-view-disk-comparison)
5. [Dynamic Export-Table API Hashing & Automated Symbol Resolution](#5-dynamic-export-table-api-hashing--automated-symbol-resolution)
6. [Self-Modifying Code (SMC) & Runtime Page-Transition Capture](#6-self-modifying-code-smc--runtime-page-transition-capture)
7. [Canonical Tooling, Patching Scripts & AI Decision Trees](#7-canonical-tooling-patching-scripts--ai-decision-trees)

---

## 1. Signature & Detection Matrix

Use this matrix when static disassemblers display red/invalid opcodes, truncated functions, empty import tables, or unreferenced `RWX` code regions.

| Static / Dynamic Evidence | Mechanism Family | Verification Anchor |
|---|---|---|
| `74 03 75 01 E8` (`jz +3; jnz +1; db 0xE8`) followed by broken disassembly | Conditional Jump Desync Pair | Inspect raw hex bytes (`read_bytes`); dead byte `0xE8` shifts decoding by 4 bytes |
| `EB FF C0 ...` (`jmp $+1` targeting second byte of itself) | Overlapping / Misaligned x86-64 Instruction | Decode from target byte (`FF C0` = `inc eax`); linear sweep misaligns stream |
| `66 B8 EB 05 ...` (immediate operand hiding a valid branch) | Immediate-Embedded Instruction Overlap | Trace actual execution `RIP` into middle of immediate bytes |
| `0F 0B` (`UD2`), `F1` (`ICEBP`), `E8 00 00 00 00` (`call $+5`) + stack adjust | Fault/Stack-Frame Boundary Desync | Verify VEH/SEH handler or `add dword ptr [rsp], delta; ret` |
| Static PE parser fails while Windows loads cleanly (`NumberOfRvaAndSizes > 16`) | Non-Standard PE Header | Kernel clamps `NumberOfRvaAndSizes` to `16`; inspect raw bytes vs strict parser |
| `readelf -S` reports 0 sections (`e_shoff == 0`, `e_shnum == 0`) on runnable ELF | Stripped ELF Section Header Table | Linux loader uses Program Headers (`readelf -l`, `PT_LOAD`, `PT_DYNAMIC`) exclusively |
| Function hashes `.text` range (`VirtualQuery` / PE headers) or opens `\KnownDlls\ntdll.dll` | In-Memory Integrity Verification | Map start/end address bounds and CRC32/SHA-256 comparison xref |
| Near-zero static imports + `gs:[0x60]` / `fs:[0x30]` + `+0x18`/`+0x20` + `+0x88` | PEB Export-Table API Hashing | Identify hash accumulator (`ROR13`, `CRC32`, `FNV-1a`, `DJB2`, `SDBM`, `Murmur`) |
| `VirtualProtect` / `mprotect` switching `RW` (`0x04`) -> `RX` (`0x20`) or `PAGE_GUARD` (`0x100`) | Self-Modifying / Runtime-Decrypted Code | Capture page snapshot dynamically upon execute transition |

---

## 2. Disassembly Desynchronization & Linear vs Recursive Divergence

Because x86 and x86-64 instructions have variable length (`1` to `15` bytes), inserting a single unreachable prefix or opcode byte (`0xE8` `CALL`, `0xE9` `JMP`, `0x66`, `0x0F`, `0x48`) shifts every subsequent decoded instruction until the stream accidentally resynchronizes.

### 2.1 Linear-Sweep vs Recursive-Descent Disassemblers

| Disassembler Strategy | Representative Tools | Strength | Divergence / Failure Mode |
|---|---|---|---|
| **Linear Sweep** | `objdump -d`, `capstone` linear loop, `ndisasm` | Decodes every byte sequentially regardless of indirect jumps | Blindly decodes embedded data tables and dead padding bytes placed after unconditional jumps (`jmp`/`ret`), causing cascading misalignment |
| **Recursive Descent** | Ghidra, IDA Pro, Binary Ninja, `rizin` (`aaa`) | Follows verified control-flow edges (`jmp`, `jcc`, `call`, switch tables), skipping dead bytes after unconditional transfers | Fooled by **impossible conditional jump pairs** (`jz` + `jnz` to the same target) because it assumes the fall-through branch is reachable, and by `call` targets marked non-returning or misaligned returns (`call $+5; add [rsp], N; ret`) |

### 2.2 Canonical Desynchronization Byte Patterns

| Pattern Name | Exact Hex Bytes | Linear / Naive Recursive Decoding | Actual Runtime Execution |
|---|---|---|---|
| **Complementary `jz`/`jnz` Dead Byte** | `74 03 75 01 E8 <real_insn>` | Follows `jnz` fall-through into `E8 ...`, consuming the next 4 real bytes as a bogus `call rel32` displacement | Always branches (`ZF==1` or `ZF==0`) directly onto `<real_insn>`, skipping `0xE8` completely |
| **Invariant `xor` + `jz` Dead Prefix** | `31 C0 74 01 0F <real_insn>` | Decodes `0F` as two-byte opcode escape prefix eating the start of `<real_insn>` | `xor eax, eax` always sets `ZF=1`; `jz +1` always skips `0x0F` |
| **Self-Overlapping `jmp $+1`** | `EB FF C0 48 ...` | Decodes `EB FF` (`jmp $-1` invalid self-loop) followed by `C0 ...` | `EB FF` jumps to offset `+1` (`FF C0` = `inc eax`), executing valid code inside its own operand byte |
| **Immediate-Hidden Branch** | `66 B8 EB 05 31 C0 74 FA` | `mov ax, 0x05EB; xor eax, eax; jz $-4` (jumps into `EB 05`!) | When `jz` jumps backward by 4 bytes, CPU executes `EB 05` (`jmp +5`), skipping dead bytes |
| **Synthetic `call $+5` Stack Adjust** | `E8 00 00 00 00 48 83 04 24 06 C3 <junk>` | Recursive descent expects function return to byte right after `call`; misaligned stack frame | Pushes next `RIP`, adds `+6` to `[rsp]`, executes `ret` to jump past `<junk>` |
| **Redundant Legacy Prefixes** | `66 66 66 66 90` or `F3`/`F2` before non-string ops | Older decoders miscompute instruction boundaries or trip on >15-byte limit (`#GP`) | CPU ignores redundant prefixes up to 15-byte ISA instruction-length limit |
| **Trap Opcodes (`UD2`, `ICEBP`)** | `0F 0B` (`UD2`), `F1` (`ICEBP`) | Recursive disassembler terminates basic block / flags non-returning abort | Registered VEH/SEH handler catches `#UD`/`#DB`, advances `ContextRecord->Rip`, and continues |

### 2.3 False Non-Returning Call Boundaries

When a function invokes a wrapper around `ExitProcess` or a custom error routine—or when a function manipulates `[rsp]` before `ret`—Ghidra/IDA may mark the callee as `noreturn`, causing all valid code following every `call` site to remain undecoded bytes.
- **Diagnostic Check**: Inspect function attributes (`isNoReturn` in Ghidra; `FUNC_NORET` flag in IDA). If valid prologue/body bytes follow a `call`, clear the `noreturn` flag and re-trigger disassembly.

---

## 3. Non-Standard PE & ELF Header Normalization

OS kernels parse executable headers permissively using only the subset of fields required for virtual-memory mapping. Static analysis libraries (`pefile`, naive ELF parsers, older disassemblers) often crash or display empty sections when non-essential fields hold out-of-spec values.

### 3.1 Windows PE Header Edge Cases

| PE Header Field | Non-Standard Value | Windows Kernel Loader Behavior | Static Parser Failure & Fix |
|---|---|---|---|
| `OptionalHeader.NumberOfRvaAndSizes` | `> 16` (e.g., `0x10000` or `0xFFFFFFFF`) | Loader clamps count to `IMAGE_NUMBEROF_DIRECTORY_ENTRIES` (`16`) | Naive parsers allocate huge tables or abort; clamp to `min(val, 16)` before parsing |
| `Section.SizeOfRawData` | Larger than remaining file size on disk | Loader maps available bytes and zero-fills remainder up to `VirtualSize` | Truncate raw slice to `min(SizeOfRawData, filesize - PointerToRawData)` |
| `Section.PointerToRawData` | Unaligned (not multiple of `FileAlignment` `0x200`) | Loader rounds `PointerToRawData` **down** to `FileAlignment` boundary (`& ~0x1FF`) | Align down when computing RVA-to-file-offset mappings manually |
| Overlapping Section Virtual Ranges | Two sections specify overlapping `VirtualAddress` spans | Loader applies later section mapping over earlier pages in order | Inspect live mapped pages in debugger/memory dump rather than trusting static section index |
| `PointerToSymbolTable` / `NumberOfSymbols` | Non-zero bogus offset in COFF header | Ignored completely by Windows PE loader | Zero out in analysis copy if parser crashes trying to read COFF symbols |
| Non-Executable Section Flags | `.text` lacks `IMAGE_SCN_MEM_EXECUTE` (`0x20000000`) | Loader maps `RW`/`R`; stub later calls `VirtualProtect(..., PAGE_EXECUTE_READ)` | Mark section executable inside Ghidra Memory Map (`+X`) or IDA segment properties |

### 3.2 Linux ELF Program Header vs Section Header Divergence

The Linux kernel (`fs/binfmt_elf.c`) and dynamic linker (`ld-linux.so`) **never read the ELF Section Header Table** (`e_shoff`, `e_shnum`, `e_shstrndx`) to execute a binary—they rely strictly on **Program Headers** (`PT_LOAD`, `PT_DYNAMIC`, `PT_INTERP`, `PT_GNU_RELRO`).

- **Zeroed/Corrupted Section Headers**: Setting `e_shoff = 0`, `e_shnum = 0`, `e_shstrndx = 0` breaks `readelf -S`, `objdump -d`, and naive static scripts while the binary runs normally on Linux.
- **Canonical Recovery**:
  1. Inspect `readelf -l <elf>` (`PT_LOAD` segments give exact `Offset`, `VirtAddr`, `FileSiz`, `MemSiz`, and `R/W/E` flags).
  2. Parse `PT_DYNAMIC` (`readelf -d <elf>`) to recover `DT_SYMTAB`, `DT_STRTAB`, `DT_JMPREL`, `DT_PLTGOT`, `DT_INIT_ARRAY`, and `DT_FINI_ARRAY` even with zero section headers.
  3. Rebuild synthetic section headers (e.g., via `elf-shdr-rebuilder` / LIEF) or disassemble using Ghidra/rizin Program Header mapping mode.

---

## 4. Code-Integrity Verification & Dual-View Disk Comparison

Protected executables verify that their `.text` section or loaded system DLLs (`ntdll.dll`, `kernel32.dll`) have not been modified by software breakpoints (`0xCC`) or inline hooks (`E9` `jmp rel32`).

### 4.1 In-Memory `.text` Hash & CRC Verification Patterns

- **Self-Checksum Loop**: Locates own `ImageBase` (`PEB.ImageBaseAddress` or `GetModuleHandleW(NULL)`), walks `IMAGE_DOS_HEADER.e_lfanew` -> `IMAGE_NT_HEADERS` -> `.text` section (`VirtualAddress`, `Misc.VirtualSize`), and computes a CRC32 (`0xEDB88320`), FNV-1a, or SHA-256 digest over the executable pages, comparing against an expected constant stored in `.rdata` or appended to the PE.
- **Periodic Background Verifier**: A dedicated worker thread hashes `.text` pages on a timer (`Sleep` / `WaitForSingleObject`) so changes made *after* startup are still detected.
- **Cross-Checking Functions**: Multiple integrity verifiers cross-hash each other's code ranges (cyclic verification graph).

### 4.2 Clean-Disk Dual-View Comparison (`\KnownDlls` & Disk Mapping)

To detect user-mode inline detours inside `ntdll.dll` or `kernel32.dll` without calling hooked APIs, binaries map a fresh read-only copy of the DLL from disk or `\KnownDlls`:

| API / Mechanism | Purpose in Dual-View Inspection | Analysis Anchor |
|---|---|---|
| `NtOpenSection` (`\KnownDlls\ntdll.dll`) + `NtMapViewOfSection` | Maps pristine kernel-cached copy of `ntdll.dll` at a secondary base address | Compare `.text` bytes of mapped view against live `ntdll.dll` (`memcmp` loop) |
| `CreateFileW(L"C:\\Windows\\System32\\ntdll.dll")` + `CreateFileMappingW(SEC_IMAGE)` + `MapViewOfFile` | Maps disk-backed image with identical section alignment (`SEC_IMAGE = 0x01000000`) | Look for `SEC_IMAGE` flag in `CreateFileMapping` / `NtCreateSection` calls |
| Direct Syscall Fallback | Reads clean `.text` from mapped copy to extract pristine SSNs (`mov eax, <SSN>`) | Trace reads into secondary `ntdll` mapping + `VirtualProtect` restores on live `.text` |

---

## 5. Dynamic Export-Table API Hashing & Automated Symbol Resolution

When a binary's static Import Address Table is minimal or empty, it typically resolves Windows APIs dynamically by walking the `PEB` loader lists and matching a deterministic hash of each exported function name.

### 5.1 PEB Loader & Export Directory Walk Chain

```text
x64: gs:[0x60] (PEB)                    x86: fs:[0x30] (PEB)
  └─> +0x18: PEB.Ldr (PEB_LDR_DATA)       └─> +0x0C: PEB.Ldr (PEB_LDR_DATA)
        └─> +0x20: InMemoryOrderModuleList      └─> +0x14: InMemoryOrderModuleList
              └─> LDR_DATA_TABLE_ENTRY                └─> LDR_DATA_TABLE_ENTRY
                    ├─ BaseDllName (UNICODE_STRING)         ├─ BaseDllName
                    └─ DllBase (PVOID)                      └─ DllBase
                          └─> +0x3C: IMAGE_DOS_HEADER.e_lfanew
                                └─> IMAGE_NT_HEADERS -> OptionalHeader.DataDirectory[0]
                                      (x64: +0x88 from NT headers | x86: +0x78 from NT headers)
                                      └─> IMAGE_EXPORT_DIRECTORY:
                                            +0x18: NumberOfNames
                                            +0x1C: AddressOfFunctions    (RVA array of uint32)
                                            +0x20: AddressOfNames        (RVA array of ASCII names)
                                            +0x24: AddressOfNameOrdinals (RVA array of uint16)
```

> **ABI Verification Note**: Verify `LDR_DATA_TABLE_ENTRY` offsets (`DllBase`, `BaseDllName`) relative to whether the code links through `InLoadOrderModuleList` (`+0x10` x64 / `+0x0C` x86) or `InMemoryOrderModuleList` (`+0x20` x64 / `+0x14` x86 — which shifts subsequent field displacements by `-0x10` x64 / `-0x08` x86). Confirm via `dt ntdll!_LDR_DATA_TABLE_ENTRY`.

### 5.2 Inline x64 PEB Export-Directory Walking Disassembly Signature

Recognize dynamic symbol resolvers immediately by this sequence of structure dereferences inside an import-free function:

```nasm
; Walk x64 PEB -> Ldr -> InMemoryOrderModuleList -> Export Directory
mov     rax, gs:[0x60]          ; PPEB
mov     rax, [rax + 0x18]       ; PEB.Ldr (PPEB_LDR_DATA)
mov     rsi, [rax + 0x20]       ; InMemoryOrderModuleList.Flink
; Advance list entries to desired DLL (e.g., kernel32.dll), then read DllBase:
; Note: DllBase is at +0x20 relative to InMemoryOrderLinks (+0x30 from LDR_DATA_TABLE_ENTRY start)
mov     rbx, [rsi + 0x20]       ; RBX = DllBase (IMAGE_DOS_HEADER*)
mov     eax, [rbx + 0x3C]       ; e_lfanew
mov     edx, [rbx + rax + 0x88] ; OptionalHeader.DataDirectory[0].VirtualAddress (x64 Export RVA)
add     rdx, rbx                ; RDX = IMAGE_EXPORT_DIRECTORY*
mov     ecx, [rdx + 0x18]       ; NumberOfNames
mov     r8d, [rdx + 0x20]       ; AddressOfNames RVA
add     r8,  rbx
mov     r9d, [rdx + 0x24]       ; AddressOfNameOrdinals RVA
add     r9,  rbx
mov     r10d,[rdx + 0x1C]       ; AddressOfFunctions RVA
add     r10, rbx
; Loop i = 0..NumberOfNames-1:
;   name_ptr = rbx + ((uint32_t*)r8)[i]
;   if hash(name_ptr) == target_hash:
;       ord = ((uint16_t*)r9)[i]
;       fn  = rbx + ((uint32_t*)r10)[ord]
```

### 5.3 Automated Export-Hash Resolution Script (Python)

Never guess API names from raw 32-bit hex constants—precompute the exact hash function across standard Windows system DLL exports (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `advapi32.dll`, `user32.dll`, `ws2_32.dll`, `wininet.dll`, `winhttp.dll`, `bcrypt.dll`, `crypt32.dll`) and annotate the disassembler database programmatically.

```python
import os
import zlib
import pefile

def ror32(val: int, bits: int) -> int:
    return ((val >> bits) | ((val << (32 - bits)) & 0xFFFFFFFF)) & 0xFFFFFFFF

def hash_ror13(name: bytes) -> int:
    h = 0
    for b in name:
        h = (ror32(h, 13) + b) & 0xFFFFFFFF
    return h

def hash_fnv1a_32(name: bytes) -> int:
    h = 0x811C9DC5
    for b in name:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h

def hash_djb2(name: bytes) -> int:
    h = 5381
    for b in name:
        h = (((h << 5) + h) + b) & 0xFFFFFFFF
    return h

def hash_crc32(name: bytes) -> int:
    return zlib.crc32(name) & 0xFFFFFFFF

def build_export_hash_db(dll_dir: str, dll_names: list[str], hash_fn) -> dict[int, str]:
    """Precomputes hash -> 'dll!ExportName' lookup map from local Windows System32 DLLs."""
    db: dict[int, str] = {}
    for dll in dll_names:
        full_path = os.path.join(dll_dir, dll)
        if not os.path.isfile(full_path):
            continue
        pe = pefile.PE(full_path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            continue
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if sym.name:
                db[hash_fn(sym.name)] = f"{dll}!{sym.name.decode('ascii', errors='ignore')}"
    return db
```

---

## 6. Self-Modifying Code (SMC) & Runtime Page-Transition Capture

Self-modifying or runtime-decrypted stubs store encrypted machine code inside `.data`, `.rdata`, resources, or an `RWX` section, decrypting pages on demand right before execution and optionally re-encrypting them afterward.

### 6.1 Key Memory-Protection Constants & APIs

| Platform | API / Syscall | Protection Constants | Diagnostic Significance |
|---|---|---|---|
| **Windows** | `VirtualProtect` / `NtProtectVirtualMemory` | `PAGE_NOACCESS` (`0x01`), `PAGE_READWRITE` (`0x04`), `PAGE_EXECUTE_READ` (`0x20`), `PAGE_EXECUTE_READWRITE` (`0x40`), `PAGE_GUARD` (`0x100`) | Transition from `RW` (`0x04`) -> `RX` (`0x20`) or `RWX` (`0x40`) marks completed decryption of a code page |
| **Windows** | `FlushInstructionCache(GetCurrentProcess(), addr, size)` | Required on non-coherent ISAs (ARM64) and common in SMC loops on x86/x64 | High-confidence xref directly following an in-place code rewrite loop |
| **Linux / POSIX** | `mprotect(addr, len, prot)` | `PROT_READ` (`0x1`), `PROT_WRITE` (`0x2`), `PROT_EXEC` (`0x4`) | Transition adding `PROT_EXEC` (`0x4`) after writing to heap/mmap region |

### 6.2 Frida Runtime SMC Capture Script (`VirtualProtect` / `mprotect`)

```javascript
// Windows: capture newly executable memory buffers on VirtualProtect transitions
const vp = Module.findExportByName("kernelbase.dll", "VirtualProtect") ||
           Module.findExportByName("kernel32.dll", "VirtualProtect");

if (vp) {
  Interceptor.attach(vp, {
    onEnter(args) {
      this.addr = args[0];
      this.size = args[1].toUInt32();
      this.newProt = args[2].toUInt32();
    },
    onLeave(retval) {
      // Executable page masks on Windows: 0x10 (X), 0x20 (RX), 0x40 (RWX), 0x80 (WCX)
      if (retval.toInt32() !== 0 && (this.newProt & 0xF0) !== 0 && this.size > 0 && this.size <= 0x400000) {
        const bytes = Memory.readByteArray(this.addr, this.size);
        console.log(`[SMC] Win VirtualProtect RX/RWX at ${this.addr} size=0x${this.size.toString(16)} prot=0x${this.newProt.toString(16)}`);
        send({ event: "smc_dump_win", addr: this.addr.toString(), size: this.size, prot: this.newProt }, bytes);
      }
    }
  });
}

// Linux / POSIX: capture buffers transitioning to PROT_EXEC (0x4) via mprotect
const mp = Module.findExportByName(null, "mprotect");
if (mp) {
  Interceptor.attach(mp, {
    onEnter(args) {
      this.addr = args[0];
      this.size = args[1].toUInt32();
      this.prot = args[2].toInt32();
    },
    onLeave(retval) {
      if (retval.toInt32() === 0 && (this.prot & 0x4) !== 0 && this.size > 0 && this.size <= 0x400000) {
        const bytes = Memory.readByteArray(this.addr, this.size);
        console.log(`[SMC] POSIX mprotect PROT_EXEC at ${this.addr} size=0x${this.size.toString(16)} prot=0x${this.prot.toString(16)}`);
        send({ event: "smc_dump_posix", addr: this.addr.toString(), size: this.size, prot: this.prot }, bytes);
      }
    }
  });
}
```

### 6.3 `PAGE_GUARD` Single-Shot Execution Capture

When code decrypts directly inside an already-`RWX` section (never calling `VirtualProtect`), mark the target `RWX` page with `PAGE_GUARD` (`0x100`) inside a debugger (`x64dbg` Memory Execute Breakpoint) or VEH monitor:
1. First read/write/execute touch on the page raises `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) and automatically clears `PAGE_GUARD`.
2. Inspect `ExceptionInfo->ExceptionRecord->ExceptionInformation[0]` (`0` = read, `1` = write, `8` = DEP/execute fetch) and compare `ContextRecord->Rip` against `[page_base, page_base + page_size)`.
3. If the fault represents an instruction fetch inside the decrypted buffer, halt and dump `[page_base, page_size]` to disk with its SHA-256 tag; otherwise set `EFlags |= 0x100` (Trap Flag) and re-arm `PAGE_GUARD` inside the subsequent `EXCEPTION_SINGLE_STEP` handler.

### 6.4 Dual-View `ntdll.dll` Integrity Verification Pattern (C Pseudocode)

```c
// Canonical dual-view comparison sequence observed in binaries checking for user-mode detours:
// 1. Open \KnownDlls\ntdll.dll via NtOpenSection(&hSec, SECTION_MAP_READ, &objAttr)
// 2. Map clean view via NtMapViewOfSection(hSec, GetCurrentProcess(), &cleanBase, ..., PAGE_READONLY)
// 3. Locate .text section RVA + VirtualSize in PE headers of cleanBase
// 4. Compare memcmp((BYTE*)liveNtdll + textRva, (BYTE*)cleanBase + textRva, textSize)
// Note: Any non-zero diff indicates modified instruction bytes (0xCC breakpoints or E9/FF25 detours).
```

---

## 7. Canonical Tooling, Patching Scripts & AI Decision Trees

### 7.1 Disassembly Comparison & Repair Snippets

```bash
# Compare linear-sweep output against recursive disassembler on suspected desync ranges
objdump -d -M intel --start-address=0x401200 --stop-address=0x401280 target.bin

# Inspect ELF Program Headers and Dynamic Table when Section Headers are stripped
readelf -l -d target_elf
```

```python
# Ghidra Python (Jython/PyGhidra): NOP verified dead junk byte(s) and re-disassemble cleanly
# Run ONLY after confirming via static proof or trace that the byte is unreachable.
addr = toAddr(0x140004124)
clearListing(addr, addr.add(0x10))
setByte(addr, -0x70)  # 0x90 signed byte (NOP)
disassemble(addr.subtract(4))
```

```python
# IDAPython: clear misaligned items, patch verified unreachable dead byte to NOP, recreate insns
import ida_bytes, ida_ua
ea = 0x140004124
ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, 0x10)
ida_bytes.patch_byte(ea, 0x90)
ida_ua.create_insn(ea - 4)
```

### 7.2 AI-Critical Decision Tree & Analytical Pitfalls

```text
[Broken disassembly, missing imports, or RWX/SMC section encountered]
 ├── Case A: Red/invalid instructions or truncated basic blocks right after jz/jnz
 │     └─ Dump raw bytes (`read_bytes`) -> check for complementary jump pair (`74 03 75 01 E8`),
 │        `EB FF`, or false `noreturn` flag -> verify dead byte -> NOP in analysis DB & re-disassemble
 ├── Case B: Static PE/ELF parser errors on runnable binary
 │     ├─ PE  -> Check `NumberOfRvaAndSizes > 16`, raw alignment, overlapping sections
 │     └─ ELF -> Switch from `-S` (Section Headers) to `-l`/`-d` (`PT_LOAD`/`PT_DYNAMIC`)
 ├── Case C: Almost zero static imports yet rich runtime behavior
 │     └─ Search for `gs:[0x60]` / `fs:[0x30]` + export-dir offsets (`+0x3C`, `+0x88`/`+0x78`)
 │        -> Identify hash loop -> resolve all constants via `build_export_hash_db()` or HashDB
 │        -> Annotate every call site with `set_comment` / `rename_data`
 └── Case D: RWX section or `VirtualProtect`/`mprotect`/`FlushInstructionCache` xref
       └─ Do NOT trust static disassembly of encrypted stub -> capture post-decryption buffer
          via Frida `VirtualProtect` hook or `PAGE_GUARD` execution break -> analyze dumped bytes
```

### 7.3 Common Analytical Pitfalls

1. **Trusting decompiler output after a desync byte**: A single unreachable `0xE8` shifts the next 4 bytes into a fake call displacement, causing Ghidra/Hex-Rays to drop entire basic blocks silently. Always inspect raw hex bytes whenever disassembly looks jagged.
2. **Guessing API names from 32-bit hashes**: Hash collisions or slightly altered seeds (e.g., `ROR13` with case-folding `| 0x20` vs case-sensitive, or module+export combined hash) produce different hex values. Always read the exact hash loop instructions and match against a computed local DLL export table.
3. **Ignoring case-normalization & forwarded exports**: Many PEB resolvers lowercase or uppercase ASCII strings (`or al, 0x20`) and hash both the DLL name and function name together; check whether the hash function includes the trailing null terminator (`\0`) or skips it.
4. **Assuming ELF binaries without section headers are corrupted**: Stripped section headers are valid per the ELF specification. Always fall back to `PT_LOAD` and `PT_DYNAMIC` rather than aborting analysis.
5. **Analyzing encrypted `RWX` stubs statically**: Attempting to decompile pre-decryption bytes produces meaningless instructions; always capture the exact in-memory snapshot at the moment `RIP` enters the decrypted page.
