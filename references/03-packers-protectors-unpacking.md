# Executable Packers, Protectors & Unpacking Reconstruction

> **Scope**: Reference specification for triaging compressed, wrapped, and virtualized executables (`PE32`/`PE32+`, `.NET`, frozen Python), locating Original Entry Points (OEP), capturing mapped memory images, and reconstructing valid PE headers, section alignments, and Import Address Tables (IAT).

## Table of Contents

1. [Signature & Triage Matrix](#1-signature--triage-matrix)
2. [Compression Packers & Classic Loaders](#2-compression-packers--classic-loaders)
3. [Commercial Mutating & Virtualizing Protectors](#3-commercial-mutating--virtualizing-protectors)
4. [Managed Assemblies & Frozen Script Bundles](#4-managed-assemblies--frozen-script-bundles)
5. [Original Entry Point (OEP) Recovery Workflows](#5-original-entry-point-oep-recovery-workflows)
6. [Memory Dumping, IAT Recovery & PE Header Reconstruction](#6-memory-dumping-iat-recovery--pe-header-reconstruction)
7. [Canonical Tooling, CLI Flags & AI Decision Trees](#7-canonical-tooling-cli-flags--ai-decision-trees)

---

## 1. Signature & Triage Matrix

Always profile entropy, section characteristics, import density, and overlay signatures before launching deep static decompilation. A binary with `.text` entropy above `7.2` and fewer than `15` static imports almost always contains a runtime loader stub that decompresses or maps the real code at execution time.

| Heuristic Signal | Normal Native PE Baseline | Compressed / Protected PE Indicator | Immediate Next Action |
|---|---|---|---|
| Code section Shannon entropy | `5.8 – 6.6` bits/byte | `> 7.2` bits/byte (`7.8 – 7.99` compressed/encrypted) | Run `diec --json` and `scripts/bin_triage.py` |
| Static import count (`IAT`) | `40 – 400+` functions across multiple DLLs | `< 15` imports (often only `LoadLibraryA`, `GetProcAddress`, `VirtualAlloc`, `VirtualProtect`) | Plan dynamic OEP tracing and IAT reconstruction |
| Section `SizeOfRawData` vs `VirtualSize` | Roughly proportional (`Raw ~= Virtual`) | `SizeOfRawData == 0` with large `VirtualSize` (`UPX0`, `.vmp0`) | Identify target section populated at runtime |
| Entrypoint section location | Inside `.text` (first executable section) | Inside last section (`.UPX1`, `.aspack`, `.vmp1`, `.themida`) or `RWX` section | Trace loader stub to inter-section tail jump |
| Section flags (`Characteristics`) | Separate `.text` (`RX`) and `.data` (`RW`) | Combined `IMAGE_SCN_MEM_READ | WRITE | EXECUTE` (`0xE0000020` / `RWX`) | Monitor `VirtualProtect` transitions (`RW` -> `RX`) |
| Embedded EOF overlay data | `0` bytes or Authenticode signature only | Large trailing blob (`MEI\014\013\012\013\016`, ZIP/7z, custom archive) | Inspect overlay offset via `bin_triage.py` / `pyinstxtractor` |
| `.NET` CLI header (`DataDirectory[14]`) | Readable IL methods in `dnSpyEx`/`ILSpy` | Tiny native stub or encrypted `.cctor` module initializer | Check ConfuserEx, .NET Reactor, SmartAssembly markers |

---

## 2. Compression Packers & Classic Loaders

Classic packers compress original PE sections into one or more blob sections, append a small decompression stub at `AddressOfEntryPoint`, restore original sections into memory, resolve imports dynamically via `LoadLibraryA` + `GetProcAddress`, and transfer execution to the Original Entry Point (OEP).

### 2.1 Classic Packer Fingerprints

| Packer Family | Canonical Section Names / Signatures | Stub Architecture & OEP Transition Pattern | Standard Recovery Path |
|---|---|---|---|
| **UPX** | `UPX0` (`RawSize=0`, `VirtualSize>0`), `UPX1` (stub + compressed stream), `UPX!` (`55 50 58 21`) header magic | x86: `PUSHAD` (`0x60`) -> LZMA/NRV decompress -> import fixup -> `POPAD` (`0x61`) -> `JMP rel32` to `UPX0`<br>x64: `push rbx..r15` prologue -> decompress -> register restore -> `JMP rel32` | `upx -d -o unpacked.exe packed.exe` (if `UPX!` header or checksum was altered, use ESP Law or hardware-bp OEP dump) |
| **MPRESS** | `.MPRESS1`, `.MPRESS2` | LZMA/LZMAT decompression stub; x86 and x64 support; single tail jump to OEP | ESP Law / memory execute breakpoint on `.MPRESS1` after decompression |
| **ASPack** | `.aspack`, `.adata` | Nested `PUSHAD` + self-modifying `call $+5` relative addressing; finishes with `POPAD; push OEP; ret` | Hardware read/write breakpoint on `[ESP]` after initial `PUSHAD` |
| **PECompact** | `PEC2`, `pec1`, `pec2` (or standard names with `PEC2` marker) | Exception-driven SEH chain during stub initialization followed by codec plugin decompression | Configure debugger to pass SEH exceptions, trace `VirtualAlloc` + tail `JMP` |
| **FSG** | Empty/blank section names (`""`), minimal 2-import table (`LoadLibraryA`, `GetProcAddress`) | Tiny aPLib/LZSS stub without `PUSHAD`; jumps directly into unpacked section after import loop | Break on `GetProcAddress` completion or memory execute bp on target section |
| **MEW** | `MEW` section name (often first section `RawSize=0`) | LZMA stub using indirect `ret` or `jmp eax` after import resolution | Trace past `LoadLibraryA` / `GetProcAddress` loop to `jmp`/`ret` transition |
| **Petite** | `.petite` section | Compresses sections + resources; registers SEH frame before decompression | Pass first-chance exceptions; break on section permission restore / OEP section |
| **tElock** | `.tElock` or blank section + custom TLS / SEH stubs | Multi-layer XOR/compression stub with `DR0`–`DR7` check via SEH | Use software or memory execute breakpoints (avoid relying solely on `DR0`–`DR3`) |
| **Yoda's Protector** | `.yP` / `.yC` section | Multi-pass encryption stub with `IsDebuggerPresent` / import redirection | Trace past stub loop, resolve redirected thunks via Scylla |
| **ASProtect** | `.adata`, `.aspr`, randomized high-entropy section | Poly-stub + SEH + relocated prologue bytes + import emulation thunks | Capture after decompression; reconstruct relocated OEP prologue and IAT thunks |
| **PELock** | `.pelock` / custom section names | Polymorphic loader + TLS callbacks + API redirection | Break on TLS callbacks first, trace section execute transition |

### 2.2 Modified-Header UPX Verification & Classic Stub Disassembly

When a binary contains `UPX0`/`UPX1` layout semantics but `upx -d` returns `NotPackedException` or `ChecksumException`, inspect the file header and EOF trailer for mutated `UPX!` (`55 50 58 21`) signature bytes or renamed sections (`SEC0`/`SEC1`). Either restore the 4-byte magic in a working copy for static `upx -d`, or recover directly from memory via the ESP Law workflow in Section 5.

```nasm
; Typical x86 UPX stub entry & tail-jump anatomy (UPX1 -> UPX0)
pushad                          ; 60          -- save all 8 GP registers (ESP Law anchor)
mov     esi, 0x00412000         ; source: compressed stream inside UPX1
lea     edi, [esi - 0x00011000] ; dest: empty UPX0 virtual range
push    edi
; ... NRV2B / NRV2D / LZMA decompression loop ...
; ... LoadLibraryA + GetProcAddress IAT-population loop ...
; ... VirtualProtect restoring original section permissions ...
popad                           ; 61          -- hardware bp on [ESP] triggers here
lea     eax, [esp - 0x80]
sub     esp, -0x80              ; clear temporary decompression stack space
jmp     0x004014B0              ; E9 rel32    -- inter-section tail jump to OEP in UPX0
```

```nasm
; Minimal FSG 2-import IAT resolution loop (LoadLibraryA + GetProcAddress)
lodsd                           ; load DLL name RVA from compressed import table
xchg    eax, ebx
push    ebx
call    dword ptr [ebp+0x00]    ; LoadLibraryA(dll_name)
xchg    eax, esi                ; ESI = module base handle
loc_resolve_api:
lodsd                           ; load function name / ordinal
test    eax, eax
jz      short loc_next_dll
push    eax
push    esi
call    dword ptr [ebp+0x04]    ; GetProcAddress(hMod, proc)
stosd                           ; write resolved pointer directly into original IAT slot
jmp     short loc_resolve_api
```

---

## 3. Commercial Mutating & Virtualizing Protectors

Commercial software protectors go beyond compression: they relocate sections, mutate x86/x64 instructions (dead-code insertion, opaque branches), wrap API imports into runtime thunks, and compile selected functions—sometimes including the entrypoint prologue—into custom bytecode VMs.

| Protector Family | Typical Static Indicators | Protection Layers Present | Practical Analysis & Reconstruction Strategy |
|---|---|---|---|
| **VMProtect (v2 / v3)** | Sections `.vmp0`, `.vmp1`, `.vmp2` (customizable); high-entropy tail section; large `.vmp*` virtual size; `VirtualProtect` mutation | Section packing (optional), import redirection (`call -> jmp` to VM thunk), instruction mutation, stack-based bytecode VM, integrity CRC | 1. Unpack section layer at OEP (memory bp on `.text` after `VirtualProtect`).<br>2. Resolve redirected IAT thunks (Scylla + custom resolver / VMProtect import trace).<br>3. For virtualized functions, see `04-virtualization-cfg-recovery.md` |
| **Themida / WinLicense** | `.themida`, `.winlice`, or randomized 8-char section names; huge single virtualized section (`1–15+ MB`) | Multi-architecture VM profiles (`Fish`, `Tiger`, `Dolphin`, `Eagle`, `CISC`/`RISC`), API-wrapping trampolines, relocated OEP prologue bytes, debugger/VM checks | 1. Use clean-environment tracing + `VirtualProtect` monitoring.<br>2. Locate original `.text` transition; verify whether OEP prologue bytes were relocated into VM stub.<br>3. Reconstruct IAT via API-wrapper tracing (`PE-sieve /imp 3` or Scylla plugin) |
| **Enigma Protector** | `.enigma1`, `.enigma2` sections; virtualized file/registry overlay | Compression, import redirection, optional VM RISC/classic, virtual box filesystem | Trace `VirtualAlloc`/`VirtualProtect` to `.text` execute transition; dump mapped PE and rebuild IAT |
| **ExeCryptor** | High-entropy stub with dense conditional jumps and stack-frame transforms | Polymorphic mutation, TLS callbacks, import redirection | Enable TLS callback breakpoints; trace `GetModuleHandleA`/`GetCommandLineA` CRT startup |
| **CodeVirtualizer** | `.vcode` / `.cv` section (by Oreans, shares VM profiles with Themida) | Selectively virtualizes marked functions while leaving outer PE unpacked | Outer PE does not need unpacking; identify `.vcode` entry jumps (`jmp` into `.vcode`) and analyze per Module 04 |

### 3.1 Redirected Import Thunk Anatomy (VMProtect / Themida)

Instead of calling `FF 15 <iat_slot>` directly, commercial protectors patch call sites to enter a mutated trampoline inside `.vmp0`/`.themida` that computes the target API address on the stack and jumps to it:

```nasm
; Original compiler call site (6 bytes):
call    qword ptr [rip + 0x12340]   ; FF 15 40 23 01 00 -> kernel32!CreateFileW

; Protector-rewritten call site (5-byte call + 1-byte nop -> protector thunk):
call    loc_vmp_import_thunk        ; E8 xx xx xx xx
nop

; Inside loc_vmp_import_thunk:
push    rax                         ; reserve stack slot for computed API address
push    rcx
mov     rax, 0x7FF982A14410         ; encoded/offset API pointer
xor     rax, 0x5A3C1109             ; runtime decode step
mov     [rsp + 8], rax              ; place resolved target on stack
pop     rcx
ret                                 ; transfers directly into kernel32!CreateFileW
```

**Resolution Pattern**: Trace each unique thunk dynamically (or emulate 5–40 instructions in Unicorn Engine) until execution crosses into a known loaded DLL (`ntdll`, `kernel32`, `user32`, `advapi32`), record `(call_site_rva -> dll!ExportName)`, and rebuild a standard contiguous IAT via Scylla or a Python PE patcher.

---

## 4. Managed Assemblies & Frozen Script Bundles

Managed runtimes (`.NET` CLR) and frozen script bundlers (`PyInstaller`, `Nuitka`) package bytecode or compiled modules inside a native PE/ELF wrapper rather than compressing native `.text` directly.

### 4.1 .NET Protectors & Metadata Normalization

| .NET Protector | Static Signatures | Runtime Mechanism | Canonical Extraction & Inspection Tooling |
|---|---|---|---|
| **ConfuserEx / ConfuserEx2** | `ConfusedByAttribute` in metadata; `.cctor` module initializer calling `VirtualProtect` | Integrity-protected method-body decryption in `<Module>::.cctor`, control-flow flattening (`switch`), string/constant decryption, proxy calls | Break after `<Module>::.cctor` completes (or run `ConfuserEx` module dumper in `dnSpyEx`), dump decrypted module from memory, normalize with `de4dot` |
| **.NET Reactor** | Native wrapper stub or `NecroBit` encrypted method bodies; runtime JIT hook (`compileMethod`) | Decrypts IL method bodies on-demand during JIT compilation; control-flow switches; resource encryption | `NETReactorSlayer.CLI.exe <assembly.exe>` (static + runtime-assisted recovery) followed by inspection in `dnSpyEx` / `ILSpy` |
| **Dotfuscator** | `DotfuscatorAttribute`; short unprintable/alphabetic symbol renaming; string-decryption helper method | Renaming + string decryption + basic control-flow mangling | `de4dot <asm.exe> -o clean.exe` -> inspect in `ILSpy` / `dnSpyEx` |
| **SmartAssembly** | `PoweredByAttribute`; compressed embedded resources (`{GUID}`) | Resource compression/encryption + dynamic method-proxy delegates + string table | `de4dot` supports SmartAssembly string & resource decoding cleanly |

### 4.2 Frozen Python Bundlers (`PyInstaller` & `Nuitka`)

- **PyInstaller**:
  - **Signature**: CArchive `MEI` cookie `b"MEI\014\013\012\013\016"` (`4D 45 49 0C 0B 0A 0B 0E`) located in the `COOKIE` struct near EOF overlay (`88` bytes in v2.1+ with 64-byte `pylibname`, `24` bytes in v2.0).
  - **Layout**: Native bootloader PE/ELF + appended `CArchive` containing `struct.pyc`, entrypoint `.pyc`, shared libraries (`python3x.dll`), and `PYZ-00.pyz` (compressed archive of imported `.pyc` modules).
  - **Extraction**: Run `python pyinstxtractor.py target.exe` -> inspect extracted `*.pyc` files using `pycdc` (`Decompyle++`), `uncompyle6` (Python <=3.8), or `dis` bytecode disassembly for Python 3.9–3.13.
- **Nuitka**:
  - **Signature**: `onefile` bootstrapper extracts compressed archive to `%TEMP%\onefile_<PID>_*`, or standalone binary compiles Python AST directly to C (`Nuitka_FunctionObject`, `PyInit_*`, `mod_consts` strings in `.rdata`).
  - **Analysis**: Because Nuitka compiles Python logic to native machine code calling CPython C-API (`PyObject_Call`, `PyDict_GetItem`, `PyUnicode_FromString`), analyze the extracted native executable/DLL in Ghidra/IDA focusing on `modulecode_*` and `impl_*` symbols rather than looking for `.pyc` files.

```python
import struct

PYINSTALLER_COOKIE = b"MEI\014\013\012\013\016"

def parse_pyinstaller_cookie(path: str) -> dict | None:
    """Locates the PyInstaller CArchive COOKIE struct near EOF and parses package metadata."""
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        tail = min(size, 4096)
        f.seek(size - tail)
        buf = f.read(tail)
    pos = buf.rfind(PYINSTALLER_COOKIE)
    if pos == -1:
        return None
    cookie_offset = (size - tail) + pos
    # PyInstaller 2.1+ COOKIE: 8s magic, I pkg_len, I toc_offset, I toc_len, I pyver, 64s pylibname
    magic, pkg_len, toc_off, toc_len, pyver = struct.unpack(">8sIIII", buf[pos:pos + 24])
    pylib = buf[pos + 24:pos + 88].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
    return {
        "cookie_offset": hex(cookie_offset),
        "archive_start": hex(cookie_offset + 88 - pkg_len),
        "pkg_len": pkg_len,
        "toc_offset": toc_off,
        "toc_len": toc_len,
        "python_version": pyver,
        "pylibname": pylib,
    }
```

---

## 5. Original Entry Point (OEP) Recovery Workflows

### 5.1 API Breakpoint Targets for Loader Tracing

Place breakpoints on these OS loader and memory-management boundaries to observe where a packer allocates buffers, unpacks code, resolves imports, and changes page permissions:

| API Routine | Purpose in Unpacking Stub | What to Inspect at Breakpoint |
|---|---|---|
| `VirtualAlloc` / `NtAllocateVirtualMemory` | Allocates heap/region for unpacked sections or second-stage loader | Return address (`RAX`/`EAX` base pointer) and `flProtect` (`0x40` = `PAGE_EXECUTE_READWRITE`) |
| `VirtualProtect` / `NtProtectVirtualMemory` | Transitions unpacked `.text` section from `RW` (`0x04`) to `RX` (`0x20`) or `RWX` (`0x40`) | `lpAddress` (`RCX`), `dwSize` (`RDX`), `flNewProtect` (`R8D`) — key indicator that decompression finished |
| `VirtualAllocEx` / `NtUnmapViewOfSection` | Process hollowing / remapped image loading into child process | Inspect `lpBaseAddress` and written PE header (`MZ` / `PE\0\0`) before `ResumeThread` |
| `LoadLibraryA/W` / `LdrLoadDll` | Resolves imported DLLs while rebuilding runtime IAT | DLL name string (`RCX`) — last DLL loaded often precedes tail jump to OEP |
| `GetProcAddress` | Resolves imported function addresses into IAT slots | Caller return address reveals the stub's IAT write loop (`mov [rdi], rax`) |
| `RtlDecompressBuffer` | Native LZNT1 / XPRESS decompression used by lightweight stubs | Output buffer pointer (`UncompressedBuffer`) upon function return |

### 5.2 Method A: The ESP Law (Stack-Preserving Stubs)

Applies to `UPX`, `ASPack`, `MPRESS`, `FSG` variants, and any stub that saves all general-purpose registers onto the stack (`PUSHAD` / `PUSHFQ` / multi-`push` prologue) before unpacking and restores them immediately before jumping to OEP.

```text
1. Load executable in x64dbg / WinDbg and stop at AddressOfEntryPoint.
2. Single-step (F7/F8) past the initial register-save instruction(s):
     - x86: PUSHAD (0x60) [and optional PUSHFD]
     - x64: initial block of push rbx / push rbp / ... / push r15
3. Record the current stack pointer value (ESP / RSP).
4. Set a Hardware Breakpoint on Read/Write (4 bytes x86 / 8 bytes x64) at [ESP] / [RSP]:
     - x64dbg: bphws esp, r, 4   (or bphws rsp, r, 8)
     - WinDbg: ba r4 @esp        (or ba r8 @rsp)
5. Resume execution (F9 / g). Execution halts right at POPAD / register-restore epilogue.
6. Single-step 3–15 instructions until an inter-section tail jump:
     - JMP rel32 / JMP reg / PUSH OEP; RET
7. Step into the jump target -> Verify CRT startup signature at OEP:
     - MSVC x64: call __security_init_cookie; jmp __scrt_common_main_seh
     - MSVC x86: call __security_init_cookie; jmp ___tmainCRTStartup
     - MinGW/GCC: sub rsp, ...; call __main / _pei386_runtime_relocator
     - Delphi/Borland: push ebp; mov ebp, esp; add esp, -0x10; call @InitExe
```

### 5.3 Method B: Memory-Breakpoint / Section-Transition Workflow

Applies to stubs that do **not** use `PUSHAD` (e.g., `PECompact`, `VMProtect`, `Themida`, custom C/Rust loaders):

```text
1. Inspect the memory map (Alt+M in x64dbg) and note the target code section (typically .text / UPX0).
2. Set breakpoints on VirtualProtect / NtProtectVirtualMemory (and VirtualAlloc if dynamic).
3. Run until the loader finishes writing to the target code section and sets RX/RWX permissions
   (or finishes its GetProcAddress IAT-population loop).
4. Place a Memory Execute breakpoint (or PAGE_GUARD one-shot breakpoint) on the target .text section.
5. Resume execution. The first instruction fetch inside .text lands at OEP (or a relocated prologue).
6. Verify stack frame and CRT imports (GetModuleHandleA, GetCommandLineA, GetStartupInfoW).
```

---

## 6. Memory Dumping, IAT Recovery & PE Header Reconstruction

Dumping a live process image from RAM without repairing headers and imports yields a broken file that disassemblers cannot map correctly.

### 6.1 Required PE Header & Section Repair Fields

| PE Structure & Field | Raw Memory Dump Problem | Required Reconstruction Value |
|---|---|---|
| `OptionalHeader.AddressOfEntryPoint` | Still points to the packer's stub RVA | Set to `OEP_VA - ImageBase` |
| `OptionalHeader.ImageBase` | May differ from original disk `ImageBase` due to ASLR | Update to live mapped base address (or relocate sections consistently) |
| `OptionalHeader.DllCharacteristics` | `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (`0x0040`) enabled | Clear `0x0040` in dumped analysis copy so Ghidra/IDA load at deterministic base without invalid `.reloc` crashes |
| `OptionalHeader.SizeOfImage` | Outdated if loader expanded sections dynamically | Align sum of final section `VirtualAddress + VirtualSize` to `SectionAlignment` (`0x1000`) |
| `IMAGE_SECTION_HEADER.PointerToRawData` | Disk raw offsets differ from live virtual page alignment (`0x200` vs `0x1000`) | For unmapped memory dumps, set `PointerToRawData = VirtualAddress` and `SizeOfRawData = VirtualSize` (or realign tightly via `PE-sieve /dmode 3`) |
| `DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT (1)]` | Points to packer's minimal import table | Update `VirtualAddress` & `Size` to the newly appended `.scy` / rebuilt IAT section |
| `DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC (5)]` | Often stripped or broken after dump | Zero out if `DYNAMIC_BASE` is cleared (for static analysis copy) |
| Trailing Overlay | Lost during memory-only dump | If original file had an appended overlay (resources/archive), re-append raw overlay bytes from original file |

### 6.2 Scylla & PE-sieve IAT Reconstruction Sequence

1. **Halt cleanly at verified OEP** inside `x64dbg` (do not resume into `main` where global state mutates).
2. **Scylla (GUI / x64dbg plugin)**:
   - Select target PID -> enter `OEP` RVA -> click **IAT Autosearch** (verifies `VA` and `Size` of pointer array populated with DLL export addresses) -> click **Get Imports**.
   - Inspect any red/unresolved thunks: if a protector redirected thunks through wrapper stubs, use Scylla's advanced trace or resolve the trampoline target back to the real DLL export.
   - Click **Dump** (`target_dump.exe`) -> click **Fix Dump** (select `target_dump.exe` -> writes `target_dump_SCY.exe` with rebuilt import directory and updated OEP).
3. **PE-sieve (CLI / Headless)**:
   - Automatically detects modified/unpacked PE modules in live memory, unmaps section alignment, and rebuilds imports across both standard and hollowed processes.

```python
import pefile

def realign_memory_dump(raw_mem_image: bytes, oep_rva: int, out_path: str) -> None:
    """Normalizes section raw offsets to virtual offsets and sets AddressOfEntryPoint."""
    pe = pefile.PE(data=raw_mem_image, fast_load=True)
    pe.OPTIONAL_HEADER.AddressOfEntryPoint = oep_rva
    # Clear IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x0040) for deterministic static analysis
    pe.OPTIONAL_HEADER.DllCharacteristics &= ~0x0040
    for sec in pe.sections:
        sec.PointerToRawData = sec.VirtualAddress
        sec.SizeOfRawData = sec.Misc_VirtualSize
    pe.write(out_path)
```

---

## 7. Canonical Tooling, CLI Flags & AI Decision Trees

### 7.1 Copy-Pasteable CLI Commands

```bash
# 1. Automated static triage & packer identification
diec --json target.exe
python scripts/bin_triage.py target.exe --json

# 2. Standard UPX decompression (verify non-mutated header first)
upx -t packed.exe && upx -d -o unpacked.exe packed.exe

# 3. Live memory image dumping & aggressive IAT reconstruction (Windows)
pe-sieve64.exe /pid 4128 /imp 3 /dmode 3 /dir C:\analysis\dumps
#   /imp 3  = rebuild imports aggressively (auto-search + unerase erased headers)
#   /dmode 3 = realign & unmap dumped PE to disk-ready layout

hollows_hunter64.exe /imp 3 /dir C:\analysis\dumps

# 4. Managed .NET & Frozen Python extraction
NETReactorSlayer.CLI.exe protected_net.exe
de4dot protected_net.exe -o cleaned_net.exe
python pyinstxtractor.py frozen_app.exe
```

### 7.2 AI-Critical Unpacking Decision Tree

```text
[Executable received for static analysis]
 ├── Step 1: Run bin_triage.py + diec --json
 │     ├─ Entropy < 6.8 AND Imports >= 20 -> Proceed directly to static decompilation
 │     ├─ .NET CLI header present -> Branch to Managed workflow (dnSpyEx / de4dot / NETReactorSlayer)
 │     ├─ PyInstaller MEI cookie at EOF -> Run pyinstxtractor.py -> disassemble/decompile .pyc
 │     └─ Entropy > 7.2 OR Imports < 15 -> Executable is packed/wrapped
 ├── Step 2: Classify Wrapper Family
 │     ├─ Stock UPX -> Run `upx -d`; if checksum/magic altered, fall through to Step 3
 │     ├─ Classic stub (ASPack, MPRESS, FSG, MEW, PECompact) -> Step 3A (ESP Law / Mem-BP)
 │     └─ Commercial protector (VMProtect, Themida, Enigma) -> Step 3B (VirtualProtect + Mem-BP + IAT trace)
 ├── Step 3: Capture OEP & Dump
 │     ├─ Break at verified OEP (confirm CRT prologue & intact stack)
 │     └─ Dump + rebuild IAT via Scylla or `pe-sieve64.exe /pid <PID> /imp 3 /dmode 3`
 └── Step 4: Mandatory Post-Dump Verification
       └─ Re-run `python scripts/bin_triage.py dumped_fixed.exe --json`:
          Confirm `.text` entropy dropped to ~6.0–6.6, valid IAT functions > 25,
          and Ghidra/IDA cleanly decompiles `main` / WinMain from the new OEP.
```

### 7.3 Common Unpacking Pitfalls

1. **Attempting static decompilation before unpacking**: Loading a `7.95`-entropy packed binary directly into Ghidra wastes context analyzing a 2KB decompression stub while the real code remains compressed bytes in `.rdata`/`.UPX1`.
2. **Dumping after `main` has already mutated globals**: Capturing memory long after OEP preserves mutated heap pointers and initialized CRT state, breaking re-execution and confusing static cross-references. Always dump right at OEP.
3. **Forgetting to clear `DYNAMIC_BASE` (`0x0040`) or realign raw section offsets**: Dumping a mapped memory image without synchronizing `PointerToRawData = VirtualAddress` causes every RVA-to-file-offset lookup in static tools to point into wrong data.
4. **Ignoring relocated prologue bytes**: Protectors such as ASProtect and Themida sometimes relocate the first 5–20 bytes of OEP into a dynamic buffer before jumping into `OEP + N`. Always inspect the stack state (`push ebp; mov ebp, esp` or `sub rsp, 0x28`) and compare against compiler CRT templates.
5. **Overlooking trailing overlays**: Installers, Electron/PyInstaller bundles, and resource-heavy applications store data past the last PE section (`EndOfLastSection < FileSize`). Verify `overlay_size` in `bin_triage.py` before discarding the original file.
