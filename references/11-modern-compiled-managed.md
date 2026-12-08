# Modern Compiled & Managed Runtime Analysis

> **Scope**: Reference specification for static and dynamic inspection of modern native and managed executables: **Go** (`.gopclntab`, `ABIInternal`, non-null strings), **Rust** (v0/legacy demangling, fat pointers, panic path mapping), **.NET / CLR** (ECMA-335 `BSJB` metadata, IL decompilation, Mixed-Mode & NativeAOT), **JVM / Java / Kotlin** (`0xCAFEBABE`, `@Metadata`, bytecode decompilation), and **Python** (`.pyc` PEP 552, `marshal`/`dis`, PyInstaller, Nuitka, Cython).

## Table of Contents

1. [Runtime Identification & Triage Matrix](#1-runtime-identification--triage-matrix)
2. [Go Binary Recovery & ABIInternal Semantics](#2-go-binary-recovery--abiinternal-semantics)
3. [Rust Symbol Demangling, Fat Pointers & Noise Filtering](#3-rust-symbol-demangling-fat-pointers--noise-filtering)
4. [.NET / CLR Metadata, IL Decompilation & AOT Variants](#4-net--clr-metadata-il-decompilation--aot-variants)
5. [JVM, Java & Kotlin Classfile Analysis](#5-jvm-java--kotlin-classfile-analysis)
6. [Python Bytecode, Frozen Bundles & Native Extensions](#6-python-bytecode-frozen-bundles--native-extensions)
7. [AI Decision Trees & Common Analysis Pitfalls](#7-ai-decision-trees--common-analysis-pitfalls)

---

## 1. Runtime Identification & Triage Matrix

Modern toolchains embed rich runtime metadata even in stripped release binaries. Identifying the exact compiler runtime during Phase 1 (`scripts/bin_triage.py`) routes analysis directly to language-aware symbol and bytecode recovery instead of raw C-style disassembly.

| Runtime | Primary Binary Fingerprint | Recovery Advantage | First-Step Tooling |
|---|---|---|---|
| **Go** | `.gopclntab` section (or magic `0xFFFFFFF1`/`F0`/`FA`/`FB`), `Go buildinfo` / `go1.xx` string | Full function names, source file paths, line tables, and struct layouts survive `-s -w` stripping | `GoReSym`, `redress`, Ghidra `GolangAnalyzer` |
| **Rust** | `_R...` / `_ZN...17h<16hex>E` symbols, `rustc/cargo/registry/src` panic strings, `.rustc` section | Exact crate versions, `.rs` source paths, line/column panic anchors | `rustfilt`, `nm -C`, `rg` on panic paths |
| **.NET / CLR** | PE `DataDirectory[14]` (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR` != 0), `BSJB` metadata root | Near-1:1 C# source recovery from CIL bytecode and ECMA-335 metadata tables | `ilspycmd`, `dnSpyEx`, `monodis`, `de4dot` |
| **JVM / Kotlin** | `0xCAFEBABE` class header, ZIP/JAR `META-INF/MANIFEST.MF`, `@kotlin.Metadata` | Full typed Java/Kotlin source recovery with line numbers and parameter tables | `Vineflower`, `CFR`, `javap`, `Recaf` |
| **Python** | `.pyc` 16-byte PEP 552 header, `MEI\x0c\x0b\x0a\x0b\x0e` (PyInstaller), `PyInit_*` (Cython) | Exact bytecode instructions (`dis`) or original AST/source via `pycdc` | `pyinstxtractor.py`, `marshal`/`dis`, `pycdc` |

---

## 2. Go Binary Recovery & ABIInternal Semantics

Go executables statically link the Go runtime (`runtime.*`, garbage collector, goroutine scheduler, reflection tables). Even when compiled with `-ldflags="-s -w"`, the runtime requires `.gopclntab` for stack unwinding and panic traces, leaving function names, file paths, and type descriptors intact.

### 2.1 `.gopclntab` Header Magics & `runtime.firstmoduledata`

| `.gopclntab` Magic (LE uint32) | Go Toolchain Version | Structural Highlights |
|---|---|---|
| `0xFFFFFFFB` (`FB FF FF FF`) | Go 1.2 – 1.15 | Classic `pclntab` layout; absolute function entry VAs in `ftab` |
| `0xFFFFFFFA` (`FA FF FF FF`) | Go 1.16 – 1.17 | Split `funcnametab`, `cutab`, `filetab`, `pctab`, `ftab` offsets in header |
| `0xFFFFFFF0` (`F0 FF FF FF`) | Go 1.18 – 1.19 | Adds `textStart` base field; function entries stored as 32-bit offsets from `textStart` |
| `0xFFFFFFF1` (`F1 FF FF FF`) | Go 1.20+ | Updated `pcHeader` layout with compact `minLC`, `ptrSize`, `nfunc`, `nfiles`, `textStart`, `funcnameOffset`, `cuOffset`, `filetabOffset`, `pctabOffset`, `pclnOffset` |

Inside the data section, `runtime.firstmoduledata` links every runtime reflection structure:
- `pclntable` / `ftab`: Function entry table and PC-to-line/SP-delta programs.
- `types` / `etypes` / `typelinks`: Base pointer and offset array to every `runtime._type` (`rtype`) descriptor (struct field names, offsets, sizes, method sets).
- `itablinks`: Interface dispatch tables (`runtime.itab`) pairing interface types with concrete implementing types and method pointers.

### 2.2 Go Calling Convention (`ABI0` vs `ABIInternal`) & Data Layouts

Do **not** read Go x86-64 disassembly with System V (`RDI, RSI, RDX, RCX`) or Win64 (`RCX, RDX, R8, R9`) conventions. Starting in **Go 1.17**, compiled Go functions use `ABIInternal` (register-based arguments and multi-value returns):

| Architecture | Integer Args & Return Regs | Float Args & Returns | Reserved Runtime Regs | Stack Growth Prologue |
|---|---|---|---|---|
| **amd64 (`ABIInternal`)** | `RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11` (9 regs, in exact order) | `X0..X14` (15 regs) | `R14` = current goroutine `g`; `X15` = zero register; `R15` = GOT (dynamic) | `CMP RSP, [R14+0x10]` (`g.stackguard0`); `JBE runtime.morestack_noctxt` |
| **arm64 (`ABIInternal`)** | `R0..R15` (16 regs) | `F0..F15` (16 regs) | `R28` = current goroutine `g`; `R27` = assembler temp | `CMP SP, [R28+0x10]`; branch to `runtime.morestack_noctxt` |
| **Legacy `ABI0` (< 1.17 / asm)** | All args and returns passed contiguously on the stack above saved return address | Stack | None | Same goroutine stack guard check |

**Critical Go In-Memory Type Layouts (64-bit):**
- **String (`16 bytes`)**: `struct { const char *ptr; int64 len; }`. Go strings in `.rodata` are **concatenated back-to-back without null terminators**! Passing a Go string pointer to `strings` or a C `strlen` viewer reads adjacent unrelated strings; always pair `ptr` with its explicit `len` register/field (`RAX` = ptr, `RBX` = len for a 1st-arg string).
- **Slice (`24 bytes`)**: `struct { T *ptr; int64 len; int64 cap; }` (occupies 3 consecutive ABI registers, e.g., `RAX, RBX, RCX`).
- **Interface (`16 bytes`)**: `eface` (`any`) = `{ *_type, *data }`; non-empty `iface` = `{ *itab, *data }`.

### 2.3 Go Recovery Commands & Stdlib Filtering

```bash
# 1. Recover functions, types, interfaces, and build metadata (even when stripped)
GoReSym -t -d -p ./target_go_bin > ./analysis_work/goresym.json

# 2. List user packages vs stdlib/vendor packages and compiler version
redress -pkg ./target_go_bin
redress -src ./target_go_bin | rg -v "^(runtime|reflect|fmt|os|net|crypto|syscall|internal)/"

# 3. Filter GoReSym output to user packages only (main.* and project modules)
python -c "import json; d=json.load(open('./analysis_work/goresym.json')); \
  print('\n'.join(f\"{hex(f['Start'])} {f['FullName']}\" for f in d.get('UserFunctions', [])[:60]))"
```

In Ghidra 11+, enable the built-in **`GolangAnalyzer`** before running auto-analysis so `.gopclntab`, Go string slices, and `ABIInternal` parameter storages populate automatically. When `GoReSym` is unavailable, inspect `.gopclntab` header fields directly with Python:

```python
#!/usr/bin/env python3
"""Locates Go .gopclntab pcHeader magic (1.2-1.22+) and prints nfunc, nfiles, and textStart."""
import struct
import sys

MAGICS = {
    b"\xf1\xff\xff\xff": "Go 1.20+",
    b"\xf0\xff\xff\xff": "Go 1.18-1.19",
    b"\xfa\xff\xff\xff": "Go 1.16-1.17",
    b"\xfb\xff\xff\xff": "Go 1.2-1.15",
}

data = open(sys.argv[1], "rb").read()
for sig, label in MAGICS.items():
    idx = 0
    while True:
        pos = data.find(sig, idx)
        if pos == -1:
            break
        # pcHeader[4:8]: pad1=0, pad2=0, minLC in {1,2,4}, ptrSize in {4,8}
        pad1, pad2, min_lc, ptr_sz = struct.unpack_from("<BBBB", data, pos + 4)
        if pad1 == 0 and pad2 == 0 and min_lc in (1, 2, 4) and ptr_sz in (4, 8):
            fmt = "<QQQ" if ptr_sz == 8 else "<III"
            nfunc, nfiles, text_start = struct.unpack_from(fmt, data, pos + 8)
            if 10 < nfunc < 500_000:
                print(f"{label} offset={hex(pos)} ptrSize={ptr_sz} nfunc={nfunc} nfiles={nfiles} textStart={hex(text_start)}")
                break
        idx = pos + 4
```

---

## 3. Rust Symbol Demangling, Fat Pointers & Noise Filtering

Rust compiles through LLVM with aggressive inlining, monomorphization (duplicating generic functions per concrete type), and zero-cost abstractions. Because `std` and third-party crates are statically linked, user logic typically represents under 5% of total functions.

### 3.1 Legacy vs `v0` Symbol Mangling

| Scheme | Prefix / Shape | Example Mangled Symbol | Demangling Command |
|---|---|---|---|
| **Legacy (Itanium-derived)** | `_ZN<len><part>...17h<16hex>E` | `_ZN6my_app6crypto6verify17h4a2c8e91b0f31201E` | `rustfilt` / `c++filt` / `nm -C` |
| **Rust `v0` (RFC 2603)** | `_R<tag>...` (encodes crate disambiguator, generics, trait impls cleanly) | `_RNvCs4k2a9_6my_app6verify` | `rustfilt` (`cargo install rustfilt`) / Ghidra 11+ Rust demangler |

```bash
# Demangle symbol tables or raw string extracts
nm -C ./target_rust_bin | rg -v " (core|alloc|std|compiler_builtins|rustc_demangle)::" | head -n 60
strings -n 8 ./target_rust_bin | rustfilt | rg "(\.rs:[0-9]+|cargo[/\\\\]registry[/\\\\]src)" | head -n 80
```

### 3.2 Rust ABI Idioms: Fat Pointers, Niches & Panic Anchors

- **No guaranteed `#[repr(Rust)]` struct layout**: Unless marked `#[repr(C)]`, `rustc` freely reorders struct fields to minimize alignment padding. Always verify field offsets directly from disassembly reads rather than assuming source declaration order.
- **Fat Pointers (`16 bytes` on 64-bit)**:
  - **Slice (`&[T]` / `&str`)**: `{ T *ptr; usize len; }` — like Go, `&str` is UTF-8 and **not null-terminated**.
  - **Trait Object (`&dyn Trait`)**: `{ void *data_ptr; const VTable *vtable_ptr; }`. Every Rust vtable begins with three fixed slots:
    ```text
    vtable[0] (+0x00): void (*drop_in_place)(void *data)
    vtable[1] (+0x08): usize size_of_concrete_type
    vtable[2] (+0x10): usize align_of_concrete_type
    vtable[3..] (+0x18+): trait method function pointers
    ```
  - **Recognizable x86-64 SysV `&dyn Trait` indirect dispatch**:
    ```asm
    ; rdi = data_ptr, rsi = vtable_ptr, rdx = first explicit method argument
    mov  rax, qword ptr [rsi + 0x18]   ; load vtable[3] (first trait method pointer)
    call rax                           ; indirect dispatch passing data_ptr in rdi
    ```
- **Enum Niche Optimization**: `Option<&T>`, `Option<NonNull<T>>`, and `Option<Box<T>>` use `0` (`NULL`) as the `None` discriminant (8 bytes total, no separate tag byte). `Result<T, E>` compacts small discriminants into unused enum/bool bit values.
- **Panic Location Mapping**: Even in stripped release binaries (`strip = true`), panic formatting calls (`core::panicking::panic_bounds_check`, `core::result::unwrap_failed`) pass a `&core::panic::Location` struct `{ file_ptr, file_len, line, col }`. Cross-referencing `.rodata` strings matching `src/*.rs` or `cargo/registry/src/<crate>-<ver>/` directly identifies exact crate versions and jumps straight to user functions:

```python
#!/usr/bin/env python3
"""Extracts unique third-party crate versions and local .rs source paths from a Rust binary."""
import re
import sys

blob = open(sys.argv[1], "rb").read()
crates = sorted(set(m.decode("ascii") for m in re.findall(rb"cargo[/\\]registry[/\\]src[/\\][^/\\\x00]+[/\\]([A-Za-z0-9_.-]+-[0-9]+\.[0-9]+\.[0-9]+)", blob)))
locals_rs = sorted(set(m.decode("ascii") for m in re.findall(rb"(?:src[/\\][A-Za-z0-9_./\\-]+\.rs)", blob)))
print("crates:", crates[:40])
print("local_sources:", locals_rs[:40])
```

---

## 4. .NET / CLR Metadata, IL Decompilation & AOT Variants

Standard .NET assemblies (`Framework`, `.NET Core`, `.NET 6–9`) store Common Intermediate Language (CIL) bytecode plus full ECMA-335 type metadata inside a PE container. Always decompile managed IL first rather than opening a .NET binary in a native x86-64 disassembler.

### 4.1 PE `IMAGE_COR20_HEADER` & `BSJB` Metadata Streams

1. Check PE Optional Header `DataDirectory[14]` (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`). A non-zero RVA points to the 72-byte `IMAGE_COR20_HEADER`:
   - `+0x08`: `MetaData` (`IMAGE_DATA_DIRECTORY` RVA + Size)
   - `+0x10`: `Flags` (`COMIMAGE_FLAGS_ILONLY = 0x01`, `32BITREQUIRED = 0x02`, `STRONGNAMESIGNED = 0x08`, `NATIVE_ENTRYPOINT = 0x10`)
   - `+0x14`: `EntryPointToken` (managed `MethodDef` token `0x06xxxxxx` or native RVA if `NATIVE_ENTRYPOINT` is set)
2. At `MetaData.VirtualAddress`, verify the metadata root signature **`0x424A5342` (`"BSJB"`)**, followed by runtime version string (e.g., `v4.0.30319`) and stream headers:

| Stream Name | Purpose |
|---|---|
| `#~` | Compressed ECMA-335 metadata tables (`Module`, `TypeRef`, `TypeDef`, `Field`, `MethodDef`, `MemberRef`, `Assembly`, etc.) |
| `#-` | Uncompressed / Edit-and-Continue metadata tables (often seen in transformed/instrumented assemblies) |
| `#Strings` | Null-terminated UTF-8 identifier heap (class, method, namespace, field names) |
| `#US` | Length-prefixed UTF-16LE user string literals referenced by `ldstr` IL instructions |
| `#GUID` | 16-byte GUID heap (`Mvid`, type library IDs) |
| `#Blob` | Binary signatures, custom attribute blobs, marshaling descriptors, constant initializers |

**Common ECMA-335 Metadata Token Prefixes (`uint32`: high byte = table ID, low 24 bits = 1-based row index):**
- `0x01xxxxxx`: `TypeRef` (external referenced type)
- `0x02xxxxxx`: `TypeDef` (defined class/struct/interface)
- `0x04xxxxxx`: `Field`
- `0x06xxxxxx`: `MethodDef` (method body RVA + signature)
- `0x0Axxxxxx`: `MemberRef` (external method/field call target)
- `0x70xxxxxx`: `UserString` (offset into `#US` heap used by `ldstr`)

```python
#!/usr/bin/env python3
"""Parses the ECMA-335 BSJB metadata root and lists all CLI metadata streams (#~, #Strings, #US, #Blob)."""
import struct
import sys

blob = open(sys.argv[1], "rb").read()
pos = blob.find(b"BSJB")
if pos == -1:
    raise SystemExit("No BSJB CLI metadata root found")

major, minor, _res, ver_len = struct.unpack_from("<HHII", blob, pos + 4)
version_str = blob[pos + 16 : pos + 16 + ver_len].rstrip(b"\x00").decode("utf-8", "replace")
cur = pos + 16 + ((ver_len + 3) & ~3)
_flags, stream_count = struct.unpack_from("<HH", blob, cur)
cur += 4

print(f"BSJB offset={hex(pos)} meta_ver={major}.{minor} runtime={version_str!r} streams={stream_count}")
for _ in range(stream_count):
    off, sz = struct.unpack_from("<II", blob, cur)
    cur += 8
    end = blob.index(b"\x00", cur)
    name = blob[cur:end].decode("ascii", "replace")
    cur = ((end + 1) + 3) & ~3
    print(f"  {name:10s} rel_offset={hex(off)} file_offset={hex(pos + off)} size={sz}")
```

### 4.2 .NET Decompilation, Normalization & Native Compilation Variants

```bash
# 1. Headless full C# project decompilation via ILSpy CLI
ilspycmd -p -o ./analysis_work/dotnet_src/ TargetApp.dll

# 2. Inspect types, methods, and metadata tokens from CLI (Mono/Linux or cross-platform)
monodis --typedef TargetApp.dll | head -n 60
ilspycmd -l class TargetApp.dll

# 3. Normalize renamed symbols, proxy delegates, and control-flow transforms (de4dot / de4dot-cex)
de4dot TargetApp.exe -o ./analysis_work/TargetApp.clean.exe
```

For interactive IL debugging, memory dumping of dynamic `Assembly.Load(byte[])` modules, and breakpoint inspection, use **`dnSpyEx`** (Windows) or **`AvaloniaILSpy`**.

**Three Non-Standard .NET Build Variants (Do Not Confuse Them):**

| Variant | Detection Fingerprint | Required Analysis Strategy |
|---|---|---|
| **Single-File Bundle (`.NET 6+`)** | AppHost native stub + embedded bundle signature `8b1202b96a612038727b930214d7a032` | Extract embedded `.dll` assemblies with `ilspycmd` (native bundle support) or `SingleFileExtractor` before decompiling |
| **Mixed-Mode C++/CLI** | `COMIMAGE_FLAGS_ILONLY` (`0x01`) is **cleared**; contains both `.text` native x86/x64 functions and CIL methods | Decompile managed glue in `ilspycmd`/`dnSpyEx` and analyze native P/Invoke / IJW targets in Ghidra/IDA |
| **ReadyToRun (`R2R`) & NativeAOT** | `R2R`: `ManagedNativeHeader` (`RTR\0` magic) alongside IL; **NativeAOT**: `DataDirectory[14] == 0` (no CLR header/IL at all), `Rhp*` / `System_Private_CoreLib` native code | For `R2R`, decompile the intact IL directly. For **NativeAOT**, treat as a native binary in Ghidra/IDA and locate reflection/type metadata via `MethodTable` / `EEType` descriptors |

---

## 5. JVM, Java & Kotlin Classfile Analysis

Java and Kotlin compile to JVM bytecode (`.class` files packaged inside ZIP-based `.jar`, `.war`, or `.jmod` archives).

### 5.1 Classfile Header & Major Version Table

Every `.class` file begins with magic **`0xCAFEBABE`**, followed by `uint16_be minor_version` and `uint16_be major_version`:

| Major Version | JDK Release | Notes |
|---|---|---|
| `52` (`0x34`) | Java 8 | Lambda `invokedynamic` (`LambdaMetafactory`) widespread |
| `55` (`0x37`) | Java 11 | Nest-based access control (`NestHost` / `NestMembers`), `CONSTANT_Dynamic` |
| `61` (`0x3D`) | Java 17 | Sealed classes (`PermittedSubclasses`), records (`Record` attribute) |
| `65` (`0x41`) | Java 21 | Pattern-matching `switch` (`SwitchBootstraps`), virtual threads |
| `66` (`0x42`) | Java 22 | Unnamed variables, Foreign Function & Memory API (`java.lang.foreign`) |

### 5.2 Decompilation, Bytecode Disassembly & Kotlin `@Metadata`

```bash
# 1. Decompile JAR cleanly with Vineflower (best handling of modern Java 17-22 & Kotlin constructs)
java -jar vineflower.jar target.jar ./analysis_work/jvm_src/

# 2. Alternative decompiler when Vineflower hits synthetic/transformed bytecode (CFR)
java -jar cfr.jar target.jar --outputdir ./analysis_work/jvm_cfr/

# 3. Ground-truth bytecode + constant pool + line/local tables + BootstrapMethods via JDK javap
javap -c -p -v -cp target.jar com.example.auth.TokenVerifier > ./analysis_work/TokenVerifier.javap.txt
```

- **Kotlin `@kotlin.Metadata` Annotation**: `kotlinc` embeds `@kotlin.Metadata(k=..., mv=[...], d1=["..."], d2=["..."])` on every compiled `.class` (`k=1` Class, `k=2` File facade, `k=3` Synthetic class, `k=4` Multi-file facade). The `d1` array stores a custom-encoded Protobuf payload paired with the `d2` string table describing original Kotlin nullability, `data class` properties, extension functions, `suspend` coroutine continuations, and `companion object` signatures. Vineflower and `kotlinx-metadata-jvm` decode this directly.
- **`invokedynamic` & `BootstrapMethods` Verification**: Modern JVM string concatenation (`StringConcatFactory.makeConcatWithConstants`), lambdas, and dynamic call-site dispatch resolve through the classfile `BootstrapMethods` attribute (`javap -v`). When a decompiler emits placeholder calls, inspect the exact `BootstrapMethods` index in `javap -v` to recover the target `MethodHandle`.
- **Interactive Inspection & Patching**: Use **`Recaf`** (built on OWASP/ObjectWeb **ASM**) for cross-referencing constant-pool strings, viewing multiple decompilers side-by-side (`CFR`/`Vineflower`/`Procyon`), and inspecting bytecode attributes cleanly.
- **JNI Native Bridges**: Grep decompiled Java sources for `native ` method declarations and `System.loadLibrary("...")` / `System.load(...)`. Exported native C/C++ entry points follow `Java_<pkg>_<Class>_<method>` or register dynamically inside `JNI_OnLoad` via `RegisterNatives`.

---

## 6. Python Bytecode, Frozen Bundles & Native Extensions

Python applications distribute compiled artifacts in four primary forms: standalone `.pyc` bytecode, frozen bundles (`PyInstaller`, `cx_Freeze`, `py2exe`), C-transpiled executables (`Nuitka`), and C-API extension modules (`Cython` `.pyd`/`.so`).

### 6.1 `.pyc` PEP 552 16-Byte Header & `marshal`/`dis` Inspection

Since **Python 3.7 (PEP 552)**, every `.pyc` file uses a 16-byte header followed immediately by a `marshal`-serialized `types.CodeType` object:

| Offset | Size | Field | Semantics |
|---|---|---|---|
| `0x00` | 4 B | `magic` | 2-byte version tag (`importlib.util.MAGIC_NUMBER`) + `\r\n` (`0D 0A`). Example: Python 3.11 = `A7 0D 0D 0A`, Python 3.12 = `CB 0D 0D 0A`, Python 3.13 = `F3 0D 0D 0A` |
| `0x04` | 4 B | `bitfield` | `0x00000000` = timestamp-based validation; bit 0 set (`0x01`/`0x03`) = SipHash-2-4 hash-based validation |
| `0x08` | 4 B | `mtime` / `hash_lo` | POSIX timestamp (if `bitfield == 0`) or low 32 bits of source SipHash |
| `0x0C` | 4 B | `size` / `hash_hi` | Source file size mod $2^{32}$ (if `bitfield == 0`) or high 32 bits of source SipHash |
| `0x10` | var | `marshal_blob` | Recursive `marshal`-encoded `code` object (`co_code`, `co_consts`, `co_names`, `co_varnames`, nested functions) |

```bash
# 1. Inspect .pyc magic and disassemble recursively with matching Python version
python -c "import marshal, dis, sys; f=open(sys.argv[1],'rb'); hdr=f.read(16); \
  print('magic:', hdr[:4].hex()); dis.dis(marshal.load(f))" ./sample.pyc > ./analysis_work/sample.dis.txt

# 2. Decompile .pyc to Python source across Python 3.8–3.13 (pycdc / Decompyle++)
pycdc ./sample.pyc > ./analysis_work/sample.py
```

> **Version Alignment Rule**: `marshal.load()` must run under the **same Python `major.minor` version** recorded in the `.pyc` magic header because bytecode opcodes and `CodeType` fields change every minor release (e.g., Python 3.11 adaptive specializing opcodes and exception tables, Python 3.12 comprehensions).

### 6.2 Frozen Python Packagers, Nuitka & Cython Native ABI

| Packaging Method | Binary Fingerprint | Extraction & Analysis Workflow |
|---|---|---|
| **PyInstaller** | Trailing `MEI\x0c\x0b\x0a\x0b\x0e` CArchive cookie + `PYZ-00.pyz` embedded archive | Run `python pyinstxtractor.py target.exe` -> inspect `<target>_extracted/<entry>.pyc` + `PYZ-00.pyz_extracted/*.pyc` (`pyinstxtractor` restores stripped 16-byte headers automatically) |
| **Nuitka** | Compiled native C binary embedding `libpython` + `Nuitka_Function_*` / `MAKE_FUNCTION_*` / `mod_consts` constant tables | Treat as native PE/ELF; inspect `mod_consts` UTF-8/Unicode tables and `impl_<module>$$$function__*` C routines in Ghidra/IDA (no `.pyc` bytecode exists) |
| **Cython (`.pyd` / `.so`)** | Native DLL/SO exporting `PyInit_<modname>` and static `PyMethodDef` arrays | Locate `PyInit_<modname>`, follow `PyModule_Create2` -> `PyModuleDef.m_methods`, and inspect `__pyx_pf_*` implementation functions |

**Cython / CPython `PyMethodDef` Struct Layout (64-bit, `32 bytes` per entry, null-terminated array):**

| Offset | Field | Type | Analytical Purpose |
|---|---|---|---|
| `+0x00` | `ml_name` | `const char *` | Python-visible function name string |
| `+0x08` | `ml_meth` | `PyCFunction` | Native function pointer (`__pyx_pw_*` wrapper -> `__pyx_pf_*` body) |
| `+0x10` | `ml_flags` | `int` | Calling convention flags: `METH_VARARGS` (`0x01`), `METH_KEYWORDS` (`0x02`), `METH_NOARGS` (`0x04`), `METH_O` (`0x08`), `METH_FASTCALL` (`0x80`) |
| `+0x18` | `ml_doc` | `const char *` | Optional docstring (frequently embeds original Cython parameter signature) |

---

## 7. AI Decision Trees & Common Analysis Pitfalls

### 7.1 Runtime Triage Decision Tree

```text
Executable Identified by bin_triage.py
  ├─ Go (.gopclntab / go buildinfo)?
  │    └─ Run GoReSym -t -d -p -> filter UserFunctions (exclude runtime/reflect/fmt/net) -> read ABIInternal (RAX,RBX,RCX...)
  ├─ Rust (_R / _ZN...17h... / cargo registry panic strings)?
  │    └─ Grep .rs panic paths -> demangle with rustfilt -> exclude core::/alloc::/std:: -> inspect fat pointers & vtables
  ├─ .NET (DataDirectory[14] != 0 / BSJB)?
  │    ├─ Standard IL or ReadyToRun -> ilspycmd -p -o -> decompile C# (run de4dot if symbols/CFG transformed)
  │    ├─ Mixed-Mode C++/CLI -> split IL (ilspycmd) + native exports (Ghidra)
  │    └─ NativeAOT (no CLR header, Rhp* symbols) -> native Ghidra/IDA workflow
  ├─ JVM / Kotlin (0xCAFEBABE / .jar)?
  │    └─ Decompile with Vineflower (fallback CFR) -> verify edge cases with javap -c -p -v -> route JNI libs to native pipeline
  └─ Python (.pyc / PyInstaller / Nuitka / Cython)?
       ├─ PyInstaller -> pyinstxtractor.py -> match Python version -> dis / pycdc
       └─ Nuitka / Cython -> native Ghidra/IDA anchored on PyInit_* / PyMethodDef / impl_*$$$function__*
```

### 7.2 High-Frequency Analytical Pitfalls

| Pitfall | Failure Mode | Verified Corrective Action |
|---|---|---|
| **Applying SysV/Win64 ABI to Go functions** | Reading `RDI`/`RSI` or `RCX`/`RDX` as arg 1–2 yields completely wrong arguments in Go >= 1.17 | Always read Go amd64 `ABIInternal` arguments/returns in order: `RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11` |
| **Treating Go strings or Rust `&str` as null-terminated** | Concatenated `.rodata` blobs bleed dozens of unrelated strings together | Always read explicit `(ptr, len)` pairs; slice exact `len` bytes from `.rodata` |
| **Decompiling hundreds of Go/Rust stdlib functions** | Wastes context window on allocator, formatting, and UTF-8 validation routines | Filter Go via `UserFunctions` / non-stdlib packages and Rust via `src/*.rs` panic xrefs before opening any decompiler view |
| **Opening standard .NET PE in Ghidra/IDA first** | Native x86 view shows only the single `JMP _CorExeMain` stub | Inspect `DataDirectory[14]` first; use `ilspycmd` or `rea: inspect_managed_artifact` for managed assemblies |
| **Running `marshal.load()` under the wrong Python minor version** | Throws `ValueError: bad marshal data` or decodes wrong opcode mnemonics | Read bytes `0x00..0x03` (`MAGIC_NUMBER`), select the matching Python interpreter or `pycdc` |
| **Assuming Rust struct fields match source order** | Misaligned field reads on `#[repr(Rust)]` structs | Verify exact byte offsets from load/store instructions or DWARF/PDB debug info when present |

### 7.3 Runtime Verification Command Checklist

| Runtime | Verification Command | Ground-Truth Signal Confirmed |
|---|---|---|
| **Go** | `GoReSym -t -d -p ./bin \| head -c 4096` | `.gopclntab` version, user packages, struct field offsets |
| **Rust** | `strings -n 8 ./bin \| rustfilt \| rg '\.rs:[0-9]+'` | Exact crate versions and local `.rs` panic anchors |
| **.NET** | `ilspycmd -l class ./Target.dll` | Valid ECMA-335 `BSJB` metadata and namespace layout |
| **JVM** | `javap -c -p -v -cp app.jar pkg.TargetClass` | Bytecode opcodes, constant pool, and `BootstrapMethods` |
| **Python** | `python -c "import marshal,dis; f=open('a.pyc','rb'); f.seek(16); dis.dis(marshal.load(f))"` | Exact PEP 552 magic alignment and `CodeType` disassembly |

### 7.4 Managed & Modern Runtime Artifact Handoff Matrix

| Runtime | Primary Output Directory (`./analysis_work/`) | Next Cross-Module Escalation |
|---|---|---|
| **Go** | `goresym.json`, filtered `UserFunctions` map | `13-headless-mcp-playbooks.md` (`Ghidra` `GolangAnalyzer`) |
| **Rust** | `rust_crates.txt`, demangled symbol list | `02-crypto-decoding-smt.md` / `13-headless-mcp-playbooks.md` |
| **.NET** | `dotnet_src/*.cs`, `bsjb_streams.txt` | `03-packers-protectors-unpacking.md` (if packed/wrapped) |
| **JVM / Kotlin** | `jvm_src/*.java`, `*.javap.txt` | `09-mobile-android-ios.md` or native ELF/PE for JNI `.so`/`.dll` |
| **Python** | `<target>_extracted/*.pyc`, `*.dis.txt` | `13-headless-mcp-playbooks.md` (Cython/Nuitka native `.pyd`/`.so`) |

### 7.5 Cross-Toolchain Symbol & Type Recovery Summary

- **Go (`ABIInternal`)**: Always pair `.gopclntab` function bounds with `runtime.firstmoduledata` type links before interpreting `RAX`/`RBX`/`RCX` register slices.
- **Rust (`v0` / Legacy)**: Anchor on `.rs` panic locations and `vtable[3..]` indirect calls to separate project code from monomorphized `core::`/`alloc::` helpers.
- **.NET (`BSJB` / AOT)**: Check `DataDirectory[14]` and `COMIMAGE_FLAGS_ILONLY` first so Mixed-Mode and NativeAOT assemblies route immediately to native disassembly.
- **JVM & Python**: Keep bytecode inspection primary (`javap -c -p -v`, `dis.dis`, `pycdc`), escalating to native tooling only for `JNI_OnLoad`, `Nuitka`, and `PyInit_*` extensions.

### 7.6 Toolchain Version & Build-ID Anchors

| Runtime | Embedded Version / Build Anchor | Inspection Command |
|---|---|---|
| **Go** | `runtime/debug.BuildInfo` (`\xff Go buildinf:` magic) | `go version -m ./target_go_bin` |
| **Rust** | `.comment` (`rustc version 1.xx.x`) / Cargo registry crate paths | `readelf -p .comment ./target_rust_bin` |
| **.NET** | `BSJB` version string (`v4.0.30319`) & `AssemblyInformationalVersion` | `monodis --assembly ./Target.dll` |
| **JVM** | Class major version (`52`–`66`) & `MANIFEST.MF` `Build-Jdk` | `javap -v pkg.Main \| rg "major version"` |
| **Python** | `.pyc` 4-byte `MAGIC_NUMBER` or `libpython3.xx` import name | `python -c "print(open('a.pyc','rb').read(4).hex())"` |

### 7.7 Minimal Evidence-Ledger Anchors by Runtime

- **Go**: Record `.gopclntab` file offset, Go version magic, `UserFunctions` count, and verified `ABIInternal` call-site VA.
- **Rust**: Record exact crate version string offset, demangled symbol name, and verified `vtable` / panic-location RVA.
- **.NET**: Record `DataDirectory[14]` RVA, `BSJB` stream offsets, and exact `MethodDef` (`0x06xxxxxx`) token.
- **JVM / Python**: Record class major version or `.pyc` 4-byte magic, decompiler tool version, and exact bytecode offset.

### 7.8 Runtime Triage Verification Order

1. Identify compiler/runtime fingerprint in `bin_triage.py` output before opening native disassembly.
2. Export structured symbol, metadata, or bytecode artifacts into `./analysis_work/<sha256_prefix8>/`.
3. Filter out standard library and runtime boilerplate packages before inspecting decompiled routines.
4. Cross-check recovered signatures against exact runtime ABI conventions (`ABIInternal`, fat pointers, `BSJB`, `MAGIC_NUMBER`).
5. Record every verified offset, token, and tool excerpt in the project evidence ledger.

### 7.9 Stripped Runtime Recovery Reference Matrix

| Artifact Condition | Direct Fallback Anchor | Expected Outcome |
|---|---|---|
| Go binary stripped (`-s -w`) | `.gopclntab` magic (`0xFFFFFFF1`–`0xFFFFFFFB`) + `GoReSym` | Full function, file, and struct metadata recovered |
| Rust binary stripped (`strip = true`) | `.rodata` `cargo/registry/src` and `src/*.rs` panic locations | Exact crate versions and user-code entry anchors |
| .NET assembly with renamed types | `de4dot` normalization + `#US` (`0x70xxxxxx`) string xrefs | Restored readable IL control flow and string sites |
| Frozen Python bundle without `.pyc` | `Nuitka` `mod_consts` or Cython `PyInit_*` / `PyMethodDef` | Mapped native entry points and method flag signatures |
