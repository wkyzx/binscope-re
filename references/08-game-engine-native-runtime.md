# Game Engine & Native Runtime Architecture Analysis

> **Module 08 Reference Manual** — Runtime reflection metadata recovery, entity-component memory layouts, view-projection coordinate transforms, and Windows kernel/driver privilege-boundary auditing across Unity (IL2CPP & Mono), Unreal Engine 4/5, Source 2, and WDM/WDF drivers.

## Table of Contents

1. [Unity IL2CPP Runtime & Metadata Recovery](#1-unity-il2cpp-runtime--metadata-recovery)
2. [Unity Mono Runtime Inspection & Assembly Extraction](#2-unity-mono-runtime-inspection--assembly-extraction)
3. [Unreal Engine 4 & 5 Reflection & Object Hierarchy](#3-unreal-engine-4--5-reflection--object-hierarchy)
4. [Source 2 Schema System & Entity-Component Layout](#4-source-2-schema-system--entity-component-layout)
5. [Windows Kernel Driver Architecture & Privilege Boundaries](#5-windows-kernel-driver-architecture--privilege-boundaries)
6. [Engine Classification Decision Tree & Ground-Truth Pitfalls](#6-engine-classification-decision-tree--ground-truth-pitfalls)

---

## 1. Unity IL2CPP Runtime & Metadata Recovery

IL2CPP compiles C#/.NET managed assemblies ahead-of-time (AOT) into native C++ binaries (`GameAssembly.dll` on Windows, `libil2cpp.so` on Android, `UnityFramework` on iOS) paired with a binary reflection table (`global-metadata.dat`).

### 1.1 `global-metadata.dat` Binary Header & Format Verification

Before running automated metadata parsers, verify the header magic and schema version on disk:

| Field | Offset | Size | Expected Value / Semantics |
|---|---|---|---|
| `sanity` | `+0x00` | `uint32` | `0xFAB11BAF` (little-endian bytes `AF 1B B1 FA`) |
| `version` | `+0x04` | `int32` | Metadata schema revision (commonly `24`, `27`, `29`, `31`) |
| `stringLiteralOffset` | `+0x08` | `int32` | File offset to `Il2CppStringLiteral` entry array |
| `stringLiteralSize` | `+0x0C` | `int32` | Byte size of literal descriptor table |
| `stringLiteralDataOffset` | `+0x10` | `int32` | File offset to UTF-8 literal payload blob |
| `typeDefinitionsOffset` | Version-dependent | `int32` | File offset to `Il2CppTypeDefinition` table (check `Il2CppGlobalMetadataHeader` for exact version) |

> **Encrypted or Custom Metadata Triage:** If bytes `0..3` of `global-metadata.dat` do not match `AF 1B B1 FA`, inspect `MetadataLoader::LoadMetadataFile` inside `GameAssembly.dll` (locate via string xref `"global-metadata.dat"`). Trace the buffer transformation routine that decodes the file in memory before `MetadataCache::Initialize` parses the header, then dump the normalized buffer.

```python
import struct, pathlib

def check_il2cpp_metadata(path: str) -> dict:
    """Validates global-metadata.dat magic (0xFAB11BAF) and reads schema version."""
    data = pathlib.Path(path).read_bytes()
    if len(data) < 0x18:
        raise ValueError("Metadata buffer truncated")
    sanity, version, str_lit_off, str_lit_sz, str_data_off = struct.unpack_from("<Iiiii", data, 0)
    return {
        "valid_magic": sanity == 0xFAB11BAF,
        "magic_hex": f"0x{sanity:08X}",
        "version": version,
        "string_literal_offset": hex(str_lit_off),
        "string_literal_size": str_lit_sz,
        "string_data_offset": hex(str_data_off),
    }
```

### 1.2 Standard Reflection Tooling & Exported C-API

```bash
# 1. Recover C# signatures, Ghidra/IDA symbol map (script.json), and C struct headers (il2cpp.h)
Il2CppDumper.exe GameAssembly.dll global-metadata.dat out_il2cpp/

# 2. Recover dummy managed DLLs or lifted IL pseudocode via Cpp2IL
Cpp2IL --game-path "C:\Path\To\UnityBuild" --output-as dummydll --output-to out_cpp2il/
```

| Exported `GameAssembly.dll` C-API | Signature Purpose | Analytical Role |
|---|---|---|
| `il2cpp_domain_get` | Returns active `Il2CppDomain*` | Root handle for runtime assembly enumeration |
| `il2cpp_domain_get_assemblies` | Lists loaded `Il2CppAssembly**` + count | Maps managed assembly names (`Assembly-CSharp.dll`) |
| `il2cpp_assembly_get_image` | Returns `Il2CppImage*` | Required image handle for class lookup |
| `il2cpp_class_from_name` | `(image, namespace, name)` -> `Il2CppClass*` | Resolves runtime class metadata descriptor |
| `il2cpp_class_get_method_from_name` | `(klass, name, argsCount)` -> `MethodInfo*` | Locates native compiled method entry |
| `il2cpp_method_get_pointer` | `(MethodInfo*)` -> `void*` | Retrieves resolved native code address for static/dynamic correlation |
| `il2cpp_class_get_field_from_name` | `(klass, name)` -> `FieldInfo*` | Retrieves exact field offset (`field->offset`) and type metadata |
| `il2cpp_field_static_get_value` | `(FieldInfo*, void* out)` | Reads static class fields from `Il2CppClass.static_fields` |

### 1.3 Native Engine Geometry & `TransformAccess`

Unity stores scene-graph world transforms in native `UnityPlayer.dll` (`TransformAccess` / `TransformAccessReadOnly`) rather than purely inside managed C# fields. A `TransformHierarchy` maintains contiguous arrays of local `Vector4`/quaternion/scale triplets (`TRS` tuples) indexed by a parent-index table (`int32_t[]`). Reconstruct world coordinates by walking `parentIndices[index]` up to `-1` while composing each node's local rotation, scale, and translation against its parent, verifying exact `TransformAccess` struct field offsets from `UnityPlayer.dll` PDB symbols or disassembly for the target Unity minor version.

---

## 2. Unity Mono Runtime Inspection & Assembly Extraction

Unity Mono builds execute JIT-compiled CIL bytecode through `mono-2.0-bdwgc.dll` (Boehm-Demers-Weiser GC) or legacy `mono.dll`. Managed logic resides in standard ECMA-335 `.NET` assemblies inside `<Game>_Data/Managed/` (primarily `Assembly-CSharp.dll`).

### 2.1 Static Assembly Inspection vs. Runtime Reflection

1. **Unmodified Managed DLLs:** Open `<Game>_Data/Managed/Assembly-CSharp.dll` directly in `dnSpyEx`, `ILSpy`, or `ilspycmd -p -o src_out/ Assembly-CSharp.dll` to recover near-original C# source, class hierarchies, and serialization attributes.
2. **Runtime-Decrypted or In-Memory Assemblies:** When a custom loader transforms assemblies before passing bytes to `mono_image_open_from_data_with_name`, inspect the exported Mono C-API at runtime to enumerate loaded images and dump clean PE/CLI buffers.

### 2.2 `mono-2.0-bdwgc.dll` Exported C-API Reference

| Exported Symbol | Core Parameters | Analytical Use |
|---|---|---|
| `mono_get_root_domain` | `()` -> `MonoDomain*` | Acquires the primary Mono application domain |
| `mono_thread_attach` | `(MonoDomain*)` -> `MonoThread*` | Required before invoking any Mono runtime API from an instrumentation thread |
| `mono_assembly_foreach` | `(MonoFunc cb, void* user_data)` | Enumerates all loaded `MonoAssembly*` handles in the active domain |
| `mono_assembly_get_image` | `(MonoAssembly*)` -> `MonoImage*` | Retrieves the backing ECMA-335 image descriptor |
| `mono_class_from_name` | `(MonoImage*, ns, name)` -> `MonoClass*` | Resolves a managed type descriptor by namespace and class name |
| `mono_class_get_fields` | `(MonoClass*, void** iter)` -> `MonoClassField*` | Iterates instance and static fields with exact runtime offsets (`mono_field_get_offset`) |
| `mono_class_vtable` | `(MonoDomain*, MonoClass*)` -> `MonoVTable*` | Obtains the per-domain class vtable descriptor |
| `mono_vtable_get_static_field_data` | `(MonoVTable*)` -> `void*` | Locates the contiguous static-field storage block for a managed class |
| `mono_compile_method` | `(MonoMethod*)` -> `void*` | Forces JIT compilation and returns the native machine-code entry pointer |

> **ABI Caution:** Always call `mono_thread_attach(mono_get_root_domain())` on any external diagnostic thread prior to calling reflection helpers; invoking Mono GC-managed APIs from an unattached thread causes immediate runtime aborts.

---

## 3. Unreal Engine 4 & 5 Reflection & Object Hierarchy

Unreal Engine compiles gameplay and engine subsystems into native C++ (`<Title>-Win64-Shipping.exe`) backed by a rich runtime reflection system (`UObject`, `UStruct`, `UClass`, `FField`/`FProperty` in UE4.25+ and UE5). Exact struct field offsets vary across every UE minor version, `WITH_CASE_PRESERVING_NAME` build flag, Large World Coordinates (`double` vs `float` in UE5), and studio-specific source forks.

> **Ground-Truth Invariant:** Never reuse memorized UE struct offsets across titles or patches. Always recover offsets directly from runtime reflection (`FProperty::Offset_Internal` via `Dumper-7`), PDB symbols, or verified RIP-relative disassembly anchored to the target binary's SHA-256.

### 3.1 Core Global Anchors (`GNames`, `GObjects`, `GWorld`)

| Global Symbol | Engine Structure | Layout & Static Discovery Anchor |
|---|---|---|
| **`GNames` (`FNamePool`, UE4.23+)** | Block pointer table (`Entries.Blocks[block_idx]`) storing variable-length `FNameEntry` records | Each `FNameEntry` opens with a 2-byte `FNameEntryHeader` bitfield (`bIsWide : 1`, `LowercaseProbeHash : 5`, `Len : 10`) followed by UTF-8 or UTF-16 characters. Locate statically via string xrefs to `"None"` and `"ByteProperty"` inside `FNamePool::FNamePool`. |
| **`GObjects` (`FUObjectArray`)** | Contains `ObjObjects` (`FChunkedFixedUObjectArray` / `TUObjectArray`): array of chunks (`Objects[chunk][index]`) of `FUObjectItem` entries pointing to `UObject*` | `FUObjectItem` size is commonly `0x18` bytes (verify in `FUObjectArray::AllocateUObjectIndex`). Locate statically via xrefs to `"MulticastInlineDelegateProperty"` or `GUObjectArray` initializer calls. |
| **`GWorld` (`UWorld*`)** | Global pointer to the active `UWorld` singleton | Locate via string xrefs to `"SeamlessTravel"` or `"WorldContext"` accessors referencing a RIP-relative `mov rax, [rip + disp32]`. |

### 3.2 `UObject` Base & Scene-Graph Traversal Chain

Every reflected Unreal instance inherits from `UObject`:

```cpp
// Conceptual ABI layout (verify exact byte offsets per build via reflection/disassembly)
struct UObjectBaseLayout {
    void*     VTable;        // Virtual method table pointer
    int32_t   ObjectFlags;   // EObjectFlags bitmask
    int32_t   InternalIndex; // Index into FUObjectArray::ObjObjects
    UClass*   ClassPrivate;  // Runtime type descriptor (inherits UStruct -> UField)
    FName     NamePrivate;   // ComparisonIndex (+ Number); resolves via FNamePool
    UObject*  OuterPrivate;  // Owning package or enclosing object
};
```

Standard runtime traversal chain for scene geometry and camera parameters:

```text
GWorld (UWorld*)
 ├─ PersistentLevel (ULevel*)
 │   └─ Actors (TArray<AActor*> -> { AActor** Data; int32 Num; int32 Max; })
 │       └─ AActor -> RootComponent (USceneComponent*) -> RelativeLocation / ComponentToWorld
 └─ OwningGameInstance (UGameInstance*)
     └─ LocalPlayers (TArray<ULocalPlayer*>) -> LocalPlayers[0]
         └─ PlayerController (APlayerController*)
             └─ PlayerCameraManager (APlayerCameraManager*)
                 └─ CameraCachePrivate.POV (FMinimalViewInfo)
                     ├─ Location (FVector: float[3] in UE4, double[3] in UE5 LWC)
                     ├─ Rotation (FRotator: Pitch, Yaw, Roll in degrees)
                     └─ FOV      (float vertical/horizontal field of view)
```

### 3.3 Automated Reflection SDK Extraction (`Dumper-7`)

When analyzing a UE4.23–UE5.x build with intact reflection metadata:
1. Run `Dumper-7` (or inspect `UStruct::ChildProperties` -> `FProperty::Offset_Internal` in a diagnostic harness) to generate complete, build-verified C++ SDK headers and `Offsets.hpp`.
2. Verify `UWorld`, `ULevel`, `AActor`, and `FMinimalViewInfo` member offsets and floating-point precision (`float` vs `double` `FVector`) directly from the generated reflection dump rather than assuming UE4 defaults.
3. For stripped or encrypted `FName` builds, inspect `FName::ToString` in Ghidra/IDA first to document any custom XOR/shift decoding applied to `FNameEntry` strings.

---

## 4. Source 2 Schema System & Entity-Component Layout

Source 2 titles organize runtime reflection inside `schemasystem.dll` and gameplay state inside `client.dll` / `engine2.dll`. Rather than hardcoding field offsets between patches, query the live schema system or parse the static schema registration tables emitted into each module.

### 4.1 Runtime Schema Reflection (`schemasystem.dll`)

| Interface / Struct | Resolution Path | Verified Data Returned |
|---|---|---|
| `CreateInterface` export | `schemasystem.dll` exported C factory (`"SchemaSystem_001"`) | Returns `CSchemaSystem*` root interface pointer |
| `CSchemaSystem::FindTypeScopeForModule` | Pass module name (e.g., `"client.dll"`) | Returns `CSchemaSystemTypeScope*` for that binary |
| `CSchemaSystemTypeScope::FindDeclaredClass` | Pass class name (e.g., `"C_BaseEntity"`, `"CGameSceneNode"`) | Populates `SchemaClassInfoData_t*` descriptor |
| `SchemaClassInfoData_t` | Class metadata block (`m_pszName`, `m_nSize`, `m_nFieldSize`, `m_pFields`) | Authoritative array of declared fields and base classes |
| `SchemaClassFieldData_t` | Per-field entry (`m_pszName`, `m_pType`, `m_nSingleInheritanceOffset`) | Exact build-specific byte offset for every schema-annotated member |

### 4.2 Chunked Entity List & `CGameSceneNode` Layout

1. **Chunked Entity Table (`client.dll`):** Entity handles resolve through a two-level page table. Mask the 32-bit handle index via `idx = handle & 0x7FFF`:
   - Page lookup: `chunk_ptr = entity_list[ (idx >> 9) + chunk_header_offset ]` (each page holds `0x200` / 512 identity entries).
   - Entry lookup: `entity_ptr = *(uintptr_t*)(chunk_ptr + entry_stride * (idx & 0x1FF))` (verify exact `entry_stride`, e.g., `0x78` or `0x70`, directly in the target build's `CGameEntitySystem::GetBaseEntity` disassembly).
2. **Spatial & Skeleton Nodes:** Resolve `m_pGameSceneNode` (`CGameSceneNode*`) from `SchemaClassFieldData_t` on `C_BaseEntity`. `CGameSceneNode` holds `m_vecAbsOrigin` (3D world position) and, for skeletal subclasses (`CSkeletonInstance`), the bone-transform array pointer (`CModelState`).
3. **RIP-Relative Global Anchors:** Locate `dwEntityList`, `dwViewMatrix`, and `dwLocalPlayerPawn` by matching stable instruction signatures inside `client.dll` and computing `target_rva = insn_rva + insn_len + int32_disp`. Never copy RVAs across builds without verifying the target `client.dll` SHA-256.

### 4.3 Row-Major 4x4 View-Projection Transform

Source 2 exposes a row-major 4x4 clip-space projection matrix (`float m[4][4]`). To project a 3D world point $P = (x, y, z, 1)$ into 2D viewport coordinates $(s_x, s_y)$ with screen dimensions $(W, H)$:

```cpp
bool project_world_to_viewport(
    const float m[16], // Row-major 4x4 view-projection matrix
    float wx, float wy, float wz,
    float width, float height,
    float& out_sx, float& out_sy
) {
    const float w = m[12] * wx + m[13] * wy + m[14] * wz + m[15];
    if (w < 1e-4f) {
        return false; // Point lies behind the camera near plane
    }
    const float inv_w = 1.0f / w;
    const float ndc_x = (m[0] * wx + m[1] * wy + m[2] * wz + m[3]) * inv_w;
    const float ndc_y = (m[4] * wx + m[5] * wy + m[6] * wz + m[7]) * inv_w;

    out_sx = (width  * 0.5f) * (1.0f + ndc_x);
    out_sy = (height * 0.5f) * (1.0f - ndc_y); // Invert NDC Y (+up) to screen Y (+down)
    return true;
}
```

### 4.4 RIP-Relative Signature Resolution Helper (x86-64 PE)

Anchor global engine singletons (`GWorld`, `GObjects`, `dwEntityList`, `dwViewMatrix`) to verified RIP-relative instruction matches inside `.text` rather than hardcoded RVAs:

```python
import struct, hashlib, pathlib

def resolve_rip_relative_rva(
    pe_bytes: bytes,
    text_raw_offset: int,
    text_rva: int,
    pattern_offset_in_text: int,
    disp_offset_in_insn: int,
    insn_len: int,
) -> dict:
    """Computes the target global RVA from an x86-64 RIP-relative instruction match."""
    file_pos = text_raw_offset + pattern_offset_in_text
    disp32 = struct.unpack_from("<i", pe_bytes, file_pos + disp_offset_in_insn)[0]
    insn_rva = text_rva + pattern_offset_in_text
    target_rva = insn_rva + insn_len + disp32
    return {
        "image_sha256": hashlib.sha256(pe_bytes).hexdigest(),
        "insn_rva": hex(insn_rva),
        "disp32": hex(disp32),
        "resolved_global_rva": hex(target_rva),
    }
```

Verify every resolved RVA against the binary's `.data` / `.bss` virtual address range before recording it in an analysis ledger.

---

## 5. Windows Kernel Driver Architecture & Privilege Boundaries

Auditing modern Windows native runtimes and telemetry drivers requires mapping interactions across three hardware-enforced privilege rings: Ring 3 (user mode), Ring 0 (kernel mode), and Ring -1 (hypervisor / Virtualization-Based Security).

### 5.1 Privilege Boundary & Telemetry Surface Map

| Privilege Ring | Execution Context | Key Architectural Components & Telemetry Surfaces |
|---|---|---|
| **Ring 3 (User Mode)** | Process address space (`VTL0`) | User-mode telemetry DLLs, `ntdll.dll` syscall boundary (`syscall` / `KiSystemCall64`), ETW user-mode providers/consumers |
| **Ring 0 (Kernel Mode)** | `ntoskrnl.exe` & `.sys` drivers (`VTL0`) | WDM/WDF I/O Manager (`IRP_MJ_*`), `ci.dll` Code Integrity, Object/Process/Image/Registry/Minifilter callbacks, ETW Threat Intelligence (`EtwTiLog*`) |
| **Ring -1 / VTL1 (Hypervisor & Secure Kernel)** | `hvix64.exe` / `hvax64.exe` + `securekernel.exe` | Virtualization-Based Security (VBS), HVCI (Kernel Mode Code Integrity), SLAT/EPT page-permission enforcement (separating `VTL0` from `VTL1` protected pages) |

### 5.2 WDM / WDF Driver Entry & `CTL_CODE` IOCTL Decoding

When auditing a Windows `.sys` binary statically, follow the deterministic dispatch chain:
1. Locate `DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)`.
2. Trace `IoCreateDevice` / `IoCreateDeviceSecure` (inspect `DeviceCharacteristics` and SDDL permissions) and `IoCreateSymbolicLink` (`\\DosDevices\\...`) to identify user-accessible device endpoints.
3. Inspect `DriverObject->MajorFunction[0x0E]` (`IRP_MJ_DEVICE_CONTROL`) or WDF `EvtIoDeviceControl` queue registration to catalog every accepted `IoControlCode`.

Decode each 32-bit `CTL_CODE(DeviceType, Function, Method, Access)` bitfield before auditing handler logic:

| Bit Range | Field | Values & Buffer-Handling Audit Check |
|---|---|---|
| `[31:16]` | `DeviceType` | `FILE_DEVICE_UNKNOWN` (`0x0022`) or vendor-assigned `>= 0x8000` |
| `[15:14]` | `Access` | `FILE_ANY_ACCESS` (`0`), `FILE_READ_ACCESS` (`1`), `FILE_WRITE_ACCESS` (`2`), `READ\|WRITE` (`3`) |
| `[13:2]` | `Function` | 12-bit handler selector (`0x800`–`0xFFF` for vendor-defined codes) |
| `[1:0]` | `Method` | `0 = METHOD_BUFFERED` (`Irp->AssociatedIrp.SystemBuffer`), `1 = METHOD_IN_DIRECT` / `2 = METHOD_OUT_DIRECT` (`MdlAddress`), `3 = METHOD_NEITHER` (`Type3InputBuffer` — **must** wrap in `__try/__except` with `ProbeForRead`/`ProbeForWrite`) |

```python
def decode_ctl_code(ioctl: int) -> dict:
    """Decodes a 32-bit Windows WDM/WDF CTL_CODE into its four bitfields."""
    methods = {0: "METHOD_BUFFERED", 1: "METHOD_IN_DIRECT", 2: "METHOD_OUT_DIRECT", 3: "METHOD_NEITHER"}
    access_map = {0: "FILE_ANY_ACCESS", 1: "FILE_READ_ACCESS", 2: "FILE_WRITE_ACCESS", 3: "FILE_READ|WRITE"}
    return {
        "ioctl_hex": f"0x{ioctl:08X}",
        "device_type": f"0x{(ioctl >> 16) & 0xFFFF:04X}",
        "access": access_map[(ioctl >> 14) & 0x3],
        "function": f"0x{(ioctl >> 2) & 0xFFF:03X}",
        "method": methods[ioctl & 0x3],
    }
```

Key `DRIVER_OBJECT.MajorFunction` dispatch slots to audit alongside `IRP_MJ_DEVICE_CONTROL`:

| Major Function Index | Symbolic Constant | Typical Audit Focus |
|---|---|---|
| `0x00` / `0x02` | `IRP_MJ_CREATE` / `IRP_MJ_CLOSE` | Caller privilege checks (`SeSinglePrivilegeCheck`, `IoGetRequestorProcess`) on handle open |
| `0x03` / `0x04` | `IRP_MJ_READ` / `IRP_MJ_WRITE` | Direct memory/buffer length bounds and MDL lock validation |
| `0x0E` | `IRP_MJ_DEVICE_CONTROL` | Primary user-to-kernel IOCTL dispatcher (`Parameters.DeviceIoControl.IoControlCode`) |
| `0x0F` | `IRP_MJ_INTERNAL_DEVICE_CONTROL` | Kernel-to-kernel driver communication channel |

### 5.3 Kernel Callback Inventory & Microsoft PDB Struct Verification

Catalog all kernel-registered notification routines during driver auditing:

| Registration API | Subsystem Monitored | Primary Audit Focus |
|---|---|---|
| `ObRegisterCallbacks` | Process/Thread/Desktop handle creation & duplication | Pre/post `OB_PRE_OPERATION_INFORMATION` access-mask filtering |
| `PsSetCreateProcessNotifyRoutineEx` | Process creation and exit | Image filename/command-line telemetry (`PS_CREATE_NOTIFY_INFO`) |
| `PsSetCreateThreadNotifyRoutine` | Thread creation/termination | Cross-process thread origin checks |
| `PsSetLoadImageNotifyRoutine` | PE image mapping (`DLL`/`.sys`/`.exe`) | Image base, size, and signature-level telemetry |
| `CmRegisterCallbackEx` | Windows Registry operations | Key/value read, write, and policy callbacks |
| `FltRegisterFilter` | File-system I/O (`FLT_OPERATION_REGISTRATION`) | Minifilter pre/post IRP callbacks and altitude registration |
| `EtwTiLog*` (`ntoskrnl.exe`) | Kernel Threat Intelligence ETW channel | High-privilege telemetry events (PPL-restricted consumers) |

Never assume `ntoskrnl.exe` internal struct offsets (`_EPROCESS`, `_ETHREAD`, `_KPCR`, `_LDR_DATA_TABLE_ENTRY`) remain constant across Windows 10/11 builds (e.g., 22H2 vs 24H2/26100). Always verify against official Microsoft PDB symbols:

```bash
# Download exact PDB for target ntoskrnl.exe / ci.dll build
symchk /v C:\Windows\System32\ntoskrnl.exe /s srv*C:\Symbols*https://msdl.microsoft.com/download/symbols

# Inspect exact field offsets in WinDbg / cdb against the downloaded PDB
cdb -z C:\Windows\System32\ntoskrnl.exe -y srv*C:\Symbols*https://msdl.microsoft.com/download/symbols \
    -c "dt nt!_EPROCESS UniqueProcessId ActiveProcessLinks ImageFileName; q"

# Headless Ghidra driver triage (apply WindowsKernel GDT archive for WDM/WDF types)
python scripts/ghidra_headless_dump.py target_driver.sys --focus DriverEntry
```

---

## 6. Engine Classification Decision Tree & Ground-Truth Pitfalls

Identify the runtime stack from the on-disk file layout before launching a decompiler so analysis focuses on the module holding actual application logic rather than a thin native launcher stub.

```text
Inspect target installation directory & PE/ELF imports:
 ├─ GameAssembly.dll / libil2cpp.so + global-metadata.dat present?
 │   ├─ global-metadata.dat starts with 0xFAB11BAF? -> Il2CppDumper / Cpp2IL directly
 │   └─ Header transformed? -> Trace MetadataLoader::LoadMetadataFile in GameAssembly.dll
 ├─ mono-2.0-bdwgc.dll + <Game>_Data/Managed/Assembly-CSharp.dll present?
 │   └─ Decompile Managed/*.dll via ILSpy/dnSpyEx; use Mono C-API if assemblies are loaded in memory
 ├─ *-Win64-Shipping.exe + Engine/Binaries + Pak/IoStore (.pak/.utoc/.ucas) present?
 │   └─ Unreal Engine 4/5 -> Recover GNames/GObjects/GWorld + run Dumper-7 reflection dump
 ├─ schemasystem.dll + engine2.dll + client.dll present?
 │   └─ Source 2 -> Query SchemaSystem_001 (SchemaClassInfoData_t) + RIP-relative global scans
 └─ Kernel .sys binary (Subsystem == IMAGE_SUBSYSTEM_NATIVE, imports ntoskrnl.exe)?
     └─ Audit DriverEntry -> IoCreateDevice -> MajorFunction[IRP_MJ_DEVICE_CONTROL] -> callbacks & PDB dt
```

### Ground-Truth Engineering Pitfalls

| Pitfall | Failure Mode | Required Verification Practice |
|---|---|---|
| Fabricating or copying stale offsets | Struct layouts shift across engine minor versions, UE5 LWC (`double` vs `float`), and Windows builds | Anchor every offset to a fresh reflection dump (`dump.cs`, `Dumper-7`, `SchemaClassInfoData_t`), PDB `dt` output, or verified RIP-relative disassembly with binary SHA-256 |
| Analyzing the Unity launcher `.exe` instead of `GameAssembly.dll` | The small `.exe` only bootstraps `UnityPlayer.dll` and holds zero gameplay logic | Always triage `GameAssembly.dll` / `Assembly-CSharp.dll` for application logic and `UnityPlayer.dll` for engine internals |
| Ignoring `METHOD_NEITHER` buffer validation | Missing `ProbeForRead`/`ProbeForWrite` or TOCTOU double-fetches in IOCTL handlers | Decode all `CTL_CODE` values first and inspect `Irp->Parameters.DeviceIoControl.Type3InputBuffer` usage |
| Skipping `mono_thread_attach` in diagnostic hooks | Calling Mono reflection APIs from a non-Mono thread terminates the process | Attach the calling thread via `mono_thread_attach(mono_get_root_domain())` before invoking Mono exports |
| Treating Source 2 entity handles as raw indices | Upper generation bits corrupt chunk index math | Always mask entity handles with `handle & 0x7FFF` and confirm `entry_stride` in `CGameEntitySystem::GetBaseEntity` |
| Assuming `VTL0` kernel inspection covers `VTL1` | Under HVCI/VBS, `securekernel.exe` enforces code-integrity pages from Ring -1 (`SLAT/EPT`) | Check `SystemCodeIntegrityInformation` / `msinfo32` VBS status when documenting privilege boundaries |

### Verification Evidence Record Template

When reporting recovered engine layouts or driver surfaces, emit a compact, reproducible record:

```text
Target Binary : client.dll (SHA-256: <verified_sha256>)
Engine / ABI  : Source 2 x86-64 MSVC | SchemaSystem_001
Anchor Source : SchemaClassFieldData_t (CGameSceneNode::m_vecAbsOrigin)
Field Offset  : required: <read from target SchemaClassFieldData_t dump>
Global Anchor : dwViewMatrix -> RIP-relative signature verified at RVA <verified_rva>
```

### Custom / Proprietary Engine Pointer-Anchor Workflow

When analyzing a title built on a custom or undocumented C++ engine lacking public reflection metadata:

1. **Locate Static Root Pointers:** Anchor global singletons (`SceneManager`, `EntityRegistry`, `RenderView`) via `.rdata` RTTI `type_info` descriptors (MSVC `.?AV...@@` / Itanium `_ZTI*`) or string xrefs inside logging/telemetry calls.
2. **Verify Stride & Container ABI:** Confirm contiguous array vs. pool/chunk layout (`data`, `count`, `capacity` or `std::vector` `[begin, end, end_cap]`) directly in disassembly before assuming element stride.
3. **Validate View-Projection Handedness:** Inspect the camera upload routine (`ID3D11DeviceContext::Map` / `UpdateSubresource` or Vulkan uniform buffer copy) to verify row-major vs. column-major matrix packing and near/far clip convention (`[0, 1]` D3D/Vulkan vs. `[-1, 1]` OpenGL).
4. **Log Unverified Constants:** Record any build-dependent offset not directly observed on disk as `required: <value>` alongside the target binary's SHA-256 and module RVA.

### Compiler ABI & Container Precision Matrix

When mapping C++ engine containers statically across Windows, Linux, and macOS builds, verify the compiler ABI before calculating struct offsets:

| Toolchain / Engine Feature | Layout / ABI Signature | Verification Anchor |
|---|---|---|
| **MSVC x64 (`std::string`)** | `32` bytes (`16`-byte inline SSO buffer + `size` + `capacity`) | Inspect `basic_string::_Bx` union access at `+0x10` (`_Mysize`) |
| **libstdc++ / libc++ (`std::string`)** | `32` bytes (libstdc++ SSO) vs `24` bytes (libc++ tagged SSO) | Check string-length bit shift (`shr`/`and 1`) in accessors |
| **MSVC RTTI vs Itanium RTTI** | `vtable[-1]` -> `RTTICompleteObjectLocator` (`.?AV...@@`) vs `type_info` (`_ZTI*`) | Cross-reference `.rdata` / `.data.rel.ro` before renaming vtables |
| **UE4 vs UE5 LWC Vectors** | `FVector` = `float[3]` (`12` B) in UE4; `double[3]` (`24` B) in UE5 LWC | Verify `movss`/`movups` vs `movsd`/`movupd` in transform math |
| **SIMD Alignment (`__m128`)** | `16`-byte aligned `FQuat`/`FTransform`/`Matrix4x4` (`movaps`) | Confirm `alignas(16)` padding gaps between adjacent struct members |

### Graphics API & Frame-Presentation Boundaries

When profiling render pipelines or verifying frame-synchronization state across native game runtimes:

| Rendering Backend | Primary Present / Submit Entry | Key Diagnostic Inspection Target |
|---|---|---|
| **Direct3D 11 / DXGI** | `IDXGISwapChain::Present` (vtable slot `8`) | Swap-chain buffer format, `ID3D11DeviceContext::Map` constant buffers |
| **Direct3D 12 / DXGI** | `IDXGISwapChain3::Present` + `ID3D12CommandQueue::ExecuteCommandLists` | Descriptor heap bindings, root-signature constant buffer GPU VAs |
| **Vulkan** | `vkQueuePresentKHR` / `vkQueueSubmit` | `VkSwapchainKHR` images, `vkCmdPushConstants` / uniform buffer updates |
| **OpenGL** | `wglSwapBuffers` / `eglSwapBuffers` | Bound VAO/UBO shader uniform blocks (`glUniformMatrix4fv`) |

### Cross-Module Analysis Handoff

| Observed Artifact | Next Reference Module | Primary Tooling |
|---|---|---|
| Obfuscated `GameAssembly.dll` / `.sys` loader stub | Module 03 (`03-packers-protectors-unpacking.md`) | `PE-sieve`, `Scylla`, entropy triage |
| Virtualized dispatch loops inside runtime modules | Module 04 (`04-virtualization-cfg-recovery.md`) | `Triton`, `Ghidra P-Code`, CFG normalization |
| Android `libil2cpp.so` or iOS `UnityFramework` | Module 09 (`09-mobile-binary-analysis.md`) | `Il2CppDumper`, `otool`, `dsdump` |
| Live API / reflection tracing across builds | Module 07 (`07-dynamic-emulation-auditing.md`) | `WinDbg` TTD, `Frida`, `Unicorn` |

### Symbol & Asset Verification Checklist

- Record the exact SHA-256 hash and file version (`FileVersion` / `ProductVersion`) for every engine binary (`GameAssembly.dll`, `client.dll`, `*-Win64-Shipping.exe`, `*.sys`) before logging any RVA.
- Archive generated reflection artifacts (`dump.cs`, `il2cpp.h`, `Offsets.hpp`, `SchemaClassInfoData_t` dumps) alongside the target build ID so diffs across patches remain deterministic.
- Validate kernel driver symbol downloads (`ntoskrnl.exe`, `ci.dll`, `fltmgr.sys`) against the exact target OS build (`winver` / `vertarget`) before reading struct layouts.
- Re-run RIP-relative signature verification after every minor patch and mark any unresolved offset as `required: <value>`.

### Engine Artifact Reference Paths

| Engine / Subsystem | Primary Executable / Library | Reflection / Symbol Artifact |
|---|---|---|
| **Unity IL2CPP (Win/Android)** | `GameAssembly.dll` / `lib/<abi>/libil2cpp.so` | `<Game>_Data/il2cpp_data/Metadata/global-metadata.dat` |
| **Unity Mono (Win/Linux)** | `mono-2.0-bdwgc.dll` / `libmonobdwgc-2.0.so` | `<Game>_Data/Managed/Assembly-CSharp.dll` |
| **Unreal Engine 4 / 5** | `<Title>/Binaries/Win64/<Title>-Win64-Shipping.exe` | Runtime `FNamePool` / `FUObjectArray` (`Dumper-7` SDK) |
| **Source 2** | `game/bin/win64/schemasystem.dll`, `client.dll` | `CreateInterface("SchemaSystem_001")` runtime schema |
| **Windows Kernel Drivers** | `System32\drivers\*.sys` | Microsoft Symbol Server PDBs (`ntoskrnl.exe`, `ci.dll`) |

### Headless Static Triage Commands

```bash
# 1. Verify PE headers, imports, entropy, and SHA-256 across engine binaries
python scripts/bin_triage.py GameAssembly.dll --json > triage_il2cpp.json

# 2. Extract exported runtime C-API symbols (Unity IL2CPP / Mono / Source 2)
dumpbin /exports schemasystem.dll | findstr /I "CreateInterface"
dumpbin /exports GameAssembly.dll | findstr /I "il2cpp_class_from_name"

# 3. Verify Windows driver certificate chain and PE native subsystem flag
sigcheck64.exe -i -h target_driver.sys
```
