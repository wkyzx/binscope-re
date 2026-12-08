# Debugger & Runtime Environment Analysis

> **Scope**: Reference specification for static and dynamic inspection of debugger-detection routines, runtime environment diagnostics, timing delta checks, hardware debug register validation, exception-dispatch chains, and POSIX tracing indicators across Windows (`PE32`/`PE32+`) and Linux (`ELF32`/`ELF64`) executables.

## Table of Contents

1. [Signature & Detection Matrix](#1-signature--detection-matrix)
2. [Windows PEB, TEB & Heap Instrumentation Metadata](#2-windows-peb-teb--heap-instrumentation-metadata)
3. [Native NT Query/Set APIs & Timing Telemetry](#3-native-nt-queryset-apis--timing-telemetry)
4. [Debug Registers, Exception Dispatch & Pre-Entrypoint TLS Callbacks](#4-debug-registers-exception-dispatch--pre-entrypoint-tls-callbacks)
5. [Software Breakpoints, Attach Entrypoints & Linux Tracing Indicators](#5-software-breakpoints-attach-entrypoints--linux-tracing-indicators)
6. [Canonical Tooling, Commands & AI Decision Trees](#6-canonical-tooling-commands--ai-decision-trees)

---

## 1. Signature & Detection Matrix

Use this triage matrix to correlate static disassembly artifacts, import tables, and dynamic trace symptoms with the specific runtime environment diagnostic routine inside a binary.

| Static / Dynamic Evidence | Target Subsystem | Diagnostic Mechanism | Verification Anchor |
|---|---|---|---|
| `gs:[0x60]` (x64) / `fs:[0x30]` (x86) followed by `+0x02` byte read | Windows PEB | `PEB.BeingDebugged` direct inline check | Compare with `kernel32!IsDebuggerPresent` xref |
| Read at `PEB+0xBC` (x64) / `PEB+0x68` (x86) masked with `0x70` | Windows PEB | `PEB.NtGlobalFlag` heap debug bitmask | Verify value under live attach vs standalone launch |
| `NtQueryInformationProcess` with `rdx`/`[esp+8]` = `0x07`, `0x1E`, `0x1F` | Native NT API | `ProcessDebugPort`, `ProcessDebugObjectHandle`, `ProcessDebugFlags` | Inspect syscall stub or `ntdll` IAT import |
| `NtSetInformationThread` with class `0x11` and `NULL`, `0` | Native NT Thread | `ThreadHideFromDebugger` attribute registration | Check thread creation & TLS callbacks first |
| Paired `RDTSC`/`RDTSCP` or `QueryPerformanceCounter` with `sub; cmp` | Timing Telemetry | Instruction-window latency delta measurement | Distinguish profiling counters from branch gates |
| Constant `0x7FFE0000` in `.text` data reads | Shared Kernel Page | `KUSER_SHARED_DATA` direct timestamp read | Offsets `+0x008`, `+0x014`, `+0x320` |
| `GetThreadContext` / `SetThreadContext` with `0x00100010` or `0x00010010` | CPU Debug Registers | `CONTEXT_DEBUG_REGISTERS` (`Dr0`–`Dr7`) inspection | Check VEH/SEH `ContextRecord` reads as well |
| Non-empty `IMAGE_DIRECTORY_ENTRY_TLS` (`DataDirectory[9]`) | PE Loader Init | Pre-entrypoint `AddressOfCallBacks` execution | Runs before `AddressOfEntryPoint` on thread/process init |
| `0xCC`, `0xCD 0x03`, `0xCD 0x2D` inside `.text` + SEH/VEH handler | Exception Dispatch | Software breakpoint scan or `INT 2D` skip-byte behavior | Verify exception handler registration prior to trap |
| `ptrace(PTRACE_TRACEME, ...)` or `/proc/self/status` open | Linux User Space | `EPERM` return check or `TracerPid:` parsing | Inspect `syscalls`, `.init_array`, and `prctl` |
| `NtClose` called on synthetic invalid handle (`0xDEADBEEF`) | Kernel Handle Table | `STATUS_INVALID_HANDLE` (`0xC0000008`) raised under debugger | Wrapped inside `__try` / `__except` or VEH block |

---

## 2. Windows PEB, TEB & Heap Instrumentation Metadata

When a Windows process is created under a debugger (`DEBUG_PROCESS` or `DEBUG_ONLY_THIS_PROCESS`), the kernel loader populates user-mode metadata structures inside the Thread Environment Block (`TEB`), Process Environment Block (`PEB`), and default process heap (`_HEAP`).

### 2.1 Architectural TEB and PEB Field Offsets

The following offsets are architecturally stable across modern Windows x86 and x64 user-mode builds (`Win7` through `Win11 24H2+`), though analysts should confirm process-specific layouts via `dt ntdll!_PEB` and `dt ntdll!_TEB` against matching `ntdll.pdb` symbols whenever analyzing edge builds.

| Structure | Field | x86 Offset | x64 Offset | Size / Type | Standard vs Debugger-Attached State |
|---|---|---|---|---|---|
| `TEB` | `NtTib.ExceptionList` | `fs:[0x00]` | N/A (table-based) | `PVOID` | Head of x86 SEH `EXCEPTION_REGISTRATION_RECORD` chain |
| `TEB` | `ProcessEnvironmentBlock` | `fs:[0x30]` | `gs:[0x60]` | `PPEB` | Pointer to process `PEB` |
| `TEB` | `LastErrorValue` | `fs:[0x34]` | `gs:[0x68]` | `ULONG` | Inspected around `OutputDebugStringA/W` diagnostic probes |
| `PEB` | `BeingDebugged` | `+0x02` | `+0x02` | `UCHAR` | `0x00` standalone; `0x01` when debug port is present |
| `PEB` | `ImageBaseAddress` | `+0x08` | `+0x10` | `PVOID` | Base virtual address of main executable module |
| `PEB` | `Ldr` | `+0x0C` | `+0x18` | `PPEB_LDR_DATA` | Loaded module doubly-linked lists |
| `PEB` | `ProcessHeap` | `+0x18` | `+0x30` | `PVOID` | Pointer to default `_HEAP` structure |
| `PEB` | `NtGlobalFlag` | `+0x68` | `+0xBC` | `ULONG` | `0x00` default; `0x70` when launched under debugger |
| `PEB` | `CrossProcessFlags` | `+0x28` | `+0x50` | `ULONG` | Process instrumentation and job-object status flags |

#### `PEB.NtGlobalFlag` Bitmask Breakdown (`0x70`)

When a process spawns under a debugger (without `_NO_DEBUG_HEAP=1`), the loader sets three heap-instrumentation bits in `PEB.NtGlobalFlag`:

```text
0x10  FLG_HEAP_ENABLE_TAIL_CHECK        (appends 0xABABABAB guard bytes at chunk tail)
0x20  FLG_HEAP_ENABLE_FREE_CHECK        (fills freed memory with 0xFEEEFEEE)
0x40  FLG_HEAP_VALIDATE_PARAMETERS      (validates heap call arguments)
----
0x70  Combined debugger-launch bitmask  (Note: attaching after startup leaves this 0x00)
```

### 2.2 Default Process Heap (`_HEAP`) Instrumentation State

> **Build-Dependent Offset Warning**: Exact byte offsets of `_HEAP.Flags` and `_HEAP.ForceFlags` vary across Windows major/minor versions (for example, Windows XP vs Vista/7/10/11). **Never hardcode or guess `_HEAP` member offsets in reports** — always verify against the target OS's `ntdll.pdb` via WinDbg `dt ntdll!_HEAP @$peb->ProcessHeap` or inspect the exact displacement in the target binary's disassembly.

| `_HEAP` Field | Standalone Default Value | Debugger-Launched Bitmask Additions |
|---|---|---|
| `Flags` | `HEAP_GROWABLE` (`0x00000002`) | `HEAP_TAIL_CHECKING_ENABLED` (`0x20`), `HEAP_FREE_CHECKING_ENABLED` (`0x40`), `HEAP_VALIDATE_PARAMETERS_ENABLED` (`0x40000000`) |
| `ForceFlags` | `0x00000000` | `0x40000060` (subset of debug flags enforced on every allocation) |
| Tail / Fill Sentinel Patterns | None (standard LFH/segment heap) | `0xABABABAB` (tail), `0xBAADF00D` (uninitialized alloc), `0xFEEEFEEE` (freed block) |

### 2.3 Inline Disassembly Fingerprints (x64 & x86)

```nasm
; x64 inline PEB.BeingDebugged & PEB.NtGlobalFlag inspection
mov     rax, gs:[0x60]          ; RAX = PPEB
movzx   ecx, byte ptr [rax+0x2] ; PEB.BeingDebugged
test    ecx, ecx
jnz     short loc_debug_branch
mov     edx, dword ptr [rax+0xBC] ; PEB.NtGlobalFlag (x64)
and     edx, 0x70
cmp     edx, 0x70
je      short loc_debug_branch

; x86 inline PEB.BeingDebugged check
mov     eax, fs:[0x30]          ; EAX = PPEB
movzx   eax, byte ptr [eax+0x2] ; PEB.BeingDebugged
```

---

## 3. Native NT Query/Set APIs & Timing Telemetry

Beyond user-mode PEB flags, executables frequently query kernel-maintained process and thread objects directly through `ntdll.dll` exports or direct `syscall` stubs.

### 3.1 `NtQueryInformationProcess` Diagnostic Classes

Prototype:
```c
NTSTATUS NTAPI NtQueryInformationProcess(
    HANDLE           ProcessHandle,            // GetCurrentProcess() == (HANDLE)-1
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID            ProcessInformation,
    ULONG            ProcessInformationLength,
    PULONG           ReturnLength
);
```

| `PROCESSINFOCLASS` Name | Hex ID | Output Type | Observed Value (Standalone) | Observed Value (Debugger Attached) | Notes |
|---|---|---|---|---|---|
| `ProcessBasicInformation` | `0x00` | `PROCESS_BASIC_INFORMATION` | `InheritedFromUniqueProcessId` = parent PID | Parent PID matches debugger executable | Cross-referenced against `explorer.exe` / shell |
| `ProcessDebugPort` | `0x07` | `DWORD_PTR` (`ULONG_PTR`) | `0` | `-1` (`0xFFFFFFFF` x86 / `0xFFFFFFFFFFFFFFFF` x64) | Also queried internally by `CheckRemoteDebuggerPresent` |
| `ProcessWow64Information` | `0x1A` | `ULONG_PTR` | `0` (native) or WOW64 PEB ptr | Unchanged; used to detect WOW64 environment | Guides whether binary checks 32-bit or 64-bit PEB |
| `ProcessDebugObjectHandle` | `0x1E` | `HANDLE` | Returns `STATUS_PORT_NOT_SET` (`0xC0000353`), handle = `0` | Returns `STATUS_SUCCESS` (`0x00000000`), valid handle | Kernel `EPROCESS.DebugPort` handle allocation |
| `ProcessDebugFlags` | `0x1F` | `ULONG` | `1` (`NoDebugInherit` not set -> non-zero) | `0` (inverted boolean: `EPROCESS.NoDebugInherit`) | Frequently misread by analysts; `0` means debugger present |

### 3.2 Additional Native NT & Win32 Diagnostic APIs

| API Routine | Key Argument / Constant | Diagnostic Behavior |
|---|---|---|
| `NtSetInformationThread` | `ThreadInformationClass = 0x11` (`ThreadHideFromDebugger`), `Info = NULL`, `Len = 0` | Sets kernel `ETHREAD.HideFromDebugger`; subsequent debug events on this thread are not delivered to the attached debugger; returns `STATUS_SUCCESS` on valid call |
| `NtQuerySystemInformation` | `SystemInformationClass = 0x23` (`SystemKernelDebuggerInformation`) | Populates 2-byte `SYSTEM_KERNEL_DEBUGGER_INFORMATION`: `KernelDebuggerEnabled` (`byte 0`) and `KernelDebuggerNotPresent` (`byte 1`) |
| `NtClose` / `CloseHandle` | Synthetic invalid handle value (e.g., `0x1234`, `0xDEADBEEF`) | Returns `STATUS_INVALID_HANDLE` (`0xC0000008`) silently standalone; raises an exception (`0xC0000008`) when a debugger is attached |
| `NtQueryObject` | `ObjectAllTypesInformation` (`0x03`) | Enumerates kernel object types and inspects `TotalNumberOfObjects` for type `"DebugObject"` |
| `CheckRemoteDebuggerPresent` | `(GetCurrentProcess(), &bPresent)` | Wrapper over `NtQueryInformationProcess(ProcessDebugPort [0x07])` |
| `OutputDebugStringA/W` | Format/test string | Under legacy Windows versions or specific debuggers, modifies `TEB.LastErrorValue`; compare `GetLastError()` before/after call |
| `GetWindowThreadProcessId` / `FindWindowA` | Debugger window class names (`OLLYDBG`, `WinDbgFrameClass`, `Qt5QWindowIcon`) | User-mode UI enumeration of active analysis windows |

### 3.3 Direct Syscall Stub Identification (x64)

Binaries that omit `ntdll.dll` IAT resolution invoke kernel services via inline stubs or indirect jumps into `ntdll` `syscall` gadgets:

```nasm
mov     r10, rcx        ; Windows x64 syscall ABI: RCX moved to R10
mov     eax, 0x00000019 ; Build-dependent SSN (example only; verify against target ntdll.dll)
syscall
ret
```

> **Verification Note**: System Service Numbers (`SSN`) change across Windows builds (`1809`, `20H2`, `22H2`, `24H2`). Never assume a fixed SSN from memory — resolve SSNs dynamically from the target host's `ntdll.dll` export stubs or inspect `rcx`/`rdx`/`r8`/`r9` arguments at the `syscall` instruction.

### 3.4 High-Resolution Timing Delta & `KUSER_SHARED_DATA`

Single-stepping or breakpoint pauses inflate wall-clock and cycle deltas between paired time reads by orders of magnitude.

| Timing Source | API / Instruction | Resolution / Units | Shared Memory / Structural Anchor |
|---|---|---|---|
| CPU Time-Stamp Counter | `RDTSC` (`0F 31`) / `RDTSCP` (`0F 01 F9`) | CPU reference clock ticks (`EDX:EAX`) | `RDTSCP` serializes instruction stream and returns processor ID in `ECX` |
| Performance Counter | `QueryPerformanceCounter` / `NtQueryPerformanceCounter` | Sub-microsecond (`QueryPerformanceFrequency`) | Backed by TSC/HPET via `KUSER_SHARED_DATA` |
| System Tick Count | `GetTickCount` / `GetTickCount64` | ~15.6 ms (or timer-resolution adjusted) | Reads `KUSER_SHARED_DATA` directly without syscall |
| Kernel Shared Time Page | Direct VA read from `0x7FFE0000` (fixed user VA on x86 & x64) | 100-ns intervals / ticks | `InterruptTime` (`+0x008`), `SystemTime` (`+0x014`), `TickCountMultiplier` (`+0x004`), `TickCountQuad` (`+0x320`, verify via `dt nt!_KUSER_SHARED_DATA`) |

```nasm
; Typical RDTSC delta branch pattern
rdtsc
shl     rdx, 32
or      rax, rdx
mov     rbx, rax            ; t0
; ... guarded code slice ...
rdtsc
shl     rdx, 32
or      rax, rdx
sub     rax, rbx            ; delta = t1 - t0
cmp     rax, 0x00010000     ; threshold check (varies by workload)
ja      loc_latency_exceeded
```

---

## 4. Debug Registers, Exception Dispatch & Pre-Entrypoint TLS Callbacks

### 4.1 Hardware Debug Registers (`DR0`–`DR7`)

x86/x64 processors expose four linear-address hardware breakpoint registers (`DR0`–`DR3`), a debug status register (`DR6`), and a debug control register (`DR7`). Binaries inspect them via two primary mechanisms:

1. **API Query**: Calling `GetThreadContext(GetCurrentThread(), &ctx)` with `ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS` (`0x00100010` on x64; `0x00010010` on x86) and checking `(ctx.Dr0 | ctx.Dr1 | ctx.Dr2 | ctx.Dr3) != 0`, or zeroing them via `SetThreadContext`.
2. **Exception Context Inspection**: Intentionally raising a handled exception (`EXCEPTION_ACCESS_VIOLATION`, `EXCEPTION_INT_DIVIDE_BY_ZERO`, `EXCEPTION_SINGLE_STEP`) and reading `ExceptionInfo->ContextRecord->Dr0..Dr3` inside a Vectored Exception Handler (VEH) or Structured Exception Handler (SEH) — avoiding any API call to `GetThreadContext`.

| Register | Role | Key Diagnostic Bits |
|---|---|---|
| `DR0`–`DR3` | Hardware breakpoint linear addresses | Non-zero value indicates active hardware watchpoint/execute breakpoint |
| `DR6` | Debug status register | Bits `0–3` (`B0`–`B3`): which `DRn` triggered; Bit `14` (`BS`): single-step (`TF`) trap |
| `DR7` | Debug control register | Local/global enable bits (`L0/G0..L3/G3` at bits `0–7`); R/W & length fields at bits `16–31` |

### 4.2 Windows Exception-Dispatch Chains (VEH, SEH & x64 Unwind Tables)

Understanding exception dispatch order is essential because diagnostic routines routinely use exceptions to verify whether a debugger intercepted first-chance events (`EXCEPTION_BREAKPOINT`, `EXCEPTION_SINGLE_STEP`, `STATUS_INVALID_HANDLE`).

```text
Exception Raised in User Mode
  └─> 1. Debugger First-Chance Notification (if attached)
        └─> 2. Vectored Exception Handlers (VEH — AddVectoredExceptionHandler / RtlAddVectoredExceptionHandler)
              ├─ First != 0 -> prepended to head of LdrpVectorHandlerList
              └─ First == 0 -> appended to tail
        └─> 3. Frame-Based SEH:
              ├─ x86: linked list at fs:[0] (EXCEPTION_REGISTRATION_RECORD { Next, Handler })
              └─ x64: static table in .pdata (RUNTIME_FUNCTION -> UNWIND_INFO -> LanguageHandler)
        └─> 4. UnhandledExceptionFilter (SetUnhandledExceptionFilter; skipped if debugger attached!)
        └─> 5. Debugger Second-Chance Notification -> Process Termination
```

- **Trap Flag (`TF`, `EFLAGS` bit 8 = `0x100`) Probe**: Code executes `pushfq; or qword ptr [rsp], 0x100; popfq; nop`. Standalone, the CPU fires `EXCEPTION_SINGLE_STEP` (`0x80000004`) to the binary's VEH/SEH handler, which sets a flag (`bHandlerRan = 1`). If a debugger swallows the single-step event without passing it to the process, `bHandlerRan` remains `0`.
- **`SetUnhandledExceptionFilter` Probe**: Because the kernel routes unhandled exceptions to an attached debugger *before* invoking the registered unhandled filter, a binary can register a filter, trigger a fault, and check whether the filter executed.

### 4.3 Pre-Entrypoint PE TLS Callbacks

Thread Local Storage (TLS) callbacks execute inside `ntdll!LdrpCallTlsInitializers` **before** `AddressOfEntryPoint` runs, and again on every subsequent thread creation/exit (`DLL_PROCESS_ATTACH`, `DLL_THREAD_ATTACH`, `DLL_THREAD_DETACH`, `DLL_PROCESS_DETACH`).

- **PE Location**: `OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS (9)]` -> `IMAGE_TLS_DIRECTORY32` / `IMAGE_TLS_DIRECTORY64` -> `AddressOfCallBacks` (null-terminated array of **Virtual Addresses**, not RVAs; subject to base relocations).
- **Diagnostic Role**: Binaries place `NtSetInformationThread(ThreadHideFromDebugger)`, `PEB.BeingDebugged` checks, or dynamic decryption inside TLS callbacks so breakpoints placed solely at `main` or `AddressOfEntryPoint` fire *after* state mutation has already occurred.

```python
import pefile

def list_pe_tls_callbacks(path: str) -> list[int]:
    """Parses IMAGE_DIRECTORY_ENTRY_TLS (index 9) and returns callback VAs."""
    pe = pefile.PE(path, fast_load=False)
    callbacks: list[int] = []
    if not hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        return callbacks
    tls = pe.DIRECTORY_ENTRY_TLS.struct
    cb_va = tls.AddressOfCallBacks
    if not cb_va:
        return callbacks
    ptr_size = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
    rva = cb_va - pe.OPTIONAL_HEADER.ImageBase
    while True:
        raw = pe.get_data(rva, ptr_size)
        va = int.from_bytes(raw, "little")
        if va == 0:
            break
        callbacks.append(va)
        rva += ptr_size
    return callbacks
```

---

## 5. Software Breakpoints, Attach Entrypoints & Linux Tracing Indicators

### 5.1 Software Breakpoints & `INT 2D` Behavior

| Byte Pattern | Mnemonic | Diagnostic Mechanism |
|---|---|---|
| `CC` | `INT 3` | Scanned across function bodies (`repne scasb` with `al = 0xCC`) or included in `.text` CRC/hash verification |
| `CD 03` | `INT 3` (2-byte form) | Raises `EXCEPTION_BREAKPOINT` (`0x80000003`); avoids naive single-byte `0xCC` disassembler/debugger heuristics |
| `CD 2D` | `INT 2D` | Kernel debug service interrupt. Without a debugger, raises `EXCEPTION_BREAKPOINT` at `RIP` after `CD 2D`. Under a debugger, Windows increments `RIP` by **1 extra byte** (skipping the byte immediately following `CD 2D`), altering control flow (e.g., skipping a `NOP` or `0xEB` jump opcode) |

### 5.2 `ntdll` Debug-Attach Entrypoints & Parent/Thread Lineage

- **`ntdll!DbgBreakPoint` and `ntdll!DbgUiRemoteBreakin`**: When a debugger calls `DebugActiveProcess`, the kernel creates a remote thread starting at `ntdll!DbgUiRemoteBreakin`, which calls `ntdll!DbgBreakPoint` (`int 3; ret`). Processes inspecting live attach events may check or overwrite the first bytes of `DbgBreakPoint` / `DbgUiRemoteBreakin` in their own address space or audit unexpected thread start addresses via `NtQueryInformationThread(ThreadQuerySetWin32StartAddress [0x09])`.
- **Parent PID & Process Lineage**: Using `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` or `NtQueryInformationProcess(ProcessBasicInformation [0x00])`, binaries resolve `InheritedFromUniqueProcessId` and compare the parent image name against standard launchers (`explorer.exe`, `cmd.exe`, `services.exe`) versus debugger process names (`x64dbg.exe`, `windbg.exe`, `ida64.exe`).

### 5.3 Linux User-Space Tracing Indicators (`ELF`)

Linux executables inspect tracing state through syscalls, `procfs`, signal handlers, and pre-`main` constructors (`.preinit_array` / `.init_array`):

| Indicator | API / File Path | Expected Value (Standalone) | Observed Value (Traced) |
|---|---|---|---|
| Self-trace claim | `ptrace(PTRACE_TRACEME, 0, 1, 0)` | Returns `0` (first call); second call returns `-1` (`EPERM`) | First call returns `-1` (`errno == EPERM`) because a tracer is already attached |
| Procfs tracer PID | `/proc/self/status` (`TracerPid:`) | `TracerPid:\t0` | Non-zero decimal PID of attached tracer (`gdb`, `strace`, `ltrace`, `frida`) |
| Process state field | `/proc/self/stat` (field 3) | `R` (running) or `S` (sleeping) | `t` (tracing stop) when paused by debugger |
| Memory map scan | `/proc/self/maps` | Standard executable, libc, `[vdso]` mappings | Entries containing `frida-agent`, `gdbserver`, or loaded instrumentation `.so` libraries |
| Dumpable flag | `prctl(PR_GET_DUMPABLE)` / `prctl(PR_SET_DUMPABLE, 0)` | `1` (`SUID_DUMP_USER`) | Setting `0` blocks non-privileged `ptrace` attach and core dumps |
| `SIGTRAP` handler | `sigaction(SIGTRAP, &sa, NULL)` + `raise(SIGTRAP)` or `int3` | Custom signal handler executes and increments state variable | Debugger intercepts `SIGTRAP`; if not forwarded (`handle SIGTRAP pass`), state variable stays unset |
| Pre-`main` init | `.preinit_array` & `.init_array` sections | Pointer arrays invoked by `ld-linux` / `__libc_start_main` | Frequently host `ptrace` or `/proc/self/status` diagnostics prior to `main` |

---

## 6. Canonical Tooling, Commands & AI Decision Trees

### 6.1 WinDbg Diagnostic Commands

```text
!peb                                       ; Dump PEB including BeingDebugged and NtGlobalFlag
!teb                                       ; Dump current TEB (LastErrorValue, ExceptionList)
dt ntdll!_HEAP @$peb->ProcessHeap          ; Verify build-exact _HEAP.Flags and _HEAP.ForceFlags offsets
dt nt!_KUSER_SHARED_DATA 0x7ffe0000        ; Verify shared kernel time offsets on live OS build
sxe ld:ntdll                               ; Break on ntdll load prior to TLS callbacks
ba e1 <tls_callback_va>                    ; Hardware execute breakpoint on TLS callback VA
r dr0,dr1,dr2,dr3,dr6,dr7                  ; Inspect hardware debug register state
bp ntdll!NtQueryInformationProcess         ; Trace process info class queries (inspect rdx / [esp+8])
bp ntdll!NtSetInformationThread            ; Trace ThreadHideFromDebugger (class 0x11) calls
!exchain                                   ; Walk x86 SEH chain from fs:[0]
```

### 6.2 x64dbg Configuration & Event Breakpoints

- **TLS Callbacks**: Enable `Options -> Preferences -> Events -> TLS Callbacks` so execution halts inside `LdrpCallTlsInitializers` before any pre-entrypoint diagnostic code runs.
- **Exception Forwarding**: Under `Options -> Preferences -> Exceptions`, configure exception ranges (`0x80000003`, `0x80000004`, `0xC0000008`) to pass first-chance events to the target application when observing VEH/SEH dispatch logic.
- **ScyllaHide Lab Profile**: Toggle deterministic environment normalization flags individually (`PEB.BeingDebugged`, `PEB.NtGlobalFlag`, `HeapFlags`, `NtQueryInformationProcess`, `NtSetInformationThread`, `GetTickCount`, `RDTSC`) and log which specific API/field altered control flow.

### 6.3 GDB / pwndbg Commands (Linux)

```gdb
catch syscall ptrace                       # Halt on every ptrace syscall entry/exit
catch syscall openat                       # Observe /proc/self/status or /proc/self/maps opens
set follow-fork-mode child                 # Follow forked helper processes performing tracer checks
handle SIGTRAP nostop pass                 # Forward SIGTRAP to target custom signal handlers
info proc mappings                         # Compare loaded VMAs against /proc/self/maps checks
readelf -S -x .init_array ./target         # Inspect pre-main constructor function pointers statically
```

### 6.4 AI-Critical Decision Tree & Verification Checklist

```text
[Binary exits early or diverges under debugger?]
 ├── Step 1: Check pre-entrypoint hooks BEFORE main/OEP
 │     ├─ Windows PE -> Parse IMAGE_DIRECTORY_ENTRY_TLS (index 9) callbacks
 │     └─ Linux ELF  -> Parse .preinit_array and .init_array function pointer arrays
 ├── Step 2: Static constant & API sweep (never stop at BeingDebugged)
 │     ├─ Grep IAT / strings / disassembly for:
 │     │    NtQueryInformationProcess (0x07, 0x1E, 0x1F), NtSetInformationThread (0x11),
 │     │    NtQuerySystemInformation (0x23), AddVectoredExceptionHandler, GetThreadContext,
 │     │    0x7FFE0000, 0x70, gs:[0x60], fs:[0x30], ptrace, /proc/self/status
 │     └─ Scan for inline syscall stubs (mov r10, rcx; mov eax, <SSN>; syscall)
 ├── Step 3: Differentiate timing & exception telemetry from application logic
 │     ├─ RDTSC/QPC pair -> Check whether delta drives a conditional branch (cmp + ja/jg)
 │     │    vs benign telemetry/profiling counter
 │     └─ VEH/SEH/SIGTRAP -> Check whether handler mutates ContextRecord->Rip or sets a gate flag
 └── Step 4: Record Ground-Truth Finding Ledger
       └─ Log exact RVA, API/field queried, observed standalone vs attached branch target,
          and verification method (static disassembly + live trace).
```

### 6.5 Common Analytical Pitfalls

1. **Stopping after `IsDebuggerPresent`**: Production binaries routinely layer 3–6 independent checks (`PEB` + `NtQueryInformationProcess(0x1F)` + TLS `ThreadHideFromDebugger` + `RDTSC` delta). Always enumerate *all* diagnostic sites before concluding analysis.
2. **Misreading `ProcessDebugFlags` (`0x1F`) polarity**: Unlike `ProcessDebugPort`, `ProcessDebugFlags` returns **`0`** when debugged and **`1`** when standalone. Inverting this polarity causes wrong branch attribution.
3. **Hardcoding `_HEAP` offsets across Windows builds**: `_HEAP.Flags` and `_HEAP.ForceFlags` shift between Windows releases and segment-heap configurations. Confirm against `ntdll.pdb` (`dt ntdll!_HEAP`) rather than citing outdated x86 XP/7 constants.
4. **Assuming `AddressOfEntryPoint` is first code executed**: TLS callbacks (Windows) and `.preinit_array`/`.init_array` (Linux) execute prior to entrypoint and frequently set `ThreadHideFromDebugger` or modify `DbgUiRemoteBreakin`.
5. **Confusing hardware jitter with `RDTSC` diagnostic gates**: Virtualized hosts and frequency scaling naturally produce variable cycle counts; confirm a genuine diagnostic check by tracing the `sub` result into a conditional branch leading to divergent error/exit behavior.
