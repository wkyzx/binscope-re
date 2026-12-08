# Dynamic Instrumentation, Emulation, Symbolic Execution & Binary Auditing

> **Module 07 Reference Manual** — Deterministic runtime debugging, dynamic binary instrumentation (DBI), isolated CPU/OS emulation, SMT-backed symbolic execution, binary mitigation auditing, heap/stack lifetime diagnostics, and coverage-guided fuzzing harnesses.

## Table of Contents

1. [Native Debugger Reference (`x64dbg`, `WinDbg` + TTD, `GDB`, `LLDB`)](#1-native-debugger-reference-x64dbg-windbg--ttd-gdb-lldb)
2. [Dynamic Binary Instrumentation (`Frida`, `DynamoRIO`, `Intel Pin`, `Triton`)](#2-dynamic-binary-instrumentation-frida-dynamorio-intel-pin-triton)
3. [Isolated CPU & OS Emulation (`Unicorn Engine`, `Qiling Framework`)](#3-isolated-cpu--os-emulation-unicorn-engine-qiling-framework)
4. [Symbolic Execution & Path Constraints (`angr` + `claripy`)](#4-symbolic-execution--path-constraints-angr--claripy)
5. [Executable Mitigation & Control-Flow Surface Matrix](#5-executable-mitigation--control-flow-surface-matrix)
6. [Allocator Lifetime Triage & Coverage-Guided Fuzzing](#6-allocator-lifetime-triage--coverage-guided-fuzzing)
7. [Engine Selection Decision Tree & Operational Pitfalls](#7-engine-selection-decision-tree--operational-pitfalls)

---

## 1. Native Debugger Reference (`x64dbg`, `WinDbg` + TTD, `GDB`, `LLDB`)

Use native debuggers when full OS process fidelity is required and the target can execute safely inside a lab environment. Record the exact target SHA-256, OS build number, and module load bases before referencing any runtime address.

### 1.1 Cross-Debugger Command Parity Table

| Analytical Operation | `WinDbg` / `cdb` | `GDB` (`pwndbg` / `GEF`) | `LLDB` | `x64dbg` |
|---|---|---|---|---|
| Load symbols / reload | `.symfix; .reload /f` | `symbol-file <elf>` | `target symbols add <dsym>` | Symbols tab -> Download |
| List loaded modules | `lm m <pattern>` | `info sharedlibrary` / `vmmap` | `image list` | `modlist` / Symbols tab |
| Inspect virtual memory map | `!address -summary` | `vmmap` | `memory region <addr>` | Memory Map tab |
| Software breakpoint | `bp <mod>!<sym>` | `b *0x401000` / `b main` | `br set -n <sym>` / `-a <addr>` | `bp <addr>` |
| Hardware write watchpoint | `ba w4 <addr>` | `watch *(uint32_t*)0x...` | `watchpoint set expr -w write` | `bphws <addr>, w, 4` |
| Stack pointer dereference | `dps @rsp L20` | `telescope $rsp 20` | `memory read -f A -c 20 $sp` | Stack pane / `log` |
| Register dump | `r` / `rM 0x100` | `info registers` / `context` | `register read --all` | Registers pane |
| Call stack across threads | `~* kb` | `thread apply all bt` | `bt all` | Threads + Call Stack |
| Search string in memory | `s -a 0 L?80000000 "pat"` | `search -t string <pat>` | `memory find -s "pat" -- <s> <e>` | `findallmem` |
| Trace function calls | `wt -l 3 -oR` | `finish` / `record full` | `thread step-over` | Trace -> Start Run Trace |
| Crash & exception triage | `!analyze -v` | `bt; info frame; retaddr` | `thread backtrace; dis -f` | Log + Exception info |

### 1.2 WinDbg Time Travel Debugging (TTD) Queries

TTD records deterministic instruction-level execution traces (`.run` files) on Windows, eliminating race-condition non-determinism during reverse engineering and crash root-cause analysis.

```text
# 1. Load symbols and seek to trace start / specific position
.symfix; .reload
!tt 0
!tt 5A:1B2

# 2. Query all calls to a specific NT API with arguments and return values
dx -g @$cursession.TTD.Calls("ntdll!NtCreateFile").Select(c => new {
    Time = c.TimeStart,
    Tid = c.ThreadId,
    Return = c.ReturnValue,
    FileHandle = c.Parameters[0]
})

# 3. Query every memory write to a target buffer range [0x210000, 0x210100)
dx -g @$cursession.TTD.Memory(0x210000, 0x210100, "w")

# 4. Step backward across a corrupted pointer to its originating write
g-
t-
```

### 1.3 GDB (`pwndbg` / `GEF`) Memory & Heap Inspection

```gdb
# Verify active binary mitigations and memory layout
checksec
vmmap

# Inspect stack frames, return addresses, and canary values
telescope $rsp 24
retaddr
canary

# Inspect glibc allocator state (requires debug symbols or matching libc)
heap
vis_heap_chunks 12
bins
tcachebins
fastbins
```

---

## 2. Dynamic Binary Instrumentation (`Frida`, `DynamoRIO`, `Intel Pin`, `Triton`)

DBI frameworks attach directly to instruction streams or function boundaries without recompiling the target binary.

### 2.1 Frida JavaScript Core Instrumentation Patterns

Frida supports Windows, Linux, macOS, Android, and iOS via V8/QuickJS runtime scripts. Keep hooks minimal inside hot paths to prevent timing distortion or thread starvation.

```javascript
'use strict';

// 1. Resolve export or base-relative offset deterministically
const mod = Process.getModuleByName('target.dll');
const targetAddr = mod.base.add(0x14A0);

// 2. Attach argument/return observer
Interceptor.attach(targetAddr, {
  onEnter(args) {
    this.bufPtr = args[0];
    this.bufLen = args[1].toInt32();
    // Bounded hexdump prevents flooding stdout on large allocations
    const viewLen = Math.min(Math.max(this.bufLen, 0), 64);
    if (viewLen > 0 && !this.bufPtr.isNull()) {
      send({
        event: 'decode_enter',
        tid: this.threadId,
        len: this.bufLen,
        preview: hexdump(this.bufPtr, { length: viewLen, ansi: false })
      });
    }
  },
  onLeave(retval) {
    send({ event: 'decode_leave', tid: this.threadId, ret: retval.toString() });
  }
});

// 3. Deterministic native function replacement for test-harness isolation
const stubFn = new NativeCallback((handle, infoClass, buf, len, retLen) => {
  return 0; // STATUS_SUCCESS
}, 'int', ['pointer', 'uint32', 'pointer', 'uint32', 'pointer']);
// Interceptor.replace(Module.getExportByName('ntdll.dll', 'NtQueryInformationProcess'), stubFn);

// 4. RPC exports for Python-driven headless orchestration
rpc.exports = {
  scanPattern(moduleName, hexPattern) {
    const m = Process.getModuleByName(moduleName);
    return Memory.scanSync(m.base, m.size, hexPattern).map(r => r.address.toString());
  },
  listExports(moduleName) {
    return Process.getModuleByName(moduleName)
      .enumerateExports()
      .slice(0, 200)
      .map(e => ({ name: e.name, addr: e.address.toString(), type: e.type }));
  },
  traceThread(tid, maxEvents) {
    let seen = 0;
    Stalker.follow(tid, {
      events: { call: true, ret: false, exec: false },
      onReceive(events) {
        const parsed = Stalker.parse(events, { annotate: false });
        seen += parsed.length;
        if (seen >= maxEvents) {
          Stalker.unfollow(tid);
          Stalker.flush();
        }
      }
    });
    return { status: 'following', tid };
  }
};
```

### 2.2 DynamoRIO (`drcov`), Intel Pin & Triton DBA

| Framework | Primary Use Case | Standard CLI Invocation | Output Artifact |
|---|---|---|---|
| **DynamoRIO (`drcov`)** | Low-overhead basic-block code coverage | `drrun -t drcov -- ./target input.bin` | `drcov.*.log` (imports directly into Lighthouse / Binary Ninja `bncov`) |
| **Intel Pin** | Fine-grained instruction & memory-access profiling | `pin -t MyPintool.so -- ./target` | Custom trace / call-count CSV or JSON |
| **Triton** | Dynamic binary analysis (DBA), taint tracking, symbolic AST lifting | Python API (`TritonContext`, `processing(Instruction)`) | Simplified symbolic AST & SMT queries |

```python
# Minimal Triton taint + symbolic lifting check on a single x86-64 slice
from triton import TritonContext, ARCH, Instruction, MemoryAccess, CPUSIZE

ctx = TritonContext(ARCH.X86_64)
ctx.setConcreteRegisterValue(ctx.registers.rdi, 0x1000)
ctx.taintMemory(MemoryAccess(0x1000, CPUSIZE.QWORD))

for addr, opcode in [(0x401000, b"\x48\x8b\x07"), (0x401003, b"\x48\x35\x5a\x5a\x00\x00")]:
    inst = Instruction(addr, opcode)
    ctx.processing(inst)
    print(hex(addr), inst, "tainted=", inst.isTainted())
```

---

## 3. Isolated CPU & OS Emulation (`Unicorn Engine`, `Qiling Framework`)

Emulation avoids live OS side effects and works cross-architecture (e.g., emulating ARM64 or MIPS routines on an x86-64 workstation). Always bound instruction count and wall-clock timeout so automated analysis scripts never hang.

### 3.1 Unicorn Engine: Self-Contained Decoder Routine Emulation

Use **Unicorn** when analyzing pure computational routines (string decoders, hash functions, checksum loops, crypto rounds) with minimal external library dependencies (`< 500–5,000` instructions).

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_SECOND_SCALE
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RAX

CODE_BASE  = 0x00400000
STACK_BASE = 0x00700000
DATA_BASE  = 0x00800000
PAGE_SIZE  = 0x10000

def emulate_decoder(code_bytes: bytes, encoded_buf: bytes) -> bytes:
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(CODE_BASE, PAGE_SIZE)
    mu.mem_map(STACK_BASE, PAGE_SIZE)
    mu.mem_map(DATA_BASE, PAGE_SIZE)

    mu.mem_write(CODE_BASE, code_bytes)
    mu.mem_write(DATA_BASE, encoded_buf)

    # SysV x86-64 ABI: RDI = buf ptr, RSI = length; push sentinel return address
    sentinel_ret = CODE_BASE + len(code_bytes)
    rsp = STACK_BASE + PAGE_SIZE - 0x100
    mu.mem_write(rsp, sentinel_ret.to_bytes(8, "little"))
    mu.reg_write(UC_X86_REG_RSP, rsp)
    mu.reg_write(UC_X86_REG_RDI, DATA_BASE)
    mu.reg_write(UC_X86_REG_RSI, len(encoded_buf))

    def on_unmapped(uc, access, address, size, value, user_data):
        raise RuntimeError(f"Unmapped memory access at 0x{address:x} (size={size})")

    mu.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)

    # Enforce strict timeout (2s) and instruction cap (50,000) to fail closed
    mu.emu_start(
        CODE_BASE,
        sentinel_ret,
        timeout=2 * UC_SECOND_SCALE,
        count=50_000,
    )
    return bytes(mu.mem_read(DATA_BASE, len(encoded_buf)))
```

Supported architecture pairings:
- x86-64: `Uc(UC_ARCH_X86, UC_MODE_64)`
- ARM64: `Uc(UC_ARCH_ARM64, UC_MODE_ARM)`
- ARM32 Thumb-2: `Uc(UC_ARCH_ARM, UC_MODE_THUMB)` (start address with `addr | 1`)
- MIPS32 LE: `Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 + UC_MODE_LITTLE_ENDIAN)`

### 3.2 Qiling Framework: OS-Level Syscall & API Emulation

Use **Qiling** when the target invokes OS loaders, file descriptors, registry queries, sockets, or Win32/POSIX APIs that Unicorn cannot satisfy alone.

```python
from qiling import Qiling
from qiling.const import QL_VERBOSE, QL_INTERCEPT

def on_virtual_alloc(ql: Qiling, address: int, params: dict):
    # Log runtime allocation requests during loader stage inspection
    print(f"[VirtualAlloc] addr=0x{params['lpAddress']:x} size=0x{params['dwSize']:x} prot=0x{params['flProtect']:x}")
    return None

def on_openat(ql: Qiling, dirfd: int, pathname: int, flags: int, mode: int):
    path_str = ql.os.utils.read_cstring(pathname)
    print(f"[openat] path={path_str!r} flags=0x{flags:x}")

# Windows PE example (requires matching rootfs with system DLL stubs)
# ql = Qiling(["sample.exe"], rootfs="rootfs/x8664_windows", verbose=QL_VERBOSE.OFF)
# ql.os.set_api("VirtualAlloc", on_virtual_alloc, QL_INTERCEPT.ENTER)
# ql.hook_address(lambda q: print("Reached OEP candidate"), 0x140001420)
# ql.run(timeout=5_000_000) # microseconds

# Linux ELF example
# ql = Qiling(["./target_elf"], rootfs="rootfs/x8664_linux", verbose=QL_VERBOSE.OFF)
# ql.os.set_syscall("openat", on_openat, QL_INTERCEPT.ENTER)
# ql.run(timeout=5_000_000)
```
---

## 4. Symbolic Execution & Path Constraints (`angr` + `claripy`)

Use symbolic execution to solve structured branch predicates, checksum verification conditions, or reachability queries on bounded slices (`< 2,000` basic blocks). Always replace heavy runtime routines (`strlen`, `strcmp`, `malloc`, cryptographic hashes) with concise `SimProcedure` stubs and cap step counts to prevent path explosion.

### 4.1 Bounded `angr` Exploration Pattern

```python
import angr
import claripy

def solve_path_constraints(
    binary_path: str,
    start_addr: int,
    find_addr: int,
    avoid_addrs: list[int],
    input_len: int = 32,
    max_steps: int = 400,
) -> bytes | None:
    """Models a fixed-length input buffer and solves branch predicates to find_addr."""
    proj = angr.Project(binary_path, auto_load_libs=False)

    # Symbolic input buffer constrained to printable ASCII bytes (0x20..0x7E)
    sym_buf = claripy.BVS("input_buf", 8 * input_len)
    buf_addr = 0x00600000

    state = proj.factory.blank_state(
        addr=start_addr,
        add_options={
            angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
            angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            angr.options.LAZY_SOLVES,
        },
    )
    state.memory.store(buf_addr, sym_buf)
    state.regs.rdi = buf_addr
    state.regs.rsi = input_len

    for i in range(input_len):
        byte_i = sym_buf.get_byte(i)
        state.solver.add(byte_i >= 0x20, byte_i <= 0x7E)

    # Hook library routines with fast symbolic summaries
    proj.hook_symbol("strlen", angr.SIM_PROCEDURES["libc"]["strlen"]())
    proj.hook_symbol("memcmp", angr.SIM_PROCEDURES["libc"]["memcmp"]())

    simgr = proj.factory.simulation_manager(state)
    simgr.use_technique(angr.exploration_techniques.DFS())

    for _ in range(max_steps):
        if simgr.found or not simgr.active:
            break
        simgr.step()
        simgr.move(from_stash="active", to_stash="found", filter_func=lambda s: s.addr == find_addr)
        simgr.move(from_stash="active", to_stash="avoid", filter_func=lambda s: s.addr in avoid_addrs)

    if not simgr.found:
        return None
    return simgr.found[0].solver.eval(sym_buf, cast_to=bytes)
```

### 4.2 Anti-Explosion Controls

| Bottleneck | Failure Mode | Mitigation Pattern |
|---|---|---|
| Unhooked `libc` / CRT | Solver enters deep internal locale/heap loops | Load with `auto_load_libs=False`; attach `SimProcedure` stubs for I/O and string ops |
| Unbounded loops on symbolic length | Exponential state fork per loop iteration | Constrain input length concretely; attach `LoopSeer(bound=N)` technique |
| Full-binary entry start | Thousands of CRT init branches before target | Start at `blank_state(addr=target_fn)` with pre-populated registers/stack |
| Symbolic memory index | Unconstrained address expressions slow Z3 | Use `angr.options.SYMBOLIC_WRITE_ADDRESSES` only when needed; add range bounds |
| Hanging solver calls | Single Z3 query stalls CI or agent turn | Enforce `max_steps`, wall-clock `timeout`, and `LAZY_SOLVES` |

---

## 5. Executable Mitigation & Control-Flow Surface Matrix

Always record binary hardening flags before triaging crashes or auditing indirect control-flow surfaces. Missing compiler mitigations directly affect severity scoring and shadow-stack / CFI coverage verification.

### 5.1 Binary Hardening Indicators (ELF, PE & Mach-O)

| Mitigation | ELF Indicator | PE (`OptionalHeader.DllCharacteristics` / Load Config) | Audit Verification Command |
|---|---|---|---|
| **NX / DEP** | `PT_GNU_STACK` without `PF_X` (`RW`) | `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (`0x0100`) | `readelf -l <elf> \| grep GNU_STACK` / `checksec --file=<elf>` |
| **ASLR / PIE** | `e_type == ET_DYN` (`0x03`) | `DYNAMIC_BASE` (`0x0040`) + `HIGH_ENTROPY_VA` (`0x0020`) | `readelf -h <elf>` / `dumpbin /headers <pe>` |
| **RELRO** | `PT_GNU_RELRO` + `DT_BIND_NOW` (Full) | N/A (see IAT read-only mapping & CFG) | `readelf -d <elf> \| grep BIND_NOW` |
| **Stack Canary** | Imported `__stack_chk_fail` / `__stack_chk_guard` | `/GS` (`__security_cookie` + `__security_check_cookie`) | `nm -D <elf> \| grep stack_chk` |
| **CFI / CFG** | Clang `-fsanitize=cfi` / Intel CET `ENDBR64` (`F3 0F 1E FA`) | `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`0x4000`) + `GuardFlags` | `dumpbin /loadconfig <pe>` / `readelf -n <elf>` |
| **Shadow Stack / PAC** | `GNU_PROPERTY_X86_FEATURE_1_SHSTK` / ARM64 `PACIASP` (`D503233F`) | `IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT` + CETCOMPAT | `objdump -d <bin> \| grep -E "endbr64\|paciasp"` |

### 5.2 Control-Flow Surface & Return-Sequence Auditing

When evaluating whether a binary compiled without CET shadow stacks or CFG exposes unintended indirect-branch sequences (for compiler-hardening audits and CFI policy verification), catalog executable instruction tails with static scanners:

```bash
# Audit executable segments for short indirect-branch / return sequences
ropper --file ./target_elf --nocolor --search "pop rdi; ret"
ropper --file ./target_elf --nocolor --type jop --depth 3

# Verify CFI / CET enforcement density across executable sections
ROPgadget --binary ./target_elf --depth 4 --nosys | head -n 40

# Fast Windows PE x64 instruction-sequence inventory (rp++)
rp-win-x64.exe -f target.dll -r 3 --unique > cfi_surface_inventory.txt
```

Audit checklist for CFI verification:
1. Confirm `ENDBR64` / `BTI` landing pads appear at valid indirect-call targets when CET/BTI is advertised in `.note.gnu.property`.
2. Verify `/GUARD:CF` binaries populate `GuardCFFunctionTable` and avoid executable writable (`RWX`) JIT or unpacked sections.
3. Flag non-PIE or missing `DYNAMIC_BASE` modules loaded into ASLR-enabled processes because fixed load bases undermine address-space randomization across the entire process.

---

## 6. Allocator Lifetime Triage & Coverage-Guided Fuzzing

Memory-lifetime defects (use-after-free, double-free, out-of-bounds slab writes) require exact allocator version attribution before interpreting heap metadata.

### 6.1 Heap Metadata & Lifetime Inspection Reference

| Allocator | Key Internal Structures | Inspection Commands | Version-Sensitive Integrity Checks |
|---|---|---|---|
| **glibc `ptmalloc2`** | `malloc_chunk` (`prev_size`, `size` with `A\|M\|P` low bits `0x4\|0x2\|0x1`, `fd`, `bk`) | `pwndbg`: `heap`, `bins`, `tcachebins`, `vis_heap_chunks` | glibc `>= 2.32` safe-linking obfuscates `fd` via `ptr ^ (pos >> 12)`; `tcache_entry->key` detects double-free |
| **Windows NT / LFH** | `_HEAP`, `_HEAP_ENTRY` (encoded via `Encoding` XOR key), `_LFH_HEAP` | `WinDbg`: `!heap -s`, `!heap -p -a <addr>`, `!heap -flt s <size>` | Page Heap (`gflags /p /enable target.exe /full`) places guard pages immediately after allocations to catch OOB/UAF deterministically |
| **Windows Segment Heap** | `_SEGMENT_HEAP`, `_HEAP_LFH_SUBSEGMENT`, `_HEAP_VS_CONTEXT` | `WinDbg`: `!heap -stat -h 0`, `dt ntdll!_SEGMENT_HEAP <addr>` | Used by UWP, system services, and modern Windows 10/11 processes; verify exact layout via PDB `dt` |

### 6.2 Sanitizer-Backed Diagnostics & Coverage-Guided Fuzzing

Rebuild from source with sanitizers whenever source or object files are available; otherwise use binary-only instrumentation (`AFL++` QEMU/Frida mode or `WinAFL` DynamoRIO mode).

```bash
# 1. LibFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer (source harness)
clang++ -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
    parser_fuzz_harness.cpp target_parser.cpp -o parser_fuzzer
./parser_fuzzer corpus/ -max_len=4096 -max_total_time=300

# 2. AFL++ binary-only fuzzing (QEMU mode -Q or Frida mode -O)
AFL_COMPCOV_LEVEL=2 afl-fuzz -i corpus/ -o out/ -Q -t 1000 -- ./target_bin @@
afl-fuzz -i corpus/ -o out/ -O -t 1000 -- ./target_bin @@

# 3. WinAFL persistent binary harness (Windows + DynamoRIO)
afl-fuzz.exe -i corpus\ -o out\ -D C:\DynamoRIO\bin64 -t 2000 -- \
    -coverage_module target.dll -target_module target.exe \
    -target_offset 0x1234 -fuzz_iterations 5000 -nargs 2 -- target.exe @@
```

Root-cause triage checklist for crash artifacts:
1. Reproduce with deterministic inputs and record the faulting instruction, memory address, and allocator state (`!analyze -v` or ASan shadow-byte report).
2. Minimize the crashing input (`afl-tmin -i crash.bin -o crash_min.bin -- ./target @@`) before opening a debugger session.
3. Classify lifetime failure cleanly: stack OOB, heap OOB read/write, temporal UAF (record both allocation and free call stacks via ASan or Page Heap `!heap -p -a`), or null-pointer dereference.

---

## 7. Engine Selection Decision Tree & Operational Pitfalls

Select the lightest execution or analysis backend that resolves the concrete engineering question without introducing unnecessary runtime overhead or solver state explosion.

```text
Need to analyze dynamic behavior or reachability?
 ├─ Pure computational slice (< 5,000 insns, no OS syscalls)?
 │   └─ Use Unicorn Engine (strict timeout + instruction count cap)
 ├─ Needs OS loader, filesystem, registry, or Win32/POSIX stubs?
 │   └─ Use Qiling Framework (matching rootfs + API/syscall hooks)
 ├─ Solving branch constraints, magic values, or input validation predicates?
 │   └─ Use angr + claripy (auto_load_libs=False, SimProcedure hooks, DFS + max_steps)
 ├─ Live multi-threaded app, GUI, network, or complex native runtime?
 │   ├─ Need deterministic backward trace? -> WinDbg TTD (.run)
 │   ├─ Need fast cross-platform API hooks or Stalker? -> Frida Interceptor / Stalker
 │   └─ Need basic-block coverage map for Ghidra/Binja? -> DynamoRIO drcov
 └─ Finding parser crashes / memory-lifetime bugs across untrusted inputs?
     └─ LibFuzzer + ASan/UBSan (source) or AFL++ (-Q/-O) / WinAFL (binary-only)
```

### Common Operational Pitfalls

| Pitfall | Root Cause | Remediation |
|---|---|---|
| Unbounded Unicorn / `angr` hangs | Missing `timeout` / `count` or unhooked loops | Always pass `timeout`, `count`, `max_steps`, and `LoopSeer` |
| Wrong heap chunk interpretation | Assuming old glibc or NT heap layouts across OS builds | Verify `ldd --version` or Windows build via `vertarget` + PDB `dt` first |
| Stale offsets after ASLR rebase | Recording raw virtual addresses instead of `module + RVA` | Normalize every finding to `module_name + RVA` and record image SHA-256 |
| Fuzzing harness covers only init code | Target process exits before reaching parser or lacks persistent mode | Isolate the decode routine offset (`-target_offset`) or build a LibFuzzer harness |
| Frida `Stalker` drops process throughput | Tracing every system library instead of target module range | Call `Stalker.exclude()` on OS libraries and follow only the worker thread ID |
