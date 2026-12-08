# Code Virtualization & Control-Flow Recovery

> **Scope**: Reference specification for analyzing compiler-transformed Control-Flow Graphs (CFG), Control-Flow Flattening (CFF) & OLLVM passes, Mixed Boolean-Arithmetic (MBA) simplification, opaque predicate pruning, non-standard indirect dispatchers, and custom bytecode Virtual Machine (VM) lifting with Triton, angr, Miasm, Binary Ninja HLIL, and Ghidra P-Code.

## Table of Contents

1. [Signature & Transformation Matrix](#1-signature--transformation-matrix)
2. [Control-Flow Flattening (CFF) & OLLVM Pass Anatomy](#2-control-flow-flattening-cff--ollvm-pass-anatomy)
3. [Mixed Boolean-Arithmetic (MBA) & Opaque Predicate Verification](#3-mixed-boolean-arithmetic-mba--opaque-predicate-verification)
4. [Indirect Branches, Return-Address Dispatchers & Exception Steering](#4-indirect-branches-return-address-dispatchers--exception-steering)
5. [Bytecode VM Architecture (`VM_ENTER`, `VIP`, `VSP`, `VCONTEXT`)](#5-bytecode-vm-architecture-vm_enter-vip-vsp-vcontext)
6. [IR Lifting Playbooks (Triton, angr, Miasm, Binary Ninja, Ghidra)](#6-ir-lifting-playbooks-triton-angr-miasm-binary-ninja-ghidra)
7. [AI-Critical Decision Trees & Recovery Pitfalls](#7-ai-critical-decision-trees--recovery-pitfalls)

---

## 1. Signature & Transformation Matrix

Identify which transformation layer is present before selecting a static, symbolic, or dynamic recovery tool. Mixing heavyweight symbolic execution onto simple opaque branches wastes time, while reading flattened CFF pseudocode linearly causes misinterpretation.

| Disassembly / Decompiler Evidence | Transformation Family | Recommended Lifting Strategy |
|---|---|---|
| Single huge `while (1) { switch (state) { ... } }` dominating entire function; 32-bit random state constants (`0xA1B2C3D4`) | Control-Flow Flattening (`OLLVM -fla`, Hikari, Tigress) | Identify state variable -> extract real blocks -> resolve `(block, cond) -> next_state` via Binary Ninja MLIL / angr / Triton |
| Conditional branches testing algebraic tautologies (`(x*(x-1)) & 1 == 0`) with duplicated dead basic blocks | Bogus Control Flow (`OLLVM -bcf`) / Opaque Predicates | Query Z3 / angr SAT feasibility on branch predicate; prune unreachable edge |
| Dense bitwise chains (`(a ^ b) + 2*(a & b)`, `(~a & b) | (a & ~b)`) replacing simple arithmetic | Instruction Substitution (`OLLVM -sub`) / Linear & Polynomial MBA | Simplify via Triton `synthesize()`, IDA `D-810` / `GoMBA`, and prove equivalence in Z3 |
| Fragmented linear basic blocks connected by unconditional `jmp` chains | Basic Block Splitting (`OLLVM -split`) | Coalesce single-predecessor/single-successor blocks in IR (Ghidra/Binja auto-merges many; script residual jumps) |
| `call $+5; pop reg; add reg, imm; push reg; ret` or computed `jmp [table + idx*8]` | Stack / Return-Address & Indirect Jump Dispatchers | Resolve jump table statically via symbolic address slicing or record concrete targets dynamically |
| Deliberate `int 3`, `ud2`, `div 0`, or null dereference immediately inside VEH/SEH-protected function | Exception-Driven RIP Steering | Inspect registered VEH/SEH handler for `ContextRecord->Rip += delta` or lookup-table assignment |
| Function starts with `pushfq; push rax..r15; jmp vm_entry` into large handler table | Stack/Register Bytecode VM (VMProtect, CodeVirtualizer, Themida, custom) | First test black-box I/O & API tracing; if full logic required, trace `VIP`/`VSP` and lift handler semantics via Triton/Miasm |

---

## 2. Control-Flow Flattening (CFF) & OLLVM Pass Anatomy

Control-Flow Flattening replaces structured `if`/`else`/`while` CFG edges with a central dispatcher loop controlled by a synthetic **state variable** (`state_var`, kept in a register or stack slot).

### 2.1 Structural Anatomy of a Flattened Function

```text
                [ Function Prologue ]
                  state_var = INIT_CONST
                         │
                         ▼
         ┌───► [ Main Dispatcher ]  ◄──────────────────┐
         │       switch (state_var)                    │
         │       ├─ case S1 ─► [ Real Block A ]        │
         │       │               ... work ...          │
         │       │               state_var = cond ? S2 : S3
         │       │               jmp Pre-Dispatcher ───┘
         │       ├─ case S2 ─► [ Real Block B ]
         │       │               state_var = S4
         │       │               jmp Pre-Dispatcher ───┘
         │       └─ case S4 ─► [ Return / Epilogue ]
```

### 2.2 OLLVM Pass Fingerprints (`-fla`, `-bcf`, `-sub`, `-split`)

| OLLVM Pass Flag | Compiler IR Effect | Binary-Level Recognition Anchor |
|---|---|---|
| `-mllvm -fla` | Flattens function CFG into a `switch` (or binary-search `if/else` tree on large switch tables) over a 32-bit random state variable | High cyclomatic complexity with 1 dominant back-edge (`pre-dispatcher -> main dispatcher`); `cmov` instructions selecting next state constant (`cmovne eax, ecx`) |
| `-mllvm -bcf` | Clones basic blocks and guards original vs altered copies behind invariant predicates referencing global BSS integers (`x`, `y`) | Uninitialized `.bss` globals read without ever being written (`mov eax, [bss_x]; lea ecx, [rax-1]; imul eax, ecx; test al, 1`) |
| `-mllvm -sub` | Replaces binary operators (`+`, `-`, `^`, `&`, `|`) with equivalent bitwise/arithmetic identities | Expanded instruction count per scalar operation; constant masks and redundant `not`/`and`/`or` chains |
| `-mllvm -split` | Splits single basic blocks into N chained blocks linked by unconditional branches | Clusters of 2–4 instruction blocks ending in direct `jmp` |

### 2.3 Automated CFF Recovery Algorithm

1. **Locate the State Variable**: Find the variable compared inside the highest-in-degree dispatcher block (`main_dispatcher`) and written at the end of multiple predecessor blocks (`pre_dispatcher` inputs).
2. **Classify Basic Blocks**:
   - **Prologue**: Initializes `state_var` before first jump to `main_dispatcher`.
   - **Dispatcher / Sub-dispatchers**: Only compare `state_var` against constants and branch (zero side effects).
   - **Real Blocks**: Perform substantive computation, memory I/O, or calls, then assign the next `state_var` (either unconditionally or via `cmov`/conditional branch).
   - **Return Block**: Function epilogue (`ret`) that does not loop back to the dispatcher.
3. **Solve State Transitions**: For each real block $B_i$:
   - If $B_i$ assigns a single constant $S_k$, record direct edge $B_i \to \text{Block}(S_k)$.
   - If $B_i$ assigns `cond ? S_true : S_false` (often via `cmovcc` or two small setter blocks), record conditional edge `(B_i, cond) -> Block(S_true)` and `(B_i, !cond) -> Block(S_false)`.
4. **Patch or Lift CFG**: Either patch binary jumps directly (`bv.write()` in Binary Ninja / IDAPython, replacing dispatcher jumps with direct `jcc`/`jmp` and `nop`ing dead dispatcher blocks) or emit a reconstructed IR/LLVM function.

---

## 3. Mixed Boolean-Arithmetic (MBA) & Opaque Predicate Verification

### 3.1 Canonical Linear MBA Identities (BitVector Width $w$)

Never simplify MBA expressions mentally—bit-width overflow and two's complement sign bits introduce silent errors. Always verify every reduction with Z3 `prove()`.

| Expanded MBA Expression | Simplified Equivalent | Notes |
|---|---|---|
| `(a ^ b) + 2 * (a & b)` | `a + b` | Fundamental carry-adder identity (valid for all bit widths) |
| `(a | b) + (a & b)` | `a + b` | Equivalent bitwise decomposition of addition |
| `(a ^ b) - 2 * (~a & b)` | `a - b` | Exact two's complement subtraction identity |
| `(a ^ -b) + 2 * (a & -b)` | `a - b` | Variant using unary negation `-b` |
| `(a | b) - (a & b)` | `a ^ b` | Eliminates arithmetic ops back to single `xor` |
| `(~a & b) | (a & ~b)` | `a ^ b` | Pure Boolean expansion of XOR |
| `~(~a | ~b)` / `~(~a & ~b)` | `a & b` / `a | b` | De Morgan expansions |
| `-(~a) - 1` | `a` | Identity wrapper (`~a = -a - 1`) |

### 3.2 Opaque Predicate Signatures & SMT Feasibility Check

An **opaque predicate** evaluates to a constant (`True` or `False`) for all valid inputs, yet looks input-dependent to naive static analyzers:
- **Number-Theoretic Invariants**:
  - `(x * (x - 1)) % 2 == 0` -> **Always True** (product of two consecutive integers is always even).
  - `(x * (x + 1) * (x + 2)) % 6 == 0` -> **Always True**.
  - `(7 * y * y - 1) != x * x` -> **Always True** (no integer solutions mod 7).
  - `((y < 10) || ((x * (x - 1)) & 1 == 0))` -> **Always True** (classic OLLVM `-bcf` pattern).
- **Pointer / Environment Invariants**: Comparing a stack address against a heap pointer, or checking immutable flags (`GetCurrentProcessId() != 0`).

```python
from z3 import BitVec, BitVecVal, Not, Solver, unsat

def verify_mba_and_predicate() -> None:
    """Proves MBA equivalence and checks opaque predicate feasibility via Z3."""
    a, b, x = BitVec("a", 32), BitVec("b", 32), BitVec("x", 32)

    # 1. Prove MBA equivalence across ALL 2^64 input pairs (UNSAT on negation = proven)
    mba_expr = (a ^ b) + 2 * (a & b)
    candidate = a + b
    s1 = Solver()
    s1.add(mba_expr != candidate)
    assert s1.check() == unsat, "Counterexample found: expressions are NOT equivalent!"

    # 2. Check whether branch condition ((x * (x - 1)) & 1) != 0 is ever reachable
    opaque_false = ((x * (x - 1)) & BitVecVal(1, 32)) != BitVecVal(0, 32)
    s2 = Solver()
    s2.add(opaque_false)
    assert s2.check() == unsat, "Branch is actually reachable; do NOT prune!"
    print("OK: MBA identity proven and dead branch verified unsatisfiable.")
```

---

## 4. Indirect Branches, Return-Address Dispatchers & Exception Steering

### 4.1 Stack & Return-Address Dispatchers

Disassemblers assume `CALL` invokes a subroutine and `RET` returns to the caller. Non-standard control-flow builders break function boundary detection with stack-computed transfers:

```nasm
; Pattern 1: Position-independent return-address trampoline (breaks static CFG)
call    $+5                     ; E8 00 00 00 00 -> pushes next RIP onto stack
pop     rax                     ; RAX = current RIP
add     rax, 0x1F               ; compute real target address
push    rax
ret                             ; transfers control without jmp instruction

; Pattern 2: Split 64-bit immediate return target
push    0x00401234              ; low 32 bits
mov     dword ptr [rsp+4], 0x01 ; high 32 bits -> [rsp] = 0x0000000100401234
ret                             ; indirect jump to 0x100401234
```

### 4.2 Indirect / Computed Jump Tables

Computed branches (`jmp rax`, `jmp qword ptr [r12 + rcx*8]`) with encrypted or offset-encoded jump tables (`base + table[idx] ^ key`) prevent static recursive-descent tools from finding switch targets.
- **Static Recovery**: Slice backwards from the indirect target register (`rax`) in Binary Ninja MLIL or Ghidra P-Code to recover the table base, index bounds, and decode formula, then create explicit xrefs/switch targets via script.
- **Dynamic Recovery**: Trace concrete `(src_rip, dst_rip)` pairs under `Intel Pin`, `DynamoRIO`, `Frida Stalker`, or `x64dbg` trace logs and import observed edges back into the disassembler database.

### 4.3 Exception-Driven RIP Steering (VEH / SEH)

Control flow can transfer across non-contiguous handlers without a single `jmp` or `call`:
1. Function registers a Vectored Exception Handler (`AddVectoredExceptionHandler(1, handler)`) or frame SEH handler.
2. Main body executes a deliberate faulting instruction (`ud2` `0F 0B`, `int 3` `CC`, `idiv zero`, or write to `0x00000000`).
3. Inside `handler(PEXCEPTION_POINTERS info)`, the handler reads `info->ExceptionRecord->ExceptionAddress`, indexes a static dispatch table (or decrypts a delta using `ExceptionCode`), writes the next target address directly into `info->ContextRecord->Rip` (x64) or `Eip` (x86), and returns `EXCEPTION_CONTINUE_EXECUTION` (`-1`).
4. **Analysis Rule**: Whenever a function ends abruptly at `ud2` or `div zero` with no subsequent error path, locate all `AddVectoredExceptionHandler` / `.pdata` `LanguageHandler` functions and dump the `(fault_rva -> target_rva)` mapping table.

---

## 5. Bytecode VM Architecture (`VM_ENTER`, `VIP`, `VSP`, `VCONTEXT`)

Custom bytecode virtualizers compile native machine code into an internal ISA executed by an embedded interpreter loop. Understanding the four canonical VM components prevents getting lost inside handler boilerplate.

### 5.1 Core VM State & Execution Lifecycle

```text
Native Caller
  │
  ▼
[ VM_ENTER Stub ]
  ├─ Push all native GP registers (RAX..R15) + EFLAGS onto stack / VCONTEXT struct
  ├─ Initialize VIP (Virtual Instruction Pointer) <- bytecode stream address
  ├─ Initialize VSP (Virtual Stack Pointer)       <- virtual operand stack
  └─ Initialize rolling decryption key (optional, e.g., RBL/RBX key register)
  │
  ▼
[ Fetch - Decode - Dispatch Loop ]  ◄───────────────────────┐
  ├─ 1. Fetch:   raw_op = *VIP; VIP += stride (forward or backward)
  ├─ 2. Decrypt: op = transform(raw_op, rolling_key); update(rolling_key)
  ├─ 3. Dispatch: jmp Handlers[op]  (or direct-threaded inline handler jump)
  │
  ▼
[ VM Handler (e.g., vADD64, vLOAD, vSTORE, vNOR, vPUSH_IMM, vJMP) ]
  ├─ Pop operands from [VSP] (or VCONTEXT register slots)
  ├─ Execute semantic op (often wrapped in MBA / dead ops)
  ├─ Push result + native EFLAGS onto [VSP]
  └─ Jump back to Fetch-Decode-Dispatch (or inline next fetch) ──┘
  │
  ▼
[ VM_EXIT Stub ]
  └─ Pop restored native EFLAGS + GP registers from VCONTEXT -> JMP/RET to native code
```

### 5.2 Stack-Machine vs Register-Machine VM Characteristics

| VM Architecture | Typical Examples | Operand Storage | Semantic Recovery Hint |
|---|---|---|---|
| **Stack-Based VM** | VMProtect v2/v3, simple custom VMs | Operands live on `[VSP]`; temporary scratch slots in `VCONTEXT` (`[rbp+offset]`) | Track `VSP` delta (`+8`/`-8`) per handler; VMProtect heavily uses `vNOR` (`~(a | b)`) to synthesize `NOT`, `AND`, `OR`, `XOR` |
| **Register-Based VM** | Themida/CodeVirtualizer (`RISC`/`Fish`/`Tiger`/`Eagle`), Lua-like custom VMs | Fixed array of virtual registers (`vReg[0..N]`) indexed by operand byte in bytecode stream | Identify `VCONTEXT` base register (`rbp`/`r14`) and map struct offsets to `vReg0..vRegK` |
| **Direct-Threaded Dispatch** | VMProtect v3, modern mutating VMs | No single central dispatcher block; every handler appends its own inlined fetch-decrypt-`jmp reg` epilogue | Identify handlers by grouping basic blocks ending in indirect `jmp reg` reading from the `VIP` register |

### 5.3 Direct-Threaded Stack-VM Handler Disassembly Anatomy

```nasm
; Typical direct-threaded stack-VM handler (e.g., vADD64 + rolling VIP key decode)
; Register roles: RSI = VIP (bytecode stream), RBP = VSP (virtual stack), RDI = VCONTEXT, BL = rolling key
mov     rax, [rbp]              ; pop operand 1 from VSP
mov     rcx, [rbp + 8]          ; pop operand 2 from VSP
add     rax, rcx                ; semantic operation: 64-bit addition
pushfq                          ; capture native CPU flags
pop     qword ptr [rbp]         ; store EFLAGS onto virtual stack
mov     [rbp + 8], rax          ; store result onto virtual stack

; Inline Fetch-Decode-Dispatch epilogue (no central switch loop):
movzx   eax, byte ptr [rsi]     ; fetch next encrypted opcode byte from [VIP]
inc     rsi                     ; advance VIP (some VMs decrement VIP backward!)
xor     al, bl                  ; decrypt opcode with rolling key in BL
ror     al, 3                   ; byte permutation
add     bl, al                  ; update rolling key deterministically
mov     rdx, [r12 + rax*8]      ; index HandlerTable[decoded_opcode]
jmp     rdx                     ; direct-threaded jump to next VM handler
```

---

## 6. IR Lifting Playbooks (Triton, angr, Miasm, Binary Ninja, Ghidra)

### 6.1 Triton: Symbolic Trace Lifting & MBA Oracle Synthesis

Triton excels at symbolic execution over a **concrete execution trace** (collected via Pin, DynamoRIO, Frida Stalker, or x64dbg), slicing away dead dispatcher/handler instructions and synthesizing simplified expressions for MBA blocks.

```python
from triton import ARCH, Instruction, MODE, TritonContext

def lift_trace_slice(trace_ops: list[tuple[int, bytes]], target_reg_name: str):
    """Symbolically executes a concrete trace slice and simplifies the target AST."""
    ctx = TritonContext(ARCH.X86_64)
    ctx.setMode(MODE.ALIGNED_MEMORY, True)
    ctx.setMode(MODE.AST_OPTIMIZATIONS, True)
    ctx.setMode(MODE.CONSTANT_FOLDING, True)

    # Symbolize function input registers (Win64 ABI: RCX, RDX)
    ctx.symbolizeRegister(ctx.registers.rcx, "arg0")
    ctx.symbolizeRegister(ctx.registers.rdx, "arg1")

    for addr, raw_bytes in trace_ops:
        inst = Instruction(addr, raw_bytes)
        ctx.processing(inst)

    ast_ctx = ctx.getAstContext()
    reg_ast = ctx.getRegisterAst(getattr(ctx.registers, target_reg_name))
    # Remove dead expressions and apply Triton's MBA oracle synthesis
    simplified = ctx.simplify(reg_ast, solver=True)
    synthesized = ctx.synthesize(simplified)
    return synthesized if synthesized is not None else simplified
```

### 6.2 angr: CFG & VEX IR Block Inspection

```python
import angr

proj = angr.Project("target.bin", auto_load_libs=False)
cfg = proj.analyses.CFGFast(normalize=True)
block = proj.factory.block(0x401200)
block.vex.pp()  # Inspect lifted VEX SSA statements for state-variable writes

# Symbolic step from a single CFF real block to recover next_state value
state = proj.factory.blank_state(addr=0x401200)
simgr = proj.factory.simulation_manager(state)
simgr.step()
for succ in simgr.active:
    print(hex(succ.addr), succ.solver.eval_upto(succ.regs.eax, 4))
```

### 6.3 Miasm: IR Lifting, Dead-Code Removal & Z3 Translation

```python
from miasm.analysis.machine import Machine
from miasm.expression.simplifications import expr_simp
from miasm.ir.translators.z3_ir import TranslatorZ3

machine = Machine("x86_64")
# Typical pipeline: disassemble basic block -> lift to Miasm IR ->
# apply DeadRemoval / SimplifyPass -> expr_simp(expr) -> TranslatorZ3().from_expr(expr)
```

### 6.4 Binary Ninja (MLIL/HLIL) & Ghidra (P-Code) Automation

- **Binary Ninja (`MODeflattener` / Custom MLIL Script)**:
  - Query `func.mlil` for `MediumLevelILOperation.MLIL_SET_VAR` targeting the CFF `state_var`.
  - Resolve `(source_block, condition, next_state_const)` tuples across SSA form (`func.mlil.ssa_form`).
  - Rewrite patched control-flow edges cleanly with `bv.write(patch_addr, asm_bytes)` and `bv.update_analysis_and_wait()`.

```python
# Binary Ninja Python API: enumerate all constant assignments to a CFF state variable in MLIL
from binaryninja import MediumLevelILOperation

def find_cff_state_writes(func, state_var_name: str) -> list[tuple[int, int]]:
    """Returns (instruction_addr, next_state_constant) pairs for a flattened function."""
    edges: list[tuple[int, int]] = []
    for block in func.mlil:
        for insn in block:
            if insn.operation == MediumLevelILOperation.MLIL_SET_VAR:
                if insn.dest.name == state_var_name and insn.src.operation == MediumLevelILOperation.MLIL_CONST:
                    edges.append((insn.address, insn.src.constant))
    return edges
```

- **Ghidra (`DecompInterface` / `HighFunction` P-Code)**:
  - Inspect `PcodeOp.CBRANCH` and `PcodeOp.BRANCHIND` inside `HighFunction.getPcodeOps()` to locate dispatcher switches and indirect jump expressions.
  - Use `PcodeInjectLibrary` or a headless `GhidraScript` to normalize custom opaque predicates or attach resolved indirect jump targets (`ReferenceManager.addMemoryReference(..., RefType.COMPUTED_JUMP)`).

```python
# Ghidra Python (Jython/PyGhidra): inspect PcodeOp.BRANCHIND and CBRANCH targets in HighFunction
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.pcode import PcodeOp

def list_indirect_and_branch_pcode(program, func):
    """Logs BRANCHIND and CBRANCH P-Code ops inside a target function."""
    ifc = DecompInterface()
    ifc.openProgram(program)
    res = ifc.decompileFunction(func, 30, monitor)
    high = res.getHighFunction()
    for op in high.getPcodeOps():
        if op.getOpcode() in (PcodeOp.BRANCHIND, PcodeOp.CBRANCH):
            print(op.getSeqnum().getTarget(), op.getMnemonic(), [str(op.getInput(i)) for i in range(op.getNumInputs())])
```

- **IDA Pro Microcode Optimizers**:
  - **`D-810`**: Hooks Hex-Rays microcode maturity levels (`MMAT_PREOPTIMIZED`, `MMAT_LOCOPT`, `MMAT_GLBOPT1`) to fold OLLVM MBA patterns, opaque predicates, and CFF dispatchers natively inside the decompiler view.
  - **`GoMBA`**: Automated linear and polynomial MBA simplification integrated into Hex-Rays microcode.

---

## 7. AI-Critical Decision Trees & Recovery Pitfalls

```text
[Heavily transformed or virtualized function encountered]
 ├── Step 1: Ask the Scope Question FIRST
 │     └─ Do you only need to know WHAT the function outputs or which APIs it calls?
 │          ├─ YES -> Perform Grey-Box / Black-Box Dynamic Tracing FIRST:
 │          │         Hook VM_ENTER / VM_EXIT (log VCONTEXT inputs & outputs) +
 │          │         trace all external OS/library calls via Frida/debugger (10x faster!)
 │          └─ NO  -> Full algorithmic recovery required -> Proceed to Step 2
 ├── Step 2: Classify Transformation Layer
 │     ├─ OLLVM CFF (-fla) -> Locate state_var -> map real blocks -> resolve transitions via
 │     │                      Binja MLIL / angr / D-810 (never read switch cases linearly)
 │     ├─ MBA / Opaque Predicates -> Simplify with Triton synthesize() / D-810 / GoMBA
 │     │                             -> MANDATORY Z3 equivalence proof before trusting reduction
 │     └─ Custom Bytecode VM -> Capture concrete trace (Pin/DynamoRIO/Frida Stalker)
 │                              -> Identify VIP, VSP, VCONTEXT, and handler boundaries
 │                              -> Lift trace slice in Triton/Miasm to SSA IR
 └── Step 3: Validate Reconstructed Semantics
       └─ Run differential test comparing original binary output against lifted/simplified
          function across >= 10 boundary inputs (0, -1, INT_MAX, edge branches).
```

### 7.1 Common CFG & Virtualization Pitfalls

1. **Reading flattened CFF pseudocode top-to-bottom**: Switch cases appear in randomized order, making manual reading error-prone. Always build the `(state_const -> real_block -> next_state)` transition map programmatically first.
2. **Building a full VM devirtualizer prematurely**: Many engineering questions (e.g., recovering a derived key, network endpoint, or validation flag) are answered in minutes by logging `VM_ENTER`/`VM_EXIT` register states and outbound Win32/libc calls. Reserve full handler lifting for proprietary algorithms that never cross an external boundary.
3. **Hand-simplifying MBA without Z3 proof**: A single misplaced mask or signed/unsigned difference silently breaks equivalence on negative or high-bit inputs. Always prove `Solver.add(orig != simplified) == unsat`.
4. **Assuming every indirect `jmp` is a single central VM dispatcher**: Direct-threaded VMs (including VMProtect v3) inline fetch-decode-dispatch at the bottom of *every* handler. Identify the `VIP` register (updated monotonically by small strides) rather than searching for one switch table.
5. **Forgetting symbolic path explosion in `angr`**: Running unconstrained `angr` exploration across a VM interpreter loop explodes state count exponentially. Always execute **concolically** over a captured concrete trace (using Triton or constrained angr tracing) and slice only the instructions that influence the output registers.
