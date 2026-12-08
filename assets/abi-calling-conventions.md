# ABI, Calling Conventions & Syscall Reference

Verified register allocation, stack alignment, preservation rules, and system-call ABI tables for static disassembly, decompilation verification, and dynamic instrumentation.

---

## 1. x86 (32-bit IA-32)

| Convention | Integer / Pointer Args | Return Reg | Stack Cleanup | Callee-Saved | Caller-Saved (Volatile) | Stack Alignment | Notes |
|---|---|---|---|---|---|---|---|
| `cdecl` | Right-to-left on stack | `EAX` (`EDX:EAX` 64-bit), `ST(0)` FP | Caller | `EBX, ESI, EDI, EBP` | `EAX, ECX, EDX` | 4B (Win) / 16B (Linux GCC/macOS) | Supports variadic args. |
| `stdcall` | Right-to-left on stack | `EAX` (`EDX:EAX` 64-bit) | Callee (`ret imm16`) | `EBX, ESI, EDI, EBP` | `EAX, ECX, EDX` | 4B | Standard Win32 API (`WINAPI`). |
| `fastcall` (MSVC / GCC) | `ECX`, `EDX`, then right-to-left on stack | `EAX` (`EDX:EAX`) | Callee (`ret imm16`) | `EBX, ESI, EDI, EBP` | `EAX, ECX, EDX` | 4B | First two register-sized ints/ptrs in `ECX`, `EDX`. |
| `thiscall` (MSVC) | `ECX` = `this`, remaining right-to-left on stack | `EAX` (`EDX:EAX`) | Callee (Caller if variadic) | `EBX, ESI, EDI, EBP` | `EAX, ECX, EDX` | 4B | Default MSVC C++ non-static member functions. |
| `thiscall` (GCC / Itanium) | Identical to `cdecl` (`this` pushed last = first arg at `[ESP+4]`) | `EAX` (`EDX:EAX`) | Caller | `EBX, ESI, EDI, EBP` | `EAX, ECX, EDX` | 16B | Used on Linux/BSD 32-bit C++. |

### x86-32 Syscalls (Linux)
- **Instruction:** `int 0x80` (or `sysenter` via vDSO `__kernel_vsyscall`).
- **Syscall Number:** `EAX`.
- **Arguments (1–6):** `EBX`, `ECX`, `EDX`, `ESI`, `EDI`, `EBP`.
- **Return:** `EAX` (`-4095..-1` indicates `-errno`).

---

## 2. x86-64 (AMD64)

| ABI | Integer / Pointer Args | Float / SIMD Args | Return Regs | Callee-Saved (Non-Volatile) | Caller-Saved (Volatile) | Stack Alignment & Frame Notes |
|---|---|---|---|---|---|---|
| **Windows x64** (`Microsoft x64`) | `RCX, RDX, R8, R9`, then stack right-to-left | `XMM0..XMM3` (positional slot-matched with int regs) | `RAX` / `XMM0` | `RBX, RBP, RDI, RSI, RSP, R12..R15, XMM6..XMM15` | `RAX, RCX, RDX, R8..R11, XMM0..XMM5` | **16-byte aligned before `call`** (`RSP % 16 == 8` on callee entry). Caller MUST allocate **32-byte shadow space** (`[RSP+8..+39]` at entry). No red zone. |
| **System V AMD64** (Linux, macOS, BSD) | `RDI, RSI, RDX, RCX, R8, R9`, then stack right-to-left | `XMM0..XMM7` (`AL` = count of XMM regs for variadics) | `RAX, RDX` / `XMM0, XMM1` | `RBX, RBP, RSP, R12..R15` (all XMM volatile) | `RAX, RCX, RDX, RSI, RDI, R8..R11, XMM0..XMM15` | **16-byte aligned before `call`** (`RSP % 16 == 8` on callee entry). **128-byte red zone** below `RSP` in leaf functions (user mode only; disabled in kernel). |

### x86-64 Syscalls

| OS | Instruction | Syscall Number | Arguments (1–6) | Return | Clobbered by `syscall` |
|---|---|---|---|---|---|
| **Linux x86-64** | `syscall` | `RAX` | `RDI, RSI, RDX, R10, R8, R9` | `RAX` (`-4095..-1` = `-errno`) | `RCX` (saved RIP), `R11` (saved RFLAGS) |
| **macOS / Darwin x86-64** | `syscall` | `RAX` (`0x2000000 \| unix_num`; Mach traps `0x1000000 \| num`) | `RDI, RSI, RDX, R10, R8, R9` | `RAX` (CF=1 on error, `RAX` = errno) | `RCX`, `R11` |
| **Windows x64 (NT)** | `syscall` (via `ntdll.dll` stub) | `EAX` (SSN — version-dependent across Windows builds) | `R10` (copied from `RCX`), `RDX, R8, R9`, stack `[RSP+0x28..]` | `RAX` (`NTSTATUS`) | `RCX`, `R11` |

---

## 3. Go `ABIInternal` (Go 1.17+ Register ABI)

Legacy `ABI0` passes all arguments and return values on the stack. Modern Go (`ABIInternal`) passes arguments and multiple return values in registers:

| Arch | Integer Args & Returns | Float Args & Returns | Special Dedicated Registers | Stack / Frame Notes |
|---|---|---|---|---|
| **Go amd64** | `RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11` (9 regs) | `X0..X14` (15 regs) | `R14` = current goroutine `g`; `X15` = zero register; `R15` = GOT (when dynamically linked) | Callee prologue checks `RSP <= [R14+0x10]` (`stackguard0`) and calls `runtime.morestack_noctxt` to grow split stack. |
| **Go arm64** | `R0..R15` (16 regs) | `F0..F15` (16 regs) | `R28` = current goroutine `g`; `R27` = assembler temp; `R29` = FP; `R30` = LR | 16-byte stack alignment; caller allocates spill space for register args when needed. |

---

## 4. ARM64 / AArch64 (`AAPCS64`)

| Property | Linux / Android AAPCS64 | Apple Darwin (macOS / iOS) ARM64 | Windows ARM64 |
|---|---|---|---|
| **Integer / Pointer Args** | `X0..X7` (then stack) | `X0..X7` (variadic args always on stack!) | `X0..X7` (variadic args in regs/homing) |
| **Float / SIMD Args** | `V0..V7` (`Q0..Q7` / `D0..D7` / `S0..S7`) | `V0..V7` | `V0..V7` |
| **Return Registers** | `X0` (`X0:X1` 128-bit) / `V0..V3`; `X8` = indirect struct result ptr | Same (`X0..X1`, `X8`) | Same (`X0..X1`, `X8`) |
| **Callee-Saved** | `X19..X28`, `X29` (FP), `X30` (LR), `D8..D15` (lower 64 bits of `V8..V15`) | Same + `X18` reserved by OS | Same + `X18` reserved for TEB pointer |
| **Caller-Saved** | `X0..X15`, `X16..X17` (`IP0/IP1` intra-procedure scratch), `V0..V7`, `V16..V31` | Same | Same |
| **Stack Alignment** | **16-byte aligned** at all times (`SP` hardware-checked) | **16-byte aligned** + 128B red zone (user) | **16-byte aligned**, no red zone |
| **Syscall ABI** | `svc #0`; num in `X8`; args `X0..X5`; ret `X0` | `svc #0x80`; num in `X16` (positive=BSD, negative=Mach); args `X0..X5`; ret `X0` (C flag = error) | `svc #imm16` via `ntdll.dll` |

---

## 5. ARM32 / Thumb-2 (`AAPCS` / EABI)

| Property | Specification |
|---|---|
| **Integer / Pointer Args** | `R0..R3` (64-bit args aligned to even register pair `R0:R1` or `R2:R3`), remaining on stack. |
| **Float Args (Hard-Float `armhf`)** | `S0..S15` / `D0..D7` (VFP/NEON). Under `softfp`, floats pass in `R0..R3`. |
| **Return Registers** | `R0` (`R0:R1` for 64-bit); `S0`/`D0` under hard-float. |
| **Callee-Saved** | `R4..R11` (`R7` = Thumb FP / Linux syscall, `R11` = ARM FP), `D8..D15` (`S16..S31`). |
| **Caller-Saved** | `R0..R3`, `R12` (`IP`), `LR` (`R14` saved in prologue for non-leaf), `D0..D7`, `D16..D31`. |
| **Special Registers** | `R13` (`SP`, **8-byte aligned** at public call boundaries), `R14` (`LR`), `R15` (`PC`). |
| **ARM vs Thumb Mode** | Target address LSB `1` = Thumb/Thumb-2 (16/32-bit mixed instructions), LSB `0` = ARM (32-bit fixed). `BX`/`BLX` switches mode. |
| **Linux EABI Syscall** | `svc #0`; syscall number in `R7`; args `R0..R5`; return `R0`. |

---

## 6. MIPS32 (`O32` ABI)

| Property | Specification |
|---|---|
| **Integer / Pointer Args** | `$a0..$a3` (`$4..$7`), remaining on stack. Caller MUST reserve a **16-byte argument home area** (`0($sp)..12($sp)`) even when `<= 4` args. |
| **Float Args** | `$f12, $f14` (only if first 1–2 args are FP). |
| **Return Registers** | `$v0, $v1` (`$2, $3`); FP `$f0, $f2`. |
| **Callee-Saved** | `$s0..$s7` (`$16..$23`), `$fp`/`$s8` (`$30`), `$gp` (`$28`, PIC global pointer), `$sp` (`$29`), `$f20..$f30` (even). |
| **Caller-Saved** | `$t0..$t9` (`$8..$15, $24..$25`), `$a0..$a3`, `$v0..$v1`, `$ra` (`$31` saved in non-leaf). In PIC calls, `$t9` (`$25`) MUST hold target function entry address. |
| **Stack Alignment** | **8-byte aligned** at public interfaces. |
| **Linux O32 Syscall** | `syscall`; number in `$v0` (`4000 + nr`); args `$a0..$a3` + stack `16($sp), 20($sp)`; return `$v0` (`$a3 != 0` indicates error, `$v0` = errno). |

> **CRITICAL — MIPS Branch Delay Slot:** On classic MIPS32 (`MIPS I–V`, `MIPS32r1–r5`), the **single instruction immediately following every branch or jump (`jal`, `jalr`, `jr`, `beq`, `bne`, `j`) ALWAYS executes before control transfers to the target**. When reading disassembly or patching control flow, treat `(branch_instr + delay_slot_instr)` as an atomic pair — arguments (especially `$a0` or `$t9`) are routinely loaded inside the delay slot!

---

## 7. RISC-V (`RV32` / `RV64` Standard Calling Convention)

| Property | Specification |
|---|---|
| **Integer / Pointer Args** | `a0..a7` (`x10..x17`), remaining on stack. |
| **Float Args (F/D extensions)** | `fa0..fa7` (`f10..f17`). |
| **Return Registers** | `a0, a1` (`x10, x11`); FP `fa0, fa1`. |
| **Callee-Saved** | `s0/fp` (`x8`), `s1` (`x9`), `s2..s11` (`x18..x27`), `sp` (`x2`), `fs0..fs11` (`f8..f9, f18..f27`). |
| **Caller-Saved** | `ra` (`x1`), `t0..t6` (`x5..x7, x28..x31`), `a0..a7`, `ft0..ft11`, `fa0..fa7`. |
| **Fixed / Unallocatable** | `zero` (`x0`, hardwired 0), `gp` (`x3`, global pointer), `tp` (`x4`, thread pointer). |
| **Stack Alignment** | **16-byte aligned** (`RV32I/RV64I` standard ABI; 4-byte on embedded `RV32E`). |
| **Linux Syscall ABI** | `ecall`; syscall number in `a7` (`x17`); args `a0..a5` (`x10..x15`); return `a0` (`-4095..-1` = `-errno`). No branch delay slot. |
