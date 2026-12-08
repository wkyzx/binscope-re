# Firmware, Embedded & Non-x86 ISA Analysis

> **Scope**: Reference specification for embedded flash container and filesystem extraction (`SquashFS`, `JFFS2`, `UBI`/`UBIFS`, `CPIO`, `U-Boot` uImage/FIT, UEFI SPI volumes), cross-architecture ABI and instruction idioms (**ARM64/AArch64**, **ARM32/Thumb-2**, **MIPS32 O32**, **RISC-V RV32/RV64**), bare-metal base-address and CMSIS-SVD MMIO recovery, and `QEMU` + `gdb-multiarch` emulation workflows.

## Table of Contents

1. [Firmware Container, Compression & Filesystem Extraction](#1-firmware-container-compression--filesystem-extraction)
2. [Non-x86 ISA Calling Conventions & Instruction Idioms](#2-non-x86-isa-calling-conventions--instruction-idioms)
3. [MIPS Branch Delay Slots & ARM/Thumb Interworking Verification](#3-mips-branch-delay-slots--armthumb-interworking-verification)
4. [Bare-Metal Endianness, Base-Address & Vector-Table Recovery](#4-bare-metal-endianness-base-address--vector-table-recovery)
5. [CMSIS-SVD & Cortex-M MMIO Peripheral Mapping](#5-cmsis-svd--cortex-m-mmio-peripheral-mapping)
6. [QEMU User-Mode, Full-System Emulation & `gdb-multiarch` Workflows](#6-qemu-user-mode-full-system-emulation--gdb-multiarch-workflows)
7. [AI Decision Trees & Common Analysis Pitfalls](#7-ai-decision-trees--common-analysis-pitfalls)

---

## 1. Firmware Container, Compression & Filesystem Extraction

Embedded firmware updates and SPI/NAND flash dumps typically concatenate a bootloader, device tree, compressed kernel, and one or more read-only or flash-aware root filesystems inside a single flat binary without standard OS partition headers.

### 1.1 Firmware Container & Filesystem Magic Reference

| Format / Layer | Magic Bytes (Hex / ASCII) | Endianness / Offset Notes | Primary Extraction Utility |
|---|---|---|---|
| **SquashFS (Little-Endian)** | `68 73 71 73` (`hsqs`) | Standard LE SquashFS 3.x / 4.x | `unsquashfs -d squashfs-root img.sqsh` |
| **SquashFS (Big-Endian)** | `73 71 73 68` (`sqsh`) | Common on MIPS-BE router firmware | `unsquashfs` / `sasquatch` |
| **SquashFS (Vendor LZMA)** | `73 68 73 71` (`shsq`) / `71 73 68 73` (`qshs`) | Non-standard vendor LZMA/XZ headers | `sasquatch -d squashfs-root img.sqsh` |
| **JFFS2 Node** | `85 19` (LE) / `19 85` (BE) (`0x1985`) | Repeated per inode/dirent across NOR flash | `jefferson rootfs.jffs2 -d jffs2-root` |
| **UBI Erase-Counter Header** | `55 42 49 23` (`UBI#`) | NAND flash volume container wrapping UBIFS | `ubireader_extract_images` / `ubireader_extract_files` |
| **UBIFS Superblock** | `31 18 10 06` (`0x06101831` LE) | Inside UBI volume (`PEB`/`LEB` mapped) | `ubireader_extract_files image.ubi` |
| **U-Boot Legacy `uImage`** | `27 05 19 56` (`0x27051956` BE) | 64-byte header: CRC32, load addr, entry point, size, OS/arch/compression | `dumpimage -l uImage` / `dd bs=64 skip=1` |
| **FIT / Flattened Device Tree** | `D0 0D FE ED` (`0xD00DFEED` BE) | FDT/DTB blob and U-Boot FIT multi-image container | `dtc -I dtb -O dts` / `dumpimage -l fit.itb` |
| **CPIO (`newc` initramfs)** | `30 37 30 37 30 31` (`070701`) | Linux `initramfs` rootfs inside decompressed kernel | `cpio -idmv --no-absolute-filenames < initrd.cpio` |
| **UEFI Firmware Volume** | `5F 46 56 48` (`_FVH`) at `+0x28` | SPI BIOS/UEFI capsule / flash descriptor (`5A A5 F0 0F`) | `UEFIExtract` / `uefi-firmware-parser` |
| **GZIP Stream** | `1F 8B 08` | Standard RFC 1952 stream (`gzip -d`) | `gzip -dc` / `unblob` |
| **XZ Stream** | `FD 37 7A 58 5A 00` (`\xFD7zXZ\x00`) | LZMA2 container (`xz -d`) | `xz -dc` / `unblob` |
| **Raw LZMA** | `5D 00 00 80` (or `5D 00 00 <dict>`) | Legacy raw LZMA stream without wrapper | `lzma -dc` / `unblob` |

### 1.2 Entropy Profiling & Extraction CLI Pipeline

Always check entropy **before** carving so you do not waste cycles carving random byte collisions inside an encrypted firmware image:

```bash
# 1. Entropy check first: flat ~0.99-1.00 (7.95-8.00 bits/byte) across the whole image = encrypted
#    Distinct plateaus (~0.85-0.98) separated by low-entropy headers/padding = compressed partitions
python scripts/bin_triage.py firmware.bin --json > ./analysis_work/fw_triage.json
binwalk -E --save firmware.bin

# 2. Modern high-accuracy recursive extraction (preferred over legacy binwalk for complex containers)
unblob -e ./analysis_work/unblob_out/ firmware.bin

# 3. Classic signature scan & recursive extraction (binwalk v2/v3)
binwalk -eM --directory=./analysis_work/binwalk_out/ firmware.bin

# 4. Direct filesystem extraction when carving raw partitions
unsquashfs -d ./analysis_work/squashfs-root partition.sqsh
# Fallback for non-standard vendor SquashFS variants:
sasquatch -d ./analysis_work/squashfs-root partition.sqsh
jefferson rootfs.jffs2 -d ./analysis_work/jffs2-root
ubireader_extract_files -o ./analysis_work/ubi-root flash_nand.ubi
```

> **NAND OOB / Spare-Area Note**: Raw NAND dumps often include Out-Of-Band (OOB) ECC bytes every `2048 + 64` or `4096 + 128` bytes. If `UBI#` or `hsqs` signatures appear at irregular strides or decompression fails with CRC errors, strip OOB spare pages first before running `unblob` or `ubireader`:

```python
#!/usr/bin/env python3
"""Strips fixed-stride NAND OOB spare bytes (e.g., page=2048, oob=64) from a raw flash dump."""
import sys

in_path, out_path = sys.argv[1], sys.argv[2]
page_sz, oob_sz = int(sys.argv[3]), int(sys.argv[4])
stride = page_sz + oob_sz
pages = 0
with open(in_path, "rb") as src, open(out_path, "wb") as dst:
    while chunk := src.read(stride):
        dst.write(chunk[:page_sz])
        pages += 1
print(f"OK stripped OOB across {pages} pages ({page_sz}+{oob_sz})")
```

### 1.3 U-Boot Legacy `uImage` 64-Byte Header Layout (Big-Endian)

| Offset | Size | Field | Analytical Relevance |
|---|---|---|---|
| `0x00` | 4 B | `ih_magic` | `0x27051956` (`IH_MAGIC`) |
| `0x04` | 4 B | `ih_hcrc` | CRC32 of the 64-byte header (computed with `ih_hcrc = 0`) |
| `0x08` | 4 B | `ih_time` | POSIX build timestamp (helps match exact SDK/toolchain era) |
| `0x0C` | 4 B | `ih_size` | Payload byte length immediately following offset `0x40` |
| `0x10` | 4 B | `ih_load` | Exact RAM load address — critical base-address anchor for raw kernels |
| `0x14` | 4 B | `ih_ep` | Exact execution entry point VA |
| `0x18` | 4 B | `ih_dcrc` | Payload CRC32 for extraction integrity verification |
| `0x1C` | 4 B | `ih_os`, `ih_arch`, `ih_type`, `ih_comp` | 1 byte each: OS (`5`=Linux), Arch (`2`=ARM, `5`=MIPS, `22`=ARM64, `26`=RISC-V), Type (`2`=Kernel), Compression (`0`=none, `1`=gzip, `3`=lzma) |
| `0x20` | 32 B | `ih_name` | Null-terminated ASCII image name (e.g., `Linux-5.10.110`) |

---

## 2. Non-x86 ISA Calling Conventions & Instruction Idioms

Cross-architecture disassembly requires strict adherence to each ISA's register allocation, PC-relative addressing pattern, and link-register preservation rules. Cross-reference [`assets/abi-calling-conventions.md`](../assets/abi-calling-conventions.md) whenever auditing register flow.

### 2.1 Complete Cross-ISA ABI Comparison Table

| Property | ARM64 (`AAPCS64`) | ARM32 / Thumb-2 (`AAPCS`) | MIPS32 (`O32`) | RISC-V (`RV32I` / `RV64I`) |
|---|---|---|---|---|
| **Instruction Width** | Fixed 32-bit | 32-bit (ARM) or 16/32-bit mixed (Thumb-2) | Fixed 32-bit (16/32 in microMIPS/MIPS16) | 32-bit standard + 16-bit `RVC` compressed |
| **Integer Args** | `X0–X7` (`W0–W7` 32-bit) | `R0–R3` (64-bit aligned to even pair) | `$a0–$a3` (`$4–$7`) + 16 B stack home | `a0–a7` (`x10–x17`) |
| **Return Registers** | `X0` (`X0:X1`), `X8` indirect struct ptr | `R0` (`R0:R1`) | `$v0–$v1` (`$2–$3`) | `a0–a1` (`x10–x11`) |
| **Callee-Saved** | `X19–X28`, `X29` (FP), `X30` (LR) | `R4–R11` (`R7` Thumb FP / `R11` ARM FP) | `$s0–$s7`, `$fp` (`$s8`), `$gp`, `$sp` | `s0/fp` (`x8`), `s1` (`x9`), `s2–s11` (`x18–x27`) |
| **Stack / Link Reg** | `SP` (16-byte aligned), `X30` (`LR`) | `R13` (`SP`, 8-byte aligned), `R14` (`LR`), `R15` (`PC`) | `$sp` (`$29`, 8-byte aligned), `$ra` (`$31`) | `sp` (`x2`, 16-byte aligned), `ra` (`x1`) |
| **PIC / Global Base** | `ADRP Xd, page` + `ADD/LDR [Xd, #off]` | PC-relative literal pool `LDR Rn, [PC, #imm]` | `$gp` (`$28`) + `$t9` (`$25`) callee entry | `AUIPC rd, imm` + `ADDI/LD rd, imm(rd)`; `gp` (`x3`) |
| **Linux Syscall** | `svc #0`; num `X8`; args `X0–X5`; ret `X0` | `svc #0`; num `R7`; args `R0–R5`; ret `R0` | `syscall`; num `$v0` (`4000+nr`); err `$a3!=0` | `ecall`; num `a7`; args `a0–a5`; ret `a0` |

### 2.2 ARM64 (AArch64) & ARM32 / Thumb-2 Idioms

- **ARM64 PC-Relative 4 GiB Addressing (`ADRP` + `ADD`/`LDR`)**:
  ```asm
  adrp x0, #0x412000        ; x0 = (PC & ~0xFFF) + page_offset
  add  x0, x0, #0x348       ; x0 = 0x412348 (pointer to .rodata string or global)
  ldr  x1, [x0, #0x10]      ; direct page-relative load without separate add
  ```
- **ARM64 Pointer Authentication (PAC) & Branch Target Identification (BTI)** on ARMv8.3-A / v8.5-A+:
  - Function prologues begin with `bti c` (valid indirect call landing pad) and `paciasp` (signs `X30`/`LR` using `SP` as context before `stp x29, x30, [sp, #-0x20]!`).
  - Function epilogues execute `autiasp` followed by `ret` (or fused `retaa`). On older CPUs without PAC/BTI, these execute in the HINT opcode space as `NOP`s; do not misread them as obfuscated padding.
- **ARM32 / Thumb-2 Literal-Pool Loading & Epilogue Return**:
  ```asm
  ; Thumb-2 prologue + PC-relative literal pool load (PC reads current_addr + 4, aligned down to 4 bytes)
  push {r4-r7, lr}          ; save callee-saved registers and return address
  ldr  r0, [pc, #0x1c]      ; load 32-bit constant/MMIO base from nearby literal pool
  blx  r3                   ; indirect call (target LSB=1 stays Thumb, LSB=0 switches to ARM)
  pop  {r4-r7, pc}          ; pop saved LR directly into PC (interworking return)
  ```

### 2.3 RISC-V (`RV32I` / `RV64I`) Idioms & `RVC` Compression

- **Zero Register (`x0`/`zero`)**: Hardwired to `0`; `mv rd, rs` is pseudo-instruction `addi rd, rs, 0`, `nop` is `addi x0, x0, 0`, and `ret` is `jalr x0, 0(x1)`.
- **PC-Relative Addressing (`AUIPC` + `ADDI`/`LD`)**:
  ```asm
  auipc a0, 0x10            ; a0 = PC + (0x10 << 12)
  addi  a0, a0, -0x120      ; a0 = exact symbol address (signed 12-bit offset)
  ```
- **Compressed 16-bit `RVC` Instructions**: Binaries compiled with `rv32gc` / `rv64gc` intermix 16-bit (`c.mv`, `c.li`, `c.lwsp`, `c.jr`) and 32-bit instructions on 2-byte boundaries. Always verify the ELF `e_flags` (`EF_RISCV_RVC = 0x0001`) so the disassembler enables compressed instruction decoding.

---

## 3. MIPS Branch Delay Slots & ARM/Thumb Interworking Verification

Two architectural quirks cause the majority of static-analysis errors on embedded firmware: **MIPS branch delay slots** and **ARM32/Thumb-2 LSB mode switching**.

### 3.1 CRITICAL — MIPS32 Branch Delay Slot Semantics

On classic MIPS (`MIPS I–V`, `MIPS32r1–r5`), **the single 32-bit instruction immediately following every branch or jump (`jal`, `jalr`, `jr`, `j`, `beq`, `bne`, `bgez`, `bltz`) ALWAYS executes BEFORE control transfers to the branch target**. Compilers routinely schedule the first function argument (`$a0`) or stack-frame restoration inside the delay slot:

```asm
0x00401820:  lw    $t9, -0x7f40($gp)    ; load GOT entry for strcmp into $t9 (required by MIPS PIC ABI)
0x00401824:  addiu $a1, $s0, 0x10       ; arg2 ($a1) = expected token pointer
0x00401828:  jalr  $t9                  ; call strcmp($a0, $a1) -- transfers AFTER 0x0040182C!
0x0040182C:  move  $a0, $s2             ; <-- DELAY SLOT: executes BEFORE strcmp starts! arg1 ($a0) = $s2
0x00401830:  lw    $gp, 0x10($sp)       ; executes AFTER strcmp returns (restores caller's $gp)
0x00401834:  bnez  $v0, 0x00401860      ; branch if strcmp != 0
0x00401838:  nop                        ; delay slot (no-op when compiler could not fill it)
```

**Mandatory MIPS Verification Rules:**
1. Always inspect `(branch_addr, branch_addr + 4)` as a single semantic unit.
2. In PIC MIPS ELF binaries, every external/indirect call loads the callee address into **`$t9`** (`$25`) so the callee can compute its own `$gp` via `lui $gp, ...; addiu $gp, ...; addu $gp, $gp, $t9`.
3. Never patch or overwrite a branch instruction without verifying whether its delay slot carries live register setup or stack cleanup (`addiu $sp, $sp, 0x20` inside `jr $ra`'s delay slot!).

### 3.2 ARM32 / Thumb-2 Mode Interworking (LSB = 1)

On ARM32 SoCs supporting both 32-bit ARM and 16/32-bit Thumb-2 instruction sets:
- **Mode Bit**: The Least Significant Bit (`bit 0`) of any branch target address used by `BX`, `BLX`, `LDR PC, ...`, or function pointer tables selects execution state: **`LSB == 0` -> ARM mode** (4-byte aligned), **`LSB == 1` -> Thumb/Thumb-2 mode** (actual instruction executes at `addr & ~1`).
- **Disassembler Desync Sign**: If a region disassembles into nonsensical conditional instructions (`andeq r0, r0, r0`, invalid coprocessor ops) or unaligned branches, check whether the entry pointer in the symbol table, GOT, or vector table has an odd address (`0x08000241` -> Thumb code at `0x08000240`).
- **Cortex-M Exception**: ARM Cortex-M microcontrollers (`M0`/`M0+`/`M3`/`M4`/`M7`/`M33`) execute **Thumb/Thumb-2 exclusively** — every single valid function pointer and vector-table handler entry MUST have `LSB == 1` (clearing bit 0 raises `UsageFault: INVSTATE`).

---

## 4. Bare-Metal Endianness, Base-Address & Vector-Table Recovery

Raw MCU flash dumps (`firmware.bin`) have no ELF program headers or section tables. Loading a raw blob at `0x00000000` with the wrong endianness breaks every string cross-reference and pointer table. Recover **ISA**, **endianness**, and **exact base load address** before importing into Ghidra or IDA.

### 4.1 Rapid Endianness & Architecture Fingerprinting

| Clue in Raw Binary | Architecture / Endianness Signal |
|---|---|
| Repeated `0x00 0x00 0xA0 0xE1` (`mov r0, r0`) or `... 0xE5` / `... 0xE9` at byte `[3]` every 4 bytes | **ARM32 Little-Endian** (top nibble `0xE` = `AL` unconditional predicate) |
| Repeated `0xE5 ...` / `0xE9 ...` at byte `[0]` every 4 bytes | **ARM32 Big-Endian** |
| Frequent `0xB5` (`PUSH {..., LR}`) / `0xBD` (`POP {..., PC}`) at odd byte `[1]` of 16-bit halfwords | **Thumb / Thumb-2 Little-Endian** (Cortex-M) |
| Frequent `0x03 E0 00 08` (`jr $ra`) vs `08 00 E0 03` | **MIPS Big-Endian** (`03 E0 00 08`) vs **MIPS Little-Endian** (`08 00 E0 03`) |
| `0xD6 5F 03 C0` (`C0 03 5F D6` LE) (`ret`) and `0xFD 7B .. A9` (`stp x29, x30, ...`) | **ARM64 Little-Endian** |
| `0x00 00 80 67` (`67 80 00 00` LE) (`ret`/`jalr x0, 0(ra)`) or `82 80` (`c.ret`) | **RISC-V Little-Endian** |

### 4.2 ARM Cortex-M Vector Table Base-Address Anchor

On ARM Cortex-M images, the interrupt vector table sits at the flash base (commonly `0x00000000` on NXP/Nordic or `0x08000000` on STM32):

```text
Offset +0x00 (word [0]): Initial Main Stack Pointer (MSP) -> SRAM top, typically 0x2000xxxx - 0x2008xxxx
Offset +0x04 (word [1]): Reset_Handler  -> Odd Thumb Flash address (e.g., 0x080001A5 -> base 0x08000000)
Offset +0x08 (word [2]): NMI_Handler    -> Odd Thumb Flash address within [base, base + image_size]
Offset +0x0C (word [3]): HardFault_Handler -> Odd Thumb Flash address
Offset +0x3C (word [15]): SysTick_Handler  -> Odd Thumb Flash address
Offset +0x40+ (word [16+]): IRQ0..IRQn     -> Peripheral interrupt handlers (often identical Default_Handler)
```

### 4.3 Automated Base-Address Recovery (`rbasefind` / Literal-Pool Matching)

When no vector table is present (e.g., RTOS payloads, baseband blobs, MIPS bootloaders), align embedded 32-bit pointer tables and literal-pool constants against the file offsets of null-terminated ASCII strings:

```bash
# 1. Recover base address for a 32-bit little-endian ARM/MIPS/RISC-V bare-metal image
rbasefind -m 100 -o 0x1000 firmware_raw.bin
# Add -b for big-endian images (e.g., MIPS-BE / PowerPC):
rbasefind -b -m 100 -o 0x1000 firmware_be.bin

# 2. Quick Python Cortex-M vector-table verifier
python -c "import struct, sys; b=open(sys.argv[1],'rb').read(64); w=struct.unpack('<16I',b); \
  print('MSP:', hex(w[0]), 'Reset:', hex(w[1]), 'NMI:', hex(w[2]), 'HardFault:', hex(w[3]), \
        'ThumbOK:', all((x & 1) == 1 for x in w[1:4] if x != 0))" firmware.bin
```

In Ghidra, select the exact processor + endianness (`ARM:LE:32:Cortex`, `MIPS:BE:32:default`, `RISCV:LE:32:RV32GC`), set `Options -> Base Address` to the verified base address, and run `BaseAddressFinder` / `AggressiveInstructionFinder` if pointer-table references remain unresolved. When `rbasefind` is unavailable, score candidate page-aligned base addresses directly against null-terminated ASCII string offsets:

```python
#!/usr/bin/env python3
"""Scores candidate 64 KiB-aligned base addresses by matching 32-bit words against ASCII string offsets."""
import collections, re, struct, sys

blob = open(sys.argv[1], "rb").read()
endian = "<" if (len(sys.argv) < 3 or sys.argv[2] == "le") else ">"
str_offs = {m.start() for m in re.finditer(rb"[\x20-\x7e]{8,}\x00", blob)}
words = [struct.unpack_from(endian + "I", blob, i)[0] for i in range(0, len(blob) - 4, 4)]

votes = collections.Counter()
for w in words:
    # Restrict search to plausible MCU/router flash ranges aligned to 0x10000
    for off in str_offs:
        base = w - off
        if 0 <= base <= 0xC0000000 and (base & 0xFFFF) == 0:
            votes[base] += 1

for base, score in votes.most_common(5):
    print(f"candidate_base={hex(base)} string_pointer_hits={score}")
```

---

## 5. CMSIS-SVD & Cortex-M MMIO Peripheral Mapping

Bare-metal firmware interacts with UART, SPI, flash controllers, crypto accelerators, and DMA engines via Memory-Mapped I/O (MMIO) registers rather than OS syscalls. Without peripheral labels, decompiled code shows opaque volatile casts like `*(uint32_t *)0x40011004`.

### 5.1 Standard ARM Cortex-M Memory Map

| Address Range | Region | Analytical Contents |
|---|---|---|
| `0x00000000 – 0x1FFFFFFF` | Code / Flash | Vector table, `.text`, `.rodata` (STM32 Flash aliases `0x08000000` here) |
| `0x20000000 – 0x3FFFFFFF` | SRAM | Stack (`MSP`/`PSP`), `.data`, `.bss`, DMA ring buffers |
| `0x40000000 – 0x5FFFFFFF` | Peripheral MMIO | Vendor peripherals: `USART`/`UART`, `SPI`, `I2C`, `GPIO`, `ADC`, `FLASH`, `AES`/`RNG` |
| `0x60000000 – 0x9FFFFFFF` | External RAM | External SDRAM / QSPI memory-mapped flash |
| `0xE0000000 – 0xE00FFFFF` | Private Peripheral Bus (SCS) | ARM-standard System Control Space: `SysTick` (`0xE000E010`), `NVIC` (`0xE000E100`), `SCB` (`0xE000ED00`, `VTOR` at `0xE000ED08`), `MPU` (`0xE000ED90`) |

### 5.2 Importing CMSIS-SVD Peripheral Definitions

1. **Identify the exact MCU family** from board silkscreen, bootloader banner strings, or unique peripheral base addresses (e.g., STM32F4 `USART1` at `0x40011000`, nRF52 `UARTE0` at `0x40002000`).
2. **Fetch the official CMSIS-SVD XML** from the vendor pack or `cmsis-svd-data` repository (`STM32F407.svd`, `nrf52840.svd`, `RP2040.svd`). Each `<peripheral>` maps `<baseAddress> + <addressOffset>` to named register fields:
   ```xml
   <peripheral>
     <name>USART1</name>
     <baseAddress>0x40011000</baseAddress>
     <registers>
       <register><name>SR</name><addressOffset>0x00</addressOffset></register> <!-- 0x40011000 Status -->
       <register><name>DR</name><addressOffset>0x04</addressOffset></register> <!-- 0x40011004 Data -->
     </registers>
   </peripheral>
   ```
3. **Apply SVD memory blocks & register structs**:
   - **Ghidra**: Run `SVD-Loader-Ghidra` (`SVD-Loader.py`) — creates uninitialized volatile peripheral memory blocks, defines C structs for every register group, and renames `0x40011004` to `USART1->DR` automatically.
   - **IDA Pro / Binary Ninja**: Load via `ida-svd` or `binja-svd` plugin.
4. **Verify vector-table relocation (`SCB->VTOR`)**: Check writes to `0xE000ED08` (`SCB_VTOR`) inside `Reset_Handler` or bootloader handoff routines — bootloaders frequently relocate the application vector table to an offset such as `0x08004000` or SRAM (`0x20000000`).

---

## 6. QEMU User-Mode, Full-System Emulation & `gdb-multiarch` Workflows

When static analysis leaves protocol codecs, configuration parsers, or dynamically initialized tables ambiguous, emulate extracted Linux embedded binaries with **QEMU user-mode** or full rootfs images with **QEMU system emulation**.

### 6.1 QEMU User-Mode + `gdb-multiarch` Playbook

QEMU user-mode (`qemu-mipsel-static`, `qemu-mips-static`, `qemu-arm-static`, `qemu-aarch64-static`, `qemu-riscv64-static`) translates foreign CPU instructions and forwards Linux syscalls to the host kernel inside the extracted rootfs prefix (`-L`):

```bash
# 1. Verify target ELF ISA, endianness, and dynamic linker path
file ./analysis_work/squashfs-root/bin/httpd
readelf -l ./analysis_work/squashfs-root/bin/httpd | rg "interpreter"

# 2. Trace syscalls and missing NVRAM/config files immediately with -strace
qemu-mipsel-static -L ./analysis_work/squashfs-root -strace \
  ./analysis_work/squashfs-root/bin/httpd -p 8080 2> ./analysis_work/httpd_strace.log

# 3. Launch suspended under QEMU GDB stub on localhost:1234
qemu-mipsel-static -L ./analysis_work/squashfs-root -g 1234 \
  ./analysis_work/squashfs-root/bin/httpd -p 8080 &

# 4. Attach gdb-multiarch with explicit target architecture and sysroot
gdb-multiarch -q \
  -ex "set architecture mips" \
  -ex "set sysroot ./analysis_work/squashfs-root" \
  -ex "target remote 127.0.0.1:1234" \
  -ex "b main" \
  -ex "continue" \
  ./analysis_work/squashfs-root/bin/httpd
```

**Handling Embedded NVRAM / Hardware Dependencies in User-Mode:**
Many router daemons call `nvram_get("lan_ipaddr")` or open `/dev/nvram`, `/dev/mtd0`, or `/proc/boardid` and abort when absent. Cross-compile a minimal `LD_PRELOAD` stub for the **target ISA** (`mipsel-linux-gnu-gcc -shared -fPIC libnvram_stub.c -o ./squashfs-root/libnvram_stub.so`) and launch with `-E LD_PRELOAD=/libnvram_stub.so`:

```c
// libnvram_stub.c — Deterministic NVRAM shim for QEMU user-mode daemon emulation
#include <stdio.h>
#include <string.h>

const char *nvram_get(const char *key) {
    if (!key) return "";
    fprintf(stderr, "[nvram_stub] nvram_get(%s)\n", key);
    if (strcmp(key, "lan_ipaddr") == 0) return "127.0.0.1";
    if (strcmp(key, "http_lanport") == 0) return "8080";
    return "0";
}

int nvram_set(const char *key, const char *val) {
    fprintf(stderr, "[nvram_stub] nvram_set(%s, %s)\n", key ? key : "", val ? val : "");
    return 0;
}
```

### 6.2 Full-System QEMU Emulation (`qemu-system-*`)

When a daemon depends on custom kernel modules, `ioctl()` device nodes, or full init scripts (`/etc/init.d/rcS`), boot the rootfs under a matching QEMU system machine (`malta` for MIPS/MIPSEL, `virt` for ARM/ARM64/RISC-V):

```bash
# Example: Boot extracted MIPSEL rootfs on QEMU Malta with serial console and GDB stub (-s -S)
qemu-system-mipsel -M malta \
  -kernel ./vmlinux-mipsel-malta \
  -hda ./rootfs.ext2 \
  -append "root=/dev/sda console=ttyS0 nokaslr" \
  -nographic \
  -netdev user,id=net0,hostfwd=tcp::8080-:80 \
  -device e1000,netdev=net0 \
  -s
```

Use `FirmAE` or `Qiling` (`ql = Qiling([binary], rootfs)`) when rapid Python-scripted NVRAM stubbing and multi-arch syscall hooks are needed without maintaining custom Linux kernel images.

---

## 7. AI Decision Trees & Common Analysis Pitfalls

### 7.1 Firmware & Non-x86 Routing Decision Tree

```text
Embedded / Firmware Artifact
  ├─ Raw flash dump or update container (.bin / .img / .trx / .chk)?
  │    ├─ Step 1: Check entropy (bin_triage.py / binwalk -E)
  │    │    ├─ Flat >7.95 bits/byte end-to-end -> Encrypted image (inspect bootloader / prior unencrypted release)
  │    │    └─ Structured plateaus -> Extract with `unblob` (fallback `binwalk -eM` / `unsquashfs` / `sasquatch` / `jefferson` / `ubireader`)
  │    └─ Step 2: Inspect extracted artifacts
  │         ├─ Linux ELF binaries inside rootfs -> Check arch/endian (`file`/`readelf`) -> Ghidra + `qemu-*-static -L rootfs -strace/-g`
  │         └─ Bare-metal MCU/RTOS blob (no ELF) -> Detect endian/ISA -> Recover base address (Cortex-M vector table or `rbasefind`) -> Load CMSIS-SVD
  └─ Standalone non-x86 ELF / Mach-O binary?
       ├─ ARM64: Track `X0–X7`, `ADRP+ADD`, recognize `PACIASP`/`BTI` prologues
       ├─ ARM32/Thumb-2: Check LSB=1 mode bit on every pointer and function entry
       ├─ MIPS32: Track `$a0–$a3`, `$gp`/`$t9`, ALWAYS pair every branch with its delay-slot instruction
       └─ RISC-V: Track `a0–a7`, `AUIPC+ADDI`, enable `RVC` 16-bit decoding
```

### 7.2 High-Frequency Analytical Pitfalls

| Pitfall | Failure Mode | Verified Corrective Action |
|---|---|---|
| **Carving encrypted firmware blindly** | False-positive magic matches inside ciphertext produce corrupt zero-byte extractions | Run entropy profiling (`bin_triage.py` / `binwalk -E`) first; investigate bootloader key/decryption stage when entropy is uniformly `> 7.95` |
| **Ignoring the MIPS branch delay slot** | Missing `$a0`/`$a1` argument loads or stack adjustments placed right after `jalr`/`jr`/`beq` | Always read `(branch_addr, branch_addr + 4)` together as an atomic execution pair |
| **Importing bare-metal blobs at `0x00000000` by default** | Zero valid string xrefs and broken switch/function-pointer tables | Verify Cortex-M vector table (`[0]` SRAM MSP, `[1]` odd Flash `Reset_Handler`) or run `rbasefind` before importing |
| **Disassembling Thumb-2 code in 32-bit ARM mode** | Produces garbled instructions and broken CFGs on Cortex-M / ARM32 targets | Confirm `LSB == 1` on target pointers and select Thumb/Cortex processor variant explicitly |
| **Running `qemu-*-static` without `-L <rootfs>`** | Fails immediately with `Could not open '/lib/ld-uClibc.so.0': No such file or directory` | Always pass `-L ./squashfs-root` pointing to the extracted firmware root containing `/lib/ld-*.so*` |
| **Forgetting NAND OOB spare bytes** | `ubireader` / `unsquashfs` fails with CRC or magic alignment errors on raw NAND dumps | Detect page+OOB stride (`2048+64`, `4096+128`) and strip spare areas before filesystem extraction |
