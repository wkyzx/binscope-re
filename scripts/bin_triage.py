#!/usr/bin/env python3
"""Universal first-contact binary and container triage fingerprinter.

Python 3.9+ stdlib-only core supporting PE32/PE32+, ELF32/ELF64, Mach-O 32/64/FAT,
WebAssembly, Android DEX, ZIP/APK/IPA/JAR, Electron ASAR, Python .pyc, and raw firmware.
Emits deterministic JSON or bounded Markdown triage reports.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import math
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


PE_MACHINES: Dict[int, Tuple[str, int]] = {
    0x014C: ("x86", 32),
    0x8664: ("x86_64", 64),
    0x01C0: ("ARM", 32),
    0x01C4: ("ARMv7/Thumb-2", 32),
    0xAA64: ("ARM64", 64),
    0x5032: ("RISC-V32", 32),
    0x5064: ("RISC-V64", 64),
    0x0200: ("IA-64", 64),
}

ELF_MACHINES: Dict[int, str] = {
    0x03: "x86",
    0x08: "MIPS",
    0x14: "PowerPC",
    0x15: "PowerPC64",
    0x28: "ARM",
    0x3E: "x86_64",
    0xB7: "ARM64",
    0xF3: "RISC-V",
}

MACHO_CPUS: Dict[int, Tuple[str, int]] = {
    7: ("x86", 32),
    0x01000007: ("x86_64", 64),
    12: ("ARM", 32),
    0x0100000C: ("ARM64", 64),
    0x0200000C: ("ARM64_32", 32),
    18: ("PowerPC", 32),
    0x01000012: ("PowerPC64", 64),
}

IMPORT_CATEGORIES: Dict[str, Tuple[str, ...]] = {
    "memory_protection": (
        "virtualalloc", "virtualprotect", "ntallocatevirtualmemory",
        "ntprotectvirtualmemory", "heapcreate", "mprotect", "mmap",
        "mach_vm_protect", "writeprocessmemory", "readprocessmemory",
    ),
    "dynamic_loading": (
        "loadlibrary", "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress",
        "dlopen", "dlsym", "nsaddimage", "adddlldirectory",
    ),
    "process_diagnostics": (
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "ntsetinformationthread", "outputdebugstring", "ptrace", "sysctl",
        "createtoolhelp32snapshot", "openprocess", "createremotethread",
        "addvectoredexceptionhandler", "setunhandledexceptionfilter",
    ),
    "crypto": (
        "bcrypt", "cryptencrypt", "cryptdecrypt", "cryptderivekey", "cryptcreatehash",
        "evp_", "aes_", "sha256", "cccrypt", "seckey", "ncrypt",
    ),
    "network": (
        "winhttp", "internetopen", "internetconnect", "httpopenrequest",
        "wsastartup", "wsasend", "wsarecv", "connect", "socket", "getaddrinfo",
        "ssl_write", "ssl_read", "curl_", "nsurlsession",
    ),
    "registry_fs": (
        "regopenkey", "regqueryvalue", "regsetvalue", "createfile", "deletefile",
        "openat", "unlink", "stat", "fopen", "gettempPath".lower(),
    ),
    "ipc_sync": (
        "createnamedpipe", "createprocess", "shellexecute", "winexec",
        "createmutex", "openmutex", "sem_open", "shm_open", "xpc_",
    ),
}

PACKER_SECTION_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("UPX", "UPX"),
    (".VMP", "VMProtect"),
    (".THEMIDA", "Themida"),
    (".WINLIC", "WinLicense"),
    (".ASPACK", "ASPack"),
    (".ADATA", "ASPack"),
    (".MPRESS", "MPRESS"),
    (".ENIGMA", "Enigma Protector"),
    ("PEC2", "PECompact"),
    (".PETITE", "Petite"),
    (".RLPACK", "RLPack"),
)

HIGH_SIGNAL_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("url", re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,}")),
    ("pdb", re.compile(r"[A-Za-z]:\\[^\x00-\x1f]{2,200}\.pdb\b", re.IGNORECASE)),
    ("win_path", re.compile(r"[A-Za-z]:\\(?:Users|Windows|ProgramData|Program Files|Temp)\\[^\x00-\x1f]{3,160}", re.IGNORECASE)),
    ("registry", re.compile(r"(?:HKEY_[A-Z_]+|SOFTWARE\\(?:Microsoft|Classes|Policies))\\[^\x00-\x1f]{3,160}", re.IGNORECASE)),
    ("library", re.compile(r"\b[A-Za-z0-9_-]{3,40}\.(?:dll|so|dylib|sys|exe)\b", re.IGNORECASE)),
    ("pem_or_marker", re.compile(r"-----BEGIN [A-Z0-9 ]+-----|global-metadata\.dat|app\.asar|\.gopclntab")),
    ("diagnostic_or_license", re.compile(
        r"\b(?:license|serial|invalid key|expired|signature|certificate|verify|checksum|integrity|debug|trial|activation)\b",
        re.IGNORECASE,
    )),
)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def read_cstr(data: bytes, offset: int, limit: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end == -1:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", errors="replace")


def compute_hashes(path: Path) -> Dict[str, Any]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "name": path.name,
        "path": str(path),
        "size": size,
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def categorize_imports(imports: List[Tuple[str, str]], max_imports: int) -> Dict[str, Any]:
    by_cat: Dict[str, List[str]] = {k: [] for k in IMPORT_CATEGORIES}
    libs = sorted({lib for lib, _ in imports if lib})
    seen_cat: Dict[str, set] = {k: set() for k in IMPORT_CATEGORIES}
    for lib, func in imports:
        low = func.lower()
        label = f"{lib}!{func}" if lib else func
        for cat, needles in IMPORT_CATEGORIES.items():
            if any(n in low for n in needles):
                if label not in seen_cat[cat] and len(by_cat[cat]) < 40:
                    seen_cat[cat].add(label)
                    by_cat[cat].append(label)
    by_cat = {k: v for k, v in by_cat.items() if v}
    sample = [f"{lib}!{func}" if lib else func for lib, func in imports[:max_imports]]
    return {
        "total_imports": len(imports),
        "library_count": len(libs),
        "libraries": libs[:80],
        "categories": by_cat,
        "sample_imports": sample,
        "truncated": len(imports) > max_imports,
    }


def rva_to_offset_pe(rva: int, sections: List[Dict[str, Any]]) -> Optional[int]:
    for s in sections:
        va = s["_va_int"]
        raw_sz = s["_raw_size_int"]
        virt_sz = s["_virt_size_int"]
        span = max(raw_sz, virt_sz)
        if va <= rva < va + span:
            delta = rva - va
            if delta < raw_sz:
                return s["_raw_off_int"] + delta
    return None


def parse_pe(data: bytes, max_imports: int) -> Dict[str, Any]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")

    # Rich Header detection between DOS header and PE header
    stub = data[0x40:e_lfanew]
    rich_present = b"Rich" in stub and len(stub) >= 16

    coff_off = e_lfanew + 4
    machine, num_sections, timedatestamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_off + 2 > len(data):
        raise ValueError("Truncated PE optional header")
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = opt_magic == 0x20B
    fmt = "PE32+" if is_pe64 else "PE32"
    arch_name, bits = PE_MACHINES.get(machine, (f"unknown_0x{machine:04x}", 64 if is_pe64 else 32))

    ep_rva = struct.unpack_from("<I", data, opt_off + 16)[0] if opt_size >= 20 else 0
    if is_pe64 and opt_size >= 112:
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        num_rva_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    elif not is_pe64 and opt_size >= 96:
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        num_rva_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    else:
        image_base, subsystem, dll_chars, num_rva_sizes, dd_off = 0, 0, 0, 0, opt_off + opt_size

    data_dirs: List[Tuple[int, int]] = []
    for i in range(min(num_rva_sizes, 16)):
        pos = dd_off + i * 8
        if pos + 8 <= len(data):
            data_dirs.append(struct.unpack_from("<II", data, pos))
        else:
            data_dirs.append((0, 0))
    while len(data_dirs) < 16:
        data_dirs.append((0, 0))

    sec_off = opt_off + opt_size
    sections_internal: List[Dict[str, Any]] = []
    max_raw_end = sec_off + num_sections * 40
    ep_section: Optional[str] = None

    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off:off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, roff, _, _, _, _, schars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        sec_bytes = data[roff:roff + rsize] if roff < len(data) and rsize > 0 else b""
        ent = shannon_entropy(sec_bytes)
        r = "R" if (schars & 0x40000000) else "-"
        w = "W" if (schars & 0x80000000) else "-"
        x = "X" if (schars & 0x20000000) else "-"
        perms = f"{r}{w}{x}"
        anomalies: List[str] = []
        if perms == "RWX":
            anomalies.append("RWX_SECTION")
        if ent > 7.0:
            anomalies.append("HIGH_ENTROPY_GT_7.0")
        if rsize == 0 and vsize > 0:
            anomalies.append("ZERO_RAW_NONZERO_VIRT")
        if roff + rsize > max_raw_end and rsize > 0:
            max_raw_end = roff + rsize
        if va <= ep_rva < va + max(vsize, rsize):
            ep_section = raw_name
            if raw_name.lower() not in (".text", "code", ".code", "init"):
                anomalies.append("UNALIGNED_EP_OUTSIDE_TEXT")
        sections_internal.append({
            "name": raw_name,
            "virtual_address": f"0x{va:x}",
            "virtual_size": vsize,
            "raw_offset": f"0x{roff:x}",
            "raw_size": rsize,
            "permissions": perms,
            "entropy": ent,
            "anomalies": anomalies,
            "_va_int": va,
            "_virt_size_int": vsize,
            "_raw_off_int": roff,
            "_raw_size_int": rsize,
        })

    # Parse Import Directory (index 1)
    imports: List[Tuple[str, str]] = []
    imp_rva, imp_size = data_dirs[1]
    if imp_rva and imp_size:
        imp_off = rva_to_offset_pe(imp_rva, sections_internal)
        if imp_off is not None:
            desc_idx = 0
            while desc_idx < 512:
                pos = imp_off + desc_idx * 20
                if pos + 20 > len(data):
                    break
                ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, pos)
                if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                    break
                name_off = rva_to_offset_pe(name_rva, sections_internal)
                dll_name = read_cstr(data, name_off) if name_off is not None else ""
                thunk_rva = ilt_rva if ilt_rva else iat_rva
                thunk_off = rva_to_offset_pe(thunk_rva, sections_internal) if thunk_rva else None
                if thunk_off is not None:
                    entry_sz = 8 if is_pe64 else 4
                    ord_flag = (1 << 63) if is_pe64 else (1 << 31)
                    fmt_u = "<Q" if is_pe64 else "<I"
                    t_idx = 0
                    while t_idx < 4096 and thunk_off + (t_idx + 1) * entry_sz <= len(data):
                        val = struct.unpack_from(fmt_u, data, thunk_off + t_idx * entry_sz)[0]
                        if val == 0:
                            break
                        if val & ord_flag:
                            imports.append((dll_name, f"ord_{val & 0xFFFF}"))
                        else:
                            hint_off = rva_to_offset_pe(val & 0x7FFFFFFF, sections_internal)
                            if hint_off is not None and hint_off + 2 < len(data):
                                fn_name = read_cstr(data, hint_off + 2)
                                if fn_name:
                                    imports.append((dll_name, fn_name))
                        t_idx += 1
                desc_idx += 1

    # Imphash (MD5 of lowercased dll_stem.func)
    imphash = None
    if imports:
        imphash_parts = []
        for dll, fn in imports:
            stem = dll.lower()
            for ext in (".dll", ".ocx", ".sys"):
                if stem.endswith(ext):
                    stem = stem[:-len(ext)]
                    break
            imphash_parts.append(f"{stem}.{fn.lower()}")
        imphash = hashlib.md5(",".join(imphash_parts).encode("ascii", errors="ignore")).hexdigest()

    # Overlay
    overlay_size = max(0, len(data) - max_raw_end)
    overlay_types: List[str] = []
    if overlay_size > 0:
        ov = data[max_raw_end:]
        if b"MEI\x0c\x0b\x0a\x0b\x0e" in ov[-4096:] or b"MEI\x0c\x0b\x0a\x0b\x0e" in ov[:4096]:
            overlay_types.append("PyInstaller")
        if b"PK\x03\x04" in ov[:256]:
            overlay_types.append("ZIP/SFX")
        if data_dirs[4][0] and data_dirs[4][1]:
            overlay_types.append("Authenticode")
    overlay_info = {
        "present": overlay_size > 0,
        "offset": f"0x{max_raw_end:x}" if overlay_size > 0 else None,
        "size": overlay_size,
        "entropy": shannon_entropy(data[max_raw_end:max_raw_end + 65536]) if overlay_size > 0 else 0.0,
        "signatures": overlay_types,
    }

    try:
        ts_iso = dt.datetime.fromtimestamp(timedatestamp, tz=dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        ts_iso = None

    mitigations = {
        "aslr_dynamic_base": bool(dll_chars & 0x0040),
        "high_entropy_va": bool(dll_chars & 0x0020),
        "dep_nx_compat": bool(dll_chars & 0x0100),
        "cfg_guard_cf": bool(dll_chars & 0x4000),
        "no_seh": bool(dll_chars & 0x0400),
        "force_integrity": bool(dll_chars & 0x0080),
        "authenticode_present": bool(data_dirs[4][0] and data_dirs[4][1]),
        "tls_callbacks_present": bool(data_dirs[9][0] and data_dirs[9][1]),
        "clr_dotnet_present": bool(data_dirs[14][0] and data_dirs[14][1]),
    }

    clean_sections = [
        {k: v for k, v in s.items() if not k.startswith("_")}
        for s in sections_internal
    ]
    return {
        "format": fmt,
        "arch": {
            "architecture": arch_name,
            "bits": bits,
            "endianness": "little",
            "subsystem": subsystem,
            "is_dll": bool(characteristics & 0x2000),
            "image_base": f"0x{image_base:x}",
            "entry_point_rva": f"0x{ep_rva:x}",
            "entry_point_va": f"0x{image_base + ep_rva:x}",
            "entry_section": ep_section,
            "compile_timestamp": timedatestamp,
            "compile_timestamp_utc": ts_iso,
            "rich_header_present": rich_present,
            "imphash": imphash,
        },
        "mitigations": mitigations,
        "sections": clean_sections,
        "overlay": overlay_info,
        "imports_summary": categorize_imports(imports, max_imports),
    }


def parse_elf(data: bytes, max_imports: int) -> Dict[str, Any]:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("Not a valid ELF file")
    ei_class = data[4]
    ei_data = data[5]
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"
    bits = 64 if is_64 else 32

    if is_64:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIIIIIHHHHHH", data, 16
        )

    arch_name = ELF_MACHINES.get(e_machine, f"unknown_0x{e_machine:x}")
    interp = None
    has_gnu_stack = False
    gnu_stack_exec = False
    has_gnu_relro = False
    image_base = None

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if is_64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(endian + "IIQQQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags, _ = struct.unpack_from(endian + "IIIIIIII", data, off)
        if p_type == 1 and image_base is None:  # PT_LOAD
            image_base = p_vaddr
        elif p_type == 3:  # PT_INTERP
            interp = read_cstr(data, p_offset, min(p_filesz, 256))
        elif p_type == 0x6474E551:  # PT_GNU_STACK
            has_gnu_stack = True
            gnu_stack_exec = bool(p_flags & 1)
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            has_gnu_relro = True

    sh_list: List[Dict[str, Any]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + e_shentsize > len(data):
            break
        if is_64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
                endian + "IIQQQQIIQQ", data, off
            )
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
                endian + "IIIIIIIIII", data, off
            )
        sh_list.append({
            "sh_name": sh_name, "sh_type": sh_type, "sh_flags": sh_flags,
            "sh_addr": sh_addr, "sh_offset": sh_offset, "sh_size": sh_size,
            "sh_link": sh_link, "sh_entsize": sh_entsize,
        })

    shstr_bytes = b""
    if 0 <= e_shstrndx < len(sh_list):
        s = sh_list[e_shstrndx]
        shstr_bytes = data[s["sh_offset"]:s["sh_offset"] + s["sh_size"]]

    sections: List[Dict[str, Any]] = []
    has_symtab = False
    needed_libs: List[str] = []
    soname = None
    rpath_or_runpath: List[str] = []
    bind_now = False
    df_1_pie = False
    dynsym_names: List[str] = []
    max_end = 0

    for sh in sh_list:
        name = read_cstr(shstr_bytes, sh["sh_name"]) if shstr_bytes else ""
        if name == ".symtab" or sh["sh_type"] == 2:
            has_symtab = True
        flags = sh["sh_flags"]
        r = "R" if (flags & 0x2) else "-"
        w = "W" if (flags & 0x1) else "-"
        x = "X" if (flags & 0x4) else "-"
        perms = f"{r}{w}{x}"
        raw_sz = 0 if sh["sh_type"] == 8 else sh["sh_size"]  # SHT_NOBITS
        sec_bytes = data[sh["sh_offset"]:sh["sh_offset"] + raw_sz] if raw_sz > 0 and sh["sh_offset"] < len(data) else b""
        ent = shannon_entropy(sec_bytes)
        if sh["sh_offset"] + raw_sz > max_end and raw_sz > 0:
            max_end = sh["sh_offset"] + raw_sz
        anomalies: List[str] = []
        if perms == "RWX":
            anomalies.append("RWX_SECTION")
        if ent > 7.0:
            anomalies.append("HIGH_ENTROPY_GT_7.0")
        if name:
            sections.append({
                "name": name,
                "virtual_address": f"0x{sh['sh_addr']:x}",
                "virtual_size": sh["sh_size"],
                "raw_offset": f"0x{sh['sh_offset']:x}",
                "raw_size": raw_sz,
                "permissions": perms,
                "entropy": ent,
                "anomalies": anomalies,
            })

        # Parse SHT_DYNAMIC (6)
        if sh["sh_type"] == 6 and 0 <= sh["sh_link"] < len(sh_list):
            str_sh = sh_list[sh["sh_link"]]
            dynstr = data[str_sh["sh_offset"]:str_sh["sh_offset"] + str_sh["sh_size"]]
            ent_sz = 16 if is_64 else 8
            fmt_d = endian + ("qQ" if is_64 else "iI")
            pos = sh["sh_offset"]
            end = min(len(data), pos + sh["sh_size"])
            while pos + ent_sz <= end:
                d_tag, d_val = struct.unpack_from(fmt_d, data, pos)
                pos += ent_sz
                if d_tag == 0:
                    break
                elif d_tag == 1:  # DT_NEEDED
                    needed_libs.append(read_cstr(dynstr, d_val))
                elif d_tag == 14:  # DT_SONAME
                    soname = read_cstr(dynstr, d_val)
                elif d_tag in (15, 29):  # DT_RPATH, DT_RUNPATH
                    rpath_or_runpath.append(read_cstr(dynstr, d_val))
                elif d_tag == 24:  # DT_BIND_NOW
                    bind_now = True
                elif d_tag == 30 and (d_val & 0x8):  # DT_FLAGS DF_BIND_NOW
                    bind_now = True
                elif d_tag == 0x6FFFFFFB:  # DT_FLAGS_1
                    if d_val & 0x1:
                        bind_now = True
                    if d_val & 0x08000000:
                        df_1_pie = True

        # Parse SHT_DYNSYM (11)
        if sh["sh_type"] == 11 and 0 <= sh["sh_link"] < len(sh_list):
            str_sh = sh_list[sh["sh_link"]]
            dynstr = data[str_sh["sh_offset"]:str_sh["sh_offset"] + str_sh["sh_size"]]
            ent_sz = sh["sh_entsize"] or (24 if is_64 else 16)
            pos = sh["sh_offset"]
            end = min(len(data), pos + sh["sh_size"])
            while pos + ent_sz <= end and len(dynsym_names) < 8192:
                st_name = struct.unpack_from(endian + "I", data, pos)[0]
                if st_name:
                    sym = read_cstr(dynstr, st_name)
                    if sym:
                        dynsym_names.append(sym)
                pos += ent_sz

    relro = "Full" if (has_gnu_relro and bind_now) else ("Partial" if has_gnu_relro else "None")
    canary = any("__stack_chk_fail" in s for s in dynsym_names)
    fortify = any(s.endswith("_chk") for s in dynsym_names)
    pie = (e_type == 3) and (interp is not None or df_1_pie)
    imports = [("", s) for s in dynsym_names]
    imp_summary = categorize_imports(imports, max_imports)
    imp_summary["libraries"] = needed_libs[:80]
    imp_summary["library_count"] = len(needed_libs)

    return {
        "format": f"ELF{bits}",
        "arch": {
            "architecture": arch_name,
            "bits": bits,
            "endianness": endian_name,
            "elf_type": {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}.get(e_type, f"0x{e_type:x}"),
            "image_base": f"0x{image_base or 0:x}",
            "entry_point_va": f"0x{e_entry:x}",
            "interpreter": interp,
            "soname": soname,
        },
        "mitigations": {
            "pie": pie,
            "nx": has_gnu_stack and not gnu_stack_exec,
            "relro": relro,
            "canary": canary,
            "fortify": fortify,
            "stripped": not has_symtab,
            "rpath_or_runpath": rpath_or_runpath,
        },
        "sections": sections,
        "overlay": {
            "present": max_end > 0 and len(data) > max_end + 4096,
            "offset": f"0x{max_end:x}" if max_end > 0 and len(data) > max_end + 4096 else None,
            "size": max(0, len(data) - max_end) if max_end > 0 else 0,
            "signatures": [],
        },
        "imports_summary": imp_summary,
    }


def parse_macho_slice(data: bytes, base_off: int, max_imports: int) -> Dict[str, Any]:
    magic = struct.unpack_from(">I", data, base_off)[0]
    if magic in (0xFEEDFACE, 0xCEFAEDFE):
        is_64 = False
        endian = ">" if magic == 0xFEEDFACE else "<"
        hdr_size = 28
    elif magic in (0xFEEDFACF, 0xCFFAEDFE):
        is_64 = True
        endian = ">" if magic == 0xFEEDFACF else "<"
        hdr_size = 32
    else:
        raise ValueError("Invalid Mach-O slice magic")

    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        endian + "IIIIII", data, base_off + 4
    )
    arch_name, bits = MACHO_CPUS.get(cputype, (f"cpu_0x{cputype:x}", 64 if is_64 else 32))
    pos = base_off + hdr_size
    sections: List[Dict[str, Any]] = []
    dylibs: List[str] = []
    cryptid: Optional[int] = None
    has_code_sig = False
    entry_off: Optional[int] = None

    for _ in range(ncmds):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects = struct.unpack_from(
                endian + "QQQQIII", data, pos + 24
            )
            perms = f"{'R' if initprot & 1 else '-'}{'W' if initprot & 2 else '-'}{'X' if initprot & 4 else '-'}"
            s_pos = pos + 72
            for _ in range(nsects):
                if s_pos + 80 > pos + cmdsize:
                    break
                sectname = data[s_pos:s_pos + 16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                s_addr, s_size, s_off = struct.unpack_from(endian + "QQI", data, s_pos + 32)
                s_bytes = data[base_off + s_off:base_off + s_off + s_size] if s_off and s_size else b""
                ent = shannon_entropy(s_bytes)
                anomalies = []
                if perms == "RWX":
                    anomalies.append("RWX_SECTION")
                if ent > 7.0:
                    anomalies.append("HIGH_ENTROPY_GT_7.0")
                sections.append({
                    "name": f"{segname},{sectname}",
                    "virtual_address": f"0x{s_addr:x}",
                    "virtual_size": s_size,
                    "raw_offset": f"0x{base_off + s_off:x}",
                    "raw_size": s_size,
                    "permissions": perms,
                    "entropy": ent,
                    "anomalies": anomalies,
                })
                s_pos += 80
        elif cmd == 0x01:  # LC_SEGMENT (32)
            segname = data[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            _, _, _, _, _, initprot, nsects = struct.unpack_from(endian + "IIIIIII", data, pos + 24)
            perms = f"{'R' if initprot & 1 else '-'}{'W' if initprot & 2 else '-'}{'X' if initprot & 4 else '-'}"
            s_pos = pos + 56
            for _ in range(nsects):
                if s_pos + 68 > pos + cmdsize:
                    break
                sectname = data[s_pos:s_pos + 16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                s_addr, s_size, s_off = struct.unpack_from(endian + "III", data, s_pos + 32)
                s_bytes = data[base_off + s_off:base_off + s_off + s_size] if s_off and s_size else b""
                ent = shannon_entropy(s_bytes)
                sections.append({
                    "name": f"{segname},{sectname}",
                    "virtual_address": f"0x{s_addr:x}",
                    "virtual_size": s_size,
                    "raw_offset": f"0x{base_off + s_off:x}",
                    "raw_size": s_size,
                    "permissions": perms,
                    "entropy": ent,
                    "anomalies": ["HIGH_ENTROPY_GT_7.0"] if ent > 7.0 else [],
                })
                s_pos += 68
        elif cmd in (0x0C, 0x80000018, 0x8000001F):  # LC_LOAD_DYLIB / WEAK / REEXPORT
            str_off = struct.unpack_from(endian + "I", data, pos + 8)[0]
            if str_off < cmdsize:
                dylibs.append(read_cstr(data, pos + str_off, cmdsize - str_off))
        elif cmd in (0x21, 0x2C):  # LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
            _, _, cid = struct.unpack_from(endian + "III", data, pos + 8)
            cryptid = cid
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            has_code_sig = True
        elif cmd == 0x80000028:  # LC_MAIN
            entry_off = struct.unpack_from(endian + "Q", data, pos + 8)[0]
        pos += cmdsize

    return {
        "format": f"Mach-O {bits}",
        "arch": {
            "architecture": arch_name,
            "bits": bits,
            "endianness": "big" if endian == ">" else "little",
            "filetype": filetype,
            "entry_offset": f"0x{entry_off:x}" if entry_off is not None else None,
            "cryptid": cryptid,
        },
        "mitigations": {
            "pie": bool(flags & 0x200000),
            "allow_stack_execution": bool(flags & 0x20000),
            "code_signature_present": has_code_sig,
            "encrypted_fairplay": bool(cryptid and cryptid != 0),
        },
        "sections": sections,
        "overlay": {"present": False, "offset": None, "size": 0, "signatures": []},
        "imports_summary": {
            "total_imports": len(dylibs),
            "library_count": len(dylibs),
            "libraries": dylibs[:80],
            "categories": {},
            "sample_imports": dylibs[:max_imports],
            "truncated": len(dylibs) > max_imports,
        },
    }


def parse_macho_or_fat(data: bytes, max_imports: int) -> Dict[str, Any]:
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 32:
            raise ValueError("Not a Mach-O FAT archive (likely Java class file)")
        slices = []
        first_parsed = None
        is_fat64 = magic == 0xCAFEBABF
        pos = 8
        for _ in range(nfat):
            if is_fat64:
                cputype, _, offset, size, _ = struct.unpack_from(">IIQQI", data, pos)
                pos += 32
            else:
                cputype, _, offset, size, _ = struct.unpack_from(">IIIII", data, pos)
                pos += 20
            arch_name, bits = MACHO_CPUS.get(cputype, (f"cpu_0x{cputype:x}", 64))
            slices.append({"architecture": arch_name, "bits": bits, "offset": f"0x{offset:x}", "size": size})
            if first_parsed is None and offset + 32 <= len(data):
                try:
                    first_parsed = parse_macho_slice(data, offset, max_imports)
                except ValueError:
                    pass
        if first_parsed is None:
            raise ValueError("No valid Mach-O slice found in FAT container")
        first_parsed["format"] = "Mach-O FAT"
        first_parsed["arch"]["fat_slices"] = slices
        return first_parsed
    return parse_macho_slice(data, 0, max_imports)


def parse_wasm(data: bytes) -> Dict[str, Any]:
    version = struct.unpack_from("<I", data, 4)[0]
    sec_names = {
        0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
        5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
        10: "code", 11: "data", 12: "data_count",
    }
    sections: List[Dict[str, Any]] = []
    pos = 8
    while pos < len(data) and len(sections) < 256:
        sec_id = data[pos]
        pos += 1
        sec_len, shift = 0, 0
        while pos < len(data):
            b = data[pos]
            pos += 1
            sec_len |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        sec_bytes = data[pos:pos + sec_len]
        sections.append({
            "name": sec_names.get(sec_id, f"id_{sec_id}"),
            "virtual_address": "0x0",
            "virtual_size": sec_len,
            "raw_offset": f"0x{pos:x}",
            "raw_size": sec_len,
            "permissions": "R--",
            "entropy": shannon_entropy(sec_bytes),
            "anomalies": [],
        })
        pos += sec_len
    return {
        "format": "WebAssembly",
        "arch": {"architecture": "wasm32", "bits": 32, "endianness": "little", "version": version},
        "mitigations": {},
        "sections": sections,
        "overlay": {"present": False, "offset": None, "size": 0, "signatures": []},
        "imports_summary": {"total_imports": 0, "library_count": 0, "libraries": [], "categories": {}, "sample_imports": [], "truncated": False},
    }


def parse_dex(data: bytes) -> Dict[str, Any]:
    ver = data[4:7].decode("ascii", errors="replace")
    file_sz, hdr_sz, endian_tag = struct.unpack_from("<III", data, 32)
    str_cnt, _, type_cnt, _, proto_cnt, _, field_cnt, _, meth_cnt, _, class_cnt, _ = struct.unpack_from(
        "<IIIIIIIIIIII", data, 56
    )
    return {
        "format": "Android DEX",
        "arch": {
            "architecture": "Dalvik/ART",
            "bits": 32,
            "endianness": "little" if endian_tag == 0x12345678 else "big",
            "dex_version": ver,
            "string_ids": str_cnt,
            "type_ids": type_cnt,
            "method_ids": meth_cnt,
            "class_defs": class_cnt,
            "declared_size": file_sz,
            "header_size": hdr_sz,
        },
        "mitigations": {},
        "sections": [{"name": "dex_image", "virtual_address": "0x0", "virtual_size": len(data), "raw_offset": "0x0", "raw_size": len(data), "permissions": "R--", "entropy": shannon_entropy(data), "anomalies": []}],
        "overlay": {"present": False, "offset": None, "size": 0, "signatures": []},
        "imports_summary": {"total_imports": 0, "library_count": 0, "libraries": [], "categories": {}, "sample_imports": [], "truncated": False},
    }


def parse_zip_container(path: Path, data: bytes) -> Dict[str, Any]:
    names: List[str] = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
    low_set = {n.lower() for n in names}
    if "androidmanifest.xml" in low_set or any(n.endswith(".dex") for n in low_set):
        fmt = "APK"
        arch_name = "Android-Container"
    elif any(n.startswith("payload/") and ".app/" in n for n in low_set):
        fmt = "IPA"
        arch_name = "iOS-Container"
    elif "meta-inf/manifest.mf" in low_set or any(n.endswith(".class") for n in low_set):
        fmt = "JAR"
        arch_name = "JVM-Container"
    else:
        fmt = "ZIP"
        arch_name = "Archive"
    native_libs = [n for n in names if n.endswith((".so", ".dylib", ".dll", ".dex", ".wasm"))][:60]
    return {
        "format": fmt,
        "arch": {
            "architecture": arch_name,
            "bits": 0,
            "endianness": "n/a",
            "member_count": len(names),
            "native_or_code_members": native_libs,
        },
        "mitigations": {},
        "sections": [{"name": "archive", "virtual_address": "0x0", "virtual_size": len(data), "raw_offset": "0x0", "raw_size": len(data), "permissions": "R--", "entropy": shannon_entropy(data[:1 << 20]), "anomalies": []}],
        "overlay": {"present": False, "offset": None, "size": 0, "signatures": []},
        "imports_summary": {"total_imports": len(native_libs), "library_count": len(native_libs), "libraries": native_libs, "categories": {}, "sample_imports": names[:40], "truncated": len(names) > 40},
    }


def parse_asar(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 20 or data[:4] != b"\x04\x00\x00\x00":
        return None
    header_json_len = struct.unpack_from("<I", data, 12)[0]
    if header_json_len < 10 or 16 + header_json_len > len(data):
        return None
    try:
        hdr = json.loads(data[16:16 + header_json_len].decode("utf-8"))
    except Exception:
        return None
    if not isinstance(hdr, dict) or "files" not in hdr:
        return None
    top_entries = list(hdr.get("files", {}).keys())[:60]
    return {
        "format": "Electron ASAR",
        "arch": {"architecture": "JavaScript/Node", "bits": 0, "endianness": "little", "top_level_entries": top_entries},
        "mitigations": {},
        "sections": [{"name": "asar_header", "virtual_address": "0x0", "virtual_size": header_json_len, "raw_offset": "0x10", "raw_size": header_json_len, "permissions": "R--", "entropy": shannon_entropy(data[16:16 + header_json_len]), "anomalies": []}],
        "overlay": {"present": False, "offset": None, "size": 0, "signatures": []},
        "imports_summary": {"total_imports": len(top_entries), "library_count": 0, "libraries": [], "categories": {}, "sample_imports": top_entries, "truncated": False},
    }


def parse_raw_or_pyc(path: Path, data: bytes, window: int) -> Dict[str, Any]:
    is_pyc = path.suffix.lower() == ".pyc" and len(data) >= 16 and data[2:4] == b"\x0d\x0a"
    embedded: List[str] = []
    for sig, label in (
        (b"hsqs", "SquashFS-LE"), (b"sqsh", "SquashFS-BE"), (b"UBI#", "UBI"),
        (b"\x27\x05\x19\x56", "uImage"), (b"\x1f\x8b\x08", "GZIP"),
        (b"\xfd7zXZ\x00", "XZ"), (b"\x7fELF", "Embedded-ELF"),
    ):
        idx = data.find(sig)
        if idx != -1:
            embedded.append(f"{label}@0x{idx:x}")
    win = max(256, window)
    windows: List[Dict[str, Any]] = []
    for off in range(0, min(len(data), win * 64), win):
        chunk = data[off:off + win]
        ent = shannon_entropy(chunk)
        windows.append({"offset": f"0x{off:x}", "size": len(chunk), "entropy": ent})
    overall_ent = shannon_entropy(data[:1 << 20])
    return {
        "format": "Python .pyc" if is_pyc else "Raw/Firmware",
        "arch": {
            "architecture": "CPython-Bytecode" if is_pyc else "raw_blob",
            "bits": 0,
            "endianness": "little",
            "pyc_magic": data[:4].hex() if is_pyc else None,
            "embedded_signatures": embedded,
        },
        "mitigations": {},
        "sections": [{
            "name": "raw_image",
            "virtual_address": "0x0",
            "virtual_size": len(data),
            "raw_offset": "0x0",
            "raw_size": len(data),
            "permissions": "---",
            "entropy": overall_ent,
            "anomalies": ["HIGH_ENTROPY_GT_7.0"] if overall_ent > 7.0 else [],
            "entropy_profile_sample": windows[:16],
        }],
        "overlay": {"present": False, "offset": None, "size": 0, "signatures": []},
        "imports_summary": {"total_imports": 0, "library_count": 0, "libraries": [], "categories": {}, "sample_imports": [], "truncated": False},
    }


def extract_high_signal_strings(data: bytes, min_len: int, max_strings: int) -> List[Dict[str, Any]]:
    scan_cap = min(len(data), 16 * 1024 * 1024)
    buf = data[:scan_cap]
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,256}" % max(4, min_len))
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,160}" % max(4, min_len))

    scored: List[Tuple[int, str, str, str]] = []
    seen: set = set()

    def consider(raw_str: str, enc: str, off: int) -> None:
        if raw_str in seen:
            return
        for tag, pat in HIGH_SIGNAL_PATTERNS:
            if pat.search(raw_str):
                seen.add(raw_str)
                prio = {"pdb": 100, "url": 95, "pem_or_marker": 90, "registry": 85, "win_path": 80, "diagnostic_or_license": 75, "library": 60}[tag]
                scored.append((prio, tag, f"0x{off:x}", raw_str[:220]))
                return

    for m in ascii_re.finditer(buf):
        if len(scored) >= max_strings * 4:
            break
        consider(m.group(0).decode("ascii", errors="ignore"), "ascii", m.start())

    for m in utf16_re.finditer(buf):
        if len(scored) >= max_strings * 6:
            break
        consider(m.group(0).decode("utf-16le", errors="ignore"), "utf16le", m.start())

    scored.sort(key=lambda t: (-t[0], t[2]))
    return [
        {"tag": tag, "offset": off, "value": val}
        for _, tag, off, val in scored[:max_strings]
    ]


def compute_heuristics(parsed: Dict[str, Any], data: bytes) -> Dict[str, Any]:
    packers: List[str] = []
    runtimes: List[str] = []
    modules: List[str] = []

    def add_mod(m: str) -> None:
        if m not in modules:
            modules.append(m)

    sections = parsed.get("sections", [])
    sec_names_upper = [s["name"].upper() for s in sections]
    for sname in sec_names_upper:
        for pat, label in PACKER_SECTION_PATTERNS:
            if pat in sname and label not in packers:
                packers.append(label)

    high_ent_secs = [s for s in sections if s.get("entropy", 0.0) > 7.2]
    rwx_secs = [s for s in sections if s.get("permissions") == "RWX"]
    imp_cnt = parsed.get("imports_summary", {}).get("total_imports", 0)
    if high_ent_secs and imp_cnt < 15 and parsed["format"].startswith(("PE", "ELF")):
        if "High-Entropy/Minimal-Imports" not in packers:
            packers.append("High-Entropy/Minimal-Imports")

    ov_sigs = parsed.get("overlay", {}).get("signatures", [])
    if "PyInstaller" in ov_sigs and "PyInstaller" not in packers:
        packers.append("PyInstaller")

    # Runtime markers (bounded scan up to 32 MB)
    sample = data[:32 * 1024 * 1024]
    if b".gopclntab" in sample or b"runtime.main" in sample or any(s["name"] == ".gopclntab" for s in sections):
        runtimes.append("Go")
    if b"rustc/" in sample or b"_RNv" in sample:
        runtimes.append("Rust")
    if parsed.get("mitigations", {}).get("clr_dotnet_present") or b"BSJB" in sample:
        runtimes.append(".NET/CLR")
    if b"il2cpp_" in sample or b"global-metadata.dat" in sample or b"GameAssembly" in sample:
        runtimes.append("Unity-IL2CPP")
    if b"app.asar" in sample or parsed["format"] == "Electron ASAR":
        runtimes.append("Electron")
    if b"_kDartIsolateSnapshotInstructions" in sample:
        runtimes.append("Flutter/Dart")

    # Module recommendations
    if packers or high_ent_secs or rwx_secs:
        add_mod("03")
    if any(p in ("VMProtect", "Themida", "WinLicense") for p in packers):
        add_mod("04")
    if parsed.get("mitigations", {}).get("tls_callbacks_present") or any("UNALIGNED_EP_OUTSIDE_TEXT" in s.get("anomalies", []) for s in sections):
        add_mod("05")
    if parsed.get("imports_summary", {}).get("categories", {}).get("process_diagnostics"):
        add_mod("01")
    if parsed.get("imports_summary", {}).get("categories", {}).get("crypto") or high_ent_secs:
        add_mod("02")
    if "Unity-IL2CPP" in runtimes:
        add_mod("08")
    if parsed["format"] in ("APK", "IPA", "Android DEX", "Mach-O 64", "Mach-O 32", "Mach-O FAT") or "Flutter/Dart" in runtimes:
        add_mod("09")
    if parsed["format"] in ("WebAssembly", "Electron ASAR") or "Electron" in runtimes:
        add_mod("10")
    if any(r in runtimes for r in ("Go", "Rust", ".NET/CLR")):
        add_mod("11")
    arch_str = str(parsed.get("arch", {}).get("architecture", ""))
    if parsed["format"] == "Raw/Firmware" or any(a in arch_str for a in ("MIPS", "RISC-V", "ARM", "PowerPC")):
        add_mod("12")
    if not modules:
        add_mod("01")

    return {
        "packer_candidates": packers,
        "runtime_candidates": runtimes,
        "recommended_modules": modules,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    f = report["file"]
    a = report["arch"]
    m = report["mitigations"]
    h = report["heuristics"]
    lines = [
        f"# Binary Triage Report: `{f['name']}`",
        "",
        "## Identity",
        f"- **Size:** {f['size']} bytes | **Format:** `{report['format']}` | **Arch:** `{a.get('architecture')}` ({a.get('bits')}-bit, {a.get('endianness')})",
        f"- **SHA-256:** `{f['sha256']}`",
        f"- **MD5:** `{f['md5']}` | **SHA-1:** `{f['sha1']}`",
        f"- **ImageBase:** `{a.get('image_base', 'n/a')}` | **EntryPoint:** `{a.get('entry_point_va', a.get('entry_offset', 'n/a'))}`",
        f"- **Mitigations:** `{json.dumps(m)}`",
        "",
        "## Sections",
        "| Name | VA | VSize | RawOff | RawSize | Perms | Entropy | Anomalies |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for s in report["sections"][:32]:
        anom = ", ".join(s.get("anomalies", [])) or "NONE"
        lines.append(
            f"| `{s['name']}` | `{s['virtual_address']}` | {s['virtual_size']} | `{s['raw_offset']}` | {s['raw_size']} | `{s['permissions']}` | {s['entropy']:.2f} | {anom} |"
        )
    lines.extend([
        "",
        "## Heuristics & Routing",
        f"- **Packer Candidates:** {', '.join(h['packer_candidates']) or 'None'}",
        f"- **Runtime Candidates:** {', '.join(h['runtime_candidates']) or 'None'}",
        f"- **Recommended Modules:** {', '.join(h['recommended_modules'])}",
        f"- **Imports:** {report['imports_summary']['total_imports']} total across {report['imports_summary']['library_count']} libraries",
        f"- **High-Signal Strings:** {len(report['high_signal_strings'])} captured",
    ])
    return "\n".join(lines) + "\n"


def triage_file(path: Path, max_strings: int, min_str_len: int, max_imports: int, entropy_window: int) -> Dict[str, Any]:
    file_info = compute_hashes(path)
    data = path.read_bytes()

    if len(data) >= 64 and data[:2] == b"MZ":
        try:
            parsed = parse_pe(data, max_imports)
        except ValueError:
            parsed = parse_raw_or_pyc(path, data, entropy_window)
    elif len(data) >= 52 and data[:4] == b"\x7fELF":
        parsed = parse_elf(data, max_imports)
    elif len(data) >= 32 and struct.unpack_from(">I", data, 0)[0] in (
        0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE, 0xCAFEBABE, 0xCAFEBABF
    ):
        try:
            parsed = parse_macho_or_fat(data, max_imports)
        except ValueError:
            parsed = parse_raw_or_pyc(path, data, entropy_window)
    elif len(data) >= 8 and data[:4] == b"\x00asm":
        parsed = parse_wasm(data)
    elif len(data) >= 112 and data[:4] == b"dex\n":
        parsed = parse_dex(data)
    elif len(data) >= 30 and data[:4] == b"PK\x03\x04":
        try:
            parsed = parse_zip_container(path, data)
        except zipfile.BadZipFile:
            parsed = parse_raw_or_pyc(path, data, entropy_window)
    else:
        asar = parse_asar(data)
        parsed = asar if asar is not None else parse_raw_or_pyc(path, data, entropy_window)

    heuristics = compute_heuristics(parsed, data)
    strings = extract_high_signal_strings(data, min_str_len, max_strings)
    return {
        "file": file_info,
        "format": parsed["format"],
        "arch": parsed["arch"],
        "mitigations": parsed["mitigations"],
        "sections": parsed["sections"],
        "overlay": parsed["overlay"],
        "heuristics": heuristics,
        "imports_summary": parsed["imports_summary"],
        "high_signal_strings": strings,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Universal binary and container triage fingerprinter (stdlib-only).")
    parser.add_argument("target_path", help="Path to target binary or container file.")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output (default).")
    parser.add_argument("--markdown", action="store_true", help="Emit compact Markdown triage card.")
    parser.add_argument("--out", help="Write report to output file instead of stdout.")
    parser.add_argument("--max-strings", type=int, default=120, help="Maximum high-signal strings (default: 120).")
    parser.add_argument("--min-str-len", type=int, default=5, help="Minimum string length (default: 5).")
    parser.add_argument("--max-imports", type=int, default=200, help="Maximum sample imports (default: 200).")
    parser.add_argument("--entropy-window", type=int, default=4096, help="Entropy window size for raw blobs (default: 4096).")
    args = parser.parse_args(argv)

    target = Path(args.target_path)
    if not target.is_file():
        print(f"error: target file not found: {target}", file=sys.stderr)
        return 2

    try:
        report = triage_file(target, args.max_strings, args.min_str_len, args.max_imports, args.entropy_window)
    except Exception as exc:
        print(f"error: failed to analyze {target}: {exc}", file=sys.stderr)
        return 1

    output = render_markdown(report) if args.markdown and not args.as_json else json.dumps(report, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
