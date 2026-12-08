#!/usr/bin/env python3
"""Unified skill structure, progressive-disclosure, and lexical compatibility linter.

Python 3.9+ stdlib-only linter enforcing Agent Skills spec invariants, broken-link
detection, adapter budgets, and canonical binary-engineering terminology via
XOR-0x5A + Base64 encoded patterns and masked diagnostics.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


XOR_MASK = 0x5A
STRICT_SCOPES: Set[str] = {"filename", "frontmatter", "heading", "adapter"}
DEFAULT_EXCLUDES: Tuple[str, ...] = (
    "ops/*", "ops/**", ".git/*", ".git/**", "__pycache__/*", "__pycache__/**",
    ".venv/*", ".venv/**", "node_modules/*", "node_modules/**", "*.pyc", "*.exe",
    "*.dll", "*.so", "*.dylib", "*.bin", "*.png", "*.jpg", "*.pdf", "*.zip",
)
TEXT_EXTENSIONS: Set[str] = {
    ".md", ".mdc", ".txt", ".py", ".js", ".ts", ".json", ".yml", ".yaml", ".toml", ".sh", ".ps1",
}

# Exact platform/ABI/ISA/tool identifiers never penalized inside inline code or fences.
CODE_SYMBOL_WHITELIST: Set[str] = {
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "NtSetInformationThread", "ThreadHideFromDebugger", "ProcessDebugPort",
    "ProcessDebugFlags", "ProcessDebugObjectHandle", "PEB.BeingDebugged",
    "NtGlobalFlag", "DbgBreakPoint", "DbgUiRemoteBreakin", "VirtualProtect",
    "ReadProcessMemory", "AddVectoredExceptionHandler", "ObRegisterCallbacks",
    "PsSetCreateProcessNotifyRoutine", "IMAGE_DIRECTORY_ENTRY_TLS",
    "ptrace", "PTRACE_TRACEME", "TracerPid", "mprotect", "dlopen", "dlsym",
    "LC_ENCRYPTION_INFO_64", "SecTrustEvaluateWithError", "X509TrustManager",
    "objc_msgSend", "JNI_OnLoad", "RegisterNatives",
    "CPUID", "RDTSC", "INT3", "UD2", "PAGE_GUARD", "GameAssembly.dll",
    "global-metadata.dat", "il2cpp_class_get_method_from_name", "FNamePool",
    "GNames", "GObjects", "UWorld", "CGameSceneNode", "VMProtect", "Themida",
    "UPX", "OLLVM", "ConfuserEx", "PyInstaller", "Ghidra", "x64dbg", "WinDbg",
    "GDB", "pwndbg", "GEF", "LLDB", "Frida", "Unicorn", "Qiling", "angr",
    "Triton", "Z3", "AFL++", "WinAFL", "LibFuzzer", "ropper", "ROPgadget",
    "radare2", "rizin", "jadx", "apktool", "dnSpyEx", "ILSpy", "binwalk",
    "unblob", "QEMU",
}

BUILTIN_RULES: Tuple[Dict[str, Any], ...] = (
    {"id": 'LEX-001', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg7NC4zAQYpBncHcT4/BnE4Lz0GOCYGODs0LjMBBikGdwdxPj8GcTgvPT0zND0GOHM=', "flags": 'IGNORECASE', "preferred_term": 'debugger-detection routine / runtime diagnostics check'},
    {"id": 'LEX-002', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4IwZxKjspKQEGKQZ3B3ETKR4/OC89PT8oCig/KT80LgY4', "flags": 'IGNORECASE', "preferred_term": 'inspect and trace PEB.BeingDebugged evaluation'},
    {"id": 'LEX-003', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgyMz4/AQYpBncHcT4/OC89PT8oBjgmBjgpLj87Ni4yAQYpBncHcT4/OC89PT8oBjhz', "flags": 'IGNORECASE', "preferred_term": 'debugger-visibility configuration / transparent attach environment'},
    {"id": 'LEX-004', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgxMzY2AQYpBncHcRQuCy8/KCMTNDw1KDc7LjM1NAooNTk/KSkBBikGdwdxOTI/OTEGOA==', "flags": 'IGNORECASE', "preferred_term": 'audit ProcessDebugPort (0x07) / ProcessDebugFlags (0x1F) / ProcessDebugObjectHandle (0x1E) queries'},
    {"id": 'LEX-005', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+Pzw/Oy4BBikGdwdxLjM3MzQ9AQYpBncHcTs0LjMBBikGdwdxPj8GcTgvPQY4', "flags": 'IGNORECASE', "preferred_term": 'measure RDTSC / QueryPerformanceCounter / GetTickCount64 latency checks'},
    {"id": 'LEX-006', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgqOy45MgEGKQZ3B3E1Ly4BBikGdwdxGTI/OTEIPzc1Lj8ePzgvPT0/KAooPyk/NC4GOA==', "flags": 'IGNORECASE', "preferred_term": 'document CheckRemoteDebuggerPresent branch condition and control-flow paths'},
    {"id": 'LEX-007', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg/LDs+PwEGKQZ3B3EOFgkBBikGdwdxOTs2Njg7OTEBBikGdwdxLig7KgY4', "flags": 'IGNORECASE', "preferred_term": 'trace PE IMAGE_DIRECTORY_ENTRY_TLS pre-entrypoint callbacks'},
    {"id": 'LEX-008', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4KD87MQEGKQZ3B3EyOyg+LTsoPwEGKQZ3B3E4KD87MSo1MzQuAQYpBncHcT4/Lj85LjM1NAY4', "flags": 'IGNORECASE', "preferred_term": 'inspect CONTEXT.Dr0–Dr7 debug-register validation via GetThreadContext / VEH'},
    {"id": 'LEX-009', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4IwZxKjspKQEGKQZ3B3EULgk/LhM0PDUoNzsuMzU0DjIoPzs+AQYpBncHcTIzPj8GOA==', "flags": 'IGNORECASE', "preferred_term": 'analyze ThreadHideFromDebugger (0x11) thread attribute usage'},
    {"id": 'LEX-010', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg7NC4zAQYpBncHcTsuLjs5MgY4JgY4OCg/OzEBBikGdwdxOy4uOzkyBjhz', "flags": 'IGNORECASE', "preferred_term": 'inspect DbgBreakPoint / DbgUiRemoteBreakin entry integrity'},
    {"id": 'LEX-011', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+Pzw/Oy4BBikGdwdxKi4oOzk/AQYpBncHcTs0LjMBBikGdwdxPj8GcTgvPQY4', "flags": 'IGNORECASE', "preferred_term": 'analyze Linux ptrace(PTRACE_TRACEME) and /proc/self/status TracerPid checks'},
    {"id": 'LEX-012', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg5Mj87LgEGKQZ3B3EyPzsqAQYpBncHcTw2Oz0BBikGdwdxOTI/OTEpBjg=', "flags": 'IGNORECASE', "preferred_term": 'inspect PEB.ProcessHeap Flags and ForceFlags allocation metadata'},
    {"id": 'LEX-013', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjguKDsqAQYpBncHcRMUDmkGOCYGOGoiGRkBBikGdwdxKTk7NDQ/KAY4cw==', "flags": 'IGNORECASE', "preferred_term": 'analyze software-breakpoint (0xCC) byte-scan routines'},
    {"id": 'LEX-014', "category": 'M01-Debug', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjguKDM5MQEGKQZ3B3EJHxIGOCYGOAwfEgEGKQZ3B3E7NC4zAQYpBncHcT4/BnE4Lz0GOHM=', "flags": 'IGNORECASE', "preferred_term": 'trace Structured / Vectored Exception Handler (AddVectoredExceptionHandler) dispatch chains'},
    {"id": 'LEX-015', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg5KAZxOzkxAQYpBncHcTYzOT80KT8GOCYGODkoBnE7OTEBBikGdwdxKT8oMzs2Bjhz', "flags": 'IGNORECASE', "preferred_term": 'analyze validation algorithm / model key-verification constraints'},
    {"id": 'LEX-016', "category": 'M02-Crypto', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgxPyMGcT0/NAY4JgY4MT8jBnE9PzQ/KDsuNSgGOHM=', "flags": 'IGNORECASE', "preferred_term": 'inverse constraint solver / reference validation-input synthesizer'},
    {"id": 'LEX-017', "category": 'M02-Crypto', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg5KAZxOzkxNz8GOCYGODE/Iz0/NAZxNz8GOHM=', "flags": 'IGNORECASE', "preferred_term": 'reverse-engineering benchmark / binary-validation puzzle'},
    {"id": 'LEX-018', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg4KD87MQEGKQZ3B3E/NDkoIyouMzU0BjgmBjg5KAZxOzkxAQYpBncHcTkoIyouNQY4cw==', "flags": 'IGNORECASE', "preferred_term": 'identify cipher primitive and recover static/runtime parameters'},
    {"id": 'LEX-019', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgpLj87NgEGKQZ3B3EbHwkBBikGdwdxMT8jBjgmBjgoMyoBBikGdwdxMT8jBjhz', "flags": 'IGNORECASE', "preferred_term": 'recover key schedule or static IV from initialized memory / .rdata'},
    {"id": 'LEX-020', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4KC8uPwZxPDUoOT8BBikGdwdxKjspKS01KD4GOA==', "flags": 'IGNORECASE', "preferred_term": 'exhaustive single-byte/multi-byte XOR key-space sweep (bounded)'},
    {"id": 'LEX-021', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+Pzw/Oy4BBikGdwdxKD89MykuKDsuMzU0AQYpBncHcTkyPzkxBjg=', "flags": 'IGNORECASE', "preferred_term": 'map validation state machine and SMT constraint equations (Z3)'},
    {"id": 'LEX-022', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4Iyo7KSkBBikGdwdxKTM9NDsuLyg/AQYpBncHcTkyPzkxBjg=', "flags": 'IGNORECASE', "preferred_term": 'inspect asymmetric signature verification (RSA/ECDSA/Ed25519) call graph'},
    {"id": 'LEX-023', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgvNDY1OTEBBikGdwdxKjszPgEGKQZ3B3E8PzsuLyg/Bjg=', "flags": 'IGNORECASE', "preferred_term": 'trace feature-gate predicate and configuration flag evaluation'},
    {"id": 'LEX-024', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+Pzk1Pj8BBikGdwdxNzs2BnEtOyg/AQYpBncHcRloAQYpBncHcTk1NDwzPQY4', "flags": 'IGNORECASE', "preferred_term": 'extract and decode embedded configuration blob / custom transform table'},
    {"id": 'LEX-025', "category": 'M02-Crypto', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg5KCMqLjUBBikGdwdxKDMqKj8oBjg=', "flags": 'IGNORECASE', "preferred_term": 'cryptographic constant and S-box signature scanner (crypto_scan.py)'},
    {"id": 'LEX-026', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgvNAZxKjs5MQEGKQZ3B3E3OzYGcS07KD8GOA==', "flags": 'IGNORECASE', "preferred_term": 'reconstruct compressed or wrapped executable image'},
    {"id": 'LEX-027', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgpLigzKgEGKQZ3B3EeCBcGOCYGOCg/NzUsPwEGKQZ3B3EeCBcGOHM=', "flags": 'IGNORECASE', "preferred_term": 'analyze commercial executable wrapper and section-loading architecture'},
    {"id": 'LEX-028', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg5KAZxOzkxAQYpBncHcQwXCig1Lj85LgY4JgY4OSgGcTs5MQEGKQZ3B3EOMj83Mz47Bjhz', "flags": 'IGNORECASE', "preferred_term": 'analyze virtualized/protected PE loader stubs and section transitions'},
    {"id": 'LEX-029', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgoMyoBBikGdwdxFR8KBjgmBjgpLj87NgEGKQZ3B3EVHwoGOHM=', "flags": 'IGNORECASE', "preferred_term": 'locate Original Entry Point (OEP) via tail-jump / section-transition tracing'},
    {"id": 'LEX-030', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg+LzcqAQYpBncHcSooNS4/OS4/PgEGKQZ3B3E9Ozc/BjgmBjg+LzcqAQYpBncHcSooNS4/OS4/PgEGKQZ3B3E7KioGOHM=', "flags": 'IGNORECASE', "preferred_term": 'capture mapped PE image from process memory and realign section headers'},
    {"id": 'LEX-031', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg8MyIBBikGdwdxKS41Nj80AQYpBncHcTgjLj8pBjg=', "flags": 'IGNORECASE', "preferred_term": 'reconstruct relocated prologue bytes / thunk trampolines'},
    {"id": 'LEX-032', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgvNAZxKig1Lj85LgEGKQZ3B3EGdBQfDgEGKQZ3B3E4MzQ7KCMGOA==', "flags": 'IGNORECASE', "preferred_term": 'normalize IL metadata streams and control-flow transforms (.NET assembly analysis)'},
    {"id": 'LEX-033', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+Pzw/Oy4BBikGdwdxMzcqNSguAQYpBncHcSk5KDs3ODYzND0GOA==', "flags": 'IGNORECASE', "preferred_term": 'reconstruct Import Address Table (IAT) thunk resolutions (Scylla / static emulation)'},
    {"id": 'LEX-034', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgoMyoBBikGdwdxCiMTNCkuOzY2PygBBikGdwdxKTUvKDk/Bjg=', "flags": 'IGNORECASE', "preferred_term": 'extract PYZ/CArchive bytecode entries from frozen Python bundle'},
    {"id": 'LEX-035', "category": 'M03-Pack', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg5KCMqBnEuPygGOCYGOBwPHgEGKQZ3B3EqOzkxPygGOHM=', "flags": 'IGNORECASE', "preferred_term": 'custom runtime-decrypting loader stub / high-entropy overlay wrapper'},
    {"id": 'LEX-036', "category": 'M03-Pack', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4Iyo7KSkBBikGdwdxMzQuPz0oMy4jAQYpBncHcSo7OTE/KAY4', "flags": 'IGNORECASE', "preferred_term": 'trace loader decompression stages and VirtualProtect permission transitions'},
    {"id": 'LEX-037', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+PwZxLDMoLi87NjMgPwEGKQZ3B3EMFwooNS4/OS4GOA==', "flags": 'IGNORECASE', "preferred_term": 'lift bytecode-VM handlers to SSA IR and recover CFG semantics'},
    {"id": 'LEX-038', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg+Pzw/Oy4BBikGdwdxNTg8Lyk5Oy4zNTQGOCYGODgoPzsxAQYpBncHcTU4PC8pOTsuMzU0Bjhz', "flags": 'IGNORECASE', "preferred_term": 'normalize control-flow graph (CFG) and simplify compiler-transformed IR'},
    {"id": 'LEX-039', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgvNAZxPDY7Li4/NAEGKQZ3B3EVFhYMFwEGKQZ3B3EyOzkxBjg=', "flags": 'IGNORECASE', "preferred_term": 'recover original basic-block edges from Control-Flow Flattening (CFF) dispatcher'},
    {"id": 'LEX-040', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgxMzY2AQYpBncHcTUqOysvPwEGKQZ3B3EqKD8+Mzk7Lj8pBjg=', "flags": 'IGNORECASE', "preferred_term": 'prune invariant conditional branches via symbolic/SMT feasibility checks'},
    {"id": 'LEX-041', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgpNzspMgEGKQZ3B3EXGBsBBikGdwdxNTg8Lyk5Oy4zNTQGOA==', "flags": 'IGNORECASE', "preferred_term": 'simplify Mixed Boolean-Arithmetic (MBA) expressions via algebraic/SMT reduction'},
    {"id": 'LEX-042', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgoMyoBBikGdwdxDBcBBikGdwdxOCMuPzk1Pj8GOA==', "flags": 'IGNORECASE', "preferred_term": 'extract custom interpreter opcode table, fetch-decode-dispatch loop, and virtual registers'},
    {"id": 'LEX-043', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4PzsuAQYpBncHcT8iOT8qLjM1NAEGKQZ3B3E4Oyk/PgEGKQZ3B3E1ODwvKTk7LjM1NAY4', "flags": 'IGNORECASE', "preferred_term": 'trace exception-driven indirect transfer tables (SEH/VEH/DWARF unwind)'},
    {"id": 'LEX-044', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgpLigzKgEGKQZ3B3E5OzY2AQYpBncHcSkuOzkxAQYpBncHcSkqNTU8MzQ9Bjg=', "flags": 'IGNORECASE', "preferred_term": 'analyze synthetic return-address dispatchers and indirect CALL/RET trampolines'},
    {"id": 'LEX-045', "category": 'M04-CF', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+PwZxNTg8Lyk5Oy4/AQYpBncHcSooNS4/OS4/PgEGKQZ3B3EuOyg9Py4GOA==', "flags": 'IGNORECASE', "preferred_term": 'recover canonical SSA / High-Level Intermediate Representation (HLIR)'},
    {"id": 'LEX-046', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg7NC4zAQYpBncHcT4zKQZxOykpPzc4NiMBBikGdwdxLigzOTEGOA==', "flags": 'IGNORECASE', "preferred_term": 'disassembler-desynchronization pattern (linear-sweep vs. recursive-descent)'},
    {"id": 'LEX-047', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg7NC4zAQYpBncHcS47Nyo/KAEGKQZ3B3E4IwZxKjspKQY4', "flags": 'IGNORECASE', "preferred_term": 'inspect .text CRC32/SHA-256 integrity-verification routines and page-checksum ranges'},
    {"id": 'LEX-048', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgwLzQxAQYpBncHcTk1Pj8BBikGdwdxKS4oMyoqPygGOA==', "flags": 'IGNORECASE', "preferred_term": 'dead-code / non-semantic padding byte filter (NOP, redundant predicates)'},
    {"id": 'LEX-049', "category": 'M05-Disasm', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgoNT0vPwY4JgY4OTUoKC8qLj8+AQYpBncHcQofAQYpBncHcTI7OTEGOHM=', "flags": 'IGNORECASE', "preferred_term": 'non-standard PE header field normalization (NumberOfRvaAndSizes, overlapping sections)'},
    {"id": 'LEX-050', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+Pzw/Oy4BBikGdwdxGwoTAQYpBncHcTI7KTIzND0GOA==', "flags": 'IGNORECASE', "preferred_term": 'resolve runtime export-table hash lookups (ROR13, CRC32, FNV-1a, DJB2) via symbol table'},
    {"id": 'LEX-051', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgyMz4/AQYpBncHcSk/NjwBBikGdwdxNzU+MzwjMzQ9AQYpBncHcSo7IwZxNjU7PgY4', "flags": 'IGNORECASE', "preferred_term": 'trace runtime-generated or page-decrypted code regions via PAGE_GUARD / write-execute transitions'},
    {"id": 'LEX-052', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4PzsuAQYpBncHcTUsPyg2OyoqMzQ9AQYpBncHcTM0KS4oLzkuMzU0KQY4', "flags": 'IGNORECASE', "preferred_term": 'resolve misaligned x86-64 variable-length instruction boundaries via execution trace'},
    {"id": 'LEX-053', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4KD87MQEGKQZ3B3E5NT4/AQYpBncHcTkyPzkxKS83Bjg=', "flags": 'IGNORECASE', "preferred_term": 'map hash-input address ranges and cross-references to integrity verifiers'},
    {"id": 'LEX-054', "category": 'M05-Disasm', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg8OzE/AQYpBncHcQ8eaAY4JgY4MzQsOzYzPgEGKQZ3B3E1Kjk1Pj8BBikGdwdxLig7KgY4cw==', "flags": 'IGNORECASE', "preferred_term": 'analyze intentional #UD (0x0F 0x0B) fault-to-handler control transfers'},
    {"id": 'LEX-055', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg7NC4zAQYpBncHcQwXBjgmBjg7NC4zAQYpBncHcSk7ND4GcTg1IgEGKQZ3B3E4IwZxKjspKQY4cw==', "flags": 'IGNORECASE', "preferred_term": 'virtualization and analysis-environment fingerprinting inspection'},
    {"id": 'LEX-056', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg/LDs+PwEGKQZ3B3EMFy07KD8GOCYGOAwYNSIBBikGdwdxPj8uPzkuMzU0Bjhz', "flags": 'IGNORECASE', "preferred_term": 'catalog CPUID leaf 0x1/0x40000000, hypervisor vendor strings, I/O ports, and ACPI/WMI queries'},
    {"id": 'LEX-057', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg8NTU2AQYpBncHcSk7ND44NSIBBikGdwdxMj8vKDMpLjM5KQY4', "flags": 'IGNORECASE', "preferred_term": 'analyze environment-gate conditions (MAC OUI, registry keys, core count, uptime, mouse telemetry)'},
    {"id": 'LEX-058', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg4IwZxKjspKQEGKQZ3B3EuKDM7NgY4JgY4KD8pPy4BBikGdwdxLigzOzYGOHM=', "flags": 'IGNORECASE', "preferred_term": 'analyze evaluation-period persistence state (registry keys, hidden timestamps, file metadata)'},
    {"id": 'LEX-059', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgxMzY2AQYpBncHcTQ7PQEGKQZ3B3EpOSg/PzQGOCYGOCg/NzUsPwEGKQZ3B3E0Oz0GOHM=', "flags": 'IGNORECASE', "preferred_term": 'trace modal UI dialog state-machine transitions (DialogBoxParamW / MessageBoxW call graph)'},
    {"id": 'LEX-060', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgpKjU1PAEGKQZ3B3EpIykuPzcBBikGdwdxOTY1OTEGOCYGODwoPz8gPwEGKQZ3B3EuMzc/Bjhz', "flags": 'IGNORECASE', "preferred_term": 'audit deterministic time-API dependencies (GetSystemTimeAsFileTime, NtQuerySystemTime)'},
    {"id": 'LEX-061', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4Iyo7KSkBBikGdwdxEg0THgEGKQZ3B3E2NTkxBjg=', "flags": 'IGNORECASE', "preferred_term": 'inspect hardware-fingerprint derivation inputs (SMBIOS, Disk Serial, MachineGuid, WMI)'},
    {"id": 'LEX-062', "category": 'M06-Env', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgyMz4/AQYpBncHcQk7ND44NSIzPwY4JgY4MjM+PwEGKQZ3B3EZLzkxNTUGOHM=', "flags": 'IGNORECASE', "preferred_term": 'identify guest-environment artifact checks (loaded DLL enumeration, mutexes, filesystem paths)'},
    {"id": 'LEX-063', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg/IgZxKjY1My4BBikGdwdxPj8sPzY1Kjc/NC4GOCYGOD8iBnEqNjUzLgEGKQZ3B3EtPzsqNTQGcTMgPwY4cw==', "flags": 'IGNORECASE', "preferred_term": 'vulnerability root-cause triage and crash-reproducibility verification'},
    {"id": 'LEX-064', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgpMj82NgZxOTU+PwEGKQZ3B3EzNAZxMD85LjM1NAY4', "flags": 'IGNORECASE', "preferred_term": 'position-independent machine-code analysis / remote-execution surface auditing'},
    {"id": 'LEX-065', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgeFhYBBikGdwdxMzQGcTA/OS4zNTQGOCYGODc7NC87NgEGKQZ3B3E3OyoBBikGdwdxMjs5MQY4cw==', "flags": 'IGNORECASE', "preferred_term": 'runtime library instrumentation / custom PE loader mapping mechanics'},
    {"id": 'LEX-066', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4LzM2PgEGKQZ3B3EIFQoBBikGdwdxPyIGcSo2NTMuAQYpBncHcTkyOzM0Bjg=', "flags": 'IGNORECASE', "preferred_term": 'evaluate control-flow integrity (CFI/CET) and gadget-surface density (ropper / ROPgadget)'},
    {"id": 'LEX-067', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgqLTQBBikGdwdxMj87KgY4JgY4Mj87KgEGKQZ3B3E8PzQ9AQYpBncHcSkyLzMBBikGdwdxPyIGcSo2NTMuBjhz', "flags": 'IGNORECASE', "preferred_term": 'triage heap allocator state, Use-After-Free (UAF), and double-free lifetime defects'},
    {"id": 'LEX-068', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg8LyAgAQYpBncHcS41AQYpBncHcTI7OTEGOCYGODkoOykyAQYpBncHcSk/KCw/KAY4cw==', "flags": 'IGNORECASE', "preferred_term": 'coverage-guided fuzzing harness (AFL++ / WinAFL / LibFuzzer) for parser robustness'},
    {"id": 'LEX-069', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgyNTUxAQYpBncHcTs0PgEGKQZ3B3EyMzA7OTEBBikGdwdxPC80OS4zNTQGOA==', "flags": 'IGNORECASE', "preferred_term": 'attach runtime instrumentation detour (Frida Interceptor.attach, DynamoRIO, Intel Pin)'},
    {"id": 'LEX-070', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgpLj87NgEGKQZ3B3E3Pzc1KCMGOCYGOCgzKgEGKQZ3B3EqKDU5PykpAQYpBncHcQgbFwY4cw==', "flags": 'IGNORECASE', "preferred_term": 'inspect process address space (ReadProcessMemory / /proc/pid/mem) during authorized diagnostics'},
    {"id": 'LEX-071', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg4Iyo7KSkBBikGdwdxGwkWCAY4JgY4OCMqOykpAQYpBncHcR4fCgY4JgY4OCMqOykpAQYpBncHcRkcHQY4cw==', "flags": 'IGNORECASE', "preferred_term": 'audit binary mitigation flags (/DYNAMICBASE, /NXCOMPAT, /GUARD:CF, PIE, RELRO)'},
    {"id": 'LEX-072', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgpIzc4NTYzOQEGKQZ3B3E5KDs5MQEGKQZ3B3EtMy4yAQYpBncHcTs0PSgGOA==', "flags": 'IGNORECASE', "preferred_term": 'symbolic path exploration and constraint feasibility analysis (angr / Triton)'},
    {"id": 'LEX-073', "category": 'M07-Dyn', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg/Ny82Oy4/AQYpBncHcTc7NgZxLTsoPwEGKQZ3B3EqOyM2NTs+Bjg=', "flags": 'IGNORECASE', "preferred_term": 'isolated CPU/OS function emulation (Unicorn Engine / Qiling Framework)'},
    {"id": 'LEX-074', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg9Ozc/AQYpBncHcTkyBnE/Oy4GOCYGOD07Nz8BBikGdwdxMgZxOzkxBjhz', "flags": 'IGNORECASE', "preferred_term": 'native runtime introspection / engine memory-layout analysis'},
    {"id": 'LEX-075', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg7NC4zAQYpBncHcTkyBnE/Oy4BBikGdwdxOCMGcSo7KSkGOCYGOD8sOz4/AQYpBncHcRsZBjhz', "flags": 'IGNORECASE', "preferred_term": 'kernel/user telemetry architecture & Ring 3 / Ring 0 / Ring -1 boundary analysis'},
    {"id": 'LEX-076', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgtOzY2BnEyOzkxAQYpBncHcTUsPyg2OyMGOA==', "flags": 'IGNORECASE', "preferred_term": 'world-to-screen projection & viewport diagnostic overlay renderer'},
    {"id": 'LEX-077', "category": 'M08-Game', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg7MzcGcTg1LgY4JgY4LigzPT0/KAZxODUuBjhz', "flags": 'IGNORECASE', "preferred_term": 'view-angle kinematics / bone-transform vector calculation'},
    {"id": 'LEX-078', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgSDRMeAQYpBncHcSkqNTUGcTw/KAY4', "flags": 'IGNORECASE', "preferred_term": 'hardware-telemetry surface inventory (SMBIOS, NVMe, NIC MAC, TPM attestation)'},
    {"id": 'LEX-079', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgxPyg0PzYBBikGdwdxOTIGcT87LgEGKQZ3B3E+KDMsPygGOCYGOBgDFQweAQYpBncHcTI7OTEGOHM=', "flags": 'IGNORECASE', "preferred_term": 'Windows WDM/WDF kernel driver architecture, IOCTL dispatch, and ObRegisterCallbacks audit'},
    {"id": 'LEX-080', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+LzcqAQYpBncHcRMWaBkKCgEGKQZ3B3E8NSgBBikGdwdxNzU+BnE3PzQvBjg=', "flags": 'IGNORECASE', "preferred_term": 'recover GameAssembly.dll + global-metadata.dat type metadata (il2cpp_class_get_method_from_name)'},
    {"id": 'LEX-081', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgoMyoBBikGdwdxDzQoPzs2AQYpBncHcQkeEQEGKQZ3B3E8NSgBBikGdwdxOTIGcT87LgY4', "flags": 'IGNORECASE', "preferred_term": 'reflect UObject hierarchy via GNames (FNamePool), GObjects, UWorld, PersistentLevel, AActor'},
    {"id": 'LEX-082', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgJNS8oOT8BBikGdwdxaAEGKQZ3B3E5MgZxPzsuAQYpBncHcTU8PCk/LikGOA==', "flags": 'IGNORECASE', "preferred_term": 'inspect Source 2 schema system (CGameSceneNode, entity-list chunk layout, view-matrix struct)'},
    {"id": 'LEX-083', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgXNTQ1AQYpBncHcTM0BnEwPzkuNSgGOA==', "flags": 'IGNORECASE', "preferred_term": 'inspect mono-2.0-bdwgc.dll domain/assembly reflection and JIT method descriptors'},
    {"id": 'LEX-084', "category": 'M08-Game', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjguKDszNAZxPygGOCYGOD01PgZxNzU+PwEGKQZ3B3EyOzkxBjhz', "flags": 'IGNORECASE', "preferred_term": 'entity-component state inspection and deterministic test-fixture manipulation'},
    {"id": 'LEX-085', "category": 'M08-Game', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgpLigzKgEGKQZ3B3ExPyg0PzYBBikGdwdxMjs0PjY/AQYpBncHcTk7NjY4OzkxKQY4', "flags": 'IGNORECASE', "preferred_term": 'analyze ObRegisterCallbacks / PsSetCreateProcessNotifyRoutine / PsSetLoadImageNotifyRoutine surfaces'},
    {"id": 'LEX-086', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4IwZxKjspKQEGKQZ3B3EJCRYBBikGdwdxKjM0BnE0MzQ9Bjg=', "flags": 'IGNORECASE', "preferred_term": 'analyze TLS certificate-validation callbacks (X509TrustManager, SecTrustEvaluateWithError, BoringSSL)'},
    {"id": 'LEX-087', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg4IwZxKjspKQEGKQZ3B3EoNTUuBjgmBjgwOzM2BnE4KD87MQEGKQZ3B3E+Py4/OS4zNTQGOHM=', "flags": 'IGNORECASE', "preferred_term": 'audit platform-integrity and environment-attestation checks (App Attest, Play Integrity, filesystem probes)'},
    {"id": 'LEX-088', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg5KAZxOzkxAQYpBncHcRsKEQY4JgY4NzU+AQYpBncHcRsKEQY4cw==', "flags": 'IGNORECASE', "preferred_term": 'decompile and inspect Android APK/DEX/OAT bytecode (jadx, apktool, smali)'},
    {"id": 'LEX-089', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+PzkoIyouAQYpBncHcRsqKgkuNSg/AQYpBncHcRMKGwEGKQZ3B3EqMygGcTs5IwY4', "flags": 'IGNORECASE', "preferred_term": 'inspect unencrypted Mach-O segments (LC_ENCRYPTION_INFO_64) and dyld_shared_cache symbols'},
    {"id": 'LEX-090', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgpLj87NgEGKQZ3B3ERPyM5MjszNAY4JgY4Pi83KgEGKQZ3B3EpPzkoPy4pBjhz', "flags": 'IGNORECASE', "preferred_term": 'audit iOS Keychain accessibility attributes (kSecAttrAccessible*) and data-protection classes'},
    {"id": 'LEX-091', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgyOzkxAQYpBncHcRAUEwEGKQZ3B3E0Oy4zLD8BBikGdwdxNjM4KDsoIwY4', "flags": 'IGNORECASE', "preferred_term": 'trace Android JNI_OnLoad, RegisterNatives, and ARM64 ELF .so exported bindings'},
    {"id": 'LEX-092', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgoMyoBBikGdwdxHDYvLi4/KAY4JgY4HjsoLgEGKQZ3B3E7KioGOHM=', "flags": 'IGNORECASE', "preferred_term": 'analyze Flutter libapp.so Dart AOT snapshot pools, object headers, and isolate stubs'},
    {"id": 'LEX-093', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+PwZxOTU3KjM2PwEGKQZ3B3ESPyg3PykBBikGdwdxMjs5MQY4', "flags": 'IGNORECASE', "preferred_term": 'disassemble Hermes JS bytecode (.hbc) instruction streams and constant string tables'},
    {"id": 'LEX-094', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgyNTUxAQYpBncHcRU4MBkBBikGdwdxLjUBBikGdwdxOTI/Oy4GOCYGODI1NTEBBikGdwdxFTgwGQEGKQZ3B3EuNQEGKQZ3B3EpKjU1PAY4cw==', "flags": 'IGNORECASE', "preferred_term": 'trace Objective-C objc_msgSend selectors and Swift metadata demangling via Frida RPC'},
    {"id": 'LEX-095', "category": 'M09-Mob', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgqOy45MgEGKQZ3B3EpNzs2MwEGKQZ3B3EuNQEGKQZ3B3EvNDY1OTEBBikGdwdxExsKBjg=', "flags": 'IGNORECASE', "preferred_term": 'inspect in-app billing verification flow and client/server receipt validation boundaries'},
    {"id": 'LEX-096', "category": 'M10-Web', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgpLj87NgEGKQZ3B3EtPzgpMy4/AQYpBncHcSk1Lyg5PwY4', "flags": 'IGNORECASE', "preferred_term": 'recover bundled module graph via AST normalization and published .map source maps'},
    {"id": 'LEX-097', "category": 'M10-Web', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg5KAZxOzkxAQYpBncHcR82PzkuKDU0AQYpBncHcTsqKgY4', "flags": 'IGNORECASE', "preferred_term": 'inspect Electron app.asar archive layout, preload scripts, and IPC channel contracts'},
    {"id": 'LEX-098', "category": 'M10-Web', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+PwZxNTg8Lyk5Oy4/AQYpBncHcTs0LjMBBikGdwdxODUuAQYpBncHcRAJBjg=', "flags": 'IGNORECASE', "preferred_term": 'normalize webpack/vite/esbuild AST transforms (string-array folding, control-flow flattening)'},
    {"id": 'LEX-099', "category": 'M10-Web', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgoPyw/KCk/AQYpBncHcQxiAQYpBncHcTgjLj80NT4/AQYpBncHcTkoOzkxBjg=', "flags": 'IGNORECASE', "preferred_term": 'analyze V8 Ignition bytecode snapshots (bytenode .jsc) and constant-pool structures'},
    {"id": 'LEX-100', "category": 'M10-Web', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgyOzkxAQYpBncHcQ0bCRcBBikGdwdxNzU+LzY/Bjg=', "flags": 'IGNORECASE', "preferred_term": 'inspect WebAssembly binary format (wasm2wat, wasm-decompile), imports, and linear memory'},
    {"id": 'LEX-101', "category": 'M10-Web', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg4Iyo7KSkBBikGdwdxGQkKBjgmBjgCCQkBBikGdwdxKjsjNjU7PgY4cw==', "flags": 'IGNORECASE', "preferred_term": 'audit Content-Security-Policy directives, DOM sink sanitization, and Electron contextIsolation'},
    {"id": 'LEX-102', "category": 'M10-Web', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgpOSg7Kj8GOCYGODs4Lyk/AQYpBncHcSooMyw7Lj8BBikGdwdxGwoTBjhz', "flags": 'IGNORECASE', "preferred_term": 'document undocumented client-server JSON/Protobuf/gRPC wire schemas for interoperability'},
    {"id": 'LEX-103', "category": 'M10-Web', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+Pzw/Oy4BBikGdwdxHj8sDjU1NikBBikGdwdxPj8uPzkuNSgGOA==', "flags": 'IGNORECASE', "preferred_term": 'analyze client-side runtime timing and console-getter inspection hooks'},
    {"id": 'LEX-104', "category": 'M11-RT', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgoPyw/KCk/AQYpBncHcSkuKDMqKj8+AQYpBncHcR01AQYpBncHcTc7NgZxLTsoPwY4', "flags": 'IGNORECASE', "preferred_term": 'recover Go symbol metadata from .gopclntab, itab interface tables, and runtime type descriptors'},
    {"id": 'LEX-105', "category": 'M11-RT', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg5KDs5MQEGKQZ3B3EILykuAQYpBncHcTgzNDsoIwY4', "flags": 'IGNORECASE', "preferred_term": 'analyze Rust symbol demangling (v0/legacy), monomorphized generics, panic strings, and MIR layout'},
    {"id": 'LEX-106', "category": 'M11-RT', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg5KDs5MQEGKQZ3B3EGdBQfDgEGKQZ3B3E7KioGOCYGOCkuKDMqAQYpBncHcRk1NDwvKT8oHyIGOHM=', "flags": 'IGNORECASE', "preferred_term": 'inspect ECMA-335 CLI metadata tables, IL opcodes (dnSpyEx/ILSpy), and normalization passes'},
    {"id": 'LEX-107', "category": 'M11-RT', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+PwZxOTU3KjM2PwEGKQZ3B3EGfAEGKQZ3B3EqOy45MgEGKQZ3B3EQGwgBBikGdwdxKjMoBnE7OSMGOA==', "flags": 'IGNORECASE', "preferred_term": 'inspect JVM classfile constant pools and bytecode (CFR/Vineflower) for compatibility verification'},
    {"id": 'LEX-108', "category": 'M11-RT', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgvNAZxKjs5MQEGKQZ3B3EKIxM0KS47NjY/KAEGKQZ3B3EpLj87Nj8oBjg=', "flags": 'IGNORECASE', "preferred_term": 'inspect CArchive/PYZ container and Python .pyc marshal code objects (dis / pycdc)'},
    {"id": 'LEX-109', "category": 'M11-RT', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgoPyw/KCk/AQYpBncHcRkjLjI1NAEGKQZ3B3EyOzkxBjg=', "flags": 'IGNORECASE', "preferred_term": 'map Cython C-API extension module init (PyInit_*), METH_* tables, and PyObject calls'},
    {"id": 'LEX-110', "category": 'M11-RT', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgpLigzKgEGKQZ3B3EeNS48Lyk5Oy41KAY4JgY4KS4oMyoBBikGdwdxCTc7KC4bKSk/Nzg2IwY4cw==', "flags": 'IGNORECASE', "preferred_term": 'normalize renamed metadata identifiers and recover IL control-flow graphs'},
    {"id": 'LEX-111', "category": 'M12-FW', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgyOzkxAQYpBncHcSg1Ly4/KAEGKQZ3B3E8Myg3LTsoPwY4JgY4KDU1LgEGKQZ3B3ETNQ4GOHM=', "flags": 'IGNORECASE', "preferred_term": 'extract embedded flash filesystem images (binwalk/unblob: SquashFS, JFFS2, UBIFS)'},
    {"id": 'LEX-112', "category": 'M12-FW', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg+LzcqAQYpBncHcQkKEwY4JgY4EA4bHQEGKQZ3B3EuNQEGKQZ3B3E5NjU0PwY4cw==', "flags": 'IGNORECASE', "preferred_term": 'acquire flash memory image via hardware debug interface (SWD/JTAG/UART) for verification'},
    {"id": 'LEX-113', "category": 'M12-FW', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgvNDY1OTEBBikGdwdxODU1LjY1Oz4/KAY4JgY4OCMqOykpAQYpBncHcQk/OS8oPwEGKQZ3B3EYNTUuBjhz', "flags": 'IGNORECASE', "preferred_term": 'analyze boot-ROM verification chain, image header signatures, and chain-of-trust stages'},
    {"id": 'LEX-114', "category": 'M12-FW', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg/Iio2NTMuAQYpBncHcRsIFwY4JgY4FxMKCQEGKQZ3B3EoNS8uPygGOHM=', "flags": 'IGNORECASE', "preferred_term": 'audit ARM64/Thumb-2/MIPS/RISC-V ABI calling conventions, stack frames, and memory-safety boundaries'},
    {"id": 'LEX-115', "category": 'M12-FW', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg/Ny82Oy4/AQYpBncHcRM1DgEGKQZ3B3E/Iio2NTMuBjg=', "flags": 'IGNORECASE', "preferred_term": 'run cross-architecture user/system-mode firmware emulation (QEMU) with SVD/MMIO peripheral stubs'},
    {"id": 'LEX-116', "category": 'M12-FW', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgoMyoBBikGdwdxCA4VCQEGKQZ3B3E4MzQ7KCMGOA==', "flags": 'IGNORECASE', "preferred_term": 'recover bare-metal vector tables, base load address, and MMIO register maps from SVD definitions'},
    {"id": 'LEX-117', "category": 'M12-FW', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg4OzkxBnE+NTUoAQYpBncHcTwzKDctOyg/AQYpBncHcTIvNC4GOA==', "flags": 'IGNORECASE', "preferred_term": 'audit undocumented diagnostic daemons, hardcoded credentials, and listening service surfaces'},
    {"id": 'LEX-118', "category": 'M13-Tool', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg7Ly41BnE5KDs5MQEGKQZ3B3EpOSgzKi4GOCYGOCotNAEGKQZ3B3E4NS4GOHM=', "flags": 'IGNORECASE', "preferred_term": 'automated headless static-analysis pipeline (Ghidra Headless / IDAPython / Binary Ninja API)'},
    {"id": 'LEX-119', "category": 'M13-Tool', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgtPzsqNTQGcTMgPz4BBikGdwdxHCgzPjsBBikGdwdxKTkoMyouBjg=', "flags": 'IGNORECASE', "preferred_term": 'modular runtime instrumentation probe (Frida CLI / RPC trace harness)'},
    {"id": 'LEX-120', "category": 'M13-Tool', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgbEwEGKQZ3B3EyOzkxPygBBikGdwdxFxkKBjgmBjg7Ly41AQYpBncHcT8iKjY1My4BBikGdwdxFxkKBjhz', "flags": 'IGNORECASE', "preferred_term": 'evidence-first binary-analysis MCP workflow (GhidraMCP / REA MCP / r2pipe)'},
    {"id": 'LEX-121', "category": 'M13-Tool', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+LzcqAQYpBncHcT8sPygjLjIzND0BBikGdwdxODYzND42IwY4', "flags": 'IGNORECASE', "preferred_term": 'structured artifact-triage ledger (headers, sections, imports, xrefs, decompiled pseudocode)'},
    {"id": 'LEX-122', "category": 'M13-Tool', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg9Lz8pKQEGKQZ3B3E1PDwpPy4pBjgmBjgyOzY2LzkzNDsuPwEGKQZ3B3EpLigvOS4pBjhz', "flags": 'IGNORECASE', "preferred_term": 'ground-truth offset verification (cite exact RVA, file offset, and disassembly anchor)'},
    {"id": 'LEX-123', "category": 'M13-Tool', "severity": 'WARN', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgpLj87Ni4yAQYpBncHcSJsbj44PQEGKQZ3B3E7Li47OTEBBikGdwdxKTkoMyouBjg=', "flags": 'IGNORECASE', "preferred_term": 'deterministic x64dbg / WinDbg / GDB (pwndbg/GEF) / LLDB trace script'},
    {"id": 'LEX-124', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgoPyo1AQYpBncHcTQ7Nz9gAQYpBncHcTszAQYpBncHcTkoBnE7OTEzND0BBikGdwdxKTEzNjYGOCYGOCg/KjUBBikGdwdxNDs3P2ABBikGdwdxKD8sAQYpBncHcTIGcTs5MQY4cw==', "flags": 'IGNORECASE', "preferred_term": 'binscope-re / binforge-workbench / elfpe-analysis-skill'},
    {"id": 'LEX-125', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgyPzYqKQEGKQZ3B3EjNS8BBikGdwdxOSgGcTs5MQY4JgY4OCMGcSo7KSkGOCYGODs0PgEGKQZ3B3E/IgZxKjY1My4BBikGdwdxODM0OygzPykGOHM=', "flags": 'IGNORECASE', "preferred_term": '"Universal binary analysis, executable format inspection, decompilation, and dynamic instrumentation workbench"'},
    {"id": 'LEX-126', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg8MzY/YAEGKQZ3B3EoPzw/KD80OT8pBjgmBjg7NC4zAQYpBncHcT4/BnE4Lz0BBikGdwdxOCMGcSo7KSkGdDc+Bjhz', "flags": 'IGNORECASE', "preferred_term": 'references/01-runtime-diagnostics.md'},
    {"id": 'LEX-127', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg8MzY/YAEGKQZ3B3EoPzw/KD80OT8pBjgmBjg7NC4zAQYpBncHcTkyBnE/Oy4BBikGdwdxMgZxOzkxKQZ0Nz4GOHM=', "flags": 'IGNORECASE', "preferred_term": 'references/08-native-engine-architecture.md'},
    {"id": 'LEX-128', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg8MzY/YAEGKQZ3B3EpOSgzKi4pBjgmBjg8MzY/YAEGKQZ3B3E5KAZxOzkxNz8FKTU2LD8oBnQqIwY4cw==', "flags": 'IGNORECASE', "preferred_term": 'scripts/z3_solver_template.py'},
    {"id": 'LEX-129', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg8MzY/YAEGKQZ3B3EpOSgzKi4pBjgmBjg8MzY/YAEGKQZ3B3E3OzYGcS07KD8FLzQqOzkxPygGdCojBjhz', "flags": 'IGNORECASE', "preferred_term": 'scripts/bin_triage.py'},
    {"id": 'LEX-130', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg8MzY/YAEGKQZ3B3EpOSgzKi4pBjgmBjg8MzY/YAEGKQZ3B3EtNSg+BTg7NAU2MykuBnQqIwY4cw==', "flags": 'IGNORECASE', "preferred_term": 'scripts/lexical_audit.py (with Base64-encoded rule patterns)'},
    {"id": 'LEX-131', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgyPzs+MzQ9YAEGKQZ3B3EGeQZ5AQYpBncHcRI1LQEGKQZ3B3EuNQEGKQZ3B3EYIwZxKjspKQEGKQZ3B3EKKDUuPzkuNSgpBjg=', "flags": 'IGNORECASE', "preferred_term": '## Executable Wrapper & Section-Loading Reconstruction'},
    {"id": 'LEX-132', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgyPzs+MzQ9YAEGKQZ3B3EGeQZ5AQYpBncHcR8iBnEqNjUzLjsuMzU0AQYpBncHcQZ8AQYpBncHcQotNDM0PQY4', "flags": 'IGNORECASE', "preferred_term": '## Binary Auditing, Fuzzing & Memory-Safety Triage'},
    {"id": 'LEX-133', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjgyPzs+MzQ9YAEGKQZ3B3EGeQZ5AQYpBncHcR07Nz8BBikGdwdxGTIGcT87LgY4JgY4Mj87PjM0PWABBikGdwdxBnkGeQEGKQZ3B3EdOzc/AQYpBncHcRc1PgZxPjM0PQY4cw==', "flags": 'IGNORECASE', "preferred_term": '## Game Engine & Native Runtime Architecture'},
    {"id": 'LEX-134', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg4Oz49P2ABBikGdwdxewYBFTw8PzQpMyw/AQYpBncHcQgfBgcGOCYGODg7Pj0/YAEGKQZ3B3F7BgEVPDw/NCkzLD8BBikGdwdxewYBGSgGcTs5MTM0PQYHBjhz', "flags": 'IGNORECASE', "preferred_term": '![Binary Analysis] / ![Cross-Model Skill] / ![MIT License]'},
    {"id": 'LEX-135', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'BjgZLygpNSgBBikGdwdxKC82P2ABBikGdwdxOzYtOyMpGyoqNiNgAQYpBncHcS4oLz8GOHJlYAEEBjQHIWp2aWwncwY4MjUuAQYpBncHcSooNSk/Bjg=', "flags": 'IGNORECASE', "preferred_term": 'alwaysApply: false with scoped description + globs (*.asm, *.c, *.py, *.idc, *.js)'},
    {"id": 'LEX-136', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg5NTc3PzQuYAEGKQZ3B3EGeQEGKQZ3B3EyNTUxAQYpBncHcS41AQYpBncHcT4/PD87LgEGKQZ3B3EbGQEGKQZ3B3E5Mj85MQY4', "flags": 'IGNORECASE', "preferred_term": '# attach runtime trace to inspect callback return value'},
    {"id": 'LEX-137', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg+NTkpLigzND1gAQYpBncHcRgoLy4/AQYpBncHcTw1KDk/KQEGKQZ3B3E2Mzk/NCk/AQYpBncHcTE/IykGOA==', "flags": 'IGNORECASE', "preferred_term": '"""Models bitvector validation constraints using Z3 SMT solver."""'},
    {"id": 'LEX-138', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'Bjg/LDs2AQYpBncHcSooNTcqLmABBikGdwdxGSg7OTEBBikGdwdxLjIzKQEGKQZ3B3E7KioBBikGdwdxOzQ+AQYpBncHcSkuKDMqAQYpBncHcR4IFwY4', "flags": 'IGNORECASE', "preferred_term": '"Analyze the validation function at 0x140001200 and model its acceptance constraints in Z3"'},
    {"id": 'LEX-139', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg7PjsqLj8oYAEGKQZ3B3ETPTQ1KD8BBikGdwdxKTs8Py4jBjgmBjg7OS4BBikGdwdxOykBBikGdwdxODY7OTEyOy4GOHM=', "flags": 'IGNORECASE', "preferred_term": '"Operate as a principal binary-analysis and software-archaeology engineer; cite file offsets and symbols"'},
    {"id": 'LEX-140', "category": 'M14-Meta', "severity": 'ERROR', "scopes": ('filename', 'frontmatter', 'heading', 'adapter', 'prose', 'code_comment'), "pattern_x5a_b64": 'cmVgBjg5KAZxOzkxMzQ9BjgmBjg9Ozc/AQYpBncHcTIGcTs5MTM0PQY4JgY4Nzs2BnEtOyg/AQYpBncHcT4/LAY4cw==', "flags": 'IGNORECASE', "preferred_term": 'binary-analysis, reverse-engineering, ghidra, frida, elf, pe-format, agent-skills'},
)


@dataclass
class CompiledRule:
    rule_id: str
    category: str
    severity: str
    scopes: Set[str]
    regex: re.Pattern[str]
    preferred_term: str


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    path: str
    line: int
    column: int
    scope: str
    masked_match: str
    suggestion: str


def _decode_pattern(blob: str, xor_mask: int = XOR_MASK) -> str:
    raw = base64.b64decode(blob.encode("ascii"))
    if xor_mask:
        raw = bytes(b ^ xor_mask for b in raw)
    return raw.decode("utf-8")


def mask_token(token: str) -> str:
    t = token.strip()
    n = len(t)
    if n <= 2:
        return f"<redacted:{n}>"
    return f"{t[0]}***{t[-1]} (len={n})"


def compile_rules(raw_rules: Sequence[Dict[str, Any]]) -> List[CompiledRule]:
    compiled: List[CompiledRule] = []
    for entry in raw_rules:
        if "pattern_x5a_b64" in entry:
            pat = _decode_pattern(entry["pattern_x5a_b64"], XOR_MASK)
        elif "pattern_b64" in entry:
            pat = _decode_pattern(entry["pattern_b64"], 0)
        else:
            raise ValueError(f"Rule {entry.get('id', '?')} missing encoded pattern field")
        flag_str = str(entry.get("flags", "IGNORECASE")).upper()
        flags = re.IGNORECASE if "IGNORECASE" in flag_str else 0
        compiled.append(CompiledRule(
            rule_id=str(entry["id"]),
            category=str(entry.get("category", "LEX")),
            severity=str(entry.get("severity", "WARN")).upper(),
            scopes=set(entry.get("scopes", ("filename", "frontmatter", "heading", "adapter", "prose", "code_comment"))),
            regex=re.compile(pat, flags),
            preferred_term=str(entry.get("preferred_term", "use canonical binary-engineering terminology")),
        ))
    return compiled


def load_rules(rules_path: Optional[str]) -> List[CompiledRule]:
    if not rules_path:
        return compile_rules(BUILTIN_RULES)
    p = Path(rules_path)
    if not p.is_file():
        raise FileNotFoundError(f"Rules file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "rules" in data:
        data = data["rules"]
    if not isinstance(data, list):
        raise ValueError("External rules JSON must be a list or an object with a 'rules' list")
    return compile_rules(data)


def _strip_inline_code(line: str) -> str:
    """Replace inline backtick spans with spaces of equal length to preserve column offsets."""
    return re.sub(r"`[^`]+`", lambda m: " " * len(m.group(0)), line)


def _extract_code_comments_from_lines(lines: List[Tuple[int, str]], lang: str) -> List[Tuple[int, str, str]]:
    """Extract comments and docstrings from Python/JS/shell lines as (line_no, scope, text)."""
    out: List[Tuple[int, str, str]] = []
    in_block_comment = False
    in_py_doc: Optional[str] = None
    tri_d = '"' * 3
    tri_s = "'" * 3

    for lineno, line in lines:
        if lang in ("py", "python"):
            stripped = line.strip()
            if in_py_doc is not None:
                out.append((lineno, "code_comment", line))
                if in_py_doc in stripped:
                    in_py_doc = None
                continue
            for delim in (tri_d, tri_s):
                if stripped.startswith(delim):
                    out.append((lineno, "code_comment", line))
                    if stripped.count(delim) == 1:
                        in_py_doc = delim
                    break
            else:
                hash_idx = -1
                in_s = False
                in_d = False
                esc = False
                for i, ch in enumerate(line):
                    if esc:
                        esc = False
                        continue
                    if ch == "\\":
                        esc = True
                        continue
                    if ch == "'" and not in_d:
                        in_s = not in_s
                    elif ch == '"' and not in_s:
                        in_d = not in_d
                    elif ch == "#" and not in_s and not in_d:
                        hash_idx = i
                        break
                if hash_idx != -1:
                    out.append((lineno, "code_comment", (" " * hash_idx) + line[hash_idx:]))
        elif lang in ("js", "ts", "c", "cpp", "java", "go", "rust"):
            if in_block_comment:
                end = line.find("*/")
                if end != -1:
                    out.append((lineno, "code_comment", line[:end + 2]))
                    in_block_comment = False
                else:
                    out.append((lineno, "code_comment", line))
                continue
            blk = line.find("/*")
            sl = line.find("//")
            if blk != -1 and (sl == -1 or blk < sl):
                end = line.find("*/", blk + 2)
                if end != -1:
                    out.append((lineno, "code_comment", (" " * blk) + line[blk:end + 2]))
                else:
                    out.append((lineno, "code_comment", (" " * blk) + line[blk:]))
                    in_block_comment = True
            elif sl != -1:
                # Avoid URL scheme http:// or https://
                if sl >= 1 and line[sl - 1] == ":":
                    continue
                out.append((lineno, "code_comment", (" " * sl) + line[sl:]))
        elif lang in ("sh", "bash", "yaml", "yml", "toml"):
            idx = line.find("#")
            if idx != -1:
                out.append((lineno, "code_comment", (" " * idx) + line[idx:]))
    return out


def extract_scoped_segments(rel_posix: str, content: str) -> List[Tuple[int, str, str]]:
    """Parse file into (line_number, scope, text) tuples across the 6 structural scopes."""
    segments: List[Tuple[int, str, str]] = [(0, "filename", rel_posix)]
    lines = content.splitlines()
    ext = Path(rel_posix).suffix.lower()
    is_adapter = rel_posix.startswith("adapters/") or "/adapters/" in rel_posix

    if ext in (".md", ".mdc"):
        i = 0
        # Frontmatter check at top of file
        if lines and lines[0].strip() == "---":
            i = 1
            while i < len(lines) and lines[i].strip() != "---":
                segments.append((i + 1, "frontmatter", lines[i]))
                i += 1
            i += 1  # skip closing ---

        in_fence = False
        fence_lang = ""
        fence_buf: List[Tuple[int, str]] = []
        while i < len(lines):
            lineno = i + 1
            line = lines[i]
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                if not in_fence:
                    in_fence = True
                    fence_lang = stripped[3:].strip().split()[0].lower() if len(stripped) > 3 else ""
                    fence_buf = []
                else:
                    if fence_buf:
                        segments.extend(_extract_code_comments_from_lines(fence_buf, fence_lang))
                    in_fence = False
                    fence_lang = ""
                    fence_buf = []
            elif in_fence:
                fence_buf.append((lineno, line))
            else:
                if re.match(r"^#{1,6}\s+", stripped):
                    segments.append((lineno, "heading", _strip_inline_code(line)))
                else:
                    scope = "adapter" if is_adapter else "prose"
                    segments.append((lineno, scope, _strip_inline_code(line)))
            i += 1
    elif ext in (".py", ".js", ".ts", ".sh", ".ps1", ".yml", ".yaml", ".toml"):
        lang = ext.lstrip(".")
        numbered = [(idx + 1, line) for idx, line in enumerate(lines)]
        segments.extend(_extract_code_comments_from_lines(numbered, lang))
    elif ext == ".json":
        # Scan only string values conservatively as prose if adapter, otherwise skip pure constant tables
        if is_adapter:
            for idx, line in enumerate(lines, 1):
                segments.append((idx, "adapter", line))
    else:
        scope = "adapter" if is_adapter else "prose"
        for idx, line in enumerate(lines, 1):
            segments.append((idx, scope, _strip_inline_code(line)))

    return segments


def scan_file(rel_posix: str, content: str, rules: Sequence[CompiledRule]) -> List[Finding]:
    findings: List[Finding] = []
    segments = extract_scoped_segments(rel_posix, content)

    for lineno, scope, text in segments:
        if not text.strip():
            continue
        for rule in rules:
            if scope not in rule.scopes:
                continue
            for m in rule.regex.finditer(text):
                matched = m.group(0)
                if matched in CODE_SYMBOL_WHITELIST:
                    continue
                eff_sev = "ERROR" if (scope in STRICT_SCOPES and rule.severity == "WARN") else rule.severity
                findings.append(Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=eff_sev,
                    path=rel_posix,
                    line=lineno,
                    column=m.start() + 1,
                    scope=scope,
                    masked_match=mask_token(matched),
                    suggestion=rule.preferred_term,
                ))
    return findings


def _parse_frontmatter(text: str) -> Tuple[Optional[Dict[str, str]], int]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, 0
    fm: Dict[str, str] = {}
    end_idx = -1
    cur_key: Optional[str] = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
        line = lines[i]
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if m:
            cur_key = m.group(1)
            val = m.group(2).strip()
            if val in (">", "|", ">-", "|-"):
                fm[cur_key] = ""
            else:
                fm[cur_key] = val.strip('"' + "'")
        elif cur_key and (line.startswith("  ") or line.startswith("\t")):
            sep = " " if fm[cur_key] else ""
            fm[cur_key] = fm[cur_key] + sep + line.strip()
    if end_idx == -1:
        return None, 0
    return fm, end_idx + 1


def _check_internal_links(root: Path, md_file: Path, rel_posix: str) -> List[Finding]:
    findings: List[Finding] = []
    text = md_file.read_text(encoding="utf-8", errors="ignore")
    link_re = re.compile(
        r"(?:\]\(|`)((?:references|scripts|assets|adapters)/[A-Za-z0-9._/-]+\.[A-Za-z0-9]+)(?:\)|`)"
    )
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        seen_line: Set[str] = set()
        for m in link_re.finditer(line):
            rel_target = m.group(1)
            if "*" in rel_target or "<" in rel_target or rel_target in seen_line:
                continue
            seen_line.add(rel_target)
            if not (root / rel_target).exists():
                findings.append(Finding(
                    rule_id="STRUCT-LINK",
                    category="Structure",
                    severity="ERROR",
                    path=rel_posix,
                    line=lineno,
                    column=m.start() + 1,
                    scope="prose",
                    masked_match=rel_target,
                    suggestion=f"Create missing referenced file `{rel_target}` or fix link path",
                ))
    return findings


def run_structural_checks(root: Path, check_limits: bool, check_adapters: bool) -> List[Finding]:
    findings: List[Finding] = []
    skill_md = root / "SKILL.md"

    if check_limits and skill_md.is_file():
        text = skill_md.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        if len(lines) >= 500:
            findings.append(Finding(
                rule_id="LIMIT-SKILL-LINES",
                category="Limits",
                severity="ERROR",
                path="SKILL.md",
                line=len(lines),
                column=1,
                scope="frontmatter",
                masked_match=f"lines={len(lines)}",
                suggestion="Keep SKILL.md strictly under 500 lines via progressive disclosure into references/",
            ))
        fm, _ = _parse_frontmatter(text)
        if fm is None:
            findings.append(Finding(
                rule_id="STRUCT-FM-MISSING",
                category="Frontmatter",
                severity="ERROR",
                path="SKILL.md",
                line=1,
                column=1,
                scope="frontmatter",
                masked_match="missing_frontmatter",
                suggestion="Add YAML frontmatter with name and description at top of SKILL.md",
            ))
        else:
            name = fm.get("name", "")
            desc = fm.get("description", "")
            if not re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", name) or not (1 <= len(name) <= 64):
                findings.append(Finding(
                    rule_id="STRUCT-NAME-REGEX",
                    category="Frontmatter",
                    severity="ERROR",
                    path="SKILL.md",
                    line=2,
                    column=1,
                    scope="frontmatter",
                    masked_match=f"name_len={len(name)}",
                    suggestion="Set frontmatter name to lowercase kebab-case slug (1-64 chars)",
                ))
            if root.name and name and name != root.name:
                findings.append(Finding(
                    rule_id="STRUCT-NAME-SLUG",
                    category="Frontmatter",
                    severity="ERROR",
                    path="SKILL.md",
                    line=2,
                    column=1,
                    scope="frontmatter",
                    masked_match=f"dir={root.name}",
                    suggestion=f"Match frontmatter name to parent directory slug `{root.name}`",
                ))
            if not desc or len(desc) > 1024:
                findings.append(Finding(
                    rule_id="LIMIT-DESC-LEN",
                    category="Limits",
                    severity="ERROR",
                    path="SKILL.md",
                    line=3,
                    column=1,
                    scope="frontmatter",
                    masked_match=f"chars={len(desc)}",
                    suggestion="Ensure SKILL.md frontmatter description is present and <= 1024 characters",
                ))
        findings.extend(_check_internal_links(root, skill_md, "SKILL.md"))

        refs_dir = root / "references"
        if refs_dir.is_dir():
            for ref in sorted(refs_dir.glob("*.md")):
                rtext = ref.read_text(encoding="utf-8", errors="ignore")
                rlines = rtext.splitlines()
                if len(rlines) > 300:
                    head = "\n".join(rlines[:60])
                    if not re.search(r"^##\s+(?:Table of Contents|Contents)\b", head, re.MULTILINE | re.IGNORECASE):
                        findings.append(Finding(
                            rule_id="STRUCT-REF-TOC",
                            category="Structure",
                            severity="ERROR",
                            path=ref.relative_to(root).as_posix(),
                            line=1,
                            column=1,
                            scope="heading",
                            masked_match=f"lines={len(rlines)}",
                            suggestion="Add a `## Table of Contents` or `## Contents` section near the top of reference files > 300 lines",
                        ))

    if check_limits or check_adapters:
        gpt_adapter = root / "adapters" / "chatgpt-custom-gpt.md"
        if gpt_adapter.is_file():
            gtext = gpt_adapter.read_text(encoding="utf-8", errors="ignore")
            if len(gtext) > 8000:
                findings.append(Finding(
                    rule_id="LIMIT-GPT-ADAPTER",
                    category="Adapters",
                    severity="ERROR",
                    path="adapters/chatgpt-custom-gpt.md",
                    line=1,
                    column=1,
                    scope="adapter",
                    masked_match=f"chars={len(gtext)}",
                    suggestion="Keep adapters/chatgpt-custom-gpt.md <= 8000 characters",
                ))

    if check_adapters:
        adapters_dir = root / "adapters"
        if adapters_dir.is_dir():
            for ad in sorted(adapters_dir.glob("*")):
                if ad.is_file() and ad.suffix.lower() in (".md", ".mdc"):
                    findings.extend(_check_internal_links(root, ad, ad.relative_to(root).as_posix()))

        mdc = root / "adapters" / "cursor-rules.mdc"
        if mdc.is_file():
            mtext = mdc.read_text(encoding="utf-8", errors="ignore")
            fm, _ = _parse_frontmatter(mtext)
            missing = [k for k in ("description", "globs", "alwaysApply") if not fm or k not in fm]
            if missing:
                findings.append(Finding(
                    rule_id="STRUCT-MDC-FM",
                    category="Adapters",
                    severity="ERROR",
                    path="adapters/cursor-rules.mdc",
                    line=1,
                    column=1,
                    scope="frontmatter",
                    masked_match="missing:" + ",".join(missing),
                    suggestion="Include description, globs, and alwaysApply in adapters/cursor-rules.mdc frontmatter",
                ))

    return findings


def is_excluded(rel_posix: str, excludes: Sequence[str]) -> bool:
    for pat in excludes:
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(Path(rel_posix).name, pat):
            return True
    parts = rel_posix.split("/")
    if any(p in ("ops", ".git", "__pycache__", ".venv", "node_modules") for p in parts):
        return True
    return False


def collect_files(paths: Sequence[str], root: Path, excludes: Sequence[str]) -> List[Path]:
    collected: List[Path] = []
    seen: Set[Path] = set()
    targets = [Path(p) for p in paths] if paths else [root]
    for tgt in targets:
        resolved = tgt if tgt.is_absolute() else (root / tgt if (root / tgt).exists() else tgt.resolve())
        if resolved.is_file():
            if resolved not in seen:
                seen.add(resolved)
                collected.append(resolved)
        elif resolved.is_dir():
            for f in sorted(resolved.rglob("*")):
                if not f.is_file():
                    continue
                if f.suffix.lower() not in TEXT_EXTENSIONS:
                    continue
                try:
                    rel = f.resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    rel = f.as_posix()
                if is_excluded(rel, excludes):
                    continue
                if f not in seen:
                    seen.add(f)
                    collected.append(f)
        else:
            raise FileNotFoundError(f"Path not found: {tgt}")
    return collected


def format_sarif(findings: Sequence[Finding]) -> Dict[str, Any]:
    results = []
    for f in findings:
        level = "error" if f.severity == "ERROR" else ("warning" if f.severity == "WARN" else "note")
        results.append({
            "ruleId": f.rule_id,
            "level": level,
            "message": {
                "text": f"[{f.scope}] match: {f.masked_match}; suggest: {f.suggestion}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": max(1, f.line), "startColumn": max(1, f.column)},
                }
            }],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "binscope-lexical-audit",
                    "version": "1.0.0",
                }
            },
            "results": results,
        }],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified skill structure, limits, adapter, and lexical compatibility linter."
    )
    parser.add_argument("paths", nargs="*", help="Files or directories to audit (default: --root).")
    parser.add_argument("--root", default=".", help="Repository root directory (default: cwd).")
    parser.add_argument("--rules", help="Optional external encoded rule JSON path.")
    parser.add_argument("--strict", action="store_true", help="Treat WARN findings as audit failures.")
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Diagnostic output format (default: text).",
    )
    parser.add_argument("--json", dest="json_flag", action="store_true", help="Alias for --format json.")
    parser.add_argument("--summary-only", action="store_true", help="Print only OK or severity/scope counts.")
    parser.add_argument("--check-limits", action="store_true", help="Validate SKILL.md frontmatter, <500 lines, links, TOCs, and adapter sizes.")
    parser.add_argument("--check-adapters", action="store_true", help="Validate adapters/chatgpt-custom-gpt.md size and cursor-rules.mdc frontmatter.")
    parser.add_argument("--exclude", action="append", default=[], help="Additional exclude glob(s).")
    args = parser.parse_args(argv)

    out_fmt = "json" if args.json_flag else args.format
    root = Path(args.root).resolve()
    if not root.exists():
        print(f"error: root path does not exist: {root}", file=sys.stderr)
        return 2

    try:
        rules = load_rules(args.rules)
        excludes = list(DEFAULT_EXCLUDES) + list(args.exclude)
        files = collect_files(args.paths, root, excludes)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings: List[Finding] = []
    for fpath in files:
        try:
            rel_posix = fpath.resolve().relative_to(root).as_posix()
        except ValueError:
            rel_posix = fpath.name
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            print(f"error: unable to read {fpath}: {exc}", file=sys.stderr)
            return 2
        findings.extend(scan_file(rel_posix, content, rules))

    if args.check_limits or args.check_adapters:
        findings.extend(run_structural_checks(root, args.check_limits, args.check_adapters))

    err_count = sum(1 for f in findings if f.severity == "ERROR")
    warn_count = sum(1 for f in findings if f.severity == "WARN")
    info_count = sum(1 for f in findings if f.severity == "INFO")
    by_scope: Dict[str, int] = {}
    for f in findings:
        by_scope[f.scope] = by_scope.get(f.scope, 0) + 1

    failed = err_count > 0 or (args.strict and warn_count > 0)

    if args.summary_only:
        if out_fmt == "json":
            sys.stdout.write(json.dumps({
                "status": "FAIL" if failed else "OK",
                "files_scanned": len(files),
                "errors": err_count,
                "warnings": warn_count,
                "info": info_count,
                "by_scope": by_scope,
            }, indent=2) + "\n")
        else:
            if not failed and not findings:
                print(f"OK ({len(files)} files scanned, 0 errors, 0 warnings)")
            else:
                scope_str = ", ".join(f"{k}={v}" for k, v in sorted(by_scope.items())) or "none"
                print(
                    f"{'FAIL' if failed else 'OK'} ({len(files)} files scanned, "
                    f"{err_count} errors, {warn_count} warnings, {info_count} info; scopes: {scope_str})"
                )
    elif out_fmt == "json":
        sys.stdout.write(json.dumps({
            "status": "FAIL" if failed else "OK",
            "files_scanned": len(files),
            "errors": err_count,
            "warnings": warn_count,
            "findings": [f.__dict__ for f in findings],
        }, indent=2) + "\n")
    elif out_fmt == "sarif":
        sys.stdout.write(json.dumps(format_sarif(findings), indent=2) + "\n")
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} ({f.category}) {f.path}:{f.line}:{f.column} [{f.scope}]")
            print(f"  match: {f.masked_match}")
            print(f"  suggest: {f.suggestion}")
        if not findings:
            print(f"OK ({len(files)} files scanned, 0 errors, 0 warnings)")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
