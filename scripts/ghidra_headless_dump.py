#!/usr/bin/env python3
"""Dual-mode Ghidra headless analysis exporter (CLI driver + Ghidra postScript).

Driver Mode (standard Python 3):
  Spawns Ghidra's analyzeHeadless against a temporary project (-deleteProject),
  runs this script as -postScript, and produces bounded ghidra_dossier.json and
  a compact (<200 lines) ghidra_summary.md.

Script Mode (inside Ghidra PyGhidra Python 3 or Jython 2.7):
  Uses FlatProgramAPI and DecompInterface to export program identity, memory
  blocks, imports/exports, bounded defined strings with xrefs, ranked functions,
  and selective decompilation for --focus + --top-decompile targets.
"""

from __future__ import print_function

import json
import os
import sys


BOILERPLATE_PREFIXES = (
    "__security_",
    "__scrt_",
    "_RTC_",
    "__CRT_",
    "__libc_csu",
    "frame_dummy",
    "register_tm_clones",
    "deregister_tm_clones",
    "__do_global_",
)

HIGH_SIGNAL_APIS = (
    "crypt", "bcrypt", "aes", "sha", "md5", "evp_",
    "virtualalloc", "virtualprotect", "mprotect", "mmap",
    "loadlibrary", "getprocaddress", "dlopen", "dlsym",
    "isdebuggerpresent", "ntqueryinformationprocess", "ptrace",
    "winhttp", "internetconnect", "wsasend", "connect", "ssl_",
    "createfile", "regopenkey", "strcmp", "strncmp", "memcmp",
)


def _render_summary_markdown(dossier):
    ident = dossier.get("identity", {})
    lines = [
        "# Ghidra Headless Analysis Summary: `{0}`".format(ident.get("name", "unknown")),
        "",
        "## Program Identity",
        "- **SHA-256:** `{0}`".format(ident.get("sha256", "n/a")),
        "- **Language / Compiler:** `{0}` / `{1}`".format(
            ident.get("language_id", "n/a"), ident.get("compiler_spec_id", "n/a")
        ),
        "- **Image Base:** `{0}` | **Entry Points:** {1}".format(
            ident.get("image_base", "n/a"), ", ".join(ident.get("entry_points", [])[:6]) or "none"
        ),
        "- **Memory Blocks:** {0} | **Imports:** {1} | **Exports:** {2} | **Defined Strings:** {3}".format(
            len(dossier.get("memory_blocks", [])),
            len(dossier.get("imports", [])),
            len(dossier.get("exports", [])),
            len(dossier.get("strings", [])),
        ),
        "",
        "## Memory Blocks",
        "| Block | Start | End | Size | Perms |",
        "|---|---|---|---|---|",
    ]
    for blk in dossier.get("memory_blocks", [])[:20]:
        lines.append(
            "| `{0}` | `{1}` | `{2}` | {3} | `{4}` |".format(
                blk["name"], blk["start"], blk["end"], blk["size"], blk["permissions"]
            )
        )

    lines.extend([
        "",
        "## Top Ranked & Decompiled Functions",
        "| Function | Address | Score | Size | Callers | Callees | Decompiled |",
        "|---|---|---|---|---|---|---|",
    ])
    for fn in dossier.get("decompiled_functions", [])[:25]:
        lines.append(
            "| `{0}` | `{1}` | {2} | {3} | {4} | {5} | {6} |".format(
                fn["name"][:40],
                fn["address"],
                fn["score"],
                fn["size"],
                len(fn.get("callers", [])),
                len(fn.get("callees", [])),
                "yes" if fn.get("c_code") else "no",
            )
        )

    lines.extend([
        "",
        "## Top Defined Strings (by Xref Count)",
        "| Address | Xrefs | Value |",
        "|---|---|---|",
    ])
    for st in dossier.get("strings", [])[:25]:
        val = st["value"].replace("|", "\\|").replace("\n", "\\n")[:90]
        lines.append("| `{0}` | {1} | `{2}` |".format(st["address"], st["xref_count"], val))

    # Enforce strict < 200 lines budget
    if len(lines) > 195:
        lines = lines[:194] + ["", "_Summary truncated to stay under 200-line context budget._"]
    return "\n".join(lines) + "\n"


def _run_ghidra_postscript():
    """Executed inside Ghidra's PyGhidra or Jython runtime."""
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.program.util import DefinedDataIterator

    out_path = os.environ.get("BINSCOPE_GHIDRA_OUT", "ghidra_dossier.json")
    focus_raw = os.environ.get("BINSCOPE_GHIDRA_FOCUS", "")
    top_decompile = int(os.environ.get("BINSCOPE_GHIDRA_TOP_DECOMPILE", "20"))
    max_strings = int(os.environ.get("BINSCOPE_GHIDRA_MAX_STRINGS", "250"))
    decomp_timeout = int(os.environ.get("BINSCOPE_GHIDRA_DECOMP_TIMEOUT", "15"))

    focus_tokens = set()
    for tok in focus_raw.split(","):
        tok = tok.strip()
        if tok:
            focus_tokens.add(tok.lower())

    prog = currentProgram  # noqa: F821 (provided by Ghidra FlatProgramAPI)
    listing = prog.getListing()
    sym_table = prog.getSymbolTable()
    ref_mgr = prog.getReferenceManager()
    fm = prog.getFunctionManager()
    mem = prog.getMemory()

    # 1. Identity
    entry_points = []
    ep_iter = sym_table.getExternalEntryPointIterator()
    while ep_iter.hasNext():
        addr = ep_iter.next()
        entry_points.append("0x" + addr.toString())

    identity = {
        "name": prog.getName(),
        "executable_path": prog.getExecutablePath(),
        "sha256": prog.getExecutableSHA256(),
        "language_id": str(prog.getLanguageID()),
        "compiler_spec_id": str(prog.getCompilerSpec().getCompilerSpecID()),
        "image_base": "0x" + prog.getImageBase().toString(),
        "entry_points": entry_points[:64],
    }

    # 2. Memory blocks
    blocks = []
    for blk in mem.getBlocks():
        perms = "{0}{1}{2}".format(
            "R" if blk.isRead() else "-",
            "W" if blk.isWrite() else "-",
            "X" if blk.isExecute() else "-",
        )
        blocks.append({
            "name": blk.getName(),
            "start": "0x" + blk.getStart().toString(),
            "end": "0x" + blk.getEnd().toString(),
            "size": int(blk.getSize()),
            "permissions": perms,
            "initialized": bool(blk.isInitialized()),
        })

    # 3. External imports & exports
    imports = []
    ext_syms = sym_table.getExternalSymbols()
    while ext_syms.hasNext() and len(imports) < 2000:
        sym = ext_syms.next()
        imports.append({
            "library": sym.getParentNamespace().getName(),
            "name": sym.getName(),
            "address": "0x" + sym.getAddress().toString(),
        })

    exports = []
    for ep_str in entry_points[:500]:
        addr = toAddr(ep_str)  # noqa: F821
        if addr is not None:
            sym = sym_table.getPrimarySymbol(addr)
            if sym is not None:
                exports.append({"name": sym.getName(), "address": ep_str})

    # 4. Bounded defined strings with incoming xrefs
    strings = []
    str_ref_funcs = set()
    for data_item in DefinedDataIterator.definedStrings(prog):
        val = data_item.getDefaultValueRepresentation()
        if not val:
            continue
        addr = data_item.getAddress()
        refs = ref_mgr.getReferencesTo(addr)
        ref_funcs = []
        xref_count = 0
        for r in refs:
            xref_count += 1
            f = fm.getFunctionContaining(r.getFromAddress())
            if f is not None:
                faddr = "0x" + f.getEntryPoint().toString()
                str_ref_funcs.add(faddr)
                if faddr not in ref_funcs and len(ref_funcs) < 12:
                    ref_funcs.append(faddr)
        strings.append({
            "address": "0x" + addr.toString(),
            "value": str(val)[:240],
            "xref_count": xref_count,
            "referencing_functions": ref_funcs,
        })
    strings.sort(key=lambda s: (-s["xref_count"], s["address"]))
    strings = strings[:max_strings]

    # 5. Rank functions
    entry_set = set(ep.lower() for ep in entry_points)
    candidates = []
    fn_iter = fm.getFunctions(True)
    while fn_iter.hasNext():
        fn = fn_iter.next()
        if fn.isExternal() or fn.isThunk():
            continue
        name = fn.getName()
        low_name = name.lower()
        if any(name.startswith(pref) for pref in BOILERPLATE_PREFIXES):
            continue
        ep_hex = "0x" + fn.getEntryPoint().toString()
        ep_low = ep_hex.lower()
        body_size = int(fn.getBody().getNumAddresses())

        score = 0
        if low_name in focus_tokens or ep_low in focus_tokens or ep_low.lstrip("0x") in focus_tokens:
            score += 10000
        if ep_low in entry_set or low_name in ("main", "_main", "wmain", "winmain", "dllmain", "entry"):
            score += 500
        if ep_hex in str_ref_funcs:
            score += 60

        callees = []
        api_bonus = 0
        for callee in fn.getCalledFunctions(monitor):  # noqa: F821
            cname = callee.getName()
            callees.append({"name": cname, "address": "0x" + callee.getEntryPoint().toString()})
            clow = cname.lower()
            if any(tok in clow for tok in HIGH_SIGNAL_APIS):
                api_bonus += 25
        score += min(api_bonus, 250)
        score += min(body_size // 32, 120)

        callers = []
        for caller in fn.getCallingFunctions(monitor):  # noqa: F821
            callers.append({"name": caller.getName(), "address": "0x" + caller.getEntryPoint().toString()})

        candidates.append((score, fn, ep_hex, body_size, callers[:32], callees[:48]))

    candidates.sort(key=lambda item: (-item[0], item[2]))
    selected = candidates[:max(1, top_decompile)]

    # 6. Selective decompilation
    decomp = DecompInterface()
    decomp.setOptions(DecompileOptions())
    decomp.openProgram(prog)

    decompiled = []
    for score, fn, ep_hex, body_size, callers, callees in selected:
        c_code = ""
        decomp_status = "skipped"
        try:
            res = decomp.decompileFunction(fn, decomp_timeout, monitor)  # noqa: F821
            if res is not None and res.decompileCompleted():
                c_code = res.getDecompiledFunction().getC()
                if len(c_code) > 16384:
                    c_code = c_code[:16384] + "\n/* truncated at 16 KiB */\n"
                decomp_status = "ok"
            else:
                decomp_status = "failed_or_timeout"
        except Exception as exc:
            decomp_status = "error: {0}".format(exc)

        decompiled.append({
            "name": fn.getName(),
            "signature": str(fn.getSignature()),
            "address": ep_hex,
            "size": body_size,
            "score": score,
            "callers": callers,
            "callees": callees,
            "decompile_status": decomp_status,
            "c_code": c_code,
        })

    decomp.dispose()

    dossier = {
        "schema_version": "1.0",
        "identity": identity,
        "memory_blocks": blocks,
        "imports": imports,
        "exports": exports,
        "strings": strings,
        "total_functions": len(candidates),
        "decompiled_functions": decompiled,
    }

    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir)
    with open(out_path, "w") as f:
        json.dump(dossier, f, indent=2)

    summary_path = os.path.join(out_dir, "ghidra_summary.md")
    with open(summary_path, "w") as f:
        f.write(_render_summary_markdown(dossier))


def _find_analyze_headless(ghidra_home):
    if not ghidra_home:
        return None
    is_win = os.name == "nt"
    candidates = [
        os.path.join(ghidra_home, "support", "analyzeHeadless.bat" if is_win else "analyzeHeadless"),
        os.path.join(ghidra_home, "analyzeHeadless.bat" if is_win else "analyzeHeadless"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def _run_cli_driver(argv=None):
    import argparse
    import subprocess
    import tempfile

    parser = argparse.ArgumentParser(
        description="Automated headless Ghidra extractor generating ghidra_dossier.json and ghidra_summary.md."
    )
    parser.add_argument("--binary", required=True, help="Path to target binary to analyze.")
    parser.add_argument("--out", default="./ghidra_dossier.json", help="Output JSON dossier path.")
    parser.add_argument(
        "--ghidra-home",
        default=os.environ.get("GHIDRA_HOME", ""),
        help="Path to Ghidra installation directory (or set GHIDRA_HOME).",
    )
    parser.add_argument("--focus", default="", help="Comma-separated function names or hex addresses to prioritize.")
    parser.add_argument("--top-decompile", type=int, default=20, help="Number of top functions to decompile (default: 20).")
    parser.add_argument("--max-strings", type=int, default=250, help="Max defined strings to export (default: 250).")
    parser.add_argument("--timeout-sec", type=int, default=180, help="Headless execution timeout in seconds (default: 180).")
    parser.add_argument("--decomp-timeout-sec", type=int, default=15, help="Per-function decompiler timeout (default: 15).")
    args = parser.parse_args(argv)

    binary_path = os.path.abspath(args.binary)
    if not os.path.isfile(binary_path):
        print("error: target binary not found: {0}".format(binary_path), file=sys.stderr)
        return 2

    headless = _find_analyze_headless(args.ghidra_home)
    if headless is None:
        print(
            "error: analyzeHeadless not found. Pass --ghidra-home <path> or set GHIDRA_HOME.",
            file=sys.stderr,
        )
        return 2

    out_path = os.path.abspath(args.out)
    out_dir = os.path.dirname(out_path)
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir)

    script_path = os.path.abspath(__file__)
    script_dir = os.path.dirname(script_path)
    script_name = os.path.basename(script_path)

    env = dict(os.environ)
    env["BINSCOPE_GHIDRA_OUT"] = out_path
    env["BINSCOPE_GHIDRA_FOCUS"] = args.focus
    env["BINSCOPE_GHIDRA_TOP_DECOMPILE"] = str(args.top_decompile)
    env["BINSCOPE_GHIDRA_MAX_STRINGS"] = str(args.max_strings)
    env["BINSCOPE_GHIDRA_DECOMP_TIMEOUT"] = str(args.decomp_timeout_sec)

    temp_dir = tempfile.mkdtemp(prefix="binscope_ghidra_")
    try:
        cmd = [
            headless,
            temp_dir,
            "binscope_tmp_proj",
            "-import", binary_path,
            "-overwrite",
            "-scriptPath", script_dir,
            "-postScript", script_name,
            "-deleteProject",
        ]
        proc = subprocess.run(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=args.timeout_sec,
            universal_newlines=True,
        )
        if proc.returncode != 0 or not os.path.isfile(out_path):
            sys.stderr.write(proc.stderr[-4000:] if proc.stderr else "")
            print("error: Ghidra headless run failed (rc={0})".format(proc.returncode), file=sys.stderr)
            return 1

        summary_path = os.path.join(out_dir, "ghidra_summary.md")
        print(json.dumps({
            "status": "ok",
            "dossier_json": out_path,
            "summary_md": summary_path if os.path.isfile(summary_path) else None,
        }, indent=2))
        return 0
    except subprocess.TimeoutExpired:
        print("error: Ghidra headless execution timed out after {0}s".format(args.timeout_sec), file=sys.stderr)
        return 1
    finally:
        import shutil
        shutil.rmtree(temp_dir, ignore_errors=True)


if "currentProgram" in globals():
    _run_ghidra_postscript()
elif __name__ == "__main__":
    sys.exit(_run_cli_driver())
