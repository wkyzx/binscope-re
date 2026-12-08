# Headless & MCP Tooling Playbooks

> **Scope**: Operational playbooks for deterministic, context-bounded binary analysis across headless static engines (**Ghidra Headless**, **IDA Pro `idat64`**, **Binary Ninja Python API**, **radare2/rizin `r2pipe`**), live debugger and runtime instrumentation (**x64dbg**, **Frida CLI & Python RPC**), connected MCP servers (**`GhidraMCP`**, **`REA MCP`**), and the **Evidence-First Artifact Ledger** (`assets/evidence-ledger-schema.json`).

## Table of Contents

1. [Tool Selection & MCP-First Routing Matrix](#1-tool-selection--mcp-first-routing-matrix)
2. [Ghidra Headless & Live `GhidraMCP` Playbooks](#2-ghidra-headless--live-ghidramcp-playbooks)
3. [IDA Pro (`idat64` / IDAPython / `ida-pro-mcp`) & Binary Ninja Headless](#3-ida-pro-idat64--idapython--ida-pro-mcp--binary-ninja-headless)
4. [radare2 / rizin (`r2pipe`) JSON-First Interrogation](#4-radare2--rizin-r2pipe-json-first-interrogation)
5. [x64dbg Trace Scripting & Frida Headless RPC Collection](#5-x64dbg-trace-scripting--frida-headless-rpc-collection)
6. [REA MCP Target Routing & Summary-First Token Discipline](#6-rea-mcp-target-routing--summary-first-token-discipline)
7. [Evidence-First Artifact Ledger Methodology & Pitfalls](#7-evidence-first-artifact-ledger-methodology--pitfalls)

---

## 1. Tool Selection & MCP-First Routing Matrix

When executing binary analysis inside an AI coding environment, prefer connected MCP servers for structured, token-bounded queries, and fall back to deterministic headless CLI scripts writing bounded JSON/Markdown reports into `./analysis_work/<sha256_prefix8>/`.

| Analytical Task | Primary MCP Server (When Connected) | Deterministic Headless CLI Fallback |
|---|---|---|
| Multi-format triage (PE/ELF/Mach-O/APK/.NET/ASAR/Firmware) | `rea` (`open_binary`, `inspect_*` with `detail: "summary"`) | `python scripts/bin_triage.py <bin> --json` |
| Interactive decompilation, xrefs & symbol renaming | `ghidra` (`127.0.0.1:8080`) or `ida-pro-mcp` | `python scripts/ghidra_headless_dump.py` / `idat64 -A` |
| Rapid JSON-first CLI function/string/import queries | `rea` / `ghidra` | `r2 -q -c "aaa; iij; izj"` / `r2pipe` |
| Batch IR lifting (MLIL/HLIL) & type propagation | N/A | Binary Ninja Python headless (`binaryninja.load`) |
| Live API tracing, memory buffer dumps & RPC probes | `ios-mcp` / `mobile-mcp` (mobile) | `frida -f <bin> -l scripts/frida_universal_hooks.js` / Python RPC |
| Instruction-level branch/register trace capture | N/A | `x64dbg` trace scripting / `gdb-multiarch` batch |
| Large output indexing (`> 150` lines) | `context-mode` (`ctx_index`, `ctx_search`, `ctx_execute`) | Redirect to `./analysis_work/` + targeted `rg`/Python slicing |

---

## 2. Ghidra Headless & Live `GhidraMCP` Playbooks

### 2.1 Bundled Dual-Mode `scripts/ghidra_headless_dump.py` Workflow

`scripts/ghidra_headless_dump.py` acts as both a standalone Python 3 driver (spawning `analyzeHeadless` against a temporary `-deleteProject` workspace) and the Ghidra PyGhidra/Jython `-postScript`. It filters CRT boilerplate (`__security_*`, `__scrt_*`, `frame_dummy`), ranks functions by high-signal API calls + xref density, and writes both `ghidra_dossier.json` and a bounded `< 200`-line `ghidra_summary.md`:

```bash
# Standard bounded headless extraction (reads GHIDRA_HOME or explicit --ghidra-home)
python scripts/ghidra_headless_dump.py \
  --ghidra-home "$GHIDRA_HOME" \
  --binary ./target.exe \
  --out ./analysis_work/ghidra_dossier.json \
  --focus "main,verify_token,0x1400044A0" \
  --top-decompile 20 \
  --max-strings 250 \
  --timeout-sec 180 \
  --decomp-timeout-sec 15
```

### 2.2 Direct `analyzeHeadless` Performance & Selective Analysis Flags

For custom Jython/PyGhidra post-scripts on large binaries (`> 15 MB`), prevent timeout stalls by disabling expensive non-essential analyzers in a `-preScript` or passing `-noanalysis` when only importing/exporting headers:

```bash
# Direct analyzeHeadless invocation with temporary project cleanup
"$GHIDRA_HOME/support/analyzeHeadless" /tmp/gh_proj tmp_analysis \
  -import ./target.bin \
  -overwrite \
  -scriptPath ./scripts \
  -preScript disable_slow_analyzers.py \
  -postScript custom_extract.py ./analysis_work/out.json \
  -max-cpu 4 \
  -analysisTimeoutPerFile 180 \
  -deleteProject
```

Minimal `-preScript` (`disable_slow_analyzers.py`) to skip slow `Decompiler Parameter ID` / `Aggressive Instruction Finder` passes on stripped multi-megabyte binaries:

```python
# disable_slow_analyzers.py — Ghidra preScript run before AutoAnalysis
for opt in ("Decompiler Parameter ID", "Aggressive Instruction Finder", "Non-Returning Functions - Discovered"):
    if opt in currentProgram.getOptions("Analyzers"):
        setAnalysisOption(currentProgram, opt, "false")
```

### 2.3 Live `GhidraMCP` Workflow (`127.0.0.1:8080`)

When the Ghidra GUI is open with a loaded binary and `GhidraMCPPlugin` active on `http://127.0.0.1:8080`, follow a strict **anchor -> xref -> targeted decompile -> annotate** loop (never paginate all 10,000 functions):

1. **Verify target identity**: `get_program_info()` -> confirm image base, architecture, and compiler spec match `bin_triage.py`.
2. **Locate entry anchors**: `list_imports()`, `list_strings()` (bounded slices), or `search_functions_by_name(query="verify")`.
3. **Walk call graph**: `get_xrefs_to(address="0x14002a100")` -> `get_function_xrefs(name=...)` -> `get_function_calls(...)`.
4. **Decompile selectively**: `decompile_function_by_address(address="0x1400044a0")` for only the 5–20 functions on the active hypothesis path.
5. **Persist verified findings directly into the database**:
   - `rename_function_by_address(function_address="0x1400044a0", new_name="validate_frame_crc32")`
   - `set_local_variable_type(function_address="0x1400044a0", variable_name="param_1", new_type="const uint8_t *")`
   - `set_decompiler_comment(address="0x1400044d2", comment="CRC32 polynomial 0xEDB88320 verified via crypto_scan.py")`

> If any `ghidra` MCP call fails with connection refused on `127.0.0.1:8080`, Ghidra GUI or `GhidraMCPPlugin` is not active; fall back immediately to `scripts/ghidra_headless_dump.py`.

---

## 3. IDA Pro (`idat64` / IDAPython / `ida-pro-mcp`) & Binary Ninja Headless

### 3.1 IDA Pro Headless (`idat64`) & IDAPython Extraction

Run `idat64` in batch autonomous mode (`-A`) with a log file (`-L`) and an IDAPython script (`-S`) that exits cleanly via `idc.qexit(0)`:

```bash
# Headless IDA 8.x/9.x batch dump (quote script + args together after -S)
idat64 -A -L./analysis_work/ida.log -S"./scripts/ida_dump.py ./analysis_work/ida_out.json" ./target.exe
```

```python
# ida_dump.py — Bounded IDAPython exporter (exports xrefs + Hex-Rays pseudocode for focus targets)
import json
import sys
import ida_auto
import ida_bytes
import ida_hexrays
import ida_name
import idautils
import idc

ida_auto.auto_wait()
out_path = idc.ARGV[1] if len(idc.ARGV) > 1 else "ida_out.json"
has_decompiler = ida_hexrays.init_hexrays_plugin()

results = {"functions": [], "decompiled": []}
for ea in idautils.Functions():
    name = ida_name.get_name(ea)
    xref_count = sum(1 for _ in idautils.XrefsTo(ea, 0))
    results["functions"].append({"ea": hex(ea), "name": name, "xrefs": xref_count})

# Decompile top 15 non-library functions by xref count
candidates = [f for f in results["functions"] if not f["name"].startswith(("_", "j_", "nullsub"))]
candidates.sort(key=lambda x: x["xrefs"], reverse=True)
for fn in candidates[:15]:
    ea = int(fn["ea"], 16)
    c_code = str(ida_hexrays.decompile(ea)) if has_decompiler else ""
    first_16 = ida_bytes.get_bytes(ea, 16)
    results["decompiled"].append({
        "ea": fn["ea"],
        "name": fn["name"],
        "prologue_hex": first_16.hex() if first_16 else "",
        "c_code": c_code[:4000],
    })

with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(results, fh, indent=2)
idc.qexit(0)
```

When **`ida-pro-mcp`** is connected to an interactive IDA instance, mirror the same bounded discipline as `GhidraMCP`: inspect imports/strings first, decompile only anchored addresses, and apply `ida_name.set_name(ea, name, ida_name.SN_CHECK)` as symbols are verified.

### 3.2 Binary Ninja Headless Python API (`MLIL` / `HLIL`)

Binary Ninja's Medium-Level IL (`mlil`, SSA form) and High-Level IL (`hlil`, C-like AST) excel at automated constant-argument extraction, indirect-call resolution, and batch type propagation:

```python
#!/usr/bin/env python3
"""Headless Binary Ninja HLIL & MLIL-SSA call-site extractor."""
import json
import sys
import binaryninja as bn

def inspect_calls(binary_path: str, target_symbol: str, out_json: str) -> None:
    hits = []
    with bn.load(binary_path) as bv:
        bv.update_analysis_and_wait()
        sym = bv.get_symbol_by_raw_name(target_symbol) or bv.get_symbol_by_short_name(target_symbol)
        if sym is None:
            raise SystemExit(f"symbol not found: {target_symbol}")
        for ref in bv.get_code_refs(sym.address):
            fn = ref.function
            if fn is None or fn.hlil is None:
                continue
            # Query MLIL SSA to recover resolved constant register arguments at call site
            mlil_inst = fn.get_low_level_il_at(ref.address).mlil
            args = []
            if mlil_inst is not None and hasattr(mlil_inst, "params"):
                args = [str(p.value) if hasattr(p, "value") else str(p) for p in mlil_inst.params]
            hits.append({
                "caller": fn.name,
                "caller_va": hex(fn.start),
                "call_site": hex(ref.address),
                "resolved_args": args,
                "hlil_excerpt": str(fn.hlil)[:2500],
            })
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump({"symbol": target_symbol, "call_sites": hits}, fh, indent=2)
    print(f"OK {len(hits)} call sites exported")

if __name__ == "__main__":
    inspect_calls(sys.argv[1], sys.argv[2], sys.argv[3])
```

---

## 4. radare2 / rizin (`r2pipe`) JSON-First Interrogation

When Ghidra/IDA startup overhead is unnecessary (small ELF/PE binaries, firmware daemons, quick xref checks), **`radare2`** or **`rizin`** (`r2pipe` / `rzpipe`) delivers sub-second structured JSON queries via the `j` command suffix.

### 4.1 High-Signal `r2` / `rz` JSON Command Table

| Command | Output Type | Purpose |
|---|---|---|
| `ij` / `iIj` | JSON object | Binary format, arch, bits, endianness, PIE/NX/RELRO/canary mitigations |
| `iSj` | JSON array | Sections with virtual/physical addresses, sizes, permissions |
| `iij` / `iEj` | JSON array | Imported and exported symbols with PLT/IAT addresses |
| `izj` | JSON array | Strings in data sections (`izzj` scans the entire binary) |
| `aflj` | JSON array | Analyzed functions with offset, size, cyclomatic complexity (`cc`), call refs |
| `axtj @ <addr>` | JSON array | Cross-references **to** `<addr>` (who references this string/import/function?) |
| `axfj @ <addr>` | JSON array | Cross-references **from** `<addr>` (callees and data refs) |
| `pdfj @ <addr>` | JSON object | Structured disassembly of one function |
| `pdg @ <addr>` | Plain text | Decompiled C via `r2ghidra` (`pdgj` for JSON annotations) |

### 4.2 Rapid CLI & `r2pipe` Automation

```bash
# One-liner headless JSON triage (quiet, suppress stderr warnings with -2)
r2 -q -2 -c "aaa; iIj; iij" ./target.elf > ./analysis_work/r2_triage.json
```

```python
#!/usr/bin/env python3
"""Bounded r2pipe triage: maps high-signal string xrefs and decompiles referencing functions."""
import json
import sys
import r2pipe

r2 = r2pipe.open(sys.argv[1], flags=["-2"])  # -2 suppresses non-JSON stderr banners
r2.cmd("aaa")

strings = r2.cmdj("izj") or []
hits = [s for s in strings if any(k in s.get("string", "").lower() for k in ("token", "license", "aes", "http", "key"))]

report = []
seen_fns = set()
for st in hits[:20]:
    vaddr = st["vaddr"]
    for xref in r2.cmdj(f"axtj @ {vaddr}") or []:
        fn_addr = xref.get("fcn_addr")
        if fn_addr and fn_addr not in seen_fns:
            seen_fns.add(fn_addr)
            report.append({
                "string": st["string"],
                "string_va": hex(vaddr),
                "fcn_name": xref.get("fcn_name"),
                "fcn_va": hex(fn_addr),
                "decompiled": r2.cmd(f"pdg @ {fn_addr}")[:3000],
            })

r2.quit()
print(json.dumps({"matched_functions": len(report), "items": report}, indent=2))
```

---

## 5. x64dbg Trace Scripting & Frida Headless RPC Collection

### 5.1 Deterministic `x64dbg` Scripting & Trace-Log Collection

Use `x64dbg` script files (`.txt`) to automate conditional logging breakpoints and bounded instruction traces (`TraceIntoConditional` / `ticnd`) without manual GUI stepping:

```text
// trace_verify.txt — Deterministic x64dbg trace script around a validation routine
bpc                                    // Clear stale breakpoints
bp 0x00007FF7123444A0                  // Anchor on validation entry RVA
run
// Configure conditional log breakpoint on CryptHashData / BCryptDecrypt without pausing
bp BCryptDecrypt
SetBreakpointCommand BCryptDecrypt, "log \"BCryptDecrypt hKey={p:rcx} pbInput={p:rdx} cbInput={d:r8}\""
SetBreakpointFastResume BCryptDecrypt, 1
// Record bounded instruction trace up to function return (max 5000 steps)
TraceSetLog "{a:cip}: {i:cip} | rax={p:rax} rcx={p:rcx} rdx={p:rdx}"
TraceSetLogFile "analysis_work/verify_trace.log"
ticnd "cip == 0x00007FF7123445F0", 5000
TraceSetLogFile ""
```

Parse `.trace64` / `verify_trace.log` offline with Python scripts rather than pasting multi-thousand-line traces into context.

### 5.2 Frida CLI & Python RPC Headless Collection

For zero-build multi-group runtime telemetry (`env`, `mem`, `dl`, `fs_reg`, `crypto`, `net`, `mobile`), launch the bundled universal hook script (`scripts/frida_universal_hooks.js`) directly to JSONL:

```bash
# Spawn target with bundled universal hooks and write structured JSONL to disk
frida -f ./target.exe -l scripts/frida_universal_hooks.js --no-pause \
  -o ./analysis_work/trace.jsonl
```

For deterministic RPC-driven interrogation (reading/writing buffers, toggling hook groups, invoking exported agent probes synchronously from Python):

```python
#!/usr/bin/env python3
"""Headless Frida Python RPC collector writing bounded JSONL trace records."""
import json
import sys
import time
import frida

AGENT_SRC = r"""
rpc.exports = {
  traceSymbol(modName, expName) {
    const addr = Module.findExportByName(modName || null, expName);
    if (!addr) return { ok: false, error: "export not found" };
    Interceptor.attach(addr, {
      onEnter(args) {
        this.buf = args[0];
        this.len = args[1].toInt32();
      },
      onLeave(retval) {
        const preview = (this.len > 0 && this.len <= 256)
          ? hexdump(this.buf, { length: Math.min(this.len, 64), header: false, ansi: false })
          : "";
        send({ event: "call", api: expName, ret: retval.toString(), len: this.len, preview });
      }
    });
    return { ok: true, address: addr.toString() };
  }
};
"""

def run_probe(target_cmd: list[str], module_name: str, export_name: str, out_jsonl: str, duration_s: int = 10) -> None:
    pid = frida.spawn(target_cmd)
    session = frida.attach(pid)
    with open(out_jsonl, "w", encoding="utf-8") as log_fh:
        def on_msg(message, _data):
            if message.get("type") == "send":
                log_fh.write(json.dumps(message["payload"]) + "\n")
                log_fh.flush()

        script = session.create_script(AGENT_SRC)
        script.on("message", on_msg)
        script.load()
        status = script.exports_sync.trace_symbol(module_name, export_name)
        print(json.dumps({"hook_status": status}))
        frida.resume(pid)
        time.sleep(duration_s)
        session.detach()

if __name__ == "__main__":
    run_probe([sys.argv[1]], sys.argv[2], sys.argv[3], sys.argv[4])
```

---

## 6. REA MCP Target Routing & Summary-First Token Discipline

When the **`rea`** MCP server is connected, route every artifact class to its specialized inspection entrypoint instead of forcing raw native disassembly onto managed, mobile, JS, or firmware packages.

### 6.1 REA MCP Target-Routing Table

| Artifact Class | Primary `rea` Entrypoint Tool | Follow-Up Targeted Tools |
|---|---|---|
| Native PE / ELF / Mach-O / Archives | `open_binary` | `binary_overview`, `analyze_function`, `batch_decompile`, `xrefs`, `trace_call_path` |
| Offline ELF Layout (no open session) | `inspect_binary_layout` | `inspect_analysis_view` (via `parent_evidence_id`) |
| Windows PE Resources / Manifests / SEA | `inspect_pe_resources` | `inspect_artifact`, `extract_artifact` |
| Android APK / DEX / Smali / Native `.so` | `inspect_android_package` | `search_android_classes`, `inspect_android_class`, `inspect_android_method`, `trace_android_references` |
| .NET / CLI Managed Assemblies | `inspect_managed_artifact` | `inspect_managed_members`, `inspect_managed_native_boundaries` |
| Electron `app.asar` / JS / Web Bundles | `analyze_javascript_application` | `analyze_web_bundle`, `recover_javascript_sources`, `trace_javascript_semantics` |
| Embedded Firmware Images | `inspect_firmware_regions` | `extract_firmware`, `open_binary` on extracted ELFs |
| ELF Core Dumps / Recorded Crashes | `inspect_recorded_crash` | `correlate_static_and_runtime` |

### 6.2 Three-Step Summary-First Token-Budget Protocol

1. **Request `detail: "summary"` first**: Never pass full-dump detail on initial inspection; inspect compact metadata, counts, and top anchors plus the returned `parent_evidence_id`.
2. **Drill down via `inspect_analysis_view`**: Query specific slices, addresses, or member filters against the retained `parent_evidence_id` without re-parsing the binary.
3. **Export durable provenance**: Call `export_evidence_bundle` when handing off across turns or subagents, and track unresolved items explicitly with `record_unknown` / `verify_unknown_resolution`.

---

## 7. Evidence-First Artifact Ledger Methodology & Pitfalls

Every non-trivial reverse-engineering investigation must terminate with a machine-verifiable provenance ledger validated against [`assets/evidence-ledger-schema.json`](../assets/evidence-ledger-schema.json) (`JSON Schema draft 2020-12`).

### 7.1 `assets/evidence-ledger-schema.json` Epistemic Contract

Each entry inside `$defs.EvidenceLedger.entries[]` requires **all 8 mandatory fields** (`additionalProperties: false`):

| Field | Type / Pattern | Epistemic Rule |
|---|---|---|
| `target_sha256` | `^[0-9a-fA-F]{64}$` | Exact SHA-256 digest of the analyzed binary or container |
| `evidence_id` | `^[A-Z]{2,8}-[0-9]{3,6}$` | Stable unique ID (e.g., `EV-001`, `OBS-004`, `UNK-002`) |
| `claim_type` | `"Observed"` \| `"Inferred"` \| `"Unknown"` | Strict epistemic partition — never label deductions as `"Observed"` |
| `source_tool` | string (`1..128`) | Exact script/MCP/tool that produced the excerpt (`bin_triage.py`, `ghidra_headless_dump.py`, `rea`) |
| `address_or_location` | string (`1..256`) | Verifiable anchor (`va:0x...`, `rva:0x...`, `file:0x...`, member/JSON path) |
| `raw_excerpt` | string (`<= 8192`) | **Required non-empty (`minLength: 1`) whenever `claim_type == "Observed"`** |
| `search_boundary` | string (`1..1000`) | Explicit scope limit or negative-search boundary (e.g., `static-only; dynamic branch not executed`) |
| `confidence` | number `[0.0, 1.0]` | Calibrated score (`>= 0.95` for direct Observed reads; `0.0` for `Unknown`) |

Optional supporting fields: `claim`, `verification_status` (`"Static-Only"`, `"Emulated"`, `"Z3-Proven"`, `"Runtime-Traced"`, `"Unverified"`), `related_evidence_ids` (upstream `Observed` IDs backing an `Inferred` claim), and `timestamp_utc`.

```json
{
  "schema_version": "1.0",
  "target_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "target_name": "sample_daemon.elf",
  "entries": [
    {
      "target_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "evidence_id": "EV-001",
      "claim_type": "Observed",
      "claim": "AES-256 S-box table embedded in .rodata.",
      "source_tool": "crypto_scan.py",
      "address_or_location": "va:0x00418200",
      "raw_excerpt": "63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76",
      "search_boundary": "Static scan across all PT_LOAD segments (4.2 MB).",
      "confidence": 0.99,
      "verification_status": "Static-Only"
    },
    {
      "target_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "evidence_id": "EV-002",
      "claim_type": "Unknown",
      "claim": "Runtime session key derived from external hardware token.",
      "source_tool": "ghidra_headless_dump.py",
      "address_or_location": "va:0x004044A0",
      "raw_excerpt": "",
      "search_boundary": "Static decompilation only; /dev/hwkey ioctl not emulated.",
      "confidence": 0.0,
      "verification_status": "Unverified",
      "related_evidence_ids": ["EV-001"]
    }
  ]
}
```

### 7.2 High-Frequency Headless & MCP Pitfalls

| Pitfall | Failure Mode | Verified Corrective Action |
|---|---|---|
| **Dumping all functions (`> 500`) into LLM stdout** | Blows context budget and triggers compaction loss of concrete addresses | Always export full dumps to `./analysis_work/` and read only `< 200`-line summary tables + 5–20 anchored functions |
| **Forgetting `-deleteProject` on Ghidra headless runs** | Orphan `.gpr`/`.rep` lock directories fail subsequent runs with project-lock errors | Always target a unique temp project directory with `-overwrite -deleteProject` and clean up in `finally` |
| **Using `r2pipe` without `-2` flag** | Warning strings on stderr corrupt stdout streams or confuse CLI pipelines | Always initialize `r2pipe.open(path, flags=["-2"])` and use `cmdj()` JSON commands |
| **Recording unverified guesses as `Observed`** | Corrupts downstream patch/solver work and breaks schema validation (`raw_excerpt` empty) | Enforce strict `Observed` (verbatim excerpt) vs `Inferred` (cites `related_evidence_ids`) vs `Unknown` (`confidence: 0.0`) |
| **Ignoring `REA MCP` or `GhidraMCP` when connected** | Re-runs slow shell parsing and misses interactive symbol/type synchronization | Check connected MCP servers first; drop to headless CLI scripts only when MCP is absent or offline |
