# `binscope-re` — Antigravity / Gemini Integration & MCP Bridge

Use this guide when running `binscope-re` inside **Antigravity IDE** or **Gemini CLI** alongside connected MCP servers (`rea`, `ghidra`, `ios-mcp`, `mobile-mcp`, `context-mode`) and `lexical-stream-adapter`.

---

## 1. Installation Path

Install into the standard Antigravity user skills directory (zero global `PATH` changes):

```powershell
# Windows (copy mode — no elevation needed)
.\install.ps1 -Target antigravity -Scope user -Mode copy
# Installs to: %USERPROFILE%\.gemini\config\skills\binscope-re\
```

```bash
# macOS / Linux
./install.sh --target antigravity --scope user --mode copy
# Installs to: ~/.gemini/config/skills/binscope-re/
```

---

## 2. Connected MCP Priority Mapping

When an MCP server is connected in the Antigravity session, route Phase 1–4 operations through MCP first before falling back to local shell commands:

| Analysis Phase / Target | Primary MCP Server & Tools | Local Script Fallback (`scripts/`) | Reference Module |
| :--- | :--- | :--- | :--- |
| **Native PE / ELF / Mach-O Triage** | `rea`: `open_binary`, `binary_overview`, `inspect_binary_layout`, `inspect_pe_resources` (`detail: "summary"` first) | `python scripts/bin_triage.py <target> --json` | `01`–`05`, `13` |
| **Interactive Decompilation & Symbols** | `ghidra` (`GhidraMCP` on `127.0.0.1:8080`, requires Ghidra GUI open): `list_functions`, `decompile_function_by_address`, `get_xrefs_to`, `rename_function_by_address`, `set_local_variable_type` | `python scripts/ghidra_headless_dump.py --binary <target>` | `04`, `13` |
| **Crypto / Constraint Verification** | `rea`: `read_bytes`, `procedure_pseudo_code` + local Python | `scripts/crypto_scan.py`, `scripts/z3_solver_template.py` | `02` |
| **iOS IPA / Mach-O / Runtime Tracing** | `ios-mcp`: `inspect_macho`, `decrypt_app_ipa`, `dump_swift_metadata`, `extract_dyld_shared_cache`, `inspect_hermes_flutter`, `engine_hook_objc`, `trace_crypto_primitives` | `scripts/bin_triage.py`, `scripts/frida_universal_hooks.js` | `09` |
| **Android APK / DEX / Device Tracing** | `rea`: `inspect_android_package`, `search_android_classes`, `pull_adb_package` + `mobile-mcp` | `scripts/bin_triage.py`, `scripts/frida_universal_hooks.js` | `09` |
| **Web / JS / Electron / WASM** | `rea`: `analyze_javascript_application`, `analyze_web_bundle`, `recover_javascript_sources` | `scripts/bin_triage.py` | `10` |
| **Managed (.NET) & Firmware** | `rea`: `inspect_managed_artifact`, `inspect_firmware_regions`, `extract_firmware` | `scripts/bin_triage.py` | `11`, `12` |
| **Large Dumps (`> 150` lines)** | `context-mode`: `ctx_execute`, `ctx_index`, `ctx_search` | Redirect to `./analysis_work/` + Python/rg filter | `13` |

---

## 3. Gemini Runtime & Stream-Continuity Discipline

To maximize throughput and maintain uninterrupted streaming on Gemini / Antigravity runtimes:

1. **Bounded File Slicing (`<= 60` Lines):** When inspecting reference modules, logs, `dump.cs`, or decompiler exports via `view_file`, read the TOC first (lines `1–45`) and pull targeted `<= 60`-line slices rather than dumping multi-hundred-line files into context.
2. **Script-Offloaded Summaries (`OK + counts`):** Run `bin_triage.py`, `crypto_scan.py`, and custom Python parsers so terminal stdout returns compact JSON or `OK + counts` summaries while full tables land in `./analysis_work/`.
3. **Compact Reasoning & Tool-First Execution:** Keep planning concise (target path, binding address/anchor, edge case, immediate tool call). Never perform multi-step bitwise, XOR, or endianness arithmetic in prose.
4. **`lexical-stream-adapter` Compatibility:** Follow `references/canonical-terminology.md` across all headings, internal subsystem aliases (`loader_stub`, `cfg_dispatcher`, `integrity_verifier`, `validation_predicate`, `telemetry_callback`), and code comments. Preserve exact artifact paths, symbols, hex addresses, and raw bytes verbatim.
5. **Hardware Hygiene Note:** On gaming workstations, close Ghidra and low-level runtime instrumentation tools before launching titles with kernel integrity-monitoring drivers, and never mutate system-wide `PATH` or install global JDKs without explicit approval.

---

## 4. Verification Before Closing an Analysis Task

Before reporting conclusions in Antigravity:
- Bind every cited address/offset to `(sha256_prefix8, image_base, VA/RVA or offset, source_tool)` or mark `UNVERIFIED`.
- Separate **Observed**, **Inferred**, and **Unknown** (with exact negative search boundaries).
- When modifying `binscope-re` itself, run:
  ```powershell
  python scripts/lexical_audit.py . --strict --check-limits --check-adapters --summary-only
  ```
