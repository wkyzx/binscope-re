# Web, JavaScript, WebAssembly & Electron Bundle Analysis

> **Scope**: Reference specification for static and dynamic inspection of JavaScript bundler graphs (`Webpack`, `Vite`/`Rollup`, `esbuild`, `Parcel`), AST normalization, source-map reconstruction, V8 bytecode snapshots (`bytenode` `.jsc`), standalone Node packaging (`pkg`, `nexe`, Node SEA), Electron `app.asar` archives and IPC boundaries, and WebAssembly (`.wasm`) binary analysis.

## Table of Contents

1. [Bundler Anatomy & AST Normalization](#1-bundler-anatomy--ast-normalization)
2. [Source-Map Discovery & Original Tree Reconstruction](#2-source-map-discovery--original-tree-reconstruction)
3. [V8 Bytecode Snapshots & Standalone Node Packaging](#3-v8-bytecode-snapshots--standalone-node-packaging)
4. [Electron ASAR Archives, Fuses, IPC Boundaries & Native Addons](#4-electron-asar-archives-fuses-ipc-boundaries--native-addons)
5. [WebAssembly Binary Format, Disassembly & Boundary Tracing](#5-webassembly-binary-format-disassembly--boundary-tracing)
6. [AI Decision Trees & Common Analysis Pitfalls](#6-ai-decision-trees--common-analysis-pitfalls)

---

## 1. Bundler Anatomy & AST Normalization

Production web and desktop applications rarely ship raw source modules. Before reading business logic or protocol codecs, identify the exact bundler runtime wrapper and apply deterministic AST passes rather than inspecting multi-megabyte single-line bundles manually.

### 1.1 JavaScript Bundler Signature Matrix

| Bundler | Runtime Dispatch Anchor | Module Table Structure | Splitting / Chunk Pattern |
|---|---|---|---|
| **Webpack 4 / 5** | `self.webpackChunk*`, `window.webpackJsonp`, `__webpack_require__(id)` | `__webpack_modules__` object or sparse array keyed by numeric/string module IDs | `(self["webpackChunkapp"] = self["webpackChunkapp"] \|\| []).push([[chunkId], { id: (mod, exp, req) => ... }])` |
| **Vite / Rollup** | Native ESM `import`/`export`, `__vitePreload(...)`, `__commonJS` / `__toESM` helpers | Top-level hoisted declarations (scope hoisting) with minified export aliases | Dynamic `import("./chunk-<hash>.js")` + `assets/index-<hash>.js` |
| **esbuild** | `__commonJS({ "path"(exports, module) { ... } })`, `__esm({ "path"() { ... } })` | Lazy factory wrappers keyed by original relative source path strings | Single-file IIFE or ESM chunks with `__copyProps` / `__toESM` |
| **Browserify** | `(function(){function r(e,n,t){...}}())` with 3-argument module dictionary | `{ id: [function(require, module, exports){...}, { "./dep": depId }] }` | Numeric ID dependency map directly beside each module closure |
| **Parcel 2** | `parcelRequire*` global (`$parcel$export`, `$parcel$interopDefault`) | Asset-ID keyed registry (`parcelRegister(id, fn)`) | Runtime chunk loader referencing manifest hash map |

### 1.2 Automated AST Normalization & Transform Signatures

Client-side JavaScript frequently undergoes structural transformations (such as `javascript-obfuscator` / `obfuscator.io`) that obscure string literals and control flow while leaving AST semantics intact:

| Transform Pattern | Recognizable AST Signature | Normalization Operation |
|---|---|---|
| **Rotating String Array** | Large literal array `const _0x1a2b = [...]` + IIFE shift-push rotation loop + decoder function `_0x3c4d(idx, key)` | Evaluate rotation loop in isolated VM/sandbox, inline all constant decoder calls, delete dead array |
| **Control-Flow Flattening (CFF)** | Split order string `"3\|0\|2\|1".split("\|")` driving `while (!![]) { switch (arr[idx++]) { ... } break; }` | Reorder `switch` cases in static execution sequence and remove the dispatcher loop |
| **Object-Property Dispatch** | Local proxy table `const _0xobj = { "abc": function(a, b) { return a + b; }, "def": "literal" }` | Inline literal properties and fold single-expression binary/call proxy functions |
| **Hex / Unicode Escapes** | Identifiers `\x66\x65\x74\x63\x68`, bracketed property access `obj["concat"]`, boolean `![]` / `!![]` | Convert computed constant properties to dot notation and fold literal expressions |
| **Dead-Code Injection** | Invariant `if ("abc" !== "def") { ... } else { ... }` branches inserted around statements | Constant-fold binary predicates and prune unreachable branches |

### 1.3 Bundler Unpacking & Babel AST Normalization Pipeline

```bash
# 1. Automated bundle splitting (Webpack/Browserify) + obfuscator.io string/CFF normalization
npx webcrack bundle.js -o ./analysis_work/unpacked_js/

# 2. Secondary AST de-minification and transform cleanup (synchrony)
npx synchrony deobfuscate ./analysis_work/bundle.js -o ./analysis_work/bundle.clean.js

# 3. Targeted symbol search after splitting (never dump full minified files into context)
rg -n "fetch\(|XMLHttpRequest|WebSocket|SubtleCrypto|ipcRenderer|contextBridge" ./analysis_work/unpacked_js/
```

When a custom string-decoder or constant-folding pass is required, write a deterministic `@babel/parser` + `@babel/traverse` + `@babel/generator` script:

```javascript
// normalize_ast.mjs — Constant-folds string concatenations and computed member access
import fs from "node:fs";
import * as parser from "@babel/parser";
import traverseModule from "@babel/traverse";
import generateModule from "@babel/generator";
import * as t from "@babel/types";

const traverse = traverseModule.default;
const generate = generateModule.default;

const code = fs.readFileSync(process.argv[2], "utf8");
const ast = parser.parse(code, { sourceType: "unambiguous", plugins: ["jsx", "typescript"] });

traverse(ast, {
  BinaryExpression(path) {
    // Fold pure compile-time constant expressions (string concat, arithmetic, bitwise)
    const evaluated = path.evaluate();
    if (evaluated.confident && (typeof evaluated.value === "string" || typeof evaluated.value === "number")) {
      path.replaceWith(t.valueToNode(evaluated.value));
    }
  },
  MemberExpression(path) {
    // Convert obj["validIdent"] -> obj.validIdent for readability and xref grepping
    if (path.node.computed && t.isStringLiteral(path.node.property)) {
      const name = path.node.property.value;
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name)) {
        path.node.computed = false;
        path.node.property = t.identifier(name);
      }
    }
  },
});

fs.writeFileSync(process.argv[3], generate(ast, { comments: true }).code, "utf8");
```

---

## 2. Source-Map Discovery & Original Tree Reconstruction

Before investing time in AST normalization, always check whether Source Map v3 artifacts are bundled on disk, embedded inline, or referenced alongside the production assets.

### 2.1 Source-Map Format Anchors (ECMA-426 / Source Map v3)

- **External reference comment** (trailing line of `.js` / `.mjs` / `.css`):
  `//# sourceMappingURL=app.bundle.js.map`
- **Inline data-URI source map** (common in Electron apps and dev-mode builds):
  `//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLC...`
- **HTTP response header**: `SourceMap: /static/app.js.map` (or legacy `X-SourceMap`).
- **JSON v3 schema fields**:
  - `version`: integer `3`
  - `file`: generated bundle filename
  - `sourceRoot`: optional base path prefix
  - `sources`: array of original file paths (e.g., `webpack:///./src/crypto/codec.ts`)
  - `sourcesContent`: parallel array containing complete original TypeScript/JSX/ESM source text
  - `names`: original identifier dictionary prior to minification
  - `mappings`: Base64 VLQ-encoded `(genCol, sourceIdx, origLine, origCol, nameIdx)` tuples

### 2.2 Automated Source-Tree Extraction

```bash
# Extract original source hierarchy with shuji (Node CLI)
npx shuji app.bundle.js.map -o ./analysis_work/src_recovered/
```

For zero-dependency extraction (including path-traversal sanitization and inline Base64 data-URI decoding), run a bounded Python extractor:

```python
#!/usr/bin/env python3
"""Extracts sourcesContent entries from Source Map v3 files or inline JS data URIs."""
import base64
import json
import os
import re
import sys
from pathlib import Path

INLINE_RE = re.compile(r"//#\s*sourceMappingURL=data:application/json[^,]*;base64,([A-Za-z0-9+/=]+)")

def load_sourcemap(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".map":
        return json.loads(raw)
    match = INLINE_RE.search(raw)
    if not match:
        raise ValueError("No inline base64 sourceMappingURL found")
    return json.loads(base64.b64decode(match.group(1)).decode("utf-8"))

def extract_map(src_path: Path, out_dir: Path) -> int:
    smap = load_sourcemap(src_path)
    sources = smap.get("sources", [])
    contents = smap.get("sourcesContent", [])
    written = 0
    for rel, body in zip(sources, contents):
        if body is None:
            continue
        # Normalize webpack:/// and strip leading traversal components safely
        cleaned = re.sub(r"^[a-zA-Z0-9+.-]+://", "", rel).lstrip("/\\")
        parts = [p for p in Path(cleaned).parts if p not in ("", ".", "..")]
        if not parts:
            continue
        dest = out_dir.joinpath(*parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body, encoding="utf-8")
        written += 1
    return written

if __name__ == "__main__":
    count = extract_map(Path(sys.argv[1]), Path(sys.argv[2]))
    print(f"OK extracted {count} source files")
```

---

## 3. V8 Bytecode Snapshots & Standalone Node Packaging

Desktop and CLI Node.js tools frequently compile JavaScript into V8 cached bytecode or embed scripts inside a self-contained Node runtime executable.

### 3.1 `bytenode` `.jsc` V8 Code-Cache Header Anatomy

`bytenode` compiles JavaScript via `vm.Script(..., { produceCachedData: true })` and writes V8's `SerializedCodeData` buffer to a `.jsc` file. The 32-bit little-endian header at offset `0x00` matches V8's `SerializedCodeData::Header`:

| Offset | Size | Field | Value / Analytical Significance |
|---|---|---|---|
| `0x00` | 4 B | `magic_number` | `0xC0DE0000 \| (v8_version_hash & 0xFFFF)` — exact V8 ABI version fingerprint |
| `0x04` | 4 B | `version_hash` | V8 internal `Version::Hash()` — must match runtime V8 build to deserialize |
| `0x08` | 4 B | `source_hash` | Source string length (`bytenode` sets a fixed-length dummy string of spaces) |
| `0x0C` | 4 B | `flag_hash` | V8 runtime flags hash affecting bytecode layout |
| `0x10` | 4 B | `payload_length` | Byte length of serialized Ignition bytecode and constant-pool object graph |
| `0x14` | 4 B | `checksum` | Checksum over serialized payload (optional depending on V8 version) |

#### Inspecting V8 Ignition Bytecode

1. **Match the exact Node.js / Electron V8 version** by reading `process.versions.v8` from the target runtime binary (or extracting the `v8_version` string from `node.exe` / `electron.exe`).
2. **Disassemble Ignition bytecode** using matching Node/V8 with `--print-bytecode` or offline V8 bytecode disassemblers (`view8`, `ghidra-v8`, `v8dasm`):
   ```bash
   # Requires matching Node/Electron major.minor V8 version for the .jsc file
   node --print-bytecode --print-bytecode-filter="*" -e "require('bytenode'); require('./module.jsc')" \
     > ./analysis_work/v8_bytecode.txt 2>&1
   ```
3. **Read V8 Ignition idioms**: V8 uses a register-accumulator machine (`LdaConstant [idx]`, `Star r0`, `GetNamedProperty r0, [idx]`, `CallProperty1`, `JumpIfFalse`). Recovering the `Constant pool (size = N)` block right below each function listing immediately exposes all string literals, property names, and nested `SharedFunctionInfo` closures.

### 3.2 Standalone Node Packagers (`pkg`, `nexe`, Node SEA)

| Packager | Detection Signature in Binary | Extraction / Inspection Workflow |
|---|---|---|
| **Vercel `pkg`** | Trailing `PAYLOAD_POSITION`, `PAYLOAD_SIZE`, `PRELUDE_POSITION` strings in binary; virtual filesystem mounted at `/snapshot/<app>/` | Locate `PAYLOAD_POSITION` + `PRELUDE_POSITION` offsets, inspect embedded VFS index JSON, or run `pkg-unpacker` / Python slice extraction |
| **`nexe`** | Appended `<nexe~~sentinel>` trailer containing 16-byte `<code_size><bundle_size>` little-endian doubles | Read last 32 bytes to compute exact archive slice and extract embedded JS bundle + resource index |
| **Node.js SEA (Single Executable Application)** | Windows PE resource `NODE_SEA_BLOB` (or ELF note / Mach-O `__NODE_SEA` section) injected via `postject` | Extract `NODE_SEA_BLOB` resource (`inspect_pe_resources` / `lief` / `objcopy --dump-section`), then parse the SEA header (magic `0x143da20`, flags, main script UTF-8 length + bytes, asset map) |

---

## 4. Electron ASAR Archives, Fuses, IPC Boundaries & Native Addons

An Electron application pairs a Chromium renderer process with a privileged Node.js `main` process. Effective analysis maps the archive structure, runtime fuse settings, cross-process IPC contracts, and any compiled native `.node` addons.

### 4.1 `app.asar` Pickle Binary Format & Unpacking

Electron packages JavaScript and assets into `resources/app.asar` using Chromium's `Pickle` serialization prefix followed by a UTF-8 JSON directory tree and concatenated raw file payloads:

```text
Offset 0x00 (4 B): uint32_le  pickle_payload_size (= 4)
Offset 0x04 (4 B): uint32_le  header_pickle_size  (size of second Pickle block)
Offset 0x08 (4 B): uint32_le  header_json_pickle_payload_size
Offset 0x0C (4 B): uint32_le  header_json_byte_length
Offset 0x10 (N B): UTF-8 JSON {"files": {"package.json": {"size": 842, "offset": "0",
                               "integrity": {"algorithm": "SHA256", "hash": "...", "blockSize": 4194304, "blocks": [...]}}}}
Offset 0x08 + header_pickle_size: Concatenated raw file bytes (each file starts at base + int(offset))
```

```bash
# List and unpack Electron app.asar without executing application code
npx @electron/asar list resources/app.asar > ./analysis_work/asar_manifest.txt
npx @electron/asar extract resources/app.asar ./analysis_work/asar_extracted/

# Inspect entry point, dependencies, and build metadata first
cat ./analysis_work/asar_extracted/package.json
```

If an application stores native binaries or resources outside the archive, also inspect the sibling `resources/app.asar.unpacked/` directory.

### 4.2 Electron Security Fuses Inspection

Electron embeds a compile-time fuse block inside the main executable (`App.exe` / `Electron Framework`) anchored by the exact 32-byte ASCII sentinel:

```text
dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX
```

Immediately following the sentinel are the fuse schema version byte, fuse count byte, and ASCII state bytes (`'0'` = disabled, `'1'` = enabled, `'r'` = removed):

```bash
# Read active Electron fuse states directly from the application executable
npx @electron/fuses read --app /path/to/TargetApp.exe
```

| Fuse Constant | Analytical Significance |
|---|---|
| `RunAsNode` | Controls whether `ELECTRON_RUN_AS_NODE=1` launches the binary as a plain Node.js interpreter |
| `EnableCookieEncryption` | Indicates whether Chromium cookie storage uses OS keychain encryption |
| `EnableNodeOptionsEnvironmentVariable` | Controls whether `NODE_OPTIONS` (e.g., `--require` instrumentation) is honored at startup |
| `EnableNodeCliInspectArguments` | Controls whether `--inspect` / `--inspect-brk` V8 debugger flags are accepted |
| `EnableEmbeddedAsarIntegrityValidation` | Verifies `app.asar` header SHA-256 hash against the binary's embedded integrity metadata (`ElectronAsarIntegrity` Info.plist / PE resource) |
| `OnlyLoadAppFromAsar` | Restricts Electron to loading only `app.asar`, ignoring loose `resources/app/` directories |
| `LoadBrowserProcessSpecificV8Snapshot` | Selects separate V8 snapshot blobs (`browser_v8_context_snapshot.bin`) |

### 4.3 Electron Trust-Boundary & IPC Surface Mapping

Always map Electron architecture across its four distinct execution boundaries:

```text
[ Renderer (Chromium DOM) ]
        |  window.<bridgeApi>.method(...)
        v
[ Preload Script (preload.js) ]  -- contextBridge.exposeInMainWorld(...)
        |  ipcRenderer.invoke("chan", args) / ipcRenderer.send("chan", args)
        v
[ Main Process (Node.js) ]       -- ipcMain.handle("chan", fn) / ipcMain.on("chan", fn)
        |  process.dlopen / require("./native.node")
        v
[ Native Addon (.node PE/ELF/Mach-O) ]  -- N-API (napi_register_module_v1)
```

Audit checklist for `BrowserWindow` instantiation and IPC contracts:

1. **Inspect `webPreferences`** in `new BrowserWindow({ webPreferences: { ... } })`:
   - `nodeIntegration`: `false` (default hardened) vs `true` (renderer has direct `require()` access)
   - `contextIsolation`: `true` (isolated preload world) vs `false` (shared JS global prototype)
   - `sandbox`: `true` (Chromium OS sandbox on renderer) vs `false`
   - `webSecurity` / `allowRunningInsecureContent` / `preload` absolute path resolution
2. **Enumerate all IPC channels** in `asar_extracted/`:
   ```bash
   rg -n "ipcMain\.(handle|on|once)|ipcRenderer\.(invoke|send|sendSync|on)|contextBridge\.exposeInMainWorld|webPreferences" \
     ./analysis_work/asar_extracted/
   ```
3. **Route native `.node` addons**: `.node` files are standard shared libraries (`PE32+ DLL` on Windows, `ELF64 .so` on Linux, `Mach-O .dylib` on macOS) exporting `napi_register_module_v1` (Node-API) or `node_register_module_v*`. Triage them with `scripts/bin_triage.py` and native decompilation workflows (`13-headless-mcp-playbooks.md`) rather than JS tools.

---

## 5. WebAssembly Binary Format, Disassembly & Boundary Tracing

WebAssembly (`.wasm`) is a compact stack-machine bytecode format compiled from C/C++, Rust, Go, or AssemblyScript. Because linear memory is flat and unguarded internally, tracing JS import/export boundaries reveals data structures faster than reading raw stack instructions from line one.

### 5.1 WASM Binary Header & Section Registry

Every valid WASM module starts with an 8-byte preamble:
- **Magic bytes (`0x00..0x03`)**: `\x00asm` (`00 61 73 6D`)
- **Version (`0x04..0x07`)**: `01 00 00 00` (WASM MVP / 1.0 little-endian uint32)

Sections follow sequentially as `(uint8 section_id, varuint32 payload_len, payload_bytes)`:

| Section ID | Section Name | Analytical Contents |
|---|---|---|
| `0` | `Custom` | Non-executing metadata: `name` (function/local symbol names), `sourceMappingURL`, `producers` (compiler toolchain + version), `.debug_*` DWARF |
| `1` | `Type` | Canonical function type signatures `(param i32 i32) (result i32)` |
| `2` | `Import` | Host JS functions, memories, tables, and globals imported into the module |
| `3` | `Function` | Maps each internal function index to a `Type` section index |
| `4` | `Table` | Indirect call tables (`funcref` / `externref`) used by `call_indirect` |
| `5` | `Memory` | Linear memory declarations (`min` / `max` 64 KiB pages) |
| `6` | `Global` | Global variables (typically `__stack_pointer` at global `0` in LLVM/Clang output) |
| `7` | `Export` | Functions, memory, and globals callable from host JavaScript |
| `8` | `Start` | Optional automatic initialization function index run on instantiation |
| `9` | `Element` | Initializer segments populating `Table` indirect function indices |
| `10` | `Code` | Local variable declarations and stack-machine bytecode bodies for every function |
| `11` | `Data` | Static byte initializers copied into linear memory (string literals, lookup tables, S-boxes) |

### 5.2 WABT & Binaryen Inspection Commands

```bash
# 1. Inspect section headers, imports, exports, data segments, and producer metadata
wasm-objdump -h -x module.wasm > ./analysis_work/wasm_headers.txt

# 2. Disassemble to standard WebAssembly Text Format (.wat)
wasm2wat --generate-names module.wasm -o ./analysis_work/module.wat

# 3. Decompile to readable C-like pseudo-code (WABT wasm-decompile)
wasm-decompile module.wasm -o ./analysis_work/module.dcmp

# 4. Inspect or simplify with Binaryen (optional)
wasm-opt --print module.wasm > ./analysis_work/module_binaryen.wat
```

For large WASM modules (`> 500 KB`), also run `scripts/crypto_scan.py` directly on the `.wasm` binary to locate cryptographic constants inside the `Data` section (`ID 11`), or import the `.wasm` into Ghidra (`ghidra-wasm-plugin`) / Binary Ninja for cross-reference graphs.

### 5.3 Runtime Linear Memory & Import/Export Boundary Tracing

Every host-to-WASM call crosses `WebAssembly.instantiate` or `WebAssembly.instantiateStreaming`. Wrapping instantiation in Node.js, Playwright (`page.addInitScript`), or DevTools captures exact input/output buffers in `WebAssembly.Memory.buffer`:

```javascript
// wasm_boundary_trace.js — Inject via Playwright addInitScript or Node preload
(() => {
  const origInstantiate = WebAssembly.instantiate;
  const origStreaming = WebAssembly.instantiateStreaming;

  function wrapInstance(result) {
    const inst = result.instance || result;
    const mem = Object.values(inst.exports).find((v) => v instanceof WebAssembly.Memory);
    const wrappedExports = {};

    for (const [name, val] of Object.entries(inst.exports)) {
      if (typeof val !== "function") {
        wrappedExports[name] = val;
        continue;
      }
      wrappedExports[name] = function (...args) {
        const ret = val.apply(this, args);
        let preview = "";
        // When a return value or first argument looks like a linear-memory offset, preview 32 bytes
        if (mem && typeof ret === "number" && ret > 0 && ret + 32 <= mem.buffer.byteLength) {
          preview = Array.from(new Uint8Array(mem.buffer, ret, 32))
            .map((b) => b.toString(16).padStart(2, "0")).join(" ");
        }
        console.log(JSON.stringify({ event: "wasm_call", fn: name, args, ret, mem_hex: preview }));
        return ret;
      };
    }
    return result.instance ? { module: result.module, instance: { exports: wrappedExports } } : { exports: wrappedExports };
  }

  WebAssembly.instantiate = async function (src, imports) {
    console.log(JSON.stringify({ event: "wasm_imports", namespaces: Object.keys(imports || {}) }));
    return wrapInstance(await origInstantiate.call(WebAssembly, src, imports));
  };

  if (origStreaming) {
    WebAssembly.instantiateStreaming = async function (resp, imports) {
      console.log(JSON.stringify({ event: "wasm_imports_streaming", namespaces: Object.keys(imports || {}) }));
      return wrapInstance(await origStreaming.call(WebAssembly, resp, imports));
    };
  }
})();
```

---

## 6. AI Decision Trees & Common Analysis Pitfalls

### 6.1 Fast Routing Decision Tree

```text
Web / JS / Electron / WASM Target
  ├─ Electron app directory or installer?
  │    ├─ Run `@electron/fuses read` on executable + `@electron/asar extract resources/app.asar`
  │    ├─ Map package.json main -> preload.js -> ipcMain/ipcRenderer channels
  │    └─ Route any *.node binaries to native PE/ELF/Mach-O pipeline (bin_triage.py)
  ├─ Browser / Node JS bundle?
  │    ├─ Check for trailing sourceMappingURL or companion .js.map first -> extract with shuji / Python
  │    ├─ Check for bytenode .jsc magic (0xC0DE....) or pkg/nexe/NODE_SEA_BLOB
  │    └─ Otherwise run `npx webcrack` / `npx synchrony` -> split modules -> targeted `rg` on API sinks
  └─ WebAssembly (.wasm)?
       ├─ Run `wasm-objdump -h -x` first (check producers, custom `name` section, Imports, Exports)
       ├─ Run `wasm-decompile` + scan Data section with `scripts/crypto_scan.py`
       └─ Wrap `WebAssembly.instantiate` to log boundary arguments and `WebAssembly.Memory.buffer` slices
```

### 6.2 High-Frequency Analytical Pitfalls

| Pitfall | Failure Mode | Verified Corrective Action |
|---|---|---|
| **Feeding raw minified bundles into LLM context** | Single 5 MB line exhausts context budget and obscures cross-module call chains | Extract `.js.map` first; otherwise split with `webcrack` and read only targeted module files (`<= 200` lines) |
| **Executing untrusted string-array decoders in host Node** | Top-level side effects inside a bundle execute filesystem or network code during eval | Run AST normalization purely statically or evaluate isolated decoder functions inside `node:vm` with zero globals and strict timeout |
| **Testing `.jsc` files under a mismatched Node version** | V8 rejects `SerializedCodeData` when `version_hash` or `flag_hash` differs by even one minor build | Match the exact V8 version from the target's `node`/`electron` executable before invoking `--print-bytecode` |
| **Overlooking `app.asar.unpacked` and `.node` addons** | Sensitive crypto, licensing, or hardware queries often live inside native N-API DLLs/SOs | Always enumerate both `app.asar` and `app.asar.unpacked`, then inspect exported `napi_*` symbols |
| **Reading WASM bytecode without checking `Data` + `Import` sections** | Stack-machine arithmetic is verbose and hides string/table constants | Map `Import` and `Export` signatures via `wasm-objdump -x`, locate Data-section offsets, and trace boundary calls dynamically |
| **Ignoring `REA MCP` JavaScript / Web analyzers** | Manual shell parsing misses cross-file module graphs and Electron preload reconciliation | When `rea` MCP is connected, invoke `analyze_javascript_application` or `analyze_web_bundle` with `detail: "summary"` first |
