# Mobile Binary & Runtime Package Analysis

> **Module 09 Reference Manual** — Static and dynamic analysis of Android packages (APK/AAB/DEX/OAT/VDEX/JNI), iOS containers (IPA/Mach-O/dyld_shared_cache/Objective-C/Swift), and cross-platform mobile runtimes (React Native Hermes bytecode and Flutter Dart AOT snapshots).

## Table of Contents

1. [Android Package Anatomy & DEX/ART Decompilation](#1-android-package-anatomy--dexart-decompilation)
2. [Android Native JNI Bridge & Runtime TLS/Attestation Inspection](#2-android-native-jni-bridge--runtime-tlsattestation-inspection)
3. [iOS IPA Container & Mach-O Binary Analysis](#3-ios-ipa-container--mach-o-binary-analysis)
4. [Objective-C Runtime, Swift Metadata & iOS Security APIs](#4-objective-c-runtime-swift-metadata--ios-security-apis)
5. [Cross-Platform Mobile Runtimes (Hermes Bytecode & Flutter Dart AOT)](#5-cross-platform-mobile-runtimes-hermes-bytecode--flutter-dart-aot)
6. [Mobile Stack Classification Decision Tree & Operational Pitfalls](#6-mobile-stack-classification-decision-tree--operational-pitfalls)

---

## 1. Android Package Anatomy & DEX/ART Decompilation

Android applications ship as ZIP-compatible archives (`.apk`) or split App Bundles (`.aab` split into `base.apk`, `split_config.arm64_v8a.apk`, and resource splits). Inspect the archive inventory before decompiling so native C++, Flutter, React Native, or Unity runtimes are identified immediately.

### 1.1 APK / DEX / ART Artifact Map

| Archive Path / Artifact | Binary Signature / Format | Analytical Significance |
|---|---|---|
| `AndroidManifest.xml` | Binary AXML (`0x00080003`) | Package ID, exported activities/services/receivers/providers, `android:networkSecurityConfig`, `android:debuggable`, custom `Application` class |
| `classes.dex` .. `classesN.dex` | Magic `dex\n035\0` .. `dex\n041\0` (`64 65 78 0A 30 33 35 00`+) | Dalvik/ART bytecode (`header_item`, `string_ids`, `type_ids`, `method_ids`, `class_defs`) |
| `resources.arsc` | Compiled Android Resource Table | Maps `0x7Fxxxxxx` integer resource IDs to string literals, layouts, and XML configs |
| `lib/<abi>/*.so` | ELF64 (`arm64-v8a`, `x86_64`) or ELF32 (`armeabi-v7a`) | Native JNI C/C++ libraries, Flutter `libapp.so`, Unity `libil2cpp.so`, Hermes `libhermes.so` |
| `META-INF/` + APK Signing Block | v1 JAR signature + v2/v3/v4 magic `"APK Sig Block 42"` | Signing certificate lineage and integrity verification scheme |
| `oat/<abi>/base.odex` & `base.vdex` | ELF container (`oat\n`) + `vdex` verified DEX | On-device ART ahead-of-time compiled native code and verified DEX bytecode |

### 1.2 Standard Static Unpacking & Decompilation Commands

```bash
# 1. Decode binary manifest, resources, and editable smali bytecode
apktool d app.apk -o out_apktool/

# 2. Decompile DEX to readable Java with identifier deobfuscation and error recovery
jadx -d out_jadx/ --deobf --deobf-min 3 --show-bad-code app.apk

# 3. Verify APK v1/v2/v3/v4 signing schemes and certificate fingerprints
apksigner verify --verbose --print-certs app.apk

# 4. Extract verified DEX from on-device ART VDEX (when analyzing pulled device artifacts)
vdexExtractor -i base.vdex -o out_dex/
```

### 1.3 Smali Bytecode & Obfuscation Triage (ProGuard / R8 / DexGuard)

- **Smali Register Convention:** `p0` holds `this` for instance methods (`p0` is first argument for `static` methods); `v0..vN` hold locals. Type descriptors follow JVM notation (`Z`=boolean, `I`=int, `J`=long, `Lpkg/Cls;`=object, `[B`=byte array).
- **ProGuard / R8 Signatures:** Short single-letter class/method names (`a.b.c`), stripped `SourceFile` attributes, and collapsed inlined helpers. Recover semantic anchors via preserved Android framework overrides (`onCreate`, `doInBackground`), reflection strings, and resource IDs (`R.string.*`).
- **DexGuard / Commercial Protectors:** Encrypted string tables decoded through static helper calls, class-loader reflection (`DexClassLoader` / `InMemoryDexClassLoader`), and encrypted asset blobs unpacked at `Application.attachBaseContext`. Trace `InMemoryDexClassLoader` or `libart.so` `DexFile` loaders dynamically to inspect loaded DEX bytecode.

---

## 2. Android Native JNI Bridge & Runtime TLS/Attestation Inspection

Native `.so` libraries bind to Java/Kotlin `native` methods through two mechanisms: static exported symbol naming (`Java_<pkg>_<Class>_<method>`) or dynamic registration inside `JNI_OnLoad`.

### 2.1 `JNI_OnLoad` & `RegisterNatives` Recovery

When `nm -D libtarget.so` shows no `Java_*` exports, locate `JNI_OnLoad(JavaVM *vm, void *reserved)`:

1. `(*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6)` obtains the `JNIEnv*` function pointer table (`JNINativeInterface`).
2. `(*env)->FindClass(env, "com/example/CryptoBridge")` (`JNINativeInterface` table index **6**, byte offset `6 * sizeof(void*)` = `0x30` on ARM64/x86-64).
3. `(*env)->RegisterNatives(env, clazz, methods, nMethods)` (`JNINativeInterface` table index **215**, byte offset `215 * 8` = `0x6B8` on 64-bit ABIs).

```c
// Exact ABI layout of JNINativeMethod (24 bytes on 64-bit, 12 bytes on 32-bit)
typedef struct {
    const char* name;       // Java method name (UTF-8)
    const char* signature;  // JNI type descriptor, e.g. "([B)[B"
    void*       fnPtr;      // Native C/C++ implementation pointer
} JNINativeMethod;
```

In Ghidra/IDA, apply the standard `jni.h` type archive (`JNIEnv*`, `JavaVM*`, `JNINativeMethod`) to `JNI_OnLoad` so indirect calls `[x8, #0x30]` and `[x8, #0x6b8]` resolve automatically to `FindClass` and `RegisterNatives`.

### 2.2 Runtime `RegisterNatives` Trace Script (Frida)

When `JNINativeMethod` tables are decrypted or assembled dynamically at load time, trace `libart.so`'s `RegisterNatives` symbol at process launch:

```javascript
// Run with: frida -U -f <package.name> -l dump_jni.js
const artSyms = Module.enumerateSymbols('libart.so');
const regSym = artSyms.find(
  s => s.name.includes('RegisterNatives') && !s.name.includes('CheckJNI')
);

if (regSym) {
  Interceptor.attach(regSym.address, {
    onEnter(args) {
      // ARM64 RegisterNatives(JNIEnv* env, jclass clazz, const JNINativeMethod* methods, jint nMethods)
      const methodsPtr = args[2];
      const count = args[3].toInt32();
      const ptrSize = Process.pointerSize;
      for (let i = 0; i < count; i++) {
        const entry = methodsPtr.add(i * ptrSize * 3);
        const name = entry.readPointer().readUtf8String();
        const sig  = entry.add(ptrSize).readPointer().readUtf8String();
        const fn   = entry.add(ptrSize * 2).readPointer();
        const mod  = Process.findModuleByAddress(fn);
        const rva  = mod ? fn.sub(mod.base) : ptr(0);
        console.log(`[JNI] ${name}${sig} -> ${mod ? mod.name : 'anon'}+${rva}`);
      }
    }
  });
}
```

### 2.3 TLS Certificate-Validation & Play Integrity Surface Audit

| Security Subsystem | Static Code / Manifest Anchors | Audit Verification Point |
|---|---|---|
| **Platform TLS Config** | `res/xml/network_security_config.xml` (`<pin-set>`, `<trust-anchors>`) | Verify whether user CA certificates are excluded and pin expiration dates are configured |
| **Custom Trust Managers** | `javax.net.ssl.X509TrustManager` (`checkServerTrusted`), `okhttp3.CertificatePinner`, `TrustManagerImpl.verifyChain` | Catalog custom certificate-pinning callbacks, hostname verifiers, and native BoringSSL/Cronet `SSL_CTX_set_custom_verify` hooks |
| **Platform Attestation** | `com.google.android.play.core.integrity.IntegrityManager` (`requestIntegrityToken`), KeyStore `AttestationApplicationId` | Map nonce generation, server-side verdict verification endpoints, and local error-handling branches |

---

## 3. iOS IPA Container & Mach-O Binary Analysis

An `.ipa` package is a ZIP archive containing `Payload/<App>.app/`. Inside the bundle, inspect `Info.plist` (bundle ID, URL schemes, `NSAppTransportSecurity`), the primary Mach-O executable, embedded `Frameworks/*.framework/`, and `embedded.mobileprovision` / code-signature entitlements.

### 3.1 Mach-O Header Magic & Critical Load Commands

| Constant / Load Command | Hex Value / Byte Signature | Analytical Meaning |
|---|---|---|
| `MH_MAGIC_64` | `0xFEEDFACF` (LE bytes `CF FA ED FE`) | 64-bit little-endian Mach-O executable or dylib (`CPU_TYPE_ARM64 = 0x0100000C`) |
| `FAT_MAGIC` / `FAT_CIGAM` | `0xCAFEBABE` / `0xBEBAFECA` | Universal fat binary wrapping multiple architectures (e.g., `arm64` + `arm64e`) |
| `LC_SEGMENT_64` | `0x19` | Maps segments (`__PAGEZERO`, `__TEXT`, `__DATA_CONST`, `__DATA`, `__LINKEDIT`) |
| `LC_LOAD_DYLIB` | `0x0C` | Lists linked system frameworks and bundled `@rpath/*.framework` dependencies |
| `LC_ENCRYPTION_INFO_64` | `0x2C` | Contains `cryptoff`, `cryptsize`, and `cryptid`. **`cryptid != 0` (`1`)** indicates App Store FairPlay-encrypted `__TEXT` pages |
| `LC_CODE_SIGNATURE` | `0x1D` | Points into `__LINKEDIT` for CodeDirectory hashes, CMS signature, and XML entitlements blob |
| `LC_DYLD_CHAINED_FIXUPS` | `0x80000034` | Encodes modern iOS rebase/bind pointer chains (replaced legacy `LC_DYLD_INFO_ONLY` opcodes) |

> **Pre-Disassembly Encryption Gate:** Always verify `LC_ENCRYPTION_INFO_64.cryptid` before loading an iOS binary into Ghidra or IDA. If `cryptid == 1`, the `[cryptoff, cryptoff + cryptsize)` region inside `__TEXT` contains ciphertext; static disassembly of those bytes yields invalid instructions and a decrypted binary image is required before code analysis.

### 3.2 Mach-O Inspection & `dyld_shared_cache` Extraction Commands

iOS system frameworks (`Foundation`, `Security`, `UIKit`, `libobjc.A.dylib`) do not exist as standalone files on modern devices; they are consolidated inside the `dyld_shared_cache` (`dyld_shared_cache_arm64e`).

```bash
# 1. Inspect Mach-O header, load commands (check cryptid), and linked dylibs
otool -h -l -L Payload/Target.app/Target
lipo -info Payload/Target.app/Target

# 2. Extract signed XML entitlements and code-signing metadata
codesign -d --entitlements :- Payload/Target.app
plutil -convert xml1 -o - Payload/Target.app/Info.plist

# 3. Extract a system framework from an IPSW dyld_shared_cache for offline cross-referencing
ipsw dyld info dyld_shared_cache_arm64e
ipsw dyld extract dyld_shared_cache_arm64e Security --output ./extracted_frameworks/

# 4. Inspect chained fixups & symbols cross-platform with llvm-objdump / rabin2
rabin2 -I -l -S Payload/Target.app/Target
```

Key entitlements to audit during review: `keychain-access-groups`, `com.apple.security.application-groups`, `get-task-allow` (debuggable), `aps-environment`, and `com.apple.developer.associated-domains`.

### 3.3 Cross-Platform Mach-O `cryptid` Gate Check (Python)

Verify `LC_ENCRYPTION_INFO_64` on Windows/Linux hosts before importing an iOS binary into headless Ghidra:

```python
import struct, pathlib

LC_ENCRYPTION_INFO_64 = 0x2C
MH_MAGIC_64 = 0xFEEDFACF

def check_macho_cryptid(path: str) -> dict:
    """Parses 64-bit little-endian Mach-O load commands for LC_ENCRYPTION_INFO_64."""
    blob = pathlib.Path(path).read_bytes()
    magic, cputype, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIIII", blob, 0)
    if magic != MH_MAGIC_64:
        return {"error": f"Expected MH_MAGIC_64 (0xFEEDFACF), got 0x{magic:08X} (unpack FAT slice first)"}
    off = 32  # sizeof(mach_header_64)
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmd == LC_ENCRYPTION_INFO_64:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", blob, off + 8)
            return {
                "cputype": hex(cputype),
                "cryptoff": hex(cryptoff),
                "cryptsize": hex(cryptsize),
                "cryptid": cryptid,
                "disassembly_ready": cryptid == 0,
            }
        off += cmdsize
    return {"cputype": hex(cputype), "cryptid": 0, "disassembly_ready": True}
```

---

## 4. Objective-C Runtime, Swift Metadata & iOS Security APIs

Even when an iOS Mach-O executable has its symbol table stripped (`strip -x`), Objective-C class/selector tables and Swift 5 reflection metadata remain embedded in dedicated Mach-O sections because the runtime requires them for dynamic dispatch and protocol conformance.

### 4.1 Objective-C Sections & ARM64 `objc_msgSend` ABI

| Mach-O Section | Contents & Analytical Value |
|---|---|
| `__DATA,__objc_classlist` / `__DATA_CONST,__objc_classlist` | Pointer array of `objc_class` structures -> `class_ro_t` (class name, instance methods, protocols, ivars) |
| `__TEXT,__objc_methname` | Null-terminated UTF-8 selector strings (`"initWithRequest:"`, `"evaluateServerTrust:"`) |
| `__DATA,__objc_selrefs` | Selector pointers referenced by call sites; xref any selector here to find every caller |
| `__DATA,__objc_protolist` | Protocol descriptors (`URLSessionDelegate`, custom RPC contracts) |

**ARM64 `objc_msgSend` Calling Convention (AAPCS64):**
- `X0`: Receiver object pointer (`id self`) or `Class` object for class (`+`) methods.
- `X1`: Selector (`SEL _cmd`, resolved from `__objc_selrefs` or `__objc_stubs` `objc_msgSend$<selector>` stubs in Xcode 14+).
- `X2`–`X7`: First six integer/pointer method arguments (`D0`–`D7` for floating-point/SIMD arguments); `X0` receives the return value.
- `arm64e` binaries sign function pointers and `isa` fields with Pointer Authentication Codes (`PAC`); inspect raw pointer targets after stripping upper PAC bits (`ptr & 0x0000007FFFFFFFFF` or Ghidra's built-in PAC analyzer).

### 4.2 Swift 5 Metadata Recovery & Symbol Demangling

| Swift 5 Mach-O Section | Stored Metadata |
|---|---|
| `__TEXT,__swift5_types` | Relative pointers to nominal type descriptors (classes, structs, enums) |
| `__TEXT,__swift5_fieldmd` | Field descriptors listing stored property names and mangled types |
| `__TEXT,__swift5_reflstr` | Reflection strings for struct/class property names |
| `__TEXT,__swift5_proto` | Protocol conformance records mapping concrete types to protocols |

```bash
# 1. Dump Objective-C headers and Swift type/method signatures from a decrypted Mach-O
dsdump --objc --swift --verbose Payload/Target.app/Target > runtime_headers.txt

# 2. Demangle Swift 5 symbols ($s / _$s prefix)
swift demangle '_$s6Target12TokenManagerC11verifyTrustySbSo03SecE3RefaF'

# 3. Inspect Objective-C classes and selectors interactively via Frida
# ObjC.classes['TokenManager'].$ownMethods
```

### 4.3 iOS TLS Validation, Keychain & Attestation Audit Surface

| Subsystem | Key iOS Framework APIs | Audit Checklist |
|---|---|---|
| **TLS Certificate Validation** | `SecTrustEvaluateWithError`, `URLSession(_:didReceive:completionHandler:)`, `NWProtocolTLS` (`sec_protocol_options_set_verify_block`) | Document pinned SPKI/certificate hashes, ATS exceptions in `Info.plist` (`NSAllowsArbitraryLoads`), and custom trust-evaluation branches |
| **Keychain Storage** | `SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate`, `SecAccessControlCreateWithFlags` | Audit `kSecAttrAccessible*` protection class (`WhenUnlockedThisDeviceOnly` vs `Always`), biometric flags (`biometryCurrentSet`), and shared `kSecAttrAccessGroup` |
| **Platform Attestation** | `DCAppAttestService` (`generateKey`, `attestKey`, `generateAssertion`), `DCDevice` | Trace challenge retrieval, CBOR attestation payload generation, and server validation flow |

---

## 5. Cross-Platform Mobile Runtimes (Hermes Bytecode & Flutter Dart AOT)

Modern mobile applications frequently ship business logic inside cross-platform bytecode or ahead-of-time (AOT) snapshots rather than Java/Kotlin DEX or Swift/ObjC native code. Detect these containers first so analysis targets the actual execution artifact.

### 5.1 React Native Hermes Bytecode (`.hbc`)

Hermes compiles JavaScript bundles into register-based binary bytecode stored at `assets/index.android.bundle` (Android) or `Payload/<App>.app/main.jsbundle` (iOS).

| Header Field | Offset | Size | Value / Purpose |
|---|---|---|---|
| `magic` | `+0x00` | `uint64` | `0x1F1903C103BC1FC6` (little-endian bytes `C6 1F BC 03 C1 03 19 1F`) |
| `version` | `+0x08` | `uint32` | HBC bytecode version (e.g., `84`, `90`, `94`, `96` — determines exact opcode table) |
| `sourceHash` | `+0x0C` | `20 bytes` | SHA-1 digest of the source bundle |
| `fileLength` | `+0x20` | `uint32` | Total bytecode file length in bytes |
| `globalCodeIndex` | `+0x24` | `uint32` | Entry function index in the function header table |
| `functionCount` / `stringCount` | `+0x28` / `+0x2C` | `uint32` | Counts of compiled functions and interned string-table entries |

```bash
# 1. Confirm Hermes magic and bytecode version before choosing a decoder
xxd -l 16 assets/index.android.bundle

# 2. Decompile HBC to readable JavaScript-like pseudocode (hermes-dec)
hbc-file-parser assets/index.android.bundle
hbc-decompiler assets/index.android.bundle decompiled_hermes.js

# 3. Disassemble / inspect string & function tables (hbctool for supported HBC versions)
hbctool disasm assets/index.android.bundle out_hbc/
```

> **Version Compatibility Note:** If `hermes-dec` or `hbctool` reports an unsupported HBC version (e.g., newer RN releases bumping HBC `>= 96`), check `libhermes.so` / `hermes.framework` version strings and update the decoder opcode table or extract strings directly from the HBC string storage region before tracing function IDs.

### 5.2 Flutter Dart AOT Snapshots (`libapp.so` / `App.framework`)

Release Flutter builds compile Dart source into native ARM64 machine code using Dart's custom calling convention and a compressed Object Pool (`PP` register, `X27` on ARM64), packaged inside `lib/arm64-v8a/libapp.so` (Android) or `Frameworks/App.framework/App` (iOS).

| Exported Snapshot Symbol | Contents |
|---|---|
| `_kDartVmSnapshotData` | VM-wide immutable isolate metadata and stub descriptors |
| `_kDartVmSnapshotInstructions` | Shared Dart VM runtime stubs |
| `_kDartIsolateSnapshotData` | Application class hierarchy, Dart object pool (`PP`), and string/type constants |
| `_kDartIsolateSnapshotInstructions` | Ahead-of-time compiled application Dart methods (ARM64) |

```bash
# 1. Verify Flutter AOT snapshot exports inside libapp.so
nm -D lib/arm64-v8a/libapp.so | grep kDart

# 2. Recover Dart class/method names, object pool literals, pseudocode, and IDA/Ghidra scripts
python3 blutter.py path/to/apk_unpacked/lib/arm64-v8a out_blutter/
# Key outputs:
#   out_blutter/asm/           -> Annotated Dart assembly per library/class
#   out_blutter/pp.txt         -> Decoded Dart Object Pool (URLs, keys, strings, closures)
#   out_blutter/objs.txt       -> Recovered Dart class/field hierarchy
#   out_blutter/addNames.py    -> Symbol import script for IDA/Ghidra
```

> **Dart TLS Note:** Flutter bundles BoringSSL inside `libflutter.so` / `Flutter.framework` and ignores the Android OS proxy and Java `X509TrustManager`. When auditing Flutter network traffic or TLS validation, inspect `libflutter.so`'s `ssl_crypto_x509_session_verify_cert_chain` symbol directly rather than Java HTTP classes.

### 5.3 Automated Mobile Stack Classifier (Python)

Classify an APK or IPA in seconds before launching `jadx`, `blutter`, `hermes-dec`, or `Il2CppDumper`:

```python
import zipfile

HERMES_MAGIC = b"\xC6\x1F\xBC\x03\xC1\x03\x19\x1F"

def classify_mobile_package(archive_path: str) -> dict:
    """Inspects an APK/IPA ZIP archive and classifies the primary application runtime."""
    with zipfile.ZipFile(archive_path) as zf:
        names = zf.namelist()
        lower = {n.lower(): n for n in names}
        findings = {
            "dex_count": sum(1 for n in names if n.startswith("classes") and n.endswith(".dex")),
            "native_so": [n for n in names if n.startswith("lib/") and n.endswith(".so")],
            "runtime_stack": "native_dex_or_objc_swift",
        }
        if any(n.endswith("libapp.so") or n.endswith("App.framework/App") for n in names):
            findings["runtime_stack"] = "flutter_dart_aot"
        elif any(n.endswith("libil2cpp.so") for n in names):
            findings["runtime_stack"] = "unity_il2cpp"
        else:
            for candidate in ("assets/index.android.bundle", "main.jsbundle"):
                match = next((n for n in names if n.endswith(candidate)), None)
                if match and zf.read(match)[:8] == HERMES_MAGIC:
                    findings["runtime_stack"] = "react_native_hermes"
                    findings["hermes_bundle"] = match
                    break
        return findings
```

---

## 6. Mobile Stack Classification Decision Tree & Operational Pitfalls

Always classify the mobile runtime stack from the archive listing before invoking heavy decompilers. Skipping stack classification wastes analysis time inspecting boilerplate launcher wrappers while the real logic resides in `libapp.so`, `index.android.bundle`, or `libil2cpp.so`.

```text
Inspect APK / AAB / IPA archive file inventory:
 ├─ Android Package (.apk / .aab)
 │   ├─ lib/*/libapp.so + libflutter.so present?
 │   │   └─ Flutter Dart AOT -> Run blutter.py on lib/arm64-v8a; audit libflutter.so for TLS
 │   ├─ assets/index.android.bundle starts with C6 1F BC 03 C1 03 19 1F?
 │   │   └─ React Native Hermes -> Run hermes-dec / hbctool; check JNI native modules if any
 │   ├─ lib/*/libil2cpp.so + assets/bin/Data/Managed/Metadata/global-metadata.dat?
 │   │   └─ Unity IL2CPP -> Route to Module 08 (Il2CppDumper / Cpp2IL)
 │   ├─ lib/*/*.so present alongside native declarations in DEX?
 │   │   └─ Hybrid Java/Kotlin + JNI -> jadx for DEX + JNI_OnLoad / RegisterNatives trace for .so
 │   └─ Pure classes*.dex?
 │       └─ Standard Android -> jadx --deobf + apktool + AndroidManifest/network_security_config audit
 └─ iOS Package (.ipa / .app)
     ├─ First check: otool -l <MachO> -> LC_ENCRYPTION_INFO_64.cryptid == 0?
     │   └─ If cryptid != 0 -> Obtain decrypted binary image before static disassembly
     ├─ Frameworks/App.framework/App exports _kDartIsolateSnapshotInstructions?
     │   └─ Flutter iOS AOT -> Extract snapshot metadata / analyze ARM64 isolate code
     ├─ main.jsbundle starts with Hermes magic (0x1F1903C103BC1FC6)?
     │   └─ React Native Hermes -> Decompile main.jsbundle with hermes-dec
     └─ Native ObjC / Swift Mach-O?
         └─ dsdump --objc --swift + swift demangle + __objc_selrefs / SecTrust / Keychain audit
```

### Operational Pitfalls & Required Safeguards

| Pitfall | Root Cause | Remediation |
|---|---|---|
| Disassembling FairPlay-encrypted iOS `__TEXT` | Ignoring `LC_ENCRYPTION_INFO_64.cryptid == 1` | Check `otool -l` first; never trust control-flow recovery on encrypted Mach-O segments |
| Decompiling thin Flutter/Unity Java wrappers | Treating `MainActivity` DEX classes as the full app | Inspect `lib/<abi>/` and `assets/` first; route immediately to `blutter`, `hermes-dec`, or `Il2CppDumper` |
| Missing dynamically bound Android JNI functions | Relying solely on `Java_*` exported symbol scans | Trace `JNI_OnLoad` (`FindClass` idx 6, `RegisterNatives` idx 215) statically or hook `libart.so` `RegisterNatives` |
| Missing split-APK native libraries | Pulling only `base.apk` from an AAB installation | Pull all split APKs (`pm path <pkg>`) including `split_config.arm64_v8a.apk` |
| Ignoring Flutter's bundled BoringSSL | Auditing only `X509TrustManager` or `network_security_config.xml` | Inspect `libflutter.so` / `Flutter.framework` directly for TLS verification behavior |
| Unstripped PAC bits on `arm64e` pointers | Reading raw 64-bit pointers from `LC_DYLD_CHAINED_FIXUPS` / ObjC tables | Mask authentication bits or use PAC-aware Ghidra/IDA loaders and `ipsw dyld` extractors |
| Assuming single `classes.dex` holds all bytecode | Multidex apps split logic across `classes2.dex`..`classesN.dex` | Pass the entire `.apk` (or all extracted `.dex` files) to `jadx` so cross-DEX xrefs resolve cleanly |
