"use strict";

/**
 * Modular cross-platform Frida JavaScript instrumentation script.
 * Zero-build: load directly via `frida -f <target> -l scripts/frida_universal_hooks.js`.
 * Observation-first by default; emits structured JSONL events with caller module+offset
 * resolution and per-second rate limiting.
 */

const CONFIG = {
  groups: {
    env: true,
    mem: true,
    dl: true,
    fs_reg: false,
    crypto: true,
    net: true,
    mobile: true,
  },
  envOverride: false,
  autoDumpExecMem: false,
  maxPreviewBytes: 256,
  maxDumpBytes: 65536,
  rateLimitPerSec: 200,
  objcSelectors: [
    "dataTaskWithRequest:completionHandler:",
    "initWithData:encoding:",
  ],
};

const STATE = {
  installedGroups: Object.create(null),
  installedHooks: Object.create(null),
  stats: {
    emitted: 0,
    dropped: 0,
    hooksInstalled: 0,
    dumpsSent: 0,
    errors: 0,
  },
  windowSec: 0,
  windowCount: 0,
};

function nowMs() {
  return Date.now();
}

function resolveCaller(ctx) {
  if (!ctx || !ctx.pc) {
    return "unknown";
  }
  try {
    const lr = ctx.lr || null;
    const addr = lr && !lr.isNull() ? lr : ctx.pc;
    const mod = Process.findModuleByAddress(addr);
    if (mod) {
      return mod.name + "+0x" + addr.sub(mod.base).toString(16);
    }
    const sym = DebugSymbol.fromAddress(addr);
    if (sym && sym.name) {
      return (sym.moduleName ? sym.moduleName + "!" : "") + sym.name;
    }
    return addr.toString();
  } catch (_) {
    return "unknown";
  }
}

function safeHexPreview(ptrVal, length) {
  if (!ptrVal || ptrVal.isNull() || length <= 0) {
    return "";
  }
  const n = Math.min(Number(length) || 0, CONFIG.maxPreviewBytes);
  if (n <= 0) {
    return "";
  }
  try {
    const buf = ptrVal.readByteArray(n);
    if (!buf) {
      return "";
    }
    const bytes = new Uint8Array(buf);
    const hex = [];
    for (let i = 0; i < bytes.length; i++) {
      hex.push(bytes[i].toString(16).padStart(2, "0"));
    }
    return hex.join("");
  } catch (_) {
    return "";
  }
}

function safeUtf8(ptrVal, maxLen) {
  if (!ptrVal || ptrVal.isNull()) {
    return null;
  }
  try {
    return ptrVal.readUtf8String(maxLen || 256);
  } catch (_) {
    return null;
  }
}

function safeUtf16(ptrVal, maxLen) {
  if (!ptrVal || ptrVal.isNull()) {
    return null;
  }
  try {
    return ptrVal.readUtf16String(maxLen || 256);
  } catch (_) {
    return null;
  }
}

function emitEvent(group, api, caller, argsObj, retVal, previewHex) {
  const sec = Math.floor(nowMs() / 1000);
  if (sec !== STATE.windowSec) {
    STATE.windowSec = sec;
    STATE.windowCount = 0;
  }
  if (STATE.windowCount >= CONFIG.rateLimitPerSec) {
    STATE.stats.dropped += 1;
    return;
  }
  STATE.windowCount += 1;
  STATE.stats.emitted += 1;

  const ev = {
    ts_ms: nowMs(),
    tid: Process.getCurrentThreadId(),
    group: group,
    api: api,
    caller: caller,
    args: argsObj || {},
    ret: retVal !== undefined ? String(retVal) : null,
    hexdump_preview: previewHex || "",
  };
  try {
    send(ev);
  } catch (_) {
    console.log(JSON.stringify(ev));
  }
}

function findExport(moduleNames, exportName) {
  if (moduleNames && moduleNames.length) {
    for (let i = 0; i < moduleNames.length; i++) {
      try {
        const addr = Module.findExportByName(moduleNames[i], exportName);
        if (addr && !addr.isNull()) {
          return addr;
        }
      } catch (_) {}
    }
  }
  try {
    return Module.findExportByName(null, exportName);
  } catch (_) {
    return null;
  }
}

function attachOnce(key, moduleNames, exportName, callbacks) {
  if (STATE.installedHooks[key]) {
    return false;
  }
  const addr = findExport(moduleNames, exportName);
  if (!addr || addr.isNull()) {
    return false;
  }
  try {
    Interceptor.attach(addr, callbacks);
    STATE.installedHooks[key] = addr.toString();
    STATE.stats.hooksInstalled += 1;
    return true;
  } catch (_) {
    STATE.stats.errors += 1;
    return false;
  }
}

function installEnvGroup() {
  if (STATE.installedGroups.env) return;
  STATE.installedGroups.env = true;

  attachOnce("env:IsDebuggerPresent", ["kernel32.dll", "kernelbase.dll"], "IsDebuggerPresent", {
    onEnter() {
      this.caller = resolveCaller(this.context);
    },
    onLeave(retval) {
      const orig = retval.toInt32();
      if (CONFIG.envOverride) {
        retval.replace(ptr(0));
      }
      emitEvent("env", "IsDebuggerPresent", this.caller, {}, "0x" + orig.toString(16));
    },
  });

  attachOnce("env:NtQueryInformationProcess", ["ntdll.dll"], "NtQueryInformationProcess", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.infoClass = args[1].toInt32();
      this.outBuf = args[2];
      this.outLen = args[3].toInt32();
    },
    onLeave(retval) {
      // Log diagnostic info classes (ProcessDebugPort=7, ProcessDebugObjectHandle=30, ProcessDebugFlags=31)
      if (this.infoClass === 7 || this.infoClass === 30 || this.infoClass === 31) {
        const preview = safeHexPreview(this.outBuf, Math.min(this.outLen, 16));
        emitEvent(
          "env",
          "NtQueryInformationProcess",
          this.caller,
          { info_class: this.infoClass, out_len: this.outLen },
          retval.toString(),
          preview
        );
      }
    },
  });

  attachOnce("env:GetSystemFirmwareTable", ["kernel32.dll", "kernelbase.dll"], "GetSystemFirmwareTable", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.sig = args[0].toUInt32();
      this.tableId = args[1].toUInt32();
    },
    onLeave(retval) {
      emitEvent(
        "env",
        "GetSystemFirmwareTable",
        this.caller,
        { provider_sig: "0x" + this.sig.toString(16), table_id: "0x" + this.tableId.toString(16) },
        retval.toString()
      );
    },
  });

  attachOnce("env:ptrace", ["libc.so.6", "libc.so", "libsystem_kernel.dylib"], "ptrace", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.req = args[0].toInt32();
      this.pid = args[1].toInt32();
    },
    onLeave(retval) {
      if (CONFIG.envOverride && this.req === 0) {
        retval.replace(ptr(0));
      }
      emitEvent("env", "ptrace", this.caller, { request: this.req, pid: this.pid }, retval.toString());
    },
  });
}

function isExecProtectionWin(prot) {
  return prot === 0x10 || prot === 0x20 || prot === 0x40 || prot === 0x80;
}

function maybeDumpRegion(tag, basePtr, size) {
  if (!CONFIG.autoDumpExecMem || !basePtr || basePtr.isNull() || size <= 0) {
    return;
  }
  const n = Math.min(Number(size), CONFIG.maxDumpBytes);
  try {
    const bytes = basePtr.readByteArray(n);
    if (bytes) {
      STATE.stats.dumpsSent += 1;
      send({ type: "dump", tag: tag, base: basePtr.toString(), size: n, ts_ms: nowMs() }, bytes);
    }
  } catch (_) {}
}

function installMemGroup() {
  if (STATE.installedGroups.mem) return;
  STATE.installedGroups.mem = true;

  attachOnce("mem:VirtualAlloc", ["kernel32.dll", "kernelbase.dll"], "VirtualAlloc", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.size = args[1].toUInt32();
      this.allocType = args[2].toUInt32();
      this.prot = args[3].toUInt32();
    },
    onLeave(retval) {
      if (isExecProtectionWin(this.prot)) {
        emitEvent(
          "mem",
          "VirtualAlloc",
          this.caller,
          { size: this.size, alloc_type: "0x" + this.allocType.toString(16), protect: "0x" + this.prot.toString(16) },
          retval.toString()
        );
      }
    },
  });

  attachOnce("mem:VirtualProtect", ["kernel32.dll", "kernelbase.dll"], "VirtualProtect", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.addr = args[0];
      this.size = args[1].toUInt32();
      this.newProt = args[2].toUInt32();
      this.oldProtPtr = args[3];
    },
    onLeave(retval) {
      if (isExecProtectionWin(this.newProt)) {
        let oldProt = null;
        try {
          if (this.oldProtPtr && !this.oldProtPtr.isNull()) {
            oldProt = "0x" + this.oldProtPtr.readU32().toString(16);
          }
        } catch (_) {}
        emitEvent(
          "mem",
          "VirtualProtect",
          this.caller,
          { addr: this.addr.toString(), size: this.size, old_protect: oldProt, new_protect: "0x" + this.newProt.toString(16) },
          retval.toString(),
          safeHexPreview(this.addr, Math.min(this.size, 64))
        );
        maybeDumpRegion("VirtualProtect", this.addr, this.size);
      }
    },
  });

  attachOnce("mem:NtProtectVirtualMemory", ["ntdll.dll"], "NtProtectVirtualMemory", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.basePtrPtr = args[1];
      this.sizePtr = args[2];
      this.newProt = args[3].toUInt32();
    },
    onLeave(retval) {
      if (isExecProtectionWin(this.newProt)) {
        let baseStr = "unknown";
        let sz = 0;
        let basePtr = ptr(0);
        try {
          basePtr = this.basePtrPtr.readPointer();
          baseStr = basePtr.toString();
          sz = this.sizePtr.readU32();
        } catch (_) {}
        emitEvent(
          "mem",
          "NtProtectVirtualMemory",
          this.caller,
          { addr: baseStr, size: sz, new_protect: "0x" + this.newProt.toString(16) },
          retval.toString()
        );
        maybeDumpRegion("NtProtectVirtualMemory", basePtr, sz);
      }
    },
  });

  attachOnce("mem:mprotect", ["libc.so.6", "libc.so", "libsystem_kernel.dylib"], "mprotect", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.addr = args[0];
      this.size = args[1].toUInt32();
      this.prot = args[2].toInt32();
    },
    onLeave(retval) {
      if ((this.prot & 4) !== 0) {
        emitEvent(
          "mem",
          "mprotect",
          this.caller,
          { addr: this.addr.toString(), size: this.size, prot: "0x" + this.prot.toString(16) },
          retval.toString(),
          safeHexPreview(this.addr, Math.min(this.size, 64))
        );
        maybeDumpRegion("mprotect", this.addr, this.size);
      }
    },
  });

  attachOnce("mem:mmap", ["libc.so.6", "libc.so", "libsystem_kernel.dylib"], "mmap", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.size = args[1].toUInt32();
      this.prot = args[2].toInt32();
    },
    onLeave(retval) {
      if ((this.prot & 4) !== 0) {
        emitEvent(
          "mem",
          "mmap",
          this.caller,
          { size: this.size, prot: "0x" + this.prot.toString(16) },
          retval.toString()
        );
      }
    },
  });
}

function installDlGroup() {
  if (STATE.installedGroups.dl) return;
  STATE.installedGroups.dl = true;

  attachOnce("dl:LoadLibraryW", ["kernel32.dll", "kernelbase.dll"], "LoadLibraryW", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.lib = safeUtf16(args[0], 260);
    },
    onLeave(retval) {
      emitEvent("dl", "LoadLibraryW", this.caller, { library: this.lib }, retval.toString());
    },
  });

  attachOnce("dl:LoadLibraryExW", ["kernel32.dll", "kernelbase.dll"], "LoadLibraryExW", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.lib = safeUtf16(args[0], 260);
      this.flags = args[2].toUInt32();
    },
    onLeave(retval) {
      emitEvent("dl", "LoadLibraryExW", this.caller, { library: this.lib, flags: "0x" + this.flags.toString(16) }, retval.toString());
    },
  });

  attachOnce("dl:LoadLibraryA", ["kernel32.dll", "kernelbase.dll"], "LoadLibraryA", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.lib = safeUtf8(args[0], 260);
    },
    onLeave(retval) {
      emitEvent("dl", "LoadLibraryA", this.caller, { library: this.lib }, retval.toString());
    },
  });

  attachOnce("dl:GetProcAddress", ["kernel32.dll", "kernelbase.dll"], "GetProcAddress", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.hmod = args[0].toString();
      this.proc = args[1].toUInt32() <= 0xFFFF ? "ord_" + args[1].toUInt32() : safeUtf8(args[1], 128);
    },
    onLeave(retval) {
      emitEvent("dl", "GetProcAddress", this.caller, { module: this.hmod, symbol: this.proc }, retval.toString());
    },
  });

  attachOnce("dl:LdrLoadDll", ["ntdll.dll"], "LdrLoadDll", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      let name = null;
      try {
        const ustr = args[2];
        if (ustr && !ustr.isNull()) {
          const len = ustr.readU16();
          const buf = ustr.add(Process.pointerSize === 8 ? 8 : 4).readPointer();
          name = safeUtf16(buf, Math.min(len / 2, 260));
        }
      } catch (_) {}
      this.lib = name;
    },
    onLeave(retval) {
      emitEvent("dl", "LdrLoadDll", this.caller, { library: this.lib }, retval.toString());
    },
  });

  attachOnce("dl:dlopen", ["libdl.so.2", "libdl.so", "libdyld.dylib"], "dlopen", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.lib = safeUtf8(args[0], 260);
      this.flags = args[1].toInt32();
    },
    onLeave(retval) {
      emitEvent("dl", "dlopen", this.caller, { library: this.lib, flags: this.flags }, retval.toString());
    },
  });

  attachOnce("dl:dlsym", ["libdl.so.2", "libdl.so", "libdyld.dylib"], "dlsym", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.sym = safeUtf8(args[1], 128);
    },
    onLeave(retval) {
      emitEvent("dl", "dlsym", this.caller, { symbol: this.sym }, retval.toString());
    },
  });
}

function installFsRegGroup() {
  if (STATE.installedGroups.fs_reg) return;
  STATE.installedGroups.fs_reg = true;

  attachOnce("fs:CreateFileW", ["kernel32.dll", "kernelbase.dll"], "CreateFileW", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.path = safeUtf16(args[0], 260);
      this.access = args[1].toUInt32();
    },
    onLeave(retval) {
      emitEvent("fs_reg", "CreateFileW", this.caller, { path: this.path, access: "0x" + this.access.toString(16) }, retval.toString());
    },
  });

  attachOnce("fs:RegOpenKeyExW", ["advapi32.dll", "kernelbase.dll"], "RegOpenKeyExW", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.subkey = safeUtf16(args[1], 260);
    },
    onLeave(retval) {
      emitEvent("fs_reg", "RegOpenKeyExW", this.caller, { subkey: this.subkey }, retval.toString());
    },
  });

  attachOnce("fs:RegQueryValueExW", ["advapi32.dll", "kernelbase.dll"], "RegQueryValueExW", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.valueName = safeUtf16(args[1], 128);
    },
    onLeave(retval) {
      emitEvent("fs_reg", "RegQueryValueExW", this.caller, { value_name: this.valueName }, retval.toString());
    },
  });

  attachOnce("fs:openat", ["libc.so.6", "libc.so", "libsystem_kernel.dylib"], "openat", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.path = safeUtf8(args[1], 260);
      this.flags = args[2].toInt32();
    },
    onLeave(retval) {
      emitEvent("fs_reg", "openat", this.caller, { path: this.path, flags: this.flags }, retval.toString());
    },
  });

  attachOnce("fs:stat", ["libc.so.6", "libc.so", "libsystem_kernel.dylib"], "stat", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.path = safeUtf8(args[0], 260);
    },
    onLeave(retval) {
      emitEvent("fs_reg", "stat", this.caller, { path: this.path }, retval.toString());
    },
  });
}

function installCryptoGroup() {
  if (STATE.installedGroups.crypto) return;
  STATE.installedGroups.crypto = true;

  ["BCryptEncrypt", "BCryptDecrypt"].forEach((apiName) => {
    attachOnce("crypto:" + apiName, ["bcrypt.dll"], apiName, {
      onEnter(args) {
        this.caller = resolveCaller(this.context);
        this.inBuf = args[1];
        this.inLen = args[2].toUInt32();
        this.ivBuf = args[4];
        this.ivLen = args[5].toUInt32();
        this.outBuf = args[6];
        this.outLenPtr = args[8];
      },
      onLeave(retval) {
        let outLen = 0;
        try {
          if (this.outLenPtr && !this.outLenPtr.isNull()) {
            outLen = this.outLenPtr.readU32();
          }
        } catch (_) {}
        const preview = apiName === "BCryptEncrypt"
          ? safeHexPreview(this.inBuf, this.inLen)
          : safeHexPreview(this.outBuf, outLen);
        emitEvent(
          "crypto",
          apiName,
          this.caller,
          { in_len: this.inLen, iv_hex: safeHexPreview(this.ivBuf, Math.min(this.ivLen, 32)), out_len: outLen },
          retval.toString(),
          preview
        );
      },
    });
  });

  ["CryptEncrypt", "CryptDecrypt"].forEach((apiName) => {
    attachOnce("crypto:" + apiName, ["advapi32.dll", "cryptsp.dll"], apiName, {
      onEnter(args) {
        this.caller = resolveCaller(this.context);
        this.dataBuf = args[4];
        this.dataLenPtr = args[5];
        this.inLen = 0;
        try {
          this.inLen = this.dataLenPtr.readU32();
        } catch (_) {}
        this.inPreview = safeHexPreview(this.dataBuf, this.inLen);
      },
      onLeave(retval) {
        let outLen = this.inLen;
        try {
          outLen = this.dataLenPtr.readU32();
        } catch (_) {}
        emitEvent(
          "crypto",
          apiName,
          this.caller,
          { in_len: this.inLen, out_len: outLen },
          retval.toString(),
          apiName === "CryptEncrypt" ? this.inPreview : safeHexPreview(this.dataBuf, outLen)
        );
      },
    });
  });

  attachOnce("crypto:EVP_CipherInit_ex", null, "EVP_CipherInit_ex", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.keyHex = safeHexPreview(args[3], 32);
      this.ivHex = safeHexPreview(args[4], 16);
      this.enc = args[5].toInt32();
    },
    onLeave(retval) {
      emitEvent("crypto", "EVP_CipherInit_ex", this.caller, { enc: this.enc, iv_hex: this.ivHex }, retval.toString(), this.keyHex);
    },
  });

  attachOnce("crypto:EVP_EncryptUpdate", null, "EVP_EncryptUpdate", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.inLen = args[4].toInt32();
      this.preview = safeHexPreview(args[3], this.inLen);
    },
    onLeave(retval) {
      emitEvent("crypto", "EVP_EncryptUpdate", this.caller, { in_len: this.inLen }, retval.toString(), this.preview);
    },
  });

  attachOnce("crypto:CCCrypt", ["libcommonCrypto.dylib"], "CCCrypt", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.op = args[0].toUInt32();
      this.alg = args[1].toUInt32();
      this.keyHex = safeHexPreview(args[3], args[4].toUInt32());
      this.ivHex = safeHexPreview(args[5], 16);
      this.inLen = args[7].toUInt32();
      this.outBuf = args[8];
    },
    onLeave(retval) {
      emitEvent(
        "crypto",
        "CCCrypt",
        this.caller,
        { op: this.op, alg: this.alg, key_hex: this.keyHex, iv_hex: this.ivHex, in_len: this.inLen },
        retval.toString(),
        safeHexPreview(this.outBuf, this.inLen)
      );
    },
  });

  if (typeof Java !== "undefined" && Java.available) {
    Java.perform(() => {
      try {
        const Cipher = Java.use("javax.crypto.Cipher");
        Cipher.doFinal.overload("[B").implementation = function (input) {
          const out = this.doFinal(input);
          emitEvent("crypto", "javax.crypto.Cipher.doFinal", "java", { alg: this.getAlgorithm(), in_len: input ? input.length : 0 }, "len=" + (out ? out.length : 0));
          return out;
        };
      } catch (_) {}
    });
  }
}

function installNetGroup() {
  if (STATE.installedGroups.net) return;
  STATE.installedGroups.net = true;

  attachOnce("net:WinHttpSendRequest", ["winhttp.dll"], "WinHttpSendRequest", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.headers = safeUtf16(args[1], 256);
      this.optLen = args[4].toUInt32();
      this.preview = safeHexPreview(args[3], this.optLen);
    },
    onLeave(retval) {
      emitEvent("net", "WinHttpSendRequest", this.caller, { headers: this.headers, body_len: this.optLen }, retval.toString(), this.preview);
    },
  });

  attachOnce("net:InternetConnectW", ["wininet.dll"], "InternetConnectW", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.host = safeUtf16(args[1], 128);
      this.port = args[2].toUInt32();
    },
    onLeave(retval) {
      emitEvent("net", "InternetConnectW", this.caller, { host: this.host, port: this.port }, retval.toString());
    },
  });

  attachOnce("net:WSASend", ["ws2_32.dll"], "WSASend", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      let preview = "";
      let firstLen = 0;
      try {
        firstLen = args[1].readU32();
        const bufPtr = args[1].add(Process.pointerSize).readPointer();
        preview = safeHexPreview(bufPtr, firstLen);
      } catch (_) {}
      this.firstLen = firstLen;
      this.preview = preview;
    },
    onLeave(retval) {
      emitEvent("net", "WSASend", this.caller, { len: this.firstLen }, retval.toString(), this.preview);
    },
  });

  attachOnce("net:SSL_write", null, "SSL_write", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.len = args[2].toInt32();
      this.preview = safeHexPreview(args[1], this.len);
    },
    onLeave(retval) {
      emitEvent("net", "SSL_write", this.caller, { len: this.len }, retval.toString(), this.preview);
    },
  });

  attachOnce("net:SSL_read", null, "SSL_read", {
    onEnter(args) {
      this.caller = resolveCaller(this.context);
      this.buf = args[1];
    },
    onLeave(retval) {
      const n = retval.toInt32();
      if (n > 0) {
        emitEvent("net", "SSL_read", this.caller, { len: n }, String(n), safeHexPreview(this.buf, n));
      }
    },
  });
}

function installMobileGroup() {
  if (STATE.installedGroups.mobile) return;
  STATE.installedGroups.mobile = true;

  if (typeof Java !== "undefined" && Java.available) {
    try {
      const syms = Module.enumerateSymbols("libart.so");
      for (let i = 0; i < syms.length; i++) {
        if (syms[i].name.indexOf("RegisterNatives") !== -1 && syms[i].name.indexOf("CheckJNI") === -1) {
          Interceptor.attach(syms[i].address, {
            onEnter(args) {
              const count = args[3].toInt32();
              const methodsPtr = args[2];
              const entries = [];
              for (let j = 0; j < Math.min(count, 32); j++) {
                const entry = methodsPtr.add(j * Process.pointerSize * 3);
                const mName = safeUtf8(entry.readPointer(), 128);
                const mSig = safeUtf8(entry.add(Process.pointerSize).readPointer(), 128);
                const fnPtr = entry.add(Process.pointerSize * 2).readPointer();
                entries.push({ name: mName, sig: mSig, fn: fnPtr.toString() });
              }
              emitEvent("mobile", "RegisterNatives", resolveCaller(this.context), { count: count, methods: entries }, "ok");
            },
          });
          STATE.stats.hooksInstalled += 1;
          break;
        }
      }
    } catch (_) {
      STATE.stats.errors += 1;
    }
  }

  if (typeof ObjC !== "undefined" && ObjC.available) {
    try {
      const targetSet = new Set(CONFIG.objcSelectors);
      const resolver = new ApiResolver("objc");
      targetSet.forEach((sel) => {
        try {
          const matches = resolver.enumerateMatches("*[* " + sel + "]");
          for (let i = 0; i < Math.min(matches.length, 16); i++) {
            const m = matches[i];
            Interceptor.attach(m.address, {
              onEnter() {
                emitEvent("mobile", "ObjC:" + m.name, resolveCaller(this.context), {}, "enter");
              },
            });
            STATE.stats.hooksInstalled += 1;
          }
        } catch (_) {}
      });
    } catch (_) {
      STATE.stats.errors += 1;
    }
  }
}

function applyConfig() {
  if (CONFIG.groups.env) installEnvGroup();
  if (CONFIG.groups.mem) installMemGroup();
  if (CONFIG.groups.dl) installDlGroup();
  if (CONFIG.groups.fs_reg) installFsRegGroup();
  if (CONFIG.groups.crypto) installCryptoGroup();
  if (CONFIG.groups.net) installNetGroup();
  if (CONFIG.groups.mobile) installMobileGroup();
}

rpc.exports = {
  configure(opts) {
    if (opts && typeof opts === "object") {
      if (opts.groups && typeof opts.groups === "object") {
        Object.keys(opts.groups).forEach((k) => {
          CONFIG.groups[k] = Boolean(opts.groups[k]);
        });
      }
      ["envOverride", "autoDumpExecMem", "maxPreviewBytes", "maxDumpBytes", "rateLimitPerSec"].forEach((k) => {
        if (opts[k] !== undefined) {
          CONFIG[k] = opts[k];
        }
      });
      if (Array.isArray(opts.objcSelectors)) {
        CONFIG.objcSelectors = opts.objcSelectors.slice(0, 64);
      }
      applyConfig();
    }
    return { config: CONFIG, stats: STATE.stats };
  },

  listModules() {
    return Process.enumerateModules().map((m) => ({
      name: m.name,
      base: m.base.toString(),
      size: m.size,
      path: m.path,
    }));
  },

  scanMemory(moduleName, patternHex) {
    const mod = Process.findModuleByName(moduleName);
    if (!mod) {
      return { error: "module_not_found", module: moduleName, matches: [] };
    }
    const hits = Memory.scanSync(mod.base, mod.size, patternHex);
    return {
      module: mod.name,
      base: mod.base.toString(),
      matches: hits.slice(0, 128).map((h) => ({
        address: h.address.toString(),
        offset: "0x" + h.address.sub(mod.base).toString(16),
        size: h.size,
      })),
    };
  },

  dumpRange(addrHex, size) {
    const p = ptr(addrHex);
    const n = Math.min(Math.max(0, Number(size) || 0), CONFIG.maxDumpBytes);
    const buf = p.readByteArray(n);
    if (!buf) {
      return { address: p.toString(), size: 0, hex: "" };
    }
    const bytes = new Uint8Array(buf);
    const hex = [];
    for (let i = 0; i < bytes.length; i++) {
      hex.push(bytes[i].toString(16).padStart(2, "0"));
    }
    return { address: p.toString(), size: bytes.length, hex: hex.join("") };
  },

  stats() {
    return {
      activeGroups: STATE.installedGroups,
      hooks: Object.keys(STATE.installedHooks),
      stats: STATE.stats,
    };
  },
};

if (typeof Interceptor !== "undefined" && typeof Process !== "undefined") {
  applyConfig();
}
