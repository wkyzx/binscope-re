# Virtualization/Environment Fingerprinting & State/Trial Analysis

> **Scope**: Reference specification for cataloging hypervisor and analysis-environment fingerprinting checks (`CPUID`, VM-exit timing, I/O ports, SMBIOS/WMI, Registry, MAC OUIs, sandbox heuristics), tracing UI modal dialog and feature-gate state machines (`Win32`, `Qt`, `.NET`), mapping persistent trial/configuration state (Registry, filesystem, NTFS ADS, timestamps), and auditing deterministic time-API & network-time dependencies.

## Table of Contents

1. [Signature & Detection Matrix](#1-signature--detection-matrix)
2. [CPUID Hypervisor Telemetry & VM-Exit Timing Analysis](#2-cpuid-hypervisor-telemetry--vm-exit-timing-analysis)
3. [Hypervisor Artifacts, SMBIOS/WMI, Registry & Sandbox Heuristics](#3-hypervisor-artifacts-smbioswmi-registry--sandbox-heuristics)
4. [UI Modal Dialog & Feature-Gate State-Machine Tracing](#4-ui-modal-dialog--feature-gate-state-machine-tracing)
5. [Persistence State (Registry, NTFS ADS, Timestamps) & Deterministic Time Auditing](#5-persistence-state-registry-ntfs-ads-timestamps--deterministic-time-auditing)
6. [Canonical Tooling, Frida Profiles & AI Decision Trees](#6-canonical-tooling-frida-profiles--ai-decision-trees)

---

## 1. Signature & Detection Matrix

Correlate static strings, imports, and runtime Process Monitor / Frida logs using this matrix to separate passive telemetry libraries from active control-flow gates.

| Static / Dynamic Evidence | Diagnostic Category | Exact Technical Anchor |
|---|---|---|
| `cpuid` with `eax = 1` followed by `bt ecx, 31` / `test ecx, 0x80000000` | Hypervisor Presence Bit | Architectural `CPUID.01H:ECX[31]` hypervisor flag |
| `cpuid` with `eax = 0x40000000` comparing `ebx:ecx:edx` to 12-byte ASCII | Hypervisor Vendor Leaf | `"VMwareVMware"`, `"VBoxVBoxVBox"`, `"Microsoft Hv"`, `"KVMKVMKVM\0\0\0"` |
| `rdtsc; cpuid; rdtsc; sub; cmp` | VM-Exit Latency Probe | Bare-metal `cpuid` (~100–250 cycles) vs hypervisor VM-exit (~500–2000+ cycles) |
| `mov eax, 0x564D5868; mov dx, 0x5658; in eax, dx` inside SEH/VEH | VMware Backdoor I/O Port | Port `0x5658` (`"VX"`), magic `"VMXh"`, cmd `0x0A` (version) / `0x14` (RAM) |
| `CreateFileW` on `\\.\VBoxMiniRdrDN`, `\\.\VBoxGuest` or `VBox*.sys` | VirtualBox Guest Drivers | Device nodes and MAC OUI `08:00:27` |
| `GetSystemFirmwareTable('RSMB', 0, ...)` or WMI `Win32_BIOS` / `Win32_ComputerSystem` | SMBIOS / Firmware Telemetry | Vendor strings (`VMware`, `VirtualBox`, `QEMU`, `Bochs`, `innotek`) |
| `GetModuleHandleW(L"SbieDll.dll")`, core count `< 2`, RAM `< 4GB`, uptime `< 10m` | Sandbox / Lab Heuristics | `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetTickCount64`, `GetCursorPos` |
| `DialogBoxParamW`, `MessageBoxW`, `EnableWindow`, `QDialog::exec`, `Form.ShowDialog` | UI Modal / Feature Gate | Backward call-graph trace from visible prompt or disabled control |
| `RegQueryValueExW`, `CreateFileW` containing `:` (ADS), `GetFileTime`/`SetFileTime` | Evaluation / Trial Persistence | Registry values, hidden timestamps, Alternate Data Streams (`file.dat:stream`) |
| `GetSystemTimeAsFileTime`, `NtQuerySystemTime`, UDP port `123` (NTP), HTTP `Date:` | Time-Source Dependency | Local wall-clock vs monotonic vs file mtime vs network-synced validation |

---

## 2. CPUID Hypervisor Telemetry & VM-Exit Timing Analysis

### 2.1 `CPUID` Hypervisor Detection Leaves

x86/x64 hypervisors expose standardized architectural telemetry through two `CPUID` leaves:

1. **Leaf `EAX = 0x00000001` (Feature Information)**:
   - `ECX` bit `31` (`0x80000000`): **Hypervisor Present Bit** — guaranteed `0` on bare-metal CPUs and set to `1` by conformant hypervisors (including Windows hosts running Hyper-V / VBS / WSL2!).
2. **Leaf `EAX = 0x40000000` (Hypervisor CPUID Leaf Range & Vendor Signature)**:
   - `EAX`: Maximum hypervisor leaf supported (typically `0x40000001`–`0x4000000A`).
   - `EBX`, `ECX`, `EDX`: Concatenated little-endian **12-byte ASCII vendor signature**:

| Hypervisor Platform | 12-Byte ASCII Signature (`EBX:ECX:EDX`) | Little-Endian Hex Words (`EBX`, `ECX`, `EDX`) |
|---|---|---|
| **VMware** | `"VMwareVMware"` | `0x61774D56`, `0x4D566572`, `0x65726177` |
| **VirtualBox** | `"VBoxVBoxVBox"` | `0x786F4256`, `0x786F4256`, `0x786F4256` |
| **Microsoft Hyper-V** | `"Microsoft Hv"` | `0x7263694D`, `0x666F736F`, `0x76482074` |
| **Linux KVM** | `"KVMKVMKVM\0\0\0"` | `0x4B4D564B`, `0x564B4D56`, `0x0000004D` |
| **Xen** | `"XenVMMXenVMM"` | `0x566E6558`, `0x65584D4D`, `0x4D4D566E` |
| **QEMU (TCG)** | `"TCGTCGTCGTCG"` | `0x54474354`, `0x43544743`, `0x47435447` |
| **Parallels** | `"prl hyperv  "` | `0x206C7270`, `0x65707968`, `0x20207672` |
| **bhyve (FreeBSD)** | `"bhyve bhyve "` | `0x76796862`, `0x68622065`, `0x20657679` |

> **Modern Windows Host Caveat**: Bare-metal Windows 10/11 systems with Virtualization-Based Security (VBS), Core Isolation (HVCI), or WSL2 enabled legitimately set `CPUID.01H:ECX[31] == 1` and report `"Microsoft Hv"`. Distinguishing a genuine sandbox VM from a VBS-enabled workstation requires inspecting SMBIOS/disk/MAC artifacts alongside `CPUID`.

### 2.2 `RDTSC; CPUID; RDTSC` VM-Exit Timing Amplification

Because `CPUID` is an **unconditionally trapping instruction** under Intel VT-x / AMD-V, executing it inside a guest forces a `VM-Exit` into the hypervisor, inflating its cycle cost significantly:

```nasm
; Typical VM-exit cycle-delta measurement loop (averaged over N iterations)
xor     eax, eax
cpuid                           ; serialize pipeline prior to first read
rdtsc
shl     rdx, 32
or      rax, rdx
mov     r12, rax                ; t0
mov     eax, 1
cpuid                           ; unconditional VM-Exit on hypervisor
rdtsc
shl     rdx, 32
or      rax, rdx
sub     rax, r12                ; delta = t1 - t0
; Typical bare-metal delta: ~100–250 cycles
; Typical hypervisor VM-exit delta: ~500–2000+ cycles (often compared against 0x200..0x400)
cmp     rax, 0x300
ja      loc_hypervisor_timing_branch
```

---

## 3. Hypervisor Artifacts, SMBIOS/WMI, Registry & Sandbox Heuristics

### 3.1 Hypervisor-Specific Hardware, I/O & Driver Indicators

| Target Environment | Device Paths / Drivers / I/O Ports | MAC Address OUIs | Registry / Firmware / WMI Anchors |
|---|---|---|---|
| **VMware** | I/O port `0x5658` (`"VX"`), magic `EAX=0x564D5868` (`"VMXh"`), `ECX=0x0A` (get version -> `EBX == 0x564D5868`) or `ECX=0x14` (RAM size); `vmmouse.sys`, `vmhgfs.sys`, `vm3dmp.sys` | `00:05:69`<br>`00:0C:29`<br>`00:50:56`<br>`00:1C:14` | SMBIOS (`'RSMB'`): `"VMware, Inc."`, `"VMware Virtual Platform"`; Registry `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port 0\Scsi Bus 0\Target Id 0\Logical Unit Id 0` (`Identifier` contains `VMWARE`) |
| **VirtualBox** | Device paths `\\.\VBoxMiniRdrDN`, `\\.\VBoxGuest`, `\\.\VBoxTrayIPC`; drivers `VBoxMouse.sys`, `VBoxVideo.sys`, `VBoxGuest.sys`, `VBoxSF.sys` | `08:00:27` | SMBIOS: `"innotek GmbH"`, `"VirtualBox"`, `"Oracle Corporation"`; Registry `HKLM\HARDWARE\ACPI\DSDT\VBOX__`, `HKLM\SOFTWARE\Oracle\VirtualBox Guest Additions` |
| **QEMU / KVM / Bochs** | `vioscsi.sys`, `viostor.sys`, `netkvm.sys`, `balloon.sys` | `52:54:00` | SMBIOS / BIOS strings: `"QEMU"`, `"BOCHS"`, `"SeaBIOS"`, `"Standard PC (i440FX)"` |
| **Hyper-V / Parallels** | `vmbus.sys`, `VMBusHID.sys`, `prl_fs.sys`, `prl_tg.sys` | `00:15:5D` (Hyper-V)<br>`00:1C:42` (Parallels) | WMI `Win32_ComputerSystem.Model == "Virtual Machine"`, `Win32_BIOS.Manufacturer` |

#### VMware Backdoor I/O Port `0x5658` Disassembly Signature

On bare-metal hardware, executing `in eax, dx` in user mode (`Ring 3`) raises `EXCEPTION_PRIV_INSTRUCTION` (`0xC0000096`), caught by an enclosing SEH/VEH block. Inside a VMware guest, the hypervisor intercepts port `0x5658` (`"VX"`) and populates `EBX` with `0x564D5868` (`"VMXh"`):

```nasm
; Wrapped inside __try / __except(EXCEPTION_PRIV_INSTRUCTION)
mov     eax, 0x564D5868         ; 'VMXh' magic value
xor     ebx, ebx                ; cleared before probe; VMware writes 'VMXh' here
mov     ecx, 0x0000000A         ; command 0x0A = CMD_GETVERSION (0x14 = CMD_GETMEMSIZE)
mov     dx,  0x5658             ; 'VX' VMware hypervisor I/O port
in      eax, dx                 ; traps cleanly on bare metal; succeeds inside VMware
cmp     ebx, 0x564D5868         ; EBX == 'VMXh' confirms VMware guest environment
je      loc_vmware_detected
```

### 3.2 Firmware Table & WMI Query APIs

- **SMBIOS Direct Read**: `GetSystemFirmwareTable(0x52534D42 /* 'RSMB' */, 0, pBuffer, dwSize)` — returns raw SMBIOS Type 0 (BIOS), Type 1 (System), and Type 2 (Baseboard) strings without invoking WMI.
- **ACPI Tables**: `EnumSystemFirmwareTables('ACPI', ...)` / `GetSystemFirmwareTable('ACPI', 'FACP'/'DSDT', ...)`.
- **Registry Hardware Keys**:
  - `HKLM\HARDWARE\DESCRIPTION\System\BIOS` (`SystemManufacturer`, `SystemProductName`, `BIOSVendor`)
  - `HKLM\HARDWARE\DESCRIPTION\System\SystemBiosVersion`
  - `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port 0\Scsi Bus 0\Target Id 0\Logical Unit Id 0`
  - `HKLM\SOFTWARE\Microsoft\Cryptography` (`MachineGuid` — frequently hashed for host fingerprinting)
- **WMI Classes (COM `IWbemServices::ExecQuery`)**: `SELECT * FROM Win32_BIOS`, `Win32_ComputerSystem`, `Win32_DiskDrive`, `Win32_VideoController`, `Win32_NetworkAdapterConfiguration`.

### 3.3 Sandbox & Automated-Analysis Environment Heuristics

| Heuristic Dimension | API / Telemetry Source | Typical Threshold / Check Condition |
|---|---|---|
| Loaded instrumentation DLLs | `GetModuleHandleW` / `EnumProcessModules` | Checks for `SbieDll.dll` (Sandboxie), `cuckoomon.dll`, `dbghelp.dll`, `api_log.dll`, `dir_watch.dll`, `pstorec.dll` |
| CPU core count | `GetSystemInfo(&si)` -> `si.dwNumberOfProcessors` | Branches when `< 2` (or `< 4` on modern apps) |
| Physical RAM size | `GlobalMemoryStatusEx(&ms)` -> `ms.ullTotalPhys` | Branches when `< 4 GB` (`0x100000000`) |
| Disk capacity | `GetDiskFreeSpaceExW` / `DeviceIoControl(IOCTL_DISK_GET_LENGTH_INFO)` | Branches when primary volume `< 60 GB` |
| System uptime | `GetTickCount64()` | Branches when uptime `< 600,000 ms` (10 minutes after fresh VM boot) |
| User interaction telemetry | `GetCursorPos` (polled across delay) / `GetLastInputInfo` | Expects non-zero cursor displacement or recent keyboard/mouse input |
| Display / Screen geometry | `GetSystemMetrics(SM_CXSCREEN / SM_CYSCREEN)` | Checks minimal headless resolution (e.g., `800x600`, `1024x768`) |
| Username / Hostname / Path | `GetUserNameW`, `GetComputerNameW`, `GetModuleFileNameW` | Compares against default lab identifiers (`sandbox`, `cuckoo`, `sample.exe`, hex-hash filename) |

---

## 4. UI Modal Dialog & Feature-Gate State-Machine Tracing

Rather than auditing an entire desktop GUI executable forward from `WinMain`, trace **backward** from the observable UI artifact (modal evaluation dialog, disabled button/menu item, status-bar string) to the exact state flag or predicate driving the state machine.

### 4.1 Framework-Specific UI Entry & Gate APIs

| UI Framework | Modal Dialog / Prompt APIs | Control State & Timer APIs | Primary Call-Graph Anchor |
|---|---|---|---|
| **Native Win32 (`user32.dll`)** | `DialogBoxParamW/A`, `CreateDialogParamW/A`, `MessageBoxW/A`, `TaskDialogIndirect` | `ShowWindow`, `EnableWindow(hWnd, BOOL)`, `EnableMenuItem`, `SetTimer`, `KillTimer` | `WndProc` / `DlgProc` switch cases: `WM_INITDIALOG` (`0x0110`), `WM_COMMAND` (`0x0111`), `WM_TIMER` (`0x0113`), `WM_CREATE` (`0x0001`) |
| **Qt (C++ / `Qt5Widgets.dll` / `Qt6Widgets.dll`)** | `QDialog::exec()`, `QMessageBox::information/warning/critical()` | `QWidget::setEnabled(bool)`, `QAction::setEnabled(bool)`, `QTimer::singleShot()` | Qt meta-object string tables (`qt_meta_stringdata_*`) and signal/slot `QObject::connect` tables |
| **.NET WinForms / WPF** | `System.Windows.Forms.Form::ShowDialog()`, `MessageBox::Show()`, `System.Windows.Window::ShowDialog()` | `Control::set_Enabled(bool)`, `UIElement::set_IsEnabled(bool)`, `DispatcherTimer` | Inspect directly in `ILSpy`/`dnSpyEx`; xref dialog class constructor and `DialogResult` checks |

### 4.2 Backward State-Machine Reconstruction Pattern

```text
1. Capture the visible trigger symptom:
     - String xref ("Evaluation period ended", "Trial days remaining", "Feature unavailable")
     - OR live call-stack capture at `DialogBoxParamW` / `MessageBoxW` / `QDialog::exec`
2. Walk up 1–3 stack frames to locate the deciding conditional branch (`cmp [state_struct + off], N`).
3. Trace ALL cross-references writing to `[state_struct + off]`:
     - Initialization routine (reads Registry / file / config / time API)
     - Periodic timer callback (`WM_TIMER` / `QTimer`)
     - Feature-gate check sites (`EnableWindow` / `EnableMenuItem` / command handler guard)
4. Document the complete state table:
     State ID -> Meaning -> Entry Trigger -> UI Side Effect -> Persisted Storage Source
```

### 4.3 Win32 `DialogBoxParamW` & `WM_TIMER` Inspection Reference

```text
; Win64 ABI parameters at DialogBoxParamW entry:
;   RCX = hInstance
;   RDX = lpTemplateName (resource ID if <= 0xFFFF via MAKEINTRESOURCE, else UTF-16 string)
;   R8  = hWndParent
;   R9  = lpDialogFunc   <-- exact DlgProc callback address! Disassemble this function first.
;   [RSP+0x28] = dwInitParam (often points to application state/license context struct)
;
; Inside DlgProc(HWND hDlg, UINT uMsg, WPARAM wParam, LPARAM lParam):
;   uMsg == 0x0110 (WM_INITDIALOG): initializes countdown label and calls SetTimer(hDlg, id, ms, NULL)
;   uMsg == 0x0113 (WM_TIMER):      decrements modal countdown timer and enables Continue button
;   uMsg == 0x0111 (WM_COMMAND):    LOWORD(wParam) = control ID (IDOK=1, IDCANCEL=2, custom button ID)
```

---

## 5. Persistence State (Registry, NTFS ADS, Timestamps) & Deterministic Time Auditing

Applications that enforce evaluation windows, offline usage quotas, or local feature state store metadata across Registry hives, hidden filesystem locations, NTFS Alternate Data Streams, and file timestamps, combined with local or network time validation.

### 5.1 Persistence Storage Surfaces & APIs

| Storage Mechanism | OS APIs / Syscalls | Typical Forensic Locations & Artifacts |
|---|---|---|
| **Windows Registry** | `RegOpenKeyExW`, `RegCreateKeyExW`, `RegQueryValueExW`, `RegSetValueExW`, `NtQueryValueKey` | `HKCU\Software\<Vendor>\<App>`, `HKLM\SOFTWARE\WOW6432Node\...`, `HKCU\Software\Classes\CLSID\{GUID}` (less obvious GUID keys), `REG_BINARY` encoded timestamps |
| **Filesystem & Hidden Configs** | `CreateFileW`, `ReadFile`, `WriteFile`, `SHGetFolderPathW` / `SHGetKnownFolderPath` | `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `%PUBLIC%`, hidden/system attributes (`FILE_ATTRIBUTE_HIDDEN = 0x02`, `FILE_ATTRIBUTE_SYSTEM = 0x04`) |
| **NTFS Alternate Data Streams (ADS)** | `CreateFileW` with colon syntax `C:\path\file.dat:stream_name` (or directory ADS `C:\dir:stream`) | Invisible to standard `dir` / Explorer; enumerate via `dir /R` or PowerShell `Get-Item -Path * -Stream *` |
| **Filesystem Timestamps** | `GetFileTime`, `SetFileTime`, `FindFirstFileW`, `NtQueryInformationFile(FileBasicInformation)` | Compares `ftCreationTime`, `ftLastWriteTime`, or system-file `mtime` (`%WINDIR%\System32\config\...`) to detect clock rollback |
| **macOS / Linux Configs** | `openat`, `statx`, `NSUserDefaults`, Keychain | `~/.config/<app>`, `~/.local/share/<app>`, `~/Library/Preferences/*.plist`, dot-prefixed hidden files |

### 5.2 Deterministic Time-API & Network-Time Dependency Audit

Before attempting to reproduce time-dependent application behavior inside a deterministic test harness, catalog **every** time source the binary consumes—missing one causes inconsistent state or rollback detection:

| Time Source Class | Windows APIs | POSIX / Linux APIs | Clock Properties & Audit Notes |
|---|---|---|---|
| **Wall-Clock (UTC / Local)** | `GetSystemTime`, `GetLocalTime`, `GetSystemTimeAsFileTime`, `GetSystemTimePreciseAsFileTime`, `NtQuerySystemTime` | `time`, `gettimeofday`, `clock_gettime(CLOCK_REALTIME)` | Directly affected by OS system clock; `FILETIME` uses 100-ns intervals since `1601-01-01T00:00:00Z` |
| **Monotonic / Uptime** | `GetTickCount`, `GetTickCount64`, `QueryPerformanceCounter`, `KUSER_SHARED_DATA` (`0x7FFE0000`) | `clock_gettime(CLOCK_MONOTONIC / CLOCK_BOOTTIME)` | Does not jump backward when wall clock changes; detects clock freeze during execution |
| **File & Registry Timestamps** | `GetFileTime`, `RegQueryInfoKeyW` (`lpftLastWriteTime`) | `stat` / `fstat` (`st_mtim`, `st_ctim`) | Compares current wall-clock time against last recorded write timestamp (`now < last_seen` flags rollback) |
| **Network Time Sources** | `WinHttpSendRequest` / `HttpQueryInfoW(HTTP_QUERY_DATE)`, UDP socket to port `123` (`NTP`), TLS server `ServerHello` / cert validity | `socket`/`sendto` UDP `:123`, `libcurl` `Date:` header, HTTPS API JSON timestamp | Overrides local system clock entirely; inspect PCAP / Frida `connect` + `WinHttpReceiveResponse` logs |

### 5.3 Decoding Windows `FILETIME` & Registry Binary Timestamps (Python)

Binary Registry values (`REG_BINARY`) and hidden metadata files frequently store raw 64-bit little-endian Windows `FILETIME` values (100-nanosecond ticks since `1601-01-01`) or Unix epoch seconds (`uint32`/`uint64`), sometimes XOR-masked with a static constant:

```python
import datetime
import struct

FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)

def decode_filetime_le(raw8: bytes) -> str:
    """Converts an 8-byte little-endian Windows FILETIME into ISO-8601 UTC."""
    ticks_100ns = struct.unpack("<Q", raw8)[0]
    dt = FILETIME_EPOCH + datetime.timedelta(microseconds=ticks_100ns / 10)
    return dt.isoformat()

def check_ntp_packet(udp_data: bytes) -> bool:
    """Identifies a 48-byte NTP v3/v4 client request packet (UDP port 123, mode=3)."""
    if len(udp_data) != 48:
        return False
    li_vn_mode = udp_data[0]
    version = (li_vn_mode >> 3) & 0x07
    mode = li_vn_mode & 0x07
    return version in (3, 4) and mode == 3

def decode_cpuid_hypervisor_vendor(ebx: int, ecx: int, edx: int) -> str:
    """Reconstructs the 12-byte ASCII vendor string from CPUID leaf 0x40000000 registers."""
    return struct.pack("<3I", ebx, ecx, edx).rstrip(b"\x00").decode("ascii", errors="replace")

def parse_smbios_strings(raw_rsmb: bytes) -> list[str]:
    """Extracts printable ASCII vendor/model strings from a GetSystemFirmwareTable('RSMB') blob."""
    out: list[str] = []
    cur = bytearray()
    for b in raw_rsmb:
        if 0x20 <= b <= 0x7E:
            cur.append(b)
        else:
            if len(cur) >= 4:
                out.append(cur.decode("ascii"))
            cur.clear()
    return out
```

---

## 6. Canonical Tooling, Frida Profiles & AI Decision Trees

### 6.1 Copy-Pasteable Monitoring & Tracing Commands

```powershell
# 1. Process Monitor headless capture (filter afterward on RegQueryValue, CreateFile, Process Create)
Procmon.exe /BackingFile C:\analysis\env_trace.pml /Quiet /Minimized
# Stop cleanly and export CSV for script analysis:
Procmon.exe /Terminate

# 2. Enumerate NTFS Alternate Data Streams inside an application's data directories
Get-ChildItem -Path "$env:APPDATA\TargetApp","$env:PROGRAMDATA\TargetApp" -Recurse -Force -ErrorAction SilentlyContinue |
  ForEach-Object { Get-Item $_.FullName -Stream * -ErrorAction SilentlyContinue } |
  Where-Object { $_.Stream -ne ':$DATA' } |
  Select-Object FileName, Stream, Length

# 3. Frida targeted API trace across time, registry, firmware, and Win32 modal UI
frida-trace -f target_app.exe `
  -i "GetSystemTime*" `
  -i "NtQuerySystemTime" `
  -i "RegQueryValueEx*" `
  -i "DialogBoxParam*" `
  -i "GetSystemFirmwareTable"

# 4. Universal bundled Frida hook profile (environment, registry, time, and UI surfaces)
frida -f target_app.exe -l scripts/frida_universal_hooks.js -- --enable env,reg,time,ui
```

### 6.2 Frida Environment & Persistence Audit Snippet

```javascript
// Trace SMBIOS firmware queries, Registry reads, and NTFS ADS file opens
const fw = Module.findExportByName("kernel32.dll", "GetSystemFirmwareTable");
if (fw) {
  Interceptor.attach(fw, {
    onEnter(args) {
      const sig = args[0].toUInt32();
      const ascii = String.fromCharCode(
        (sig >> 24) & 0xFF, (sig >> 16) & 0xFF, (sig >> 8) & 0xFF, sig & 0xFF
      );
      console.log(`[ENV] GetSystemFirmwareTable provider='${ascii}' id=0x${args[1].toUInt32().toString(16)}`);
    }
  });
}

const cf = Module.findExportByName("kernelbase.dll", "CreateFileW");
if (cf) {
  Interceptor.attach(cf, {
    onEnter(args) {
      const path = args[0].readUtf16String();
      if (!path) return;
      // Flag Hypervisor device nodes or NTFS Alternate Data Streams (colon past drive letter)
      if (path.indexOf("VBox") !== -1 || path.indexOf("VMware") !== -1 || path.indexOf(":", 2) !== -1) {
        console.log(`[FS/ENV] CreateFileW("${path}")`);
      }
    }
  });
}
```

### 6.3 AI-Critical Decision Tree & Verification Checklist

```text
[Binary exits in VM/lab OR displays modal state/trial gate]
 ├── Branch 1: Silent early exit / behavioral divergence inside analysis VM
 │     ├─ Step 1A: Correlate static xrefs (`cpuid`, `RSMB`, `SbieDll`, `VBox`, `0x5658`)
 │     │           with live Procmon / Frida trace to separate passive telemetry SDKs
 │     │           (e.g., Sentry/BugSplat/telemetry) from active control-flow gates
 │     └─ Step 1B: Log exact RVA of each active check, queried artifact, and branch outcome
 ├── Branch 2: Modal dialog, disabled feature, or evaluation-period expiration
 │     ├─ Step 2A: Trace BACKWARD from the UI API (`DialogBoxParamW`, `MessageBoxW`,
 │     │           `QDialog::exec`, `Form.ShowDialog`) or visible string xref to state flag
 │     ├─ Step 2B: Capture ALL persistence sources via Procmon + ADS sweep + Registry diff
 │     └─ Step 2C: Audit ALL time dependencies (wall-clock + monotonic + file mtime + NTP/HTTP)
 └── Step 3: Reproducibility Report
       └─ Document every verified environment probe, state-machine transition, storage key/path,
          and clock source with exact RVAs and runtime trace evidence before building a test harness.
```

### 6.4 Common Environment & State Analysis Pitfalls

1. **Confusing passive telemetry SDKs with active environment gates**: Commercial crash reporters and analytics libraries routinely query `Win32_BIOS`, `CPUID`, and `GetSystemInfo` purely to tag diagnostic reports. Always verify via disassembly or trace whether the return value drives a **control-flow branch** before classifying it as an environment gate.
2. **Ignoring Windows VBS/HVCI on bare-metal hosts**: Modern Windows 11 machines with Hyper-V/VBS set `CPUID.01H:ECX[31] == 1` and `"Microsoft Hv"`. Do not assume every check of leaf `0x40000000` rejects all hypervisors—many specifically filter `"VMwareVMware"`, `"VBoxVBoxVBox"`, or `"QEMU"` while permitting `"Microsoft Hv"`.
3. **Auditing startup forward instead of tracing UI gates backward**: GUI applications initialize thousands of library objects before rendering a dialog. Breaking on `DialogBoxParamW` / `MessageBoxW` / `QDialog::exec` and inspecting the call stack lands on the deciding predicate in seconds.
4. **Missing secondary time or persistence anchors**: Auditing only `GetSystemTime` while missing `NtQuerySystemTime`, `KUSER_SHARED_DATA`, an NTFS ADS timestamp, or an HTTPS `Date:` header causes non-deterministic test-harness results. Enumerate all four time classes completely.
5. **Overlooking `WOW64` Registry reflection (`WOW6432Node`)**: 32-bit applications on 64-bit Windows silently redirect `HKLM\SOFTWARE\...` writes into `HKLM\SOFTWARE\WOW6432Node\...` unless `KEY_WOW64_64KEY` (`0x0100`) is specified. Always check both views during state diffing.

### 6.5 Ground-Truth Environment & State Finding Template

Record every verified environment check, UI gate, or time/persistence dependency in this compact evidence schema before concluding analysis:

```markdown
- **Finding ID**: ENV-01
- **Location**: `target_app.exe` | RVA `0x0001A420` (`sub_14001A420`)
- **Surface / API**: `GetSystemFirmwareTable('RSMB', 0, ...)` + `RegQueryValueExW` (`HKCU\Software\Vendor\App\InstallTs`)
- **Branch Behavior**: Sets `state_flag = 2` (evaluation-expired modal via `DialogBoxParamW`) when SMBIOS matches `"VBox"` or `now_filetime - InstallTs > 14d`.
- **Verification**: Static xref in Ghidra + live Frida/Procmon trace (`env_trace.pml`).
```

### 6.6 Deterministic Test-Harness Verification Matrix

Before closing an environment-fingerprinting or time-state investigation, verify each observed dependency against an isolated test run:

| Dependency Class | Capture Source | Reproducibility Verification Check |
|---|---|---|
| CPUID / VM-exit timing | Static xref + debugger trace | Confirm whether branch reads leaf `0x1` (`ECX[31]`), leaf `0x40000000`, or `RDTSC` delta |
| Firmware / WMI / Registry | Procmon `.pml` + Frida log | Confirm exact key/table (`RSMB`, `Win32_BIOS`, `MachineGuid`) and non-dead caller RVA |
| UI modal / feature flag | Stack trace at `DialogBoxParamW` / `QDialog::exec` | Map every writer to the state struct and every UI consumer (`EnableWindow` / `setEnabled`) |
| Persistence & clock inputs | ADS sweep + Registry diff + PCAP | Account for all four clock domains (wall-clock, monotonic, file mtime, NTP/HTTP `Date:`) |

### 6.7 Cross-Platform Environment & Time Telemetry Quick Reference

| OS Target | Hypervisor / VM Artifacts | Monotonic / Wall-Clock Anchors | Primary Audit Command |
|---|---|---|---|
| **Windows** | `CPUID` `0x1`/`0x40000000`, `RSMB`, `VBox*`/`VMware*` devices, `SbieDll.dll` | `GetSystemTimeAsFileTime`, `NtQuerySystemTime`, `GetTickCount64`, `0x7FFE0000` | `frida-trace -f app.exe -i "GetSystemTime*" -i "RegQueryValueEx*"` |
| **Linux** | `/sys/class/dmi/id/product_name`, `/proc/cpuinfo` (`hypervisor` flag), `systemd-detect-virt` | `clock_gettime(CLOCK_REALTIME / CLOCK_MONOTONIC)`, `gettimeofday`, `statx` | `strace -e trace=openat,statx,clock_gettime,connect ./target` |
| **macOS** | `sysctlbyname("kern.hv_vmm_present")`, `IOPlatformExpertDevice` serial/model | `gettimeofday`, `mach_absolute_time`, `CFAbsoluteTimeGetCurrent` | `dtruss -f ./target` / `frida-trace -f ./target -i "sysctl*"` |

### 6.8 Registry `WOW64` View & Host-ID Derivation Audit

When comparing persistence state on 64-bit Windows, audit both Registry views and isolate host-identifier inputs before attributing behavior to hardware checks:

| Target Surface | Inspection Path / Flag | Analytical Check |
|---|---|---|
| 32-bit `HKLM` Redirect | `HKLM\SOFTWARE\WOW6432Node\<Vendor>` vs `KEY_WOW64_64KEY` (`0x0100`) | Verify `samDesired` bitmask in `RegOpenKeyExW` to prevent missed writes |
| Host Machine GUID | `HKLM\SOFTWARE\Microsoft\Cryptography` (`MachineGuid`) | Trace whether value feeds a SHA-256/CRC32 key-derivation routine |
| Volume Serial Number | `GetVolumeInformationW` (`lpVolumeSerialNumber`) | Confirm whether serial is hashed with `CPUID` brand string or disk model |
| Network MAC Table | `GetAdaptersAddresses` / `GetAdaptersInfo` (`PhysicalAddress`) | Separate passive NIC enumeration from VM OUI prefix checks |

### 6.9 Network-Time & Certificate Date Header Verification

When an application contacts an external endpoint to validate evaluation windows or prevent offline clock skew, isolate the exact wire source in a controlled capture:

| Transport Layer | Wire Artifact / API | Verification Check |
|---|---|---|
| **NTP (UDP/123)** | 48-byte request/response (`Transmit Timestamp` bytes `40..47`, epoch `1900-01-01`) | Inspect `sendto`/`recvfrom` buffers for UDP port `123` |
| **HTTP/HTTPS `Date:`** | `HttpQueryInfoW(hReq, HTTP_QUERY_DATE, ...)` or `WinHttpQueryHeaders` | Trace response-header parsing before local `FILETIME` comparison |
| **TLS Handshake / Cert** | `ServerHello` timestamp or `notBefore`/`notAfter` ASN.1 validity fields | Verify whether TLS failure or cert-window check triggers state transition |

### 6.10 End-to-End Environment & State Audit Checklist

Confirm each verification gate below before closing an environment-fingerprinting or evaluation-state ticket:

1. **Static-to-Dynamic Correlation**: Every candidate `CPUID`, `RSMB`, WMI, or Registry xref is paired with live Procmon or Frida trace evidence confirming it is active code rather than dead library boilerplate.
2. **Complete Persistence Map**: All four storage layers (`HKCU`/`HKLM` including `WOW6432Node`, `%APPDATA%`/`%PROGRAMDATA%`, NTFS Alternate Data Streams, and file timestamps) are diffed across clean vs post-run snapshots.
3. **All Four Clock Domains**: Wall-clock (`GetSystemTimeAsFileTime`/`NtQuerySystemTime`), monotonic (`GetTickCount64`/`QPC`/`0x7FFE0000`), filesystem mtime, and network (`NTP`/HTTP `Date:`) sources are cataloged completely.
4. **Backward UI Trace**: Modal dialogs (`DialogBoxParamW`, `MessageBoxW`, `QDialog::exec`, `Form.ShowDialog`) are traced back to their exact state-struct field and every writer RVA.

### 6.11 Sandbox & Guest-Environment Artifact Quick Triage

| Artifact Family | Primary Static / Runtime Probe | Fast Verification Command |
|---|---|---|
| **Sandboxie** | `GetModuleHandleW(L"SbieDll.dll")`, `SbieSvc` service | `tasklist /m SbieDll.dll` / inspect `EnumProcessModules` |
| **Cuckoo / CAPE** | `cuckoomon.dll`, named pipes `\\.\pipe\cuckoo`, agent port `8000` | Check `CreateFileW` / `GetModuleHandleW` Frida trace |
| **VMware / VBox Guest** | `vmtoolsd.exe`, `VBoxService.exe`, `VBoxTray.exe` | Cross-reference `CreateToolhelp32Snapshot` process-name loop |
| **Hardware Floor Gates** | `< 2` CPUs, `< 4 GB` RAM, `< 60 GB` disk, `< 10 min` uptime | Log return structs of `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetTickCount64` |

### 6.12 Static String & Import Triage Regex Patterns

Run targeted static searches before dynamic tracing to surface candidate environment probes and evaluation-state handlers quickly:

```text
# Hypervisor & firmware strings
(VMware|VBox|VirtualBox|QEMU|BOCHS|innotek|SbieDll|RSMB|Win32_BIOS|Win32_ComputerSystem)

# UI modal, persistence & clock APIs
(DialogBoxParam|MessageBox|EnableWindow|SetTimer|RegQueryValueEx|GetFileTime|GetSystemTime|NtQuerySystemTime)
```
