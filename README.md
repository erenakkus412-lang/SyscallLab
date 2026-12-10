<div align="center">

# ⚡ SyscallLab ⚡

```
███████╗██╗   ██╗███████╗ ██████╗ █████╗ ██╗     ██╗      █████╗ ██████╗
██╔════╝╚██╗ ██╔╝██╔════╝██╔════╝██╔══██╗██║     ██║     ██╔══██╗██╔══██╗
███████╗ ╚████╔╝ ███████╗██║     ███████║██║     ██║     ███████║██████╔╝
╚════██║  ╚██╔╝  ╚════██║██║     ██╔══██║██║     ██║     ██╔══██║██╔══██╗
███████║   ██║   ███████║╚██████╗██║  ██║███████╗███████╗██║  ██║██████╔╝
╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝╚═════╝

         Indirect Syscalls · Stack Spoofing · CET Evasion
                      Red Team Lab Framework
```

### **Entirely** designed and developed by `Eren Taha Akkuş`.

![Platform](https://img.shields.io/badge/Platform-Windows_10%2F11_x64-0078D4?style=for-the-badge&logo=windows)
![Language](https://img.shields.io/badge/Language-C%2B%2B17_%2B_MASM-00599C?style=for-the-badge&logo=cplusplus)
![Build](https://img.shields.io/badge/Build-CMake_%2B_MSVC-064F8C?style=for-the-badge&logo=cmake)
![Runtime](https://img.shields.io/badge/Runtime-Static_%2FMT-brightgreen?style=for-the-badge)
![Lines](https://img.shields.io/badge/Code-20.000%2B_lines-blueviolet?style=for-the-badge)
![Handlers](https://img.shields.io/badge/Handlers-355%2B-ff6b6b?style=for-the-badge)
![APIs](https://img.shields.io/badge/Nt*_APIs-420%2B-fd7e14?style=for-the-badge)

**Author:** Eren Taha Akkuş `(Hevxi)` · **Year:** 2026

</div>

---

## 📜 Table of Contents

- [🎯 What is SyscallLab?](#-what-is-syscallab)
- [✨ Key Features](#-key-features)
- [🧩 Category Map (355+ Handlers)](#-category-map-355-handlers)
- [🏛️ Technical Architecture](#️-technical-architecture)
- [⚙️ Installation & Build](#️-installation--build)
- [🚀 Quick Start](#-quick-start)
- [🧭 Menu Structure](#-menu-structure)
- [🔤 Prefix Syntax](#-prefix-syntax)
- [🔗 Chain State (Pipelining)](#-chain-state-pipelining)
- [📦 Project Structure](#-project-structure)
- [🛠️ Security Notes](#️-security-notes)
- [🏆 Credits](#-credits)

---

## 🎯 What is SyscallLab?

**SyscallLab** is an **interactive, bilingual, fully original** red-team lab framework built on Windows x64 to execute **Nt\* native APIs** while **evading EDR/AV telemetry** at the source.

Standard Win32 API calls flow through `kernel32.dll` and `ntdll.dll`, which means EDRs can hook them. **SyscallLab** bypasses this layer by:

- Resolving the **SSN** (Syscall Service Number) directly from the `ntdll` export table using **Hell's Gate** / **Halo's Gate**,
- Locating a **clean `syscall; ret` gadget** inside `ntdll`,
- Erasing the call stack via **ROP-based stack spoofing** or **CET Shadow Stack enum evasion**,
- Rendering the result interactively on screen with a **chain state** system that lets you pipeline steps together.

In short: a **playground for red-team research, EDR-bypass training, and learning ntdll internals**.

> ⚠️ **For use on authorized systems only, for educational and research purposes.**

---

## ✨ Key Features

### 🎭 Evasion Techniques

| Technique | Description |
|---|---|
| **Hell's Gate** | Walks the `ntdll` export table, extracts SSN from the `mov eax, SSN` pattern |
| **Halo's Gate** | For hooked Nt* functions, derives SSN from neighboring syscalls |
| **Indirect Syscall** | The `syscall` instruction runs inside `ntdll`, not inside our EXE |
| **Stack Spoofer** | ROP gadget chain fully masks the call stack |
| **CET Enum Spoofer** | Advanced trace-erasure via Shadow Stack (CET) |

### 🧰 Interactive Interface

- **Each field prompted individually** — defaults shown in brackets, `Enter` accepts
- **355+ handlers**, 17+ categories, all pipeline-ready via `$in:`, `$out:`, `$self`
- Structures like **PROCESS_BASIC_INFORMATION**, **MEMORY_BASIC_INFORMATION** are **auto-decoded** — human-readable output, not raw hex
- **Top-level helpers** like **FULL_SNAPSHOT**, **UNLOCK_STD**, **SHELLCODE_INJECT**, **QUARANTINE**, **ATTACH**, **SNAPSHOT** — multi-step operations in a single command
- **Bilingual UI** — Turkish / English, selected at startup

### 🏭 Red-Team Production Features

- **Static runtime** (`/MT`) — single EXE, no DLL dependencies
- **CET flag** enabled — Intel CET Shadow Stack compliant
- **Payload compiler** — turn queued calls into a standalone `.exe` from `[11] COMPILE TO EXE`

---

## 🧩 Category Map (355+ Handlers)

<div align="center">

### Interactive Menu Categories

| # | Category | Handlers | Summary |
|:-:|---|:-:|---|
| 1 | **Process** | **53** | Create/Open/QIP(12 classes)/SIP/Job/Debug/StateChange |
| 2 | **Thread** | **41** | Create/Open/Suspend/Context/APC/QIT(10)/SIT(7)/Impersonate |
| 3 | **Memory** | **30** | Alloc/Free/Protect/R/W/QVM(6)/Section/Inject/Scan/Pattern |
| 4 | **File** | **28** | Create/Open/R/W/Dir/FSCTL/IOCTL/Copy/Secure-Delete |
| 5 | **Registry** | **22** | DOS→NT auto, SZ/DWORD/QWORD/BIN/Enum/Hive Save/Load |
| 6 | **Token & Privilege** | **32** | 16 Query classes + Integrity decode + UNLOCK_STD |
| 7 | **Sync & IPC** | **22** | Event/Mutant/Semaphore/Timer/Wait/IoCompletion |
| 8 | **System** | **26** | 17 QSI classes + Shutdown + Firmware + SNAPSHOT |
| 9 | **Debug & Anti-Debug** | **17** | Attach/Detach/DebugFlags/DebugPort/Debug Scan |
| 10 | **Job Object** | **16** | Create/Assign/Query(4)/Set(4)/**QUARANTINE** |
| 11 | **Driver/Service/NS** | **10** | Load/Install/list \Driver \Device \BNO |
| 12 | **ALPC** | **15** | CreatePort/Connect/SendRecv/Impersonate/list \RPC Control |
| 13 | **Transactions (KTM)** | **12** | TmTM/Tx/RM/Enlistment/Commit/Rollback |
| 14 | **Enclaves (SGX/VBS)** | **8** | Create/Load/Init/Call/Terminate |
| 15 | **Wow64** | **7** | IsWow64/IsWow64_2 (arch)/FsRedirection |
| 16 | **Power & Battery** | **10** | Capabilities/Battery/ProcPower/Sleep/Hibernate |
| 17 | **Timer2 & Resolution** | **6** | Timer2 (Win10+) + Timer resolution |
| 18 | **WIDE CATALOG** | **420+** | Advanced — call any Nt* by name |
|  | **TOTAL** | **775+** | |

</div>

### 🎁 Top-Level Helpers (One Command, Many Steps)

The framework performs **multi-step operations automatically** in the background:

- 🩻 **FULL_SNAPSHOT** (Process) — Pbi + PEB + ImageName + CommandLine + Token + Mitigation, all in one go
- 💉 **SHELLCODE_INJECT** (Memory) — Alloc(RW) + Write + Protect(RX) chained together
- 🔍 **SCAN** (Memory) — Find RWX regions in the target process
- 🎯 **PATTERN** (Memory) — Search for a byte sequence in remote memory
- 🕳️ **HOLLOW** (Memory) — Protect(RW) + Write + Protect(restore)
- 📂 **COPY / SECURE_DELETE** (File) — File copy, or zero-fill + delete
- ⚡ **EASY_WRITE** (Registry) — Path + name + value in a single step
- 🔓 **UNLOCK_STD** (Token) — Enable 8 standard red-team privileges at once
- 🪤 **QUARANTINE** (Job) — Job + kill-on-close + process assignment
- 🔗 **ATTACH / DETACH** (Debug) — DebugObject + DebugActive in one step
- 🚀 **INSTALL / UNINSTALL** (Driver) — Registry entry + Load in one step
- 💳 **BEGIN_TX** (Transaction) — TmTM + Tx in one step
- 📊 **SNAPSHOT** (System) — Basic + Processes + Time + KD + CI together
- ⚡ **SUMMARY** (Power) — Capabilities + Battery + ProcPower + Wake/Sleep

---

## 🏛️ Technical Architecture

### Syscall Resolution Flow

```
┌─────────────────────────────────────────────────────────────┐
│  SyscallResolver::Initialize()                              │
│    ↓                                                         │
│  1. Locate ntdll.dll base (PEB walk, no LoadLibrary)        │
│  2. Walk the Export Address Table → all Nt* functions       │
│  3. For each Nt* look at the first 8 bytes:                 │
│                                                              │
│     ┌─ Hell's Gate ─────────────────────────────────────┐   │
│     │  4C 8B D1  B8 XX XX XX XX  0F 05  C3              │   │
│     │  mov r10,rcx  mov eax,SSN   syscall   ret         │   │
│     │  → SSN is read directly                           │   │
│     └───────────────────────────────────────────────────┘   │
│                                                              │
│     ┌─ Halo's Gate ─────────────────────────────────────┐   │
│     │  If the prologue is hooked (E9/EB JMP):           │   │
│     │  → Look at neighbor Nt* and derive SSN by delta   │   │
│     └───────────────────────────────────────────────────┘   │
│                                                              │
│  4. Cache a clean "syscall; ret" gadget                     │
│    ↓                                                         │
│  IndirectSyscall::Invoke(ssn, gadget, argc, args...)        │
│    → Set up RCX, RDX, R8, R9 + stack args                   │
│    → eax = ssn                                              │
│    → jmp gadget   (RIP jumps into ntdll)                    │
│    → Kernel sees the call as if it came from ntdll          │
└─────────────────────────────────────────────────────────────┘
```

### Stack Spoofing (Optional)

A **ROP gadget chain** is placed on the call stack. An EDR's stack walker is tricked into thinking the `syscall` originated from inside `KERNEL32!CreateFileW`.

### CET Enum Spoofer

If Intel CET's Shadow Stack is enabled, we use the **Enum callback mechanism** to obscure the call trace through an indirect route.

---

## ⚙️ Installation & Build

### Requirements

| Tool | Version |
|---|---|
| **Windows** | 10 / 11 (x64) |
| **Visual Studio** | 2022 or 2026 (MSVC `v143`+ · ASM_MASM) |
| **CMake** | `≥ 3.16` |
| **Windows SDK** | `10.0.22621.0` or newer |

### Steps

```powershell
# 1. Enter the repo folder
cd path\to\SyscallLab

# 2. Prepare build folder with CMake
cmake -S . -B build -A x64

# 3. Build Release
cmake --build build --config Release

# 4. Run
.\build\Release\SyscallLab.exe
```

> 💡 **Tip:** If you see `LNK1104: cannot open file SyscallLab.exe`, close the previously running instance. Windows keeps the EXE locked.

### Build Settings

- **Runtime:** `/MT` (static, no DLL dependencies)
- **Architecture:** **x64 only** (enforced by CMake)
- **CET:** enabled (shadow-stack compatible)
- **ASM:** MASM — `SyscallStub.asm`, `SpoofStub.asm`, `CETStub.asm`

---

## 🚀 Quick Start

### 1. First Run

```
╔══════════════════════════════════════════════════╗
║     SyscallLab — Indirect + Spoofing + CET       ║
║              by Eren Taha Akkuş                  ║
╚══════════════════════════════════════════════════╝

  [1] Quick Test (All Systems)
  [2] Interactive Menu (Action Engine Included)
  [0] Exit

  Choice: 2
```

### 2. Example: Read your own process's PEB

```
Main Menu → [10] ACTION ENGINE → [1] Process → [12] QIP_Basic+PEB

+-----------------------------------------------------------+
| CUSTOM_PX_QIP_BASIC
+-----------------------------------------------------------+
  Target PID (or $self): $self

  -- PROCESS_BASIC_INFORMATION --
    ExitStatus         = 0x103
    PebBaseAddress     = 0x7FF6D4A3B000
    AffinityMask       = 0xFFFF
    BasePriority       = 8
    UniqueProcessId    = 12345
    ...
```

### 3. Example: Scan a remote process & inject shellcode

```
Main Menu → [10] → [3] Memory → [24] SHELLCODE INJECT

  Target PID: 4512
  Shellcode (hex): 90 90 90 C3
  $out:name (base): $out:myPayload

  [+] NtAllocateVirtualMemory: OK
  [+] NtWriteVirtualMemory:    OK (4 bytes)
  [+] NtProtectVirtualMemory:  OK (RX)
  [+] base = 0x1F2000000  size = 0x4

→ Then: [2] Thread → [1] CreateThreadEx
  PID: 4512
  startAddr: $in:myPayload
```

---

## 🧭 Menu Structure

```
╔═══════════════════════════════════════════════════════╗
║                     MAIN MENU                         ║
╠═══════════════════════════════════════════════════════╣
║ [1]  Dashboard          [2]  API Browser              ║
║ [3]  Add Call           [4]  Queue                    ║
║ [5]  Execute — Indirect [6]  Execute — CET-Enum       ║
║ [7]  Execute — Spoof    [8]  Clear Queue              ║
║ [9]  Prefix Help        [10] ACTION ENGINE            ║
║ [11] COMPILE TO EXE     [0]  Exit                     ║
╚═══════════════════════════════════════════════════════╝

                      ↓ [10] ACTION ENGINE

╔═══════════════════════════════════════════════════════╗
║         ACTION ENGINE (All Operations) - 18 cats      ║
╠═══════════════════════════════════════════════════════╣
║ [1]  Process       [2]  Thread       [3]  Memory      ║
║ [4]  File          [5]  Registry     [6]  Token       ║
║ [7]  Sync          [8]  Section      [9]  System      ║
║ [10] Debug         [11] Job          [12] Driver      ║
║ [13] ALPC          [14] Tx           [15] Enclaves    ║
║ [16] Wow64         [17] Power        [18] Timer2      ║
║ [19] WIDE CATALOG (420+ APIs)        [0]  Back        ║
╚═══════════════════════════════════════════════════════╝
```

---

## 🔤 Prefix Syntax

The interactive prompt system understands **12 different prefixes**:

| Prefix | Example | Meaning |
|---|---|---|
| `auto` | `auto` | 256-byte zeroed heap buffer |
| `cur` / `$self` | `$self` | `GetCurrentProcess()` / `GetCurrentThread()` |
| `fill:0xVAL` | `fill:0xDEADBEEF` | Write an 8-byte value into a heap buffer |
| `cid:<pid>` | `cid:1234` | `CLIENT_ID` struct (for process) |
| `ctid:<tid>` | `ctid:5678` | `CLIENT_ID` struct (for thread) |
| `str:"..."` | `str:"Hello"` | Build a `UNICODE_STRING` |
| `ntpath:"..."` | `ntpath:"C:\temp\x"` | `UNICODE_STRING` with `\??\` prefix |
| `obj:"..."` | `obj:"HKLM\Software\X"` | `OBJECT_ATTRIBUTES` (Registry or File) |
| `arr:1,2,3` | `arr:1,2,3` | `ULONG_PTR` array |
| `hex:DEADBEEF` | `hex:9090CC` | Raw bytes |
| `0x...` | `0x1000` | Hexadecimal number |
| `$in:name` | `$in:myBuf` | Fetch handle/value from chain state |
| `$out:name` | `$out:hFile` | Save result into chain state |

---

## 🔗 Chain State (Pipelining)

You can save results by name in every category and reuse them in later steps:

```
STEP 1: Open process
  Menu: [1] Process → [4] NtOpenProcess
  PID: 4512
  Access: 0x1FFFFF
  $out:name: $out:hTarget
    → [+] hProc=0x234 → saved as "hTarget"

STEP 2: Allocate memory in that process
  Menu: [3] Memory → [1] NtAllocateVirtualMemory
  PID: $in:hTarget     ← AUTOMATIC HANDLE!
  Size: 0x1000
  $out:name: $out:myBuf
    → base = 0x1F3000000 → saved as "myBuf"

STEP 3: Write shellcode into that buffer
  Menu: [3] Memory → [6] NtWriteVirtualMemory
  PID: $in:hTarget
  Address: $in:myBuf   ← PREVIOUS BUFFER!
  Hex: 90 90 90 C3

STEP 4: Create thread to execute the shellcode
  Menu: [2] Thread → [1] NtCreateThreadEx
  PID: $in:hTarget
  startAddr: $in:myBuf
```

Every category's last menu item is **"Chain State Dump"** — prints all currently stored handles/values.

---

## 📦 Project Structure

```
SyscallLab/
├── 📁 include/                    (17 headers)
│   ├── Menu.hpp                   Main menu class
│   ├── ActionEngine.hpp           Action engine + 18 MenuXxxFull prototypes
│   ├── SyscallResolver.hpp        Hell's Gate + Halo's Gate
│   ├── IndirectSyscall.hpp        Syscall invoke
│   ├── StackSpoofer.hpp           ROP-based stack spoofing
│   ├── CETStub.hpp                CET shadow stack
│   ├── CETEnumSpoofer.hpp         CET enum callback
│   ├── InteractivePrompt.hpp      Prompt each field individually
│   ├── ProcessHandlers.hpp        + ChainState, Resolver, Print*
│   ├── ThreadHandlers.hpp
│   ├── MemoryHandlers.hpp
│   ├── FileHandlers.hpp
│   ├── RegistryHandlers.hpp
│   ├── TokenHandlers.hpp
│   ├── SyncHandlers.hpp
│   ├── SystemHandlers.hpp
│   ├── DebugHandlers.hpp
│   ├── JobHandlers.hpp
│   ├── DriverHandlers.hpp
│   ├── AlpcHandlers.hpp
│   ├── TransactionHandlers.hpp
│   ├── EnclaveHandlers.hpp
│   ├── Wow64Handlers.hpp
│   ├── PowerHandlers.hpp
│   ├── Timer2Handlers.hpp
│   ├── ApiCatalog.hpp             420+ Nt* API catalog
│   ├── NtApis.hpp
│   ├── NtHelpers.hpp
│   ├── NtTypes.hpp
│   └── HellsGate.hpp / HalosGate.hpp / Config.hpp
│
├── 📁 src/                        (44 cpp files)
│   ├── main.cpp                   Entry + language selection
│   ├── Menu.cpp                   Main menu loop (TR/EN)
│   ├── ActionEngine.cpp           Dispatch to 18 categories
│   ├── ActionEngineExtra.cpp      Extra categories
│   ├── SyscallResolver.cpp        PEB walk + export scan
│   ├── IndirectSyscall.cpp        Invoke wrapper
│   ├── StackSpoofer.cpp
│   ├── CETStub.cpp / CETGlobals.cpp / CETEnumSpoofer.cpp
│   ├── HellsGate.cpp / HalosGate.cpp
│   ├── ApiCatalog.cpp             420+ API definitions
│   ├── NtHelpers.cpp
│   ├── InteractivePrompt.cpp
│   │
│   ├── ProcessHandlers.cpp        (53 handlers, 1550+ lines)
│   ├── ThreadHandlers.cpp         (41 handlers)
│   ├── MemoryHandlers.cpp         (30 handlers)
│   ├── FileHandlers.cpp           (28 handlers)
│   ├── RegistryHandlers.cpp       (22 handlers)
│   ├── TokenHandlers.cpp          (32 handlers)
│   ├── SyncHandlers.cpp           (22 handlers)
│   ├── SystemHandlers.cpp         (26 handlers)
│   ├── DebugHandlers.cpp          (17 handlers)
│   ├── JobHandlers.cpp            (16 handlers)
│   ├── DriverHandlers.cpp         (10 handlers)
│   ├── AlpcHandlers.cpp           (15 handlers)
│   ├── TransactionHandlers.cpp    (12 handlers)
│   ├── EnclaveHandlers.cpp        (8 handlers)
│   ├── Wow64Handlers.cpp          (7 handlers)
│   ├── PowerHandlers.cpp          (10 handlers)
│   ├── Timer2Handlers.cpp         (6 handlers)
│   │
│   └── MenuProcessFull.cpp / MenuThreadFull.cpp / MenuMemoryFull.cpp
│       MenuFileFull.cpp / MenuRegistryFull.cpp / MenuTokenFull.cpp
│       MenuSyncFull.cpp / MenuSystemFull.cpp / MenuDebugFull.cpp
│       MenuJobFull.cpp / MenuDriverFull.cpp / MenuExtrasFull.cpp
│
├── 📁 build/                      CMake artifacts (gitignored)
│
├── SyscallStub.asm                MASM: indirect syscall launcher
├── SpoofStub.asm                  MASM: ROP stack spoofer
├── CETStub.asm                    MASM: CET shadow stack
└── CMakeLists.txt                 Build config
```

---

## 🛠️ Security Notes

> ⚠️ **WARNING:** This tool is for **education, research, and authorized pentesting** only.

- 🎓 **Educational** — Learn Nt* internals, SSN resolution, stack spoofing
- 🔬 **Research** — Analyze EDR behavior, ntdll hooks
- 🧪 **Lab environment** — Test bypass techniques in your own VM
- 🛡️ **Blue team** — Write EDR rules to detect such calls

### Prohibited Uses

- ❌ Using it on systems you do not own is **a crime**
- ❌ Cannot be used on corporate networks without explicit authorization
- ❌ Cannot be used to develop malicious software

**The author accepts no liability for any misuse.** Responsibility rests entirely with the user.

---

## 🏆 Credits

<div align="center">

### The **entire** project was developed by:

```
┌─────────────────────────────────────────────────┐
│                                                 │
│           ███████ ██████  ███████ ███           │
│           ██      ██   ██ ██      ████          │
│           █████   ██████  █████   ██ ██         │
│           ██      ██   ██ ██      ██  ██        │
│           ███████ ██   ██ ███████ ██   ██       │
│                                                 │
│              ★  EREN TAHA AKKUŞ  ★              │
│                                                 │
│         Design · Architecture · Code · Test     │
│         Nt* API analysis · ASM · Menu system    │
│       Hell's/Halo's Gate · CET · Stack Spoofer  │
│                                                 │
└─────────────────────────────────────────────────┘
```

| | |
|---|---|
| 👨‍💻 **Developer** | Eren Taha Akkuş |
| 🎮 **itch.io / Alias** | [Hevxi](https://hevxi.itch.io) |
| 🏢 **Studio** | ETA |
| 📅 **Year** | 2026 |
| 🌐 **Language** | Turkish (primary) / English (optional) |

### Acknowledgements

No external contributions were made to this project. Every line of code, every menu, every handler, every piece of ASCII art, every ASM stub, and every CMake configuration was written by **Eren Taha Akkuş**.

Community references consulted:
- *Sektel's* **"A tale of EDR bypass methods"** (technical background reading)
- Microsoft's official **Windows Internals 7th Edition** (internals reference)

---

### ⭐ If this project helps you, star it and leave feedback.

**© 2026 Eren Taha Akkuş · All rights reserved.**

```
         _____  _   _ _____
         | ____|| |_| |_   _|
         |  _|  |  _  | | |
         | |___ | | | | | |
         |_____||_| |_| |_|
            ETA  •  2026
```

</div>
