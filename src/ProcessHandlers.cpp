// ============================================================
// ProcessHandlers.cpp
//   SyscallLab Surec kategorisi - 40+ tam islevli handler
// ============================================================
#include "ProcessHandlers.hpp"
#include "Menu.hpp"
#include "SyscallResolver.hpp"
#include "IndirectSyscall.hpp"
#include "StackSpoofer.hpp"
#include "CETEnumSpoofer.hpp"
#include "ActionEngine.hpp"
#include <sddl.h>

#include <iostream>
#include <iomanip>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <vector>
#include <string>

// ---- Eksik struct/sabit fallback'leri ----
#ifndef SE_DEBUG_PRIVILEGE
#define SE_DEBUG_PRIVILEGE 20L
#endif
// --- access-mask fallbacks (WIN32_LEAN_AND_MEAN gizler) ---
#ifndef JOB_OBJECT_ALL_ACCESS
#define JOB_OBJECT_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3F)
#endif
#ifndef THREAD_ALL_ACCESS
#define THREAD_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFF)
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
#ifndef PROCESS_SET_QUOTA
#define PROCESS_SET_QUOTA 0x0100
#endif
#ifndef DUPLICATE_SAME_ACCESS
#define DUPLICATE_SAME_ACCESS 0x00000002
#endif

typedef LONG KPRIORITY;

// winternl.h'daki PROCESS_BASIC_INFORMATION kirpilmis geliyor
// (Reserved1/Reserved2/Reserved3). Tam versiyonu asagida:
typedef struct _PBI_FULL {
    NTSTATUS  ExitStatus;
    PPEB      PebBaseAddress;
    ULONG_PTR AffinityMask;
    KPRIORITY BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PBI_FULL, *PPBI_FULL;
typedef struct _VM_COUNTERS_LOCAL {
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG  PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
} VM_COUNTERS_LOCAL;

typedef struct _KERNEL_USER_TIMES_LOCAL {
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER ExitTime;
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
} KERNEL_USER_TIMES_LOCAL;

typedef struct _PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL {
    ULONG  NumberOfHandles;
    ULONG  Reserved;
    struct {
        HANDLE HandleValue;
        ULONG_PTR HandleCount;
        ULONG_PTR PointerCount;
        ULONG GrantedAccess;
        ULONG ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    } Handles[1];
} PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

namespace SyscallLab::ProcessHandlers {

// ============================================================
// ChainState singleton
// ============================================================
ChainState& ChainState::Instance() {
    static ChainState inst;
    return inst;
}

void ChainState::StoreHandle(const std::string& name, HANDLE h, bool ownsIt) {
    if (name.empty() || !h) return;
    auto it = m_handles.find(name);
    if (it != m_handles.end() && it->second.owned && it->second.h &&
        it->second.h != (HANDLE)-1 && it->second.h != GetCurrentProcess()) {
        // Eski handle sahipti — not: burada gadget olmadigi icin close edilmez,
        // kullanici ReleaseHandle cagirmalidir. Yine de uyari basalim.
        std::cout << "  [!] NOT: $out:" << name
                  << " onceden vardi (eski deger sizdirildi). ReleaseHandle kullan.\n";
    }
    m_handles[name] = { h, ownsIt };
    std::cout << "  [#] $out:" << name << " = 0x" << std::hex
              << (ULONG_PTR)h << std::dec << " (owned=" << ownsIt << ")\n";
}

HANDLE ChainState::GetHandle(const std::string& name) const {
    auto it = m_handles.find(name);
    return (it != m_handles.end()) ? it->second.h : nullptr;
}

bool ChainState::HasHandle(const std::string& name) const {
    return m_handles.find(name) != m_handles.end();
}

void ChainState::ReleaseHandle(const std::string& name, PVOID gadget) {
    auto it = m_handles.find(name);
    if (it == m_handles.end()) return;
    if (it->second.owned && it->second.h &&
        it->second.h != (HANDLE)-1 && it->second.h != GetCurrentProcess()) {
        IndirectSyscall::Invoke(
            SyscallResolver::Instance().Resolve("NtClose"),
            gadget, 1, (ULONG_PTR)it->second.h);
    }
    m_handles.erase(it);
}

void ChainState::CloseAll(PVOID gadget) {
    for (auto& kv : m_handles) {
        if (kv.second.owned && kv.second.h &&
            kv.second.h != (HANDLE)-1 && kv.second.h != GetCurrentProcess()) {
            IndirectSyscall::Invoke(
                SyscallResolver::Instance().Resolve("NtClose"),
                gadget, 1, (ULONG_PTR)kv.second.h);
        }
    }
    m_handles.clear();
}

void ChainState::StoreVar(const std::string& name, ULONG_PTR v) {
    if (name.empty()) return;
    m_vars[name] = v;
    std::cout << "  [#] $out:" << name << " = 0x" << std::hex << v << std::dec << "\n";
}

ULONG_PTR ChainState::GetVar(const std::string& name, ULONG_PTR def) const {
    auto it = m_vars.find(name);
    return (it != m_vars.end()) ? it->second : def;
}

bool ChainState::HasVar(const std::string& name) const {
    return m_vars.find(name) != m_vars.end();
}

void ChainState::DumpAll() const {
    std::cout << "\n  === CHAIN STATE ===\n";
    if (m_handles.empty() && m_vars.empty()) {
        std::cout << "  (bos)\n"; return;
    }
    std::cout << "  -- Handles --\n";
    for (auto& kv : m_handles)
        std::cout << "    $in:" << kv.first << " = 0x" << std::hex
                  << (ULONG_PTR)kv.second.h << std::dec
                  << (kv.second.owned ? "  (owned)" : "  (ref)") << "\n";
    std::cout << "  -- Vars --\n";
    for (auto& kv : m_vars)
        std::cout << "    $in:" << kv.first << " = 0x" << std::hex
                  << kv.second << std::dec << " (" << kv.second << ")\n";
}

// ============================================================
// Helpers: syscall invoker short-forms
// ============================================================
namespace {
    inline PVOID Gadget() {
        return SyscallResolver::Instance().GetSyscallGadget();
    }
    inline DWORD SSN(const char* name) {
        return SyscallResolver::Instance().Resolve(name);
    }
    inline NTSTATUS Inv(const char* name, DWORD n,
            ULONG_PTR a0=0, ULONG_PTR a1=0, ULONG_PTR a2=0, ULONG_PTR a3=0,
            ULONG_PTR a4=0, ULONG_PTR a5=0, ULONG_PTR a6=0, ULONG_PTR a7=0,
            ULONG_PTR a8=0, ULONG_PTR a9=0, ULONG_PTR a10=0) {
        return IndirectSyscall::Invoke(SSN(name), Gadget(), n,
            a0,a1,a2,a3,a4,a5,a6,a7,a8,a9,a10);
    }

    static std::string Trim(const std::string& s) {
        size_t a = s.find_first_not_of(" \t\r\n");
        if (a == std::string::npos) return "";
        size_t b = s.find_last_not_of(" \t\r\n");
        return s.substr(a, b - a + 1);
    }
    static std::string Lower(const std::string& s) {
        std::string o = s;
        for (auto& c : o) c = (char)std::tolower((unsigned char)c);
        return o;
    }
    static bool StartsWith(const std::string& s, const char* p) {
        size_t n = std::strlen(p);
        return s.size() >= n && std::memcmp(s.data(), p, n) == 0;
    }
    static ULONG_PTR ParseHex(const std::string& s) {
        if (s.empty()) return 0;
        const char* c = s.c_str();
        if (s.size() > 2 && c[0] == '0' && (c[1] == 'x' || c[1] == 'X'))
            return (ULONG_PTR)std::strtoull(c + 2, nullptr, 16);
        return (ULONG_PTR)std::strtoull(c, nullptr, 0);
    }
    static DWORD ParseDec(const std::string& s) {
        if (s.empty()) return 0;
        try { return (DWORD)std::stoul(s); } catch(...) { return 0; }
    }
    static std::vector<BYTE> ParseHexBytes(const std::string& hexStr) {
        std::string clean;
        for (char c : hexStr) if (!std::isspace((unsigned char)c)) clean += c;
        if (clean.size() >= 2 && (clean[0] == '0' && (clean[1]=='x'||clean[1]=='X')))
            clean = clean.substr(2);
        if (clean.empty()) return {};
        if (clean.size() % 2) clean = "0" + clean;
        std::vector<BYTE> out;
        for (size_t i = 0; i < clean.size(); i += 2) {
            if (!std::isxdigit((unsigned char)clean[i]) ||
                !std::isxdigit((unsigned char)clean[i+1])) return {};
            char buf[3] = { clean[i], clean[i+1], 0 };
            out.push_back((BYTE)std::strtoul(buf, nullptr, 16));
        }
        return out;
    }
    static std::wstring Widen(const std::string& s) {
        if (s.empty()) return L"";
        int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
        if (n <= 0) return L"";
        std::wstring w(n, 0);
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
        return w;
    }
    static std::string Narrow(const std::wstring& w) {
        if (w.empty()) return "";
        int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
                                    nullptr, 0, nullptr, nullptr);
        if (n <= 0) return "";
        std::string s(n, 0);
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
                            &s[0], n, nullptr, nullptr);
        return s;
    }
    [[maybe_unused]] static bool IsChainRef(const std::string& s, std::string* nameOut = nullptr) {
        if (StartsWith(s, "$in:")) { if (nameOut) *nameOut = s.substr(4); return true; }
        if (StartsWith(s, "$out:")) { if (nameOut) *nameOut = s.substr(5); return true; }
        return false;
    }
}

// ============================================================
// Resolve helpers (public)
// ============================================================
HANDLE ResolveProcessHandleInput(PVOID gadget, const std::string& raw,
                                 ACCESS_MASK access, bool* opened)
{
    *opened = false;
    std::string s = Trim(raw);
    std::string lo = Lower(s);

    if (lo == "$self" || lo == "$cur" || lo == "cur" || lo == "self")
        return GetCurrentProcess();

    if (StartsWith(lo, "$in:")) {
        HANDLE h = ChainState::Instance().GetHandle(s.substr(4));
        if (!h) {
            std::cout << "  [!] Chain'de yok: " << s << "\n";
            return nullptr;
        }
        return h;
    }

    // 0x... veya decimal — eger 0x... ise handle; decimal ise PID
    if (lo.size() > 2 && lo[0] == '0' && (lo[1] == 'x' || lo[1] == 'X')) {
        return (HANDLE)(ULONG_PTR)ParseHex(s);
    }

    DWORD pid = ParseDec(s);
    if (pid == 0) {
        std::cout << "  [!] Gecersiz PID/handle: '" << s << "'\n";
        return nullptr;
    }
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)pid, nullptr };
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE h = nullptr;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtOpenProcess"), gadget, 4,
        (ULONG_PTR)&h, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
    if (st != 0 || !h) {
        std::cout << "  [!] NtOpenProcess(PID=" << pid << ") basarisiz: 0x"
                  << std::hex << (ULONG)st << std::dec
                  << " (" << NtStatusName(st) << ")\n";
        return nullptr;
    }
    *opened = true;
    return h;
}

HANDLE ResolveHandleRef(const std::string& raw) {
    std::string s = Trim(raw);
    if (StartsWith(Lower(s), "$in:"))
        return ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)(ULONG_PTR)ParseHex(s);
}

ULONG_PTR ResolveAddrInput(const std::string& raw) {
    std::string s = Trim(raw);
    if (StartsWith(Lower(s), "$in:"))
        return ChainState::Instance().GetVar(s.substr(4), 0);
    return ParseHex(s);
}

DWORD ResolvePidInput(const std::string& raw) {
    std::string s = Trim(raw);
    if (StartsWith(Lower(s), "$in:"))
        return (DWORD)ChainState::Instance().GetVar(s.substr(4), 0);
    return ParseDec(s);
}

// ============================================================
// NTSTATUS pretty-print — en yaygin kodlar
// ============================================================
const char* NtStatusName(NTSTATUS st) {
    switch ((ULONG)st) {
        case 0x00000000: return "SUCCESS";
        case 0x00000103: return "PENDING";
        case 0xC0000001: return "UNSUCCESSFUL";
        case 0xC0000002: return "NOT_IMPLEMENTED";
        case 0xC0000004: return "INFO_LENGTH_MISMATCH";
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC0000008: return "INVALID_HANDLE";
        case 0xC000000D: return "INVALID_PARAMETER";
        case 0xC000000F: return "NO_SUCH_FILE";
        case 0xC0000022: return "ACCESS_DENIED";
        case 0xC0000023: return "BUFFER_TOO_SMALL";
        case 0xC0000024: return "OBJECT_TYPE_MISMATCH";
        case 0xC0000034: return "OBJECT_NAME_NOT_FOUND";
        case 0xC0000035: return "OBJECT_NAME_COLLISION";
        case 0xC0000061: return "PRIVILEGE_NOT_HELD";
        case 0xC00000BB: return "NOT_SUPPORTED";
        case 0xC0000120: return "CANCELLED";
        case 0xC0000139: return "ENTRYPOINT_NOT_FOUND";
        case 0xC000013A: return "CONTROL_C_EXIT";
        case 0xC0000142: return "DLL_INIT_FAILED";
        case 0xC00000F1: return "STACK_OVERFLOW_READ";
        case 0xC0000225: return "NOT_FOUND";
        case 0xC00002B6: return "DEVICE_REMOVED";
        default:         return "?";
    }
}

void PrintStatus(NTSTATUS st, const char* op) {
    std::cout << "  >>> " << op
              << "  NTSTATUS=0x" << std::hex << std::setw(8) << std::setfill('0')
              << (ULONG)st << std::dec << std::setfill(' ')
              << " (" << NtStatusName(st) << ")"
              << (st == 0 ? "  [OK]" : "  [FAIL]") << "\n";
}

void PrintHexdump(const void* data, size_t len, const char* label) {
    if (!data || !len) return;
    const BYTE* p = (const BYTE*)data;
    std::cout << "  " << label << " (" << len << " bytes):\n";
    for (size_t i = 0; i < len; i += 16) {
        std::cout << "    " << std::hex << std::setw(4) << std::setfill('0') << i
                  << ": " << std::setfill(' ');
        for (size_t j = 0; j < 16; ++j) {
            if (i + j < len)
                std::cout << std::hex << std::setw(2) << std::setfill('0')
                          << (unsigned)p[i + j] << " ";
            else std::cout << "   ";
        }
        std::cout << " ";
        for (size_t j = 0; j < 16 && i + j < len; ++j) {
            char c = (char)p[i + j];
            std::cout << (std::isprint((unsigned char)c) ? c : '.');
        }
        std::cout << std::dec << std::setfill(' ') << "\n";
        if (i >= 128) { std::cout << "    ... (kirpildi)\n"; break; }
    }
}

// ============================================================
// Struct decode: PROCESS_BASIC_INFORMATION  (class 0)
// ============================================================
void PrintPbi(const void* raw) {
    const PBI_FULL* p = (const PBI_FULL*)raw;
    std::cout << "  -- PROCESS_BASIC_INFORMATION --\n";
    std::cout << "    ExitStatus         = 0x" << std::hex << (ULONG)p->ExitStatus << std::dec << "\n";
    std::cout << "    PebBaseAddress     = 0x" << std::hex << (ULONG_PTR)p->PebBaseAddress << std::dec << "\n";
    std::cout << "    AffinityMask       = 0x" << std::hex << (ULONG_PTR)p->AffinityMask << std::dec << "\n";
    std::cout << "    BasePriority       = "   << (LONG)p->BasePriority << "\n";
    std::cout << "    UniqueProcessId    = "   << (ULONG_PTR)p->UniqueProcessId << "\n";
    std::cout << "    InheritedFromPid   = "   << (ULONG_PTR)p->InheritedFromUniqueProcessId << "\n";
}

// ============================================================
// Remote PEB okumak — ImageBase, Ldr, ProcessParameters
// ============================================================
void PrintPeb(PVOID gadget, HANDLE hProc, PVOID pebAddr) {
    if (!pebAddr) { std::cout << "  (PEB adresi 0)\n"; return; }
    BYTE pebBuf[0x200] = {};
    SIZE_T rd = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtReadVirtualMemory"), gadget, 5,
        (ULONG_PTR)hProc, (ULONG_PTR)pebAddr,
        (ULONG_PTR)pebBuf, (ULONG_PTR)sizeof(pebBuf), (ULONG_PTR)&rd);
    if (st != 0) {
        std::cout << "  [!] PEB okunamadi: 0x" << std::hex << (ULONG)st << std::dec << "\n";
        return;
    }
    // PEB offsetler (x64):
    //  0x010: BeingDebugged (BYTE)
    //  0x018: ImageBaseAddress (PVOID)
    //  0x020: Ldr (PVOID)
    //  0x038: ProcessHeap (PVOID)
    BYTE  dbg = pebBuf[0x002];
    PVOID imgBase = *(PVOID*)(pebBuf + 0x010);
    PVOID ldr     = *(PVOID*)(pebBuf + 0x018);
    PVOID params  = *(PVOID*)(pebBuf + 0x020);
    std::cout << "  -- PEB @ 0x" << std::hex << (ULONG_PTR)pebAddr << std::dec << " --\n";
    std::cout << "    BeingDebugged   = " << (int)dbg << "\n";
    std::cout << "    ImageBaseAddr   = 0x" << std::hex << (ULONG_PTR)imgBase << std::dec << "\n";
    std::cout << "    Ldr             = 0x" << std::hex << (ULONG_PTR)ldr << std::dec << "\n";
    std::cout << "    ProcessParams   = 0x" << std::hex << (ULONG_PTR)params << std::dec << "\n";
}

// ============================================================
// ImageFileName / CommandLine
// ============================================================
void PrintImageFileName(PVOID gadget, HANDLE hProc) {
    // ProcessImageFileName class = 27 (UNICODE_STRING)
    BYTE buf[1024] = {};
    ULONG rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 27,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryImageFileName"); return; }
    UNICODE_STRING* us = (UNICODE_STRING*)buf;
    if (us->Buffer && us->Length) {
        std::wstring w(us->Buffer, us->Length / sizeof(wchar_t));
        std::cout << "  ImageFileName = " << Narrow(w) << "\n";
    } else std::cout << "  ImageFileName = (bos)\n";
}

void PrintCommandLine(PVOID gadget, HANDLE hProc) {
    // ProcessCommandLineInformation class = 60 (UNICODE_STRING)
    BYTE buf[4096] = {};
    ULONG rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 60,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryCommandLine"); return; }
    UNICODE_STRING* us = (UNICODE_STRING*)buf;
    if (us->Buffer && us->Length) {
        std::wstring w(us->Buffer, us->Length / sizeof(wchar_t));
        std::cout << "  CommandLine   = " << Narrow(w) << "\n";
    } else std::cout << "  CommandLine   = (bos)\n";
}

// ProcessSessionInformation class = 24 (ULONG)
void PrintSessionId(PVOID gadget, HANDLE hProc) {
    ULONG sess = 0, rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 24,
        (ULONG_PTR)&sess, (ULONG_PTR)sizeof(sess), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QuerySession"); return; }
    std::cout << "  SessionId     = " << sess << "\n";
}

// ProcessHandleCount class = 20 (ULONG)
void PrintHandleCount(PVOID gadget, HANDLE hProc) {
    ULONG cnt = 0, rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 20,
        (ULONG_PTR)&cnt, (ULONG_PTR)sizeof(cnt), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryHandleCount"); return; }
    std::cout << "  HandleCount   = " << cnt << "\n";
}

// ProcessPriorityClass class = 18 (UCHAR + UCHAR)
void PrintPriorityClass(PVOID gadget, HANDLE hProc) {
    struct { UCHAR Foreground; UCHAR PriorityClass; } pc = {};
    ULONG rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 18,
        (ULONG_PTR)&pc, (ULONG_PTR)sizeof(pc), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryPriority"); return; }
    const char* name = "?";
    switch (pc.PriorityClass) {
        case 1: name = "IDLE"; break;
        case 2: name = "NORMAL"; break;
        case 3: name = "HIGH"; break;
        case 4: name = "REALTIME"; break;
        case 5: name = "BELOW_NORMAL"; break;
        case 6: name = "ABOVE_NORMAL"; break;
    }
    std::cout << "  PriorityClass = " << (int)pc.PriorityClass << " (" << name << ")"
              << ", Foreground=" << (int)pc.Foreground << "\n";
}

// ProcessProtectionInformation class = 61 (UCHAR type + UCHAR audit + UCHAR signer)
void PrintProtection(PVOID gadget, HANDLE hProc) {
    UCHAR buf[4] = {};
    ULONG rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 61,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryProtection"); return; }
    const char* pt = "?"; UCHAR type = buf[0] & 0x07; UCHAR signer = (buf[0] >> 4) & 0x0F;
    switch (type) {
        case 0: pt = "None"; break;
        case 1: pt = "Protected"; break;
        case 2: pt = "ProtectedLight"; break;
    }
    const char* sg = "?";
    switch (signer) {
        case 0: sg = "None"; break;
        case 1: sg = "Authenticode"; break;
        case 2: sg = "CodeGen"; break;
        case 3: sg = "Antimalware"; break;
        case 4: sg = "Lsa"; break;
        case 5: sg = "Windows"; break;
        case 6: sg = "WinTcb"; break;
        case 7: sg = "WinSystem"; break;
        case 8: sg = "App"; break;
    }
    std::cout << "  Protection    = Type=" << pt << ", Signer=" << sg
              << " (raw=0x" << std::hex << (int)buf[0] << std::dec << ")\n";
}

// ProcessMitigationPolicy class = 52 (varyant — ilk ULONG decode et)
void PrintMitigationPolicy(PVOID gadget, HANDLE hProc) {
    // En yaygin: ProcessDEPPolicy = 0 (bu her zaman ayri class — eski)
    // Modern: ProcessImageLoadPolicy / Mitigation Options bitmask
    // Burada MitigationOptionsMap okuyoruz: subclass = 0 (DEP)
    struct { ULONG Policy; ULONG Flags; } pol = { 0, 0 };
    ULONG rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 52,
        (ULONG_PTR)&pol, (ULONG_PTR)sizeof(pol), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryMitigation(DEP)"); return; }
    std::cout << "  Mitigation(DEP) Flags = 0x" << std::hex << pol.Flags << std::dec << "\n";
}

// ProcessVmCounters class = 3
void PrintWorkingSet(PVOID gadget, HANDLE hProc) {
    VM_COUNTERS_LOCAL vm = {};
    ULONG rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 3,
        (ULONG_PTR)&vm, (ULONG_PTR)sizeof(vm), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryVmCounters"); return; }
    auto mb = [](SIZE_T b) { return (double)b / (1024.0*1024.0); };
    std::cout << "  -- VM COUNTERS --\n";
    std::cout << "    VirtualSize    = " << mb(vm.VirtualSize) << " MB (peak " << mb(vm.PeakVirtualSize) << ")\n";
    std::cout << "    WorkingSet     = " << mb(vm.WorkingSetSize) << " MB (peak " << mb(vm.PeakWorkingSetSize) << ")\n";
    std::cout << "    PagefileUsage  = " << mb(vm.PagefileUsage) << " MB (peak " << mb(vm.PeakPagefileUsage) << ")\n";
    std::cout << "    PageFaults     = " << vm.PageFaultCount << "\n";
}

// ProcessTimes class = 4
void PrintProcessTimes(PVOID gadget, HANDLE hProc) {
    KERNEL_USER_TIMES_LOCAL kut = {};
    ULONG rl = 0;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationProcess"),
        gadget, 5, (ULONG_PTR)hProc, 4,
        (ULONG_PTR)&kut, (ULONG_PTR)sizeof(kut), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryProcessTimes"); return; }
    auto sec = [](const LARGE_INTEGER& li) { return (double)li.QuadPart / 10000000.0; };
    std::cout << "  -- TIMES --\n";
    std::cout << "    CreateTime (100ns)   = " << kut.CreateTime.QuadPart << "\n";
    std::cout << "    KernelTime sec       = " << sec(kut.KernelTime) << "\n";
    std::cout << "    UserTime   sec       = " << sec(kut.UserTime)   << "\n";
    if (kut.ExitTime.QuadPart)
        std::cout << "    ExitTime (100ns)     = " << kut.ExitTime.QuadPart << "\n";
}

// Token user SID (TokenUser class = 1) via NtOpenProcessToken + NtQueryInformationToken
void PrintTokenUserOf(PVOID gadget, HANDLE hProc) {
    HANDLE hToken = nullptr;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtOpenProcessToken"), gadget, 3,
        (ULONG_PTR)hProc, (ULONG_PTR)TOKEN_QUERY, (ULONG_PTR)&hToken);
    if (st != 0 || !hToken) {
        PrintStatus(st, "OpenProcessToken"); return;
    }
    BYTE buf[256] = {}; ULONG rl = 0;
    st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtQueryInformationToken"), gadget, 5,
        (ULONG_PTR)hToken, 1 /*TokenUser*/,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    if (st != 0) { PrintStatus(st, "QueryTokenUser"); IndirectSyscall::Invoke(SSN("NtClose"), gadget, 1, (ULONG_PTR)hToken); return; }
    // TOKEN_USER = { SID_AND_ATTRIBUTES User; } → Sid pointer
    typedef struct { PSID Sid; DWORD Attributes; } SID_AND_ATTRIBUTES_LOCAL;
    typedef struct { SID_AND_ATTRIBUTES_LOCAL User; } TOKEN_USER_LOCAL;
    TOKEN_USER_LOCAL* tu = (TOKEN_USER_LOCAL*)buf;
    LPSTR sidStr = nullptr;
    if (ConvertSidToStringSidA(tu->User.Sid, &sidStr) && sidStr) {
        // SID -> account name
        char name[256] = {}, domain[256] = {};
        DWORD nSize = sizeof(name), dSize = sizeof(domain);
        SID_NAME_USE use;
        if (LookupAccountSidA(nullptr, tu->User.Sid, name, &nSize,
                              domain, &dSize, &use)) {
            std::cout << "  TokenUser     = " << domain << "\\" << name
                      << "  [" << sidStr << "]\n";
        } else {
            std::cout << "  TokenUser SID = " << sidStr << "\n";
        }
        LocalFree(sidStr);
    }
    IndirectSyscall::Invoke(SSN("NtClose"), gadget, 1, (ULONG_PTR)hToken);
}

// ============================================================
// PrivEnable — SeDebug cagrisi (dispatch icin kolay)
// ============================================================
static void EnableSeDebug() {
    HANDLE hToken = nullptr;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtOpenProcessToken"), Gadget(), 3,
        (ULONG_PTR)GetCurrentProcess(),
        (ULONG_PTR)(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY),
        (ULONG_PTR)&hToken);
    if (st || !hToken) return;
    struct { ULONG PrivilegeCount; LUID_AND_ATTRIBUTES Privs[1]; } tp = {};
    tp.PrivilegeCount = 1;
    tp.Privs[0].Luid.LowPart = SE_DEBUG_PRIVILEGE;
    tp.Privs[0].Luid.HighPart = 0;
    tp.Privs[0].Attributes = SE_PRIVILEGE_ENABLED;
    ULONG rl = 0;
    IndirectSyscall::Invoke(SSN("NtAdjustPrivilegesToken"), Gadget(), 6,
        (ULONG_PTR)hToken, FALSE, (ULONG_PTR)&tp,
        (ULONG_PTR)sizeof(tp), 0, (ULONG_PTR)&rl);
    IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hToken);
}

// ============================================================
// Her CUSTOM_PX_* icin ayri handler implementasyonlari
// (gelen rawInputs sirasina gore degerleri okur)
// ============================================================

// ---- 1) NtGetNextProcess ----
// rawInputs: [startHandle, desiredAccess, $outName?]
static void h_GetNextProcess(const std::vector<std::string>& r) {
    HANDLE start = r.size() > 0 ? ResolveHandleRef(r[0]) : nullptr;
    ACCESS_MASK access = r.size() > 1 ? (ACCESS_MASK)ParseHex(r[1]) : PROCESS_QUERY_LIMITED_INFORMATION;
    std::string outName = r.size() > 2 ? r[2] : "";
    HANDLE next = nullptr;
    NTSTATUS st = Inv("NtGetNextProcess", 5,
        (ULONG_PTR)start, (ULONG_PTR)access, 0, 0, (ULONG_PTR)&next);
    PrintStatus(st, "NtGetNextProcess");
    if (st == 0 && next) {
        std::cout << "  next handle = 0x" << std::hex << (ULONG_PTR)next << std::dec << "\n";
        if (!outName.empty()) ChainState::Instance().StoreHandle(outName, next, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)next);
    }
}

// ---- 2) NtCreateUserProcess (yuksek seviye) ----
// rawInputs: [imagePath, cmdLine?, suspend01?, $outProcName?, $outThreadName?]
static void h_CreateUserProcess(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] path yok\n"; return; }
    std::wstring dos = Widen(r[0]);
    if (dos.size() >= 2 && dos[0] == L'"' && dos.back() == L'"')
        dos = dos.substr(1, dos.size() - 2);
    std::wstring cmd = (r.size() > 1 && !r[1].empty()) ? Widen(r[1]) : dos;
    bool suspended = (r.size() > 2 && !r[2].empty() && r[2] != "0");
    std::wstring ntPath = (dos.rfind(L"\\??\\", 0) == 0 || dos.rfind(L"\\Device\\", 0) == 0)
        ? dos : (L"\\??\\" + dos);
    std::wstring curDir = dos;
    size_t s = curDir.find_last_of(L'\\');
    curDir = (s != std::wstring::npos) ? curDir.substr(0, s + 1) : std::wstring(L"C:\\");

    auto mkUS = [](const std::wstring& w) {
        UNICODE_STRING u; u.Buffer = (PWSTR)w.c_str();
        u.Length = (USHORT)(w.length() * sizeof(wchar_t));
        u.MaximumLength = u.Length + sizeof(wchar_t); return u;
    };
    UNICODE_STRING uDos = mkUS(dos), uNt = mkUS(ntPath), uCur = mkUS(curDir), uCmd = mkUS(cmd);

    typedef NTSTATUS(NTAPI* pRtlCPPE)(PRTL_USER_PROCESS_PARAMETERS*, PUNICODE_STRING,
            PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PVOID,
            PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, ULONG);
    typedef VOID(NTAPI* pRtlDPP)(PRTL_USER_PROCESS_PARAMETERS);
    typedef NTSTATUS(NTAPI* pRtlCUP)(PUNICODE_STRING, ULONG, PRTL_USER_PROCESS_PARAMETERS,
            PVOID, PVOID, HANDLE, BOOLEAN, HANDLE, HANDLE, PVOID);
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    auto RtlCPPE = (pRtlCPPE)GetProcAddress(hNtdll, "RtlCreateProcessParametersEx");
    auto RtlDPP  = (pRtlDPP )GetProcAddress(hNtdll, "RtlDestroyProcessParameters");
    auto RtlCUP  = (pRtlCUP )GetProcAddress(hNtdll, "RtlCreateUserProcess");
    if (!RtlCPPE || !RtlCUP) { std::cout << "  [!] ntdll fonk yok\n"; return; }

    PRTL_USER_PROCESS_PARAMETERS pp = nullptr;
    RtlCPPE(&pp, &uDos, nullptr, &uCur, &uCmd, nullptr, nullptr, nullptr, nullptr, nullptr, 0);
    if (!pp) { std::cout << "  [!] RtlCreateProcessParametersEx basarisiz\n"; return; }

    struct RTL_UPI {
        ULONG Length; HANDLE ProcessHandle; HANDLE ThreadHandle;
        CLIENT_ID ClientId; BYTE ImageInformation[0x48];
    };
    RTL_UPI pi = {}; pi.Length = sizeof(pi);
    NTSTATUS st = RtlCUP(&uNt, 0, pp, nullptr, nullptr, nullptr, FALSE, nullptr, nullptr, &pi);
    PrintStatus(st, "RtlCreateUserProcess");
    if (st == 0) {
        DWORD newPid = (DWORD)(ULONG_PTR)pi.ClientId.UniqueProcess;
        DWORD newTid = (DWORD)(ULONG_PTR)pi.ClientId.UniqueThread;
        std::cout << "  >> Yeni Surec: PID=" << newPid << " TID=" << newTid << "\n";
        std::cout << "     hProcess=0x" << std::hex << (ULONG_PTR)pi.ProcessHandle
                  << " hThread=0x"  << (ULONG_PTR)pi.ThreadHandle << std::dec << "\n";
        if (!suspended) {
            NTSTATUS rt = Inv("NtResumeThread", 2, (ULONG_PTR)pi.ThreadHandle, 0);
            std::cout << "     ResumeThread: 0x" << std::hex << (ULONG)rt << std::dec << "\n";
        }
        // Chain kaydet veya kapat
        std::string outP = r.size() > 3 ? r[3] : "";
        std::string outT = r.size() > 4 ? r[4] : "";
        if (!outP.empty()) ChainState::Instance().StoreHandle(outP, pi.ProcessHandle, true);
        else if (pi.ProcessHandle) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)pi.ProcessHandle);
        if (!outT.empty()) ChainState::Instance().StoreHandle(outT, pi.ThreadHandle, true);
        else if (pi.ThreadHandle)  IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)pi.ThreadHandle);
        ChainState::Instance().StoreVar(std::string("pid_") + std::to_string(newPid), newPid);
    }
    if (RtlDPP) RtlDPP(pp);
}

// ---- 3) NtCreateProcess (eski, section tabanli) ----
// rawInputs: [parentHandleRef, sectionHandleRef, inherit01, $outName?]
static void h_CreateProcess(const std::vector<std::string>& r) {
    HANDLE parent = (r.size() > 0 && !r[0].empty()) ? ResolveHandleRef(r[0]) : GetCurrentProcess();
    HANDLE sect   = (r.size() > 1 && !r[1].empty()) ? ResolveHandleRef(r[1]) : nullptr;
    BOOLEAN inh   = (r.size() > 2 && r[2] == "1");
    if (!sect) { std::cout << "  [!] Section handle gerekli (NtCreateSection ile aç)\n"; return; }
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE hProc = nullptr;
    NTSTATUS st = Inv("NtCreateProcess", 8,
        (ULONG_PTR)&hProc, (ULONG_PTR)PROCESS_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)parent, (ULONG_PTR)inh, (ULONG_PTR)sect, 0, 0);
    PrintStatus(st, "NtCreateProcess");
    if (st == 0 && hProc) {
        std::cout << "  >> Yeni hProc = 0x" << std::hex << (ULONG_PTR)hProc << std::dec << "\n";
        std::string outN = r.size() > 3 ? r[3] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hProc, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
    }
}

// ---- 4) NtCreateProcessEx ----
static void h_CreateProcessEx(const std::vector<std::string>& r) {
    HANDLE parent = (r.size() > 0 && !r[0].empty()) ? ResolveHandleRef(r[0]) : GetCurrentProcess();
    HANDLE sect   = (r.size() > 1 && !r[1].empty()) ? ResolveHandleRef(r[1]) : nullptr;
    ULONG  flags  = (r.size() > 2 && !r[2].empty()) ? (ULONG)ParseHex(r[2]) : 0;
    if (!sect) { std::cout << "  [!] Section handle gerekli\n"; return; }
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE hProc = nullptr;
    NTSTATUS st = Inv("NtCreateProcessEx", 9,
        (ULONG_PTR)&hProc, (ULONG_PTR)PROCESS_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)parent, (ULONG_PTR)flags, (ULONG_PTR)sect, 0, 0, 0);
    PrintStatus(st, "NtCreateProcessEx");
    if (st == 0 && hProc) {
        std::string outN = r.size() > 3 ? r[3] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hProc, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
    }
}

// ---- 5) NtOpenProcess (chain destekli) ----
// rawInputs: [pid, access?, $outName?]
static void h_OpenProcess(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid yok\n"; return; }
    DWORD pid = ResolvePidInput(r[0]);
    ACCESS_MASK access = (r.size() > 1 && !r[1].empty()) ? (ACCESS_MASK)ParseHex(r[1]) : PROCESS_ALL_ACCESS;
    std::string outN = r.size() > 2 ? r[2] : "";

    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)pid, nullptr };
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtOpenProcess", 4,
        (ULONG_PTR)&h, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
    PrintStatus(st, "NtOpenProcess");
    if (st == 0 && h) {
        std::cout << "  hProcess = 0x" << std::hex << (ULONG_PTR)h << std::dec
                  << "  (PID=" << pid << ", access=0x" << std::hex << access << std::dec << ")\n";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, h, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
    }
}

// ---- 6) NtOpenProcessToken ----
// [pid, access?, $outName?]
static void h_OpenProcessToken(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid yok\n"; return; }
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[0],
                      PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!hProc) return;
    ACCESS_MASK access = (r.size() > 1 && !r[1].empty()) ? (ACCESS_MASK)ParseHex(r[1]) : TOKEN_QUERY;
    HANDLE hToken = nullptr;
    NTSTATUS st = Inv("NtOpenProcessToken", 3,
        (ULONG_PTR)hProc, (ULONG_PTR)access, (ULONG_PTR)&hToken);
    PrintStatus(st, "NtOpenProcessToken");
    if (st == 0 && hToken) {
        std::cout << "  hToken = 0x" << std::hex << (ULONG_PTR)hToken << std::dec << "\n";
        std::string outN = r.size() > 2 ? r[2] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hToken, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hToken);
    }
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 7) NtOpenProcessTokenEx ----
// [pid, access?, handleAttr?, $outName?]
static void h_OpenProcessTokenEx(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid yok\n"; return; }
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[0],
                      PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!hProc) return;
    ACCESS_MASK access = (r.size() > 1 && !r[1].empty()) ? (ACCESS_MASK)ParseHex(r[1]) : TOKEN_QUERY;
    ULONG attr = (r.size() > 2 && !r[2].empty()) ? (ULONG)ParseHex(r[2]) : 0;
    HANDLE hToken = nullptr;
    NTSTATUS st = Inv("NtOpenProcessTokenEx", 4,
        (ULONG_PTR)hProc, (ULONG_PTR)access, (ULONG_PTR)attr, (ULONG_PTR)&hToken);
    PrintStatus(st, "NtOpenProcessTokenEx");
    if (st == 0 && hToken) {
        std::cout << "  hToken = 0x" << std::hex << (ULONG_PTR)hToken << std::dec << "\n";
        std::string outN = r.size() > 3 ? r[3] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hToken, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hToken);
    }
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 8) NtTerminateProcess ----
// [pid | $in:hProc, exitCode?]
static void h_TerminateProcess(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] hedef yok\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0], PROCESS_TERMINATE, &opened);
    if (!h) return;
    NTSTATUS ex = (r.size() > 1) ? (NTSTATUS)ParseHex(r[1]) : 0;
    NTSTATUS st = Inv("NtTerminateProcess", 2, (ULONG_PTR)h, (ULONG_PTR)ex);
    PrintStatus(st, "NtTerminateProcess");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 9) NtSuspendProcess ----
static void h_SuspendProcess(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] hedef yok\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0], PROCESS_SUSPEND_RESUME, &opened);
    if (!h) return;
    NTSTATUS st = Inv("NtSuspendProcess", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtSuspendProcess");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 10) NtResumeProcess ----
static void h_ResumeProcess(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] hedef yok\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0], PROCESS_SUSPEND_RESUME, &opened);
    if (!h) return;
    NTSTATUS st = Inv("NtResumeProcess", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtResumeProcess");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 11) NtCompareObjects ----
static void h_CompareObjects(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] iki handle gerekli\n"; return; }
    HANDLE h1 = ResolveHandleRef(r[0]);
    HANDLE h2 = ResolveHandleRef(r[1]);
    NTSTATUS st = Inv("NtCompareObjects", 2, (ULONG_PTR)h1, (ULONG_PTR)h2);
    if (st == 0)        std::cout << "  >> Ayni nesneye isaret ediyor.\n";
    else if ((ULONG)st == 0xC0000024) std::cout << "  >> Farkli nesneler (OBJECT_TYPE_MISMATCH).\n";
    else                std::cout << "  >> Farkli nesneler veya hata.\n";
    PrintStatus(st, "NtCompareObjects");
}

// ---- 12) NtQueryInformationProcess — PBI (class 0) ----
static void h_QIP_Basic(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] hedef yok\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, &opened);
    if (!h) return;
    PBI_FULL pbi = {};
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationProcess", 5,
        (ULONG_PTR)h, 0, (ULONG_PTR)&pbi, (ULONG_PTR)sizeof(pbi), (ULONG_PTR)&rl);
    PrintStatus(st, "QIP(ProcessBasicInformation)");
    if (st == 0) {
        PrintPbi(&pbi);
        if (pbi.PebBaseAddress) PrintPeb(Gadget(), h, pbi.PebBaseAddress);
        ChainState::Instance().StoreVar("peb", (ULONG_PTR)pbi.PebBaseAddress);
    }
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 13) QIP — ImageFileName ----
static void h_QIP_Image(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintImageFileName(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 14) QIP — CommandLine ----
static void h_QIP_CmdLine(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintCommandLine(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 15) QIP — Session ----
static void h_QIP_Session(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintSessionId(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 16) QIP — HandleCount ----
static void h_QIP_Handles(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintHandleCount(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 17) QIP — Priority ----
static void h_QIP_Priority(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintPriorityClass(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 18) QIP — Protection ----
static void h_QIP_Protection(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintProtection(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 19) QIP — Mitigation ----
static void h_QIP_Mitigation(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintMitigationPolicy(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 20) QIP — VmCounters ----
static void h_QIP_Vm(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintWorkingSet(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 21) QIP — Times ----
static void h_QIP_Times(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintProcessTimes(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 22) QIP — TokenUser (via OpenProcessToken) ----
static void h_QIP_TokenUser(const std::vector<std::string>& r) {
    if (r.empty()) return;
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!h) return;
    PrintTokenUserOf(Gadget(), h);
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 23) QIP — Generic (sinif numarasi ver, hex dump bas) ----
// [pid, classNum]
static void h_QIP_Generic(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] pid + sinif no gerekli\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, &opened);
    if (!h) return;
    ULONG cls = (ULONG)ParseHex(r[1]);
    BYTE buf[1024] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)cls,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtQueryInformationProcess");
    if (st == 0 && rl) {
        std::cout << "  retLen=" << rl << "\n";
        PrintHexdump(buf, rl < sizeof(buf) ? rl : sizeof(buf), "payload");
    }
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 24) NtSetInformationProcess — Generic ----
// [pid, classNum, dataHex]
static void h_SIP_Generic(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] pid + class + hex-veri gerekli\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_SET_INFORMATION, &opened);
    if (!h) return;
    ULONG cls = (ULONG)ParseHex(r[1]);
    std::vector<BYTE> data = ParseHexBytes(r[2]);
    if (data.empty()) { std::cout << "  [!] veri bos\n"; return; }
    NTSTATUS st = Inv("NtSetInformationProcess", 4,
        (ULONG_PTR)h, (ULONG_PTR)cls,
        (ULONG_PTR)data.data(), (ULONG_PTR)data.size());
    PrintStatus(st, "NtSetInformationProcess");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 25) SIP PriorityClass ---- [pid, 1..6]
static void h_SIP_Priority(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] pid + priority (1=IDLE..6=ABOVE_NORMAL)\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0], PROCESS_SET_INFORMATION, &opened);
    if (!h) return;
    struct { UCHAR Foreground; UCHAR PriorityClass; } pc = { 0, (UCHAR)ParseDec(r[1]) };
    NTSTATUS st = Inv("NtSetInformationProcess", 4,
        (ULONG_PTR)h, 18, (ULONG_PTR)&pc, (ULONG_PTR)sizeof(pc));
    PrintStatus(st, "SIP(PriorityClass)");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 26) NtCreateThreadEx (remote thread create) ----
// [pid, startAddrHex, argHex?, suspended01?, $outName?]
static void h_CreateThreadEx(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] pid + startAddr gerekli\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
                  PROCESS_VM_WRITE | PROCESS_VM_READ, &opened);
    if (!h) return;
    PVOID addr  = (PVOID)ParseHex(r[1]);
    PVOID arg   = (r.size() > 2 && !r[2].empty()) ? (PVOID)ParseHex(r[2]) : nullptr;
    ULONG flag  = (r.size() > 3 && !r[3].empty() && r[3] != "0") ? 1 : 0; // CREATE_SUSPENDED
    HANDLE hTh = nullptr;
    NTSTATUS st = Inv("NtCreateThreadEx", 11,
        (ULONG_PTR)&hTh, (ULONG_PTR)THREAD_ALL_ACCESS, 0,
        (ULONG_PTR)h, (ULONG_PTR)addr, (ULONG_PTR)arg,
        (ULONG_PTR)flag, 0, 0, 0, 0);
    PrintStatus(st, "NtCreateThreadEx");
    if (st == 0 && hTh) {
        std::cout << "  hThread = 0x" << std::hex << (ULONG_PTR)hTh << std::dec << "\n";
        std::string outN = r.size() > 4 ? r[4] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hTh, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hTh);
    }
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ---- 27) NtCreateJobObject ----
// [objectName?, $outName?]
static void h_CreateJob(const std::vector<std::string>& r) {
    std::wstring name = (r.size() > 0 && !r[0].empty()) ? Widen(r[0]) : L"";
    UNICODE_STRING uName = {};
    OBJECT_ATTRIBUTES oa;
    PVOID buf = nullptr;
    if (!name.empty()) {
        uName.Buffer = (PWSTR)name.c_str();
        uName.Length = (USHORT)(name.size() * sizeof(wchar_t));
        uName.MaximumLength = uName.Length + sizeof(wchar_t);
        InitializeObjectAttributes(&oa, &uName, 0, nullptr, nullptr);
    } else InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE hJob = nullptr;
    NTSTATUS st = Inv("NtCreateJobObject", 3,
        (ULONG_PTR)&hJob, (ULONG_PTR)JOB_OBJECT_ALL_ACCESS, (ULONG_PTR)&oa);
    PrintStatus(st, "NtCreateJobObject");
    (void)buf;
    if (st == 0 && hJob) {
        std::cout << "  hJob = 0x" << std::hex << (ULONG_PTR)hJob << std::dec << "\n";
        std::string outN = r.size() > 1 ? r[1] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hJob, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hJob);
    }
}

// ---- 28) NtOpenJobObject ----
// [name, $outName?]
static void h_OpenJob(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] isim gerekli\n"; return; }
    std::wstring name = Widen(r[0]);
    UNICODE_STRING uName;
    uName.Buffer = (PWSTR)name.c_str();
    uName.Length = (USHORT)(name.size() * sizeof(wchar_t));
    uName.MaximumLength = uName.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uName, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hJob = nullptr;
    NTSTATUS st = Inv("NtOpenJobObject", 3,
        (ULONG_PTR)&hJob, (ULONG_PTR)JOB_OBJECT_ALL_ACCESS, (ULONG_PTR)&oa);
    PrintStatus(st, "NtOpenJobObject");
    if (st == 0 && hJob) {
        std::cout << "  hJob = 0x" << std::hex << (ULONG_PTR)hJob << std::dec << "\n";
        std::string outN = r.size() > 1 ? r[1] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hJob, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hJob);
    }
}

// ---- 29) NtAssignProcessToJobObject ----
// [jobHandleRef, pid|hProc]
static void h_AssignToJob(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] job + pid/hProc gerekli\n"; return; }
    HANDLE hJob = ResolveHandleRef(r[0]);
    if (!hJob) { std::cout << "  [!] job handle yok\n"; return; }
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[1],
                      PROCESS_SET_QUOTA | PROCESS_TERMINATE, &opened);
    if (!hProc) return;
    NTSTATUS st = Inv("NtAssignProcessToJobObject", 2, (ULONG_PTR)hJob, (ULONG_PTR)hProc);
    PrintStatus(st, "NtAssignProcessToJobObject");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 30) NtTerminateJobObject ----
static void h_TerminateJob(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] job handle gerekli\n"; return; }
    HANDLE hJob = ResolveHandleRef(r[0]);
    NTSTATUS ex = (r.size() > 1) ? (NTSTATUS)ParseHex(r[1]) : 0;
    NTSTATUS st = Inv("NtTerminateJobObject", 2, (ULONG_PTR)hJob, (ULONG_PTR)ex);
    PrintStatus(st, "NtTerminateJobObject");
}

// ---- 31) NtQueryInformationJobObject (generic) ----
// [jobH, classNum]
static void h_QueryJobInfo(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] job + class gerekli\n"; return; }
    HANDLE hJob = ResolveHandleRef(r[0]);
    ULONG cls = (ULONG)ParseHex(r[1]);
    BYTE buf[1024] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationJobObject", 5,
        (ULONG_PTR)hJob, (ULONG_PTR)cls,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtQueryInformationJobObject");
    if (st == 0 && rl) PrintHexdump(buf, rl < sizeof(buf) ? rl : sizeof(buf), "payload");
}

// ---- 32) NtSetInformationJobObject (generic) ----
// [jobH, classNum, dataHex]
static void h_SetJobInfo(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] job + class + dataHex gerekli\n"; return; }
    HANDLE hJob = ResolveHandleRef(r[0]);
    ULONG cls = (ULONG)ParseHex(r[1]);
    std::vector<BYTE> d = ParseHexBytes(r[2]);
    NTSTATUS st = Inv("NtSetInformationJobObject", 4,
        (ULONG_PTR)hJob, (ULONG_PTR)cls,
        (ULONG_PTR)d.data(), (ULONG_PTR)d.size());
    PrintStatus(st, "NtSetInformationJobObject");
}

// ---- 33) NtIsProcessInJob ----
// [pid, jobH?]
static void h_IsInJob(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid gerekli\n"; return; }
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[0],
                      PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!hProc) return;
    HANDLE hJob = (r.size() > 1 && !r[1].empty()) ? ResolveHandleRef(r[1]) : nullptr;
    NTSTATUS st = Inv("NtIsProcessInJob", 2, (ULONG_PTR)hProc, (ULONG_PTR)hJob);
    PrintStatus(st, "NtIsProcessInJob");
    // STATUS_PROCESS_IN_JOB = 0x00000123
    if ((ULONG)st == 0x00000123) std::cout << "  >> EVET, job'da.\n";
    else if (st == 0)            std::cout << "  >> HAYIR.\n";
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 34) NtCreateDebugObject ----
// [$outName?]
static void h_CreateDebugObject(const std::vector<std::string>& r) {
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE hDbg = nullptr;
    NTSTATUS st = Inv("NtCreateDebugObject", 4,
        (ULONG_PTR)&hDbg, (ULONG_PTR)0x1F000F, (ULONG_PTR)&oa, 0);
    PrintStatus(st, "NtCreateDebugObject");
    if (st == 0 && hDbg) {
        std::cout << "  hDebug = 0x" << std::hex << (ULONG_PTR)hDbg << std::dec << "\n";
        std::string outN = r.size() > 0 ? r[0] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hDbg, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hDbg);
    }
}

// ---- 35) NtDebugActiveProcess ----
// [pid, dbgH?]
static void h_DebugActive(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid gerekli\n"; return; }
    EnableSeDebug();
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[0], PROCESS_ALL_ACCESS, &opened);
    if (!hProc) return;
    HANDLE hDbg = (r.size() > 1 && !r[1].empty()) ? ResolveHandleRef(r[1]) : nullptr;
    bool createdDbg = false;
    if (!hDbg) {
        OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
        NTSTATUS s2 = Inv("NtCreateDebugObject", 4,
            (ULONG_PTR)&hDbg, (ULONG_PTR)0x1F000F, (ULONG_PTR)&oa, 0);
        if (s2 || !hDbg) { PrintStatus(s2, "CreateDebugObject"); goto cleanup; }
        createdDbg = true;
    }
    {
        NTSTATUS st = Inv("NtDebugActiveProcess", 2, (ULONG_PTR)hProc, (ULONG_PTR)hDbg);
        PrintStatus(st, "NtDebugActiveProcess");
        if (createdDbg) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hDbg);
    }
cleanup:
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 36) NtRemoveProcessDebug ----
static void h_RemoveDebug(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] pid + dbgH gerekli\n"; return; }
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[0], PROCESS_ALL_ACCESS, &opened);
    if (!hProc) return;
    HANDLE hDbg = ResolveHandleRef(r[1]);
    NTSTATUS st = Inv("NtRemoveProcessDebug", 2, (ULONG_PTR)hProc, (ULONG_PTR)hDbg);
    PrintStatus(st, "NtRemoveProcessDebug");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 37) NtWaitForDebugEvent ----
// [dbgH, timeoutMs?]
static void h_WaitDebugEvt(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] dbgH gerekli\n"; return; }
    HANDLE hDbg = ResolveHandleRef(r[0]);
    ULONG ms = (r.size() > 1) ? (ULONG)ParseDec(r[1]) : 1000;
    LARGE_INTEGER to;
    to.QuadPart = -((LONGLONG)ms * 10000);
    BYTE wsc[0x60] = {};
    NTSTATUS st = Inv("NtWaitForDebugEvent", 4,
        (ULONG_PTR)hDbg, 0, (ULONG_PTR)&to, (ULONG_PTR)wsc);
    PrintStatus(st, "NtWaitForDebugEvent");
    if (st == 0) PrintHexdump(wsc, sizeof(wsc), "DbgEvent");
}

// ---- 38) NtDebugContinue ----
// [dbgH, pid, tid, continueStatus]
static void h_DebugContinue(const std::vector<std::string>& r) {
    if (r.size() < 4) { std::cout << "  [!] dbgH + pid + tid + status gerekli\n"; return; }
    HANDLE hDbg = ResolveHandleRef(r[0]);
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)ParseDec(r[1]), (HANDLE)(ULONG_PTR)ParseDec(r[2]) };
    NTSTATUS cont = (NTSTATUS)ParseHex(r[3]);
    NTSTATUS st = Inv("NtDebugContinue", 3, (ULONG_PTR)hDbg, (ULONG_PTR)&cid, (ULONG_PTR)cont);
    PrintStatus(st, "NtDebugContinue");
}

// ---- 39) NtSetDebugFilterState / NtQueryDebugFilterState ----
// [componentId, level, state01]
static void h_SetDebugFilter(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] comp + level + state\n"; return; }
    NTSTATUS st = Inv("NtSetDebugFilterState", 3,
        ParseHex(r[0]), ParseHex(r[1]), (ULONG_PTR)(r[2] == "1" ? 1 : 0));
    PrintStatus(st, "NtSetDebugFilterState");
}
static void h_QueryDebugFilter(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] comp + level\n"; return; }
    NTSTATUS st = Inv("NtQueryDebugFilterState", 2, ParseHex(r[0]), ParseHex(r[1]));
    PrintStatus(st, "NtQueryDebugFilterState");
    std::cout << "  >> state = " << (ULONG)st << "\n";
}

// ---- 40) NtTestAlert ----
static void h_TestAlert(const std::vector<std::string>&) {
    NTSTATUS st = Inv("NtTestAlert", 0);
    PrintStatus(st, "NtTestAlert");
}

// ---- 41) NtFlushProcessWriteBuffers ----
static void h_FlushBuffers(const std::vector<std::string>&) {
    NTSTATUS st = Inv("NtFlushProcessWriteBuffers", 0);
    PrintStatus(st, "NtFlushProcessWriteBuffers");
}

// ---- 42) NtYieldExecution ----
static void h_Yield(const std::vector<std::string>&) {
    NTSTATUS st = Inv("NtYieldExecution", 0);
    PrintStatus(st, "NtYieldExecution");
}

// ---- 43) NtDuplicateObject ----
// [srcPid, srcH, tgtPid, access?, options?, $outName?]
static void h_DuplicateObject(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] srcPid + srcH + tgtPid gerekli\n"; return; }
    bool sOp=false, tOp=false;
    HANDLE src = ResolveProcessHandleInput(Gadget(), r[0], PROCESS_DUP_HANDLE, &sOp);
    HANDLE tgt = ResolveProcessHandleInput(Gadget(), r[2], PROCESS_DUP_HANDLE, &tOp);
    if (!src || !tgt) return;
    HANDLE srcH = ResolveHandleRef(r[1]);
    ACCESS_MASK acc = (r.size() > 3 && !r[3].empty()) ? (ACCESS_MASK)ParseHex(r[3]) : 0;
    ULONG opt = (r.size() > 4 && !r[4].empty()) ? (ULONG)ParseHex(r[4]) : DUPLICATE_SAME_ACCESS;
    HANDLE newH = nullptr;
    NTSTATUS st = Inv("NtDuplicateObject", 7,
        (ULONG_PTR)src, (ULONG_PTR)srcH, (ULONG_PTR)tgt,
        (ULONG_PTR)&newH, (ULONG_PTR)acc, 0, (ULONG_PTR)opt);
    PrintStatus(st, "NtDuplicateObject");
    if (st == 0 && newH) {
        std::cout << "  newHandle = 0x" << std::hex << (ULONG_PTR)newH << std::dec << "\n";
        std::string outN = r.size() > 5 ? r[5] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, newH, true);
    }
    if (sOp) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)src);
    if (tOp) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)tgt);
}

// ---- 44) NtRaiseHardError ---- [status, response?]
static void h_RaiseHardError(const std::vector<std::string>& r) {
    NTSTATUS err = r.size() > 0 ? (NTSTATUS)ParseHex(r[0]) : 0xC0000005;
    ULONG resp = 0;
    NTSTATUS st = Inv("NtRaiseHardError", 6,
        (ULONG_PTR)err, 0, 0, 0, 5 /*OptionShutdownSystem*/, (ULONG_PTR)&resp);
    PrintStatus(st, "NtRaiseHardError");
    std::cout << "  >> Response=" << resp << "\n";
}

// ---- 45) NtCreateProcessStateChange ----
// [pid, action, $outName?]
static void h_PSC_Create(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid gerekli\n"; return; }
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[0],
                      PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!hProc) return;
    HANDLE hChg = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    NTSTATUS st = Inv("NtCreateProcessStateChange", 5,
        (ULONG_PTR)&hChg, (ULONG_PTR)0x1FFFFF, (ULONG_PTR)&oa, (ULONG_PTR)hProc, 0);
    PrintStatus(st, "NtCreateProcessStateChange");
    if (st == 0 && hChg) {
        std::cout << "  hStateChange = 0x" << std::hex << (ULONG_PTR)hChg << std::dec << "\n";
        std::string outN = r.size() > 2 ? r[2] : "";
        if (!outN.empty()) ChainState::Instance().StoreHandle(outN, hChg, true);
        else IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hChg);
    }
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 46) NtChangeProcessState ----
// [hStateChange, pid, action]   action: 0=suspend 1=resume
static void h_PSC_Change(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] hChg + pid + action\n"; return; }
    HANDLE hChg = ResolveHandleRef(r[0]);
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[1],
                      PROCESS_SUSPEND_RESUME, &opened);
    if (!hProc) return;
    ULONG action = (ULONG)ParseDec(r[2]);
    NTSTATUS st = Inv("NtChangeProcessState", 6,
        (ULONG_PTR)hChg, (ULONG_PTR)hProc, (ULONG_PTR)action, 0, 0, 0);
    PrintStatus(st, "NtChangeProcessState");
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 47) NtQueryProcessState ----
static void h_PSC_Query(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid gerekli\n"; return; }
    bool opened = false;
    HANDLE hProc = ResolveProcessHandleInput(Gadget(), r[0],
                      PROCESS_QUERY_LIMITED_INFORMATION, &opened);
    if (!hProc) return;
    ULONG state = 0;
    NTSTATUS st = Inv("NtQueryProcessState", 2, (ULONG_PTR)hProc, (ULONG_PTR)&state);
    PrintStatus(st, "NtQueryProcessState");
    if (st == 0) std::cout << "  state=" << state << "\n";
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ---- 48) ChainState dump / release ----
static void h_ChainDump(const std::vector<std::string>&) {
    ChainState::Instance().DumpAll();
}
static void h_ChainReleaseAll(const std::vector<std::string>&) {
    ChainState::Instance().CloseAll(Gadget());
    std::cout << "  [+] Tum chain handle'lari kapatildi.\n";
}
static void h_ChainRelease(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] isim gerekli\n"; return; }
    ChainState::Instance().ReleaseHandle(r[0], Gadget());
    std::cout << "  [+] $in:" << r[0] << " kapatildi.\n";
}

// ---- 49) EnableSeDebug kisa yolu ----
static void h_EnableDebug(const std::vector<std::string>&) {
    EnableSeDebug();
    std::cout << "  [+] SeDebugPrivilege aktive edildi (bu surec icin).\n";
}

// ---- 50) Full snapshot — tum QIP class'larini tek seferde bas ----
static void h_FullSnapshot(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid gerekli\n"; return; }
    bool opened = false;
    HANDLE h = ResolveProcessHandleInput(Gadget(), r[0],
                  PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, &opened);
    if (!h) return;
    std::cout << "\n  ========= FULL SNAPSHOT PID " << r[0] << " =========\n";
    PrintImageFileName(Gadget(), h);
    PrintCommandLine(Gadget(), h);
    PrintSessionId(Gadget(), h);
    PrintHandleCount(Gadget(), h);
    PrintPriorityClass(Gadget(), h);
    PrintProtection(Gadget(), h);
    PrintMitigationPolicy(Gadget(), h);
    PrintWorkingSet(Gadget(), h);
    PrintProcessTimes(Gadget(), h);
    PrintTokenUserOf(Gadget(), h);
    // PBI + PEB
    PBI_FULL pbi = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationProcess", 5,
        (ULONG_PTR)h, 0, (ULONG_PTR)&pbi, (ULONG_PTR)sizeof(pbi), (ULONG_PTR)&rl);
    if (st == 0) {
        PrintPbi(&pbi);
        if (pbi.PebBaseAddress) PrintPeb(Gadget(), h, pbi.PebBaseAddress);
    }
    std::cout << "  ================================================\n";
    if (opened) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ============================================================
// Dispatcher — CUSTOM_PX_* icin
// ============================================================
void Dispatch(Menu* /*menu*/, const std::string& apiName,
              const std::vector<std::string>& r)
{
    if (!Gadget()) { std::cout << "  [!] Syscall gadget yok (Resolver init edilmedi?)\n"; return; }

    // Straight table dispatch
    #define HANDLE_(key, fn) if (apiName == "CUSTOM_PX_" #key) { fn(r); return; }
    HANDLE_(GET_NEXT,         h_GetNextProcess)
    HANDLE_(CREATE_USER,      h_CreateUserProcess)
    HANDLE_(CREATE,           h_CreateProcess)
    HANDLE_(CREATE_EX,        h_CreateProcessEx)
    HANDLE_(OPEN,             h_OpenProcess)
    HANDLE_(OPEN_TOKEN,       h_OpenProcessToken)
    HANDLE_(OPEN_TOKEN_EX,    h_OpenProcessTokenEx)
    HANDLE_(TERMINATE,        h_TerminateProcess)
    HANDLE_(SUSPEND,          h_SuspendProcess)
    HANDLE_(RESUME,           h_ResumeProcess)
    HANDLE_(COMPARE_OBJECTS,  h_CompareObjects)
    HANDLE_(QIP_BASIC,        h_QIP_Basic)
    HANDLE_(QIP_IMAGE,        h_QIP_Image)
    HANDLE_(QIP_CMDLINE,      h_QIP_CmdLine)
    HANDLE_(QIP_SESSION,      h_QIP_Session)
    HANDLE_(QIP_HANDLES,      h_QIP_Handles)
    HANDLE_(QIP_PRIORITY,     h_QIP_Priority)
    HANDLE_(QIP_PROTECTION,   h_QIP_Protection)
    HANDLE_(QIP_MITIGATION,   h_QIP_Mitigation)
    HANDLE_(QIP_VM,           h_QIP_Vm)
    HANDLE_(QIP_TIMES,        h_QIP_Times)
    HANDLE_(QIP_TOKEN_USER,   h_QIP_TokenUser)
    HANDLE_(QIP_GENERIC,      h_QIP_Generic)
    HANDLE_(SIP_GENERIC,      h_SIP_Generic)
    HANDLE_(SIP_PRIORITY,     h_SIP_Priority)
    HANDLE_(CREATE_THREAD_EX, h_CreateThreadEx)
    HANDLE_(CREATE_JOB,       h_CreateJob)
    HANDLE_(OPEN_JOB,         h_OpenJob)
    HANDLE_(ASSIGN_JOB,       h_AssignToJob)
    HANDLE_(TERMINATE_JOB,    h_TerminateJob)
    HANDLE_(QUERY_JOB,        h_QueryJobInfo)
    HANDLE_(SET_JOB,          h_SetJobInfo)
    HANDLE_(IS_IN_JOB,        h_IsInJob)
    HANDLE_(CREATE_DBG,       h_CreateDebugObject)
    HANDLE_(DEBUG_ACTIVE,     h_DebugActive)
    HANDLE_(REMOVE_DEBUG,     h_RemoveDebug)
    HANDLE_(WAIT_DBG_EVT,     h_WaitDebugEvt)
    HANDLE_(DEBUG_CONT,       h_DebugContinue)
    HANDLE_(SET_DBG_FILTER,   h_SetDebugFilter)
    HANDLE_(QUERY_DBG_FILTER, h_QueryDebugFilter)
    HANDLE_(TEST_ALERT,       h_TestAlert)
    HANDLE_(FLUSH_BUFFERS,    h_FlushBuffers)
    HANDLE_(YIELD,            h_Yield)
    HANDLE_(DUP_OBJECT,       h_DuplicateObject)
    HANDLE_(RAISE_HARD_ERR,   h_RaiseHardError)
    HANDLE_(PSC_CREATE,       h_PSC_Create)
    HANDLE_(PSC_CHANGE,       h_PSC_Change)
    HANDLE_(PSC_QUERY,        h_PSC_Query)
    HANDLE_(CHAIN_DUMP,       h_ChainDump)
    HANDLE_(CHAIN_RELEASE,    h_ChainRelease)
    HANDLE_(CHAIN_RELEASE_ALL,h_ChainReleaseAll)
    HANDLE_(ENABLE_DEBUG,     h_EnableDebug)
    HANDLE_(FULL_SNAPSHOT,    h_FullSnapshot)
    #undef HANDLE_

    std::cout << "  [!] Bilinmeyen CUSTOM_PX_ handler: " << apiName << "\n";
}

} // namespace SyscallLab::ProcessHandlers
