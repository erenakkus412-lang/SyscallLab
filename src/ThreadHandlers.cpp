// ============================================================
// ThreadHandlers.cpp
//   SyscallLab Is Parcacigi (Thread) kategorisi - 35+ tam islevli handler
//   by Eren Taha Akkus
// ============================================================
#include "ThreadHandlers.hpp"
#include "ProcessHandlers.hpp"
#include "Menu.hpp"
#include "SyscallResolver.hpp"
#include "IndirectSyscall.hpp"

#include <iostream>
#include <iomanip>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <vector>
#include <string>

// ---- Eksik sabit/struct fallback'leri ----
#ifndef THREAD_ALL_ACCESS
#define THREAD_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFF)
#endif
#ifndef THREAD_QUERY_LIMITED_INFORMATION
#define THREAD_QUERY_LIMITED_INFORMATION 0x0800
#endif
#ifndef THREAD_SET_LIMITED_INFORMATION
#define THREAD_SET_LIMITED_INFORMATION 0x0400
#endif
#ifndef THREAD_QUERY_INFORMATION
#define THREAD_QUERY_INFORMATION 0x0040
#endif
#ifndef THREAD_SET_INFORMATION
#define THREAD_SET_INFORMATION 0x0020
#endif
#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME 0x0002
#endif
#ifndef THREAD_GET_CONTEXT
#define THREAD_GET_CONTEXT 0x0008
#endif
#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT 0x0010
#endif
#ifndef THREAD_IMPERSONATE
#define THREAD_IMPERSONATE 0x0100
#endif
#ifndef THREAD_DIRECT_IMPERSONATION
#define THREAD_DIRECT_IMPERSONATION 0x0200
#endif
#ifndef THREAD_TERMINATE
#define THREAD_TERMINATE 0x0001
#endif
#ifndef TOKEN_QUERY
#define TOKEN_QUERY 0x0008
#endif

typedef LONG KPRIORITY;

typedef struct _TBI_FULL {
    NTSTATUS  ExitStatus;
    PVOID     TebBaseAddress;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG_PTR AffinityMask;
    KPRIORITY Priority;
    KPRIORITY BasePriority;
} TBI_FULL;

typedef struct _THREAD_TIMES {
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER ExitTime;
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
} THREAD_TIMES;

// Nt* info class'lari
enum : ULONG {
    T_ThreadBasicInformation         = 0,
    T_ThreadTimes                    = 1,
    T_ThreadPriority                 = 2,
    T_ThreadBasePriority             = 3,
    T_ThreadAffinityMask             = 4,
    T_ThreadImpersonationToken       = 5,
    T_ThreadDescriptorTableEntry     = 6,
    T_ThreadEnableAlignmentFaultFixup= 7,
    T_ThreadEventPair                = 8,
    T_ThreadQuerySetWin32StartAddress= 9,
    T_ThreadZeroTlsCell              = 10,
    T_ThreadPerformanceCount         = 11,
    T_ThreadAmILastThread            = 12,
    T_ThreadIdealProcessor           = 13,
    T_ThreadPriorityBoost            = 14,
    T_ThreadSetTlsArrayAddress       = 15,
    T_ThreadIsIoPending              = 16,
    T_ThreadHideFromDebugger         = 17,
    T_ThreadBreakOnTermination       = 18,
    T_ThreadSwitchLegacyState        = 19,
    T_ThreadIsTerminated             = 20,
    T_ThreadLastSystemCall           = 21,
    T_ThreadIoPriority               = 22,
    T_ThreadCycleTime                = 23,
    T_ThreadPagePriority             = 24,
    T_ThreadActualBasePriority       = 25,
    T_ThreadTebInformation           = 26,
    T_ThreadCSwitchMon               = 27,
    T_ThreadCSwitchPmu               = 28,
    T_ThreadWow64Context             = 29,
    T_ThreadGroupInformation         = 30,
    T_ThreadUmsInformation           = 31,
    T_ThreadCounterProfiling         = 32,
    T_ThreadIdealProcessorEx         = 33,
    T_ThreadCpuAccountingInformation = 34,
    T_ThreadSuspendCount             = 35,
    T_ThreadActualGroupAffinity      = 41,
    T_ThreadDynamicCodePolicyInfo    = 42,
    T_ThreadExplicitCaseSensitivity  = 43,
    T_ThreadSubsystemInformation     = 45,
    T_ThreadDbgkWerReportActive      = 46,
    T_ThreadAttachContainer          = 47,
    T_ThreadManageWritesToExecutableMemory = 48,
};

namespace SyscallLab::ThreadHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::NtStatusName;
using ProcessHandlers::PrintHexdump;

// ============================================================
// Kucuk yardimcilar
// ============================================================
static PVOID Gadget() { return SyscallResolver::Instance().GetSyscallGadget(); }
static DWORD SSN(const char* n) { return SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS Inv(const char* name, int argc, A... args) {
    DWORD ssn = SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi (SSN=0)\n"; return (NTSTATUS)0xC0000225; }
    return IndirectSyscall::Invoke(ssn, Gadget(), argc, (ULONG_PTR)args...);
}

static bool EqualNoCase(const std::string& a, const char* b) {
    size_t n = std::strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; ++i) {
        char x = a[i]; if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        char y = b[i]; if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

static ULONG_PTR ParseHexOrDec(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    if (s.rfind("$in:", 0) == 0) {
        auto& cs = ChainState::Instance();
        std::string k = s.substr(4);
        if (cs.HasVar(k)) return cs.GetVar(k);
        HANDLE h = cs.GetHandle(k);
        if (h) return (ULONG_PTR)h;
        return def;
    }
    return std::strtoull(s.c_str(), nullptr, 0);
}

static DWORD ParseTid(const std::string& s, DWORD def = 0) {
    if (s.empty()) return def;
    if (s.rfind("$in:", 0) == 0) {
        auto& cs = ChainState::Instance();
        return (DWORD)cs.GetVar(s.substr(4), def);
    }
    return (DWORD)std::strtoul(s.c_str(), nullptr, 0);
}

static std::string GetOutName(const std::vector<std::string>& r, size_t idx) {
    if (idx >= r.size()) return {};
    const auto& x = r[idx];
    if (x.rfind("$out:", 0) == 0) return x.substr(5);
    return {};
}

// ============================================================
// ResolveThreadHandleInput - TID / $self / $cur / 0x.. / $in: cozumle
// ============================================================
HANDLE ResolveThreadHandleInput(PVOID gadget, const std::string& s,
                                ACCESS_MASK access, bool* opened) {
    if (opened) *opened = false;
    if (s.empty()) return nullptr;

    if (EqualNoCase(s, "$self") || EqualNoCase(s, "$cur") ||
        EqualNoCase(s, "cur")   || EqualNoCase(s, "self")) {
        return GetCurrentThread();
    }

    if (s.rfind("$in:", 0) == 0) {
        return ChainState::Instance().GetHandle(s.substr(4));
    }

    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        return (HANDLE)std::strtoull(s.c_str(), nullptr, 0);
    }

    // decimal TID -> NtOpenThread
    DWORD tid = (DWORD)std::strtoul(s.c_str(), nullptr, 0);
    if (!tid) return nullptr;

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } cid =
        { nullptr, (HANDLE)(ULONG_PTR)tid };
    HANDLE h = nullptr;
    NTSTATUS st = IndirectSyscall::Invoke(
        SSN("NtOpenThread"), gadget, 4,
        (ULONG_PTR)&h, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
    if (st != 0 || !h) {
        std::cout << "  [!] NtOpenThread(tid=" << tid << ") basarisiz st=0x"
                  << std::hex << (ULONG)st << std::dec
                  << " (" << NtStatusName(st) << ")\n";
        return nullptr;
    }
    if (opened) *opened = true;
    return h;
}

static void CloseIf(bool opened, HANDLE h) {
    if (opened && h) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

static void MaybeStoreHandle(const std::vector<std::string>& r, size_t idx,
                             HANDLE h, bool owned) {
    std::string n = GetOutName(r, idx);
    if (!n.empty() && h) ChainState::Instance().StoreHandle(n, h, owned);
}

// ============================================================
// 1) NtCreateThreadEx - remote thread (pid, startAddr, arg?, susp01?, $out?)
// ============================================================
static void h_CreateThreadEx(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] pid ve startAddr gerek\n"; return; }
    DWORD pid = ParseTid(r[0]);
    ULONG_PTR addr = ParseHexOrDec(r[1]);
    ULONG_PTR arg  = r.size() > 2 ? ParseHexOrDec(r[2]) : 0;
    BOOLEAN susp   = (r.size() > 3 && (r[3] == "1" || EqualNoCase(r[3], "s"))) ? TRUE : FALSE;

    // pid -> hProc
    bool opOp = false;
    HANDLE hProc = ProcessHandlers::ResolveProcessHandleInput(
        Gadget(), std::to_string(pid),
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
        PROCESS_VM_WRITE | PROCESS_VM_READ, &opOp);
    if (!hProc) return;

    HANDLE hThread = nullptr;
    NTSTATUS st = Inv("NtCreateThreadEx", 11,
        (ULONG_PTR)&hThread, (ULONG_PTR)THREAD_ALL_ACCESS, (ULONG_PTR)0,
        (ULONG_PTR)hProc, (ULONG_PTR)addr, (ULONG_PTR)arg,
        (ULONG_PTR)susp, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0);
    PrintStatus(st, "NtCreateThreadEx");
    if (st == 0 && hThread) {
        std::cout << "  [+] hThread=0x" << std::hex << (ULONG_PTR)hThread << std::dec << "\n";
        MaybeStoreHandle(r, 4, hThread, true);
    }
    if (opOp) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// ============================================================
// 2) NtOpenThread - (tid, access?, $out?)
// ============================================================
static void h_OpenThread(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid gerek\n"; return; }
    DWORD tid = ParseTid(r[0]);
    ACCESS_MASK acc = (ACCESS_MASK)(r.size() > 1 ? ParseHexOrDec(r[1], THREAD_ALL_ACCESS) : THREAD_ALL_ACCESS);
    if (!acc) acc = THREAD_ALL_ACCESS;

    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } cid = { nullptr, (HANDLE)(ULONG_PTR)tid };
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtOpenThread", 4,
        (ULONG_PTR)&h, (ULONG_PTR)acc, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
    PrintStatus(st, "NtOpenThread");
    if (st == 0 && h) {
        std::cout << "  [+] hThread=0x" << std::hex << (ULONG_PTR)h << std::dec << "\n";
        MaybeStoreHandle(r, 2, h, true);
    }
}

// ============================================================
// 3) NtTerminateThread (tid|$in, exitCode?)
// ============================================================
static void h_Terminate(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid|$in:h gerek\n"; return; }
    NTSTATUS exitC = r.size() > 1 ? (NTSTATUS)ParseHexOrDec(r[1], 0) : 0;
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_TERMINATE, &op);
    if (!h) return;
    NTSTATUS st = Inv("NtTerminateThread", 2, (ULONG_PTR)h, (ULONG_PTR)exitC);
    PrintStatus(st, "NtTerminateThread");
    CloseIf(op, h);
}

// ============================================================
// 4-5) NtSuspendThread / NtResumeThread (tid|$in)
// ============================================================
static void h_SuspendOrResume(const std::vector<std::string>& r, const char* fn) {
    if (r.empty()) { std::cout << "  [!] tid|$in:h gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SUSPEND_RESUME, &op);
    if (!h) return;
    ULONG prev = 0;
    NTSTATUS st = Inv(fn, 2, (ULONG_PTR)h, (ULONG_PTR)&prev);
    PrintStatus(st, fn);
    if (st == 0) std::cout << "  prevSuspendCount=" << prev << "\n";
    CloseIf(op, h);
}
static void h_Suspend(const std::vector<std::string>& r) { h_SuspendOrResume(r, "NtSuspendThread"); }
static void h_Resume (const std::vector<std::string>& r) { h_SuspendOrResume(r, "NtResumeThread"); }

// 6) NtAlertThread
static void h_Alert(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid|$in:h gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SUSPEND_RESUME, &op);
    if (!h) return;
    NTSTATUS st = Inv("NtAlertThread", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtAlertThread");
    CloseIf(op, h);
}

// 7) NtAlertResumeThread
static void h_AlertResume(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid|$in:h gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SUSPEND_RESUME, &op);
    if (!h) return;
    ULONG prev = 0;
    NTSTATUS st = Inv("NtAlertResumeThread", 2, (ULONG_PTR)h, (ULONG_PTR)&prev);
    PrintStatus(st, "NtAlertResumeThread");
    if (st == 0) std::cout << "  prevSuspendCount=" << prev << "\n";
    CloseIf(op, h);
}

// 8) NtTestAlert - kendi thread (parametresiz)
static void h_TestAlert(const std::vector<std::string>&) {
    NTSTATUS st = Inv("NtTestAlert", 0);
    PrintStatus(st, "NtTestAlert");
}

// ============================================================
// 9-10) NtGetContextThread / NtSetContextThread (tid|$in)
// ============================================================
static void h_GetContext(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid|$in:h gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_GET_CONTEXT, &op);
    if (!h) return;
    CONTEXT ctx = {}; ctx.ContextFlags = CONTEXT_FULL | CONTEXT_INTEGER | CONTEXT_CONTROL;
    NTSTATUS st = Inv("NtGetContextThread", 2, (ULONG_PTR)h, (ULONG_PTR)&ctx);
    PrintStatus(st, "NtGetContextThread");
    if (st == 0) {
#ifdef _M_X64
        std::cout << std::hex
            << "    Rip=0x" << ctx.Rip << "\n"
            << "    Rsp=0x" << ctx.Rsp << "\n"
            << "    Rbp=0x" << ctx.Rbp << "\n"
            << "    Rax=0x" << ctx.Rax << " Rbx=0x" << ctx.Rbx
            << " Rcx=0x" << ctx.Rcx << " Rdx=0x" << ctx.Rdx << "\n"
            << std::dec;
#endif
    }
    CloseIf(op, h);
}

static void h_SetContext(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid|$in:h gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, &op);
    if (!h) return;
    CONTEXT ctx = {}; ctx.ContextFlags = CONTEXT_FULL | CONTEXT_INTEGER | CONTEXT_CONTROL;
    NTSTATUS st = Inv("NtGetContextThread", 2, (ULONG_PTR)h, (ULONG_PTR)&ctx);
    if (st == 0) {
        st = Inv("NtSetContextThread", 2, (ULONG_PTR)h, (ULONG_PTR)&ctx);
        PrintStatus(st, "NtSetContextThread (echo)");
    } else PrintStatus(st, "NtGetContextThread (pre)");
    CloseIf(op, h);
}

// ============================================================
// 11) NtQueueApcThread (tid|$in, apcAddr, arg1?, arg2?, arg3?)
// ============================================================
static void h_QueueApc(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] tid ve apcAddr gerek\n"; return; }
    ULONG_PTR a1 = r.size() > 2 ? ParseHexOrDec(r[2]) : 0;
    ULONG_PTR a2 = r.size() > 3 ? ParseHexOrDec(r[3]) : 0;
    ULONG_PTR a3 = r.size() > 4 ? ParseHexOrDec(r[4]) : 0;
    ULONG_PTR apcAddr = ParseHexOrDec(r[1]);
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_CONTEXT, &op);
    if (!h) return;
    NTSTATUS st = Inv("NtQueueApcThread", 5, (ULONG_PTR)h, apcAddr, a1, a2, a3);
    PrintStatus(st, "NtQueueApcThread");
    CloseIf(op, h);
}

// 12) NtQueueApcThreadEx (tid|$in, reserved=0, apcAddr, a1?, a2?, a3?)
static void h_QueueApcEx(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] tid ve apcAddr gerek\n"; return; }
    ULONG_PTR apcAddr = ParseHexOrDec(r[1]);
    ULONG_PTR a1 = r.size() > 2 ? ParseHexOrDec(r[2]) : 0;
    ULONG_PTR a2 = r.size() > 3 ? ParseHexOrDec(r[3]) : 0;
    ULONG_PTR a3 = r.size() > 4 ? ParseHexOrDec(r[4]) : 0;
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_CONTEXT, &op);
    if (!h) return;
    NTSTATUS st = Inv("NtQueueApcThreadEx", 6, (ULONG_PTR)h, (ULONG_PTR)0,
                      apcAddr, a1, a2, a3);
    PrintStatus(st, "NtQueueApcThreadEx");
    CloseIf(op, h);
}

// ============================================================
// Query Information Thread yardimcisi
// ============================================================
static void QueryGeneric(HANDLE h, ULONG cls, const char* label, size_t sz = 0x200) {
    std::vector<BYTE> buf(sz, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationThread", 5,
        (ULONG_PTR)h, (ULONG_PTR)cls, (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, label);
    if (st == 0 && rl) PrintHexdump(buf.data(), rl, label);
}

// 13) ThreadBasicInformation
static void h_QIT_Basic(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid|$in gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (!h) return;
    TBI_FULL tbi = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationThread", 5,
        (ULONG_PTR)h, (ULONG_PTR)T_ThreadBasicInformation,
        (ULONG_PTR)&tbi, (ULONG_PTR)sizeof(tbi), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(ThreadBasicInformation)");
    if (st == 0) {
        std::cout << std::hex
            << "    ExitStatus     = 0x" << (ULONG)tbi.ExitStatus << "\n"
            << "    TebBaseAddress = 0x" << (ULONG_PTR)tbi.TebBaseAddress << "\n"
            << "    ClientId       = PID:" << std::dec << (ULONG_PTR)tbi.ClientId.UniqueProcess
            << " TID:" << (ULONG_PTR)tbi.ClientId.UniqueThread << "\n"
            << std::hex
            << "    AffinityMask   = 0x" << tbi.AffinityMask << "\n"
            << std::dec
            << "    Priority       = " << tbi.Priority << "\n"
            << "    BasePriority   = " << tbi.BasePriority << "\n";
        ChainState::Instance().StoreVar("teb", (ULONG_PTR)tbi.TebBaseAddress);
    }
    CloseIf(op, h);
}

// 14) ThreadTimes
static void h_QIT_Times(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] tid|$in gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (!h) return;
    THREAD_TIMES tt = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationThread", 5,
        (ULONG_PTR)h, (ULONG_PTR)T_ThreadTimes,
        (ULONG_PTR)&tt, (ULONG_PTR)sizeof(tt), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(ThreadTimes)");
    if (st == 0) {
        std::cout << std::hex
            << "    CreateTime = 0x" << tt.CreateTime.QuadPart << "\n"
            << "    ExitTime   = 0x" << tt.ExitTime.QuadPart   << "\n"
            << "    KernelTime = 0x" << tt.KernelTime.QuadPart << "\n"
            << "    UserTime   = 0x" << tt.UserTime.QuadPart   << "\n"
            << std::dec;
    }
    CloseIf(op, h);
}

// Kisa QIT handler'lari (DWORD/ULONG_PTR donen)
static void QueryScalar(HANDLE h, ULONG cls, const char* label, bool asHex = true) {
    ULONG_PTR v = 0; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationThread", 5,
        (ULONG_PTR)h, (ULONG_PTR)cls, (ULONG_PTR)&v, (ULONG_PTR)sizeof(v), (ULONG_PTR)&rl);
    PrintStatus(st, label);
    if (st == 0) {
        if (asHex) std::cout << "    deger = 0x" << std::hex << v << std::dec << "\n";
        else       std::cout << "    deger = " << (LONG_PTR)v << "\n";
    }
}

// 15) ThreadPriority (base)
static void h_QIT_Priority(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (h) { QueryScalar(h, T_ThreadBasePriority, "QIT(BasePriority)", false); CloseIf(op, h); }
}
// 16) ThreadQuerySetWin32StartAddress
static void h_QIT_StartAddr(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (h) { QueryScalar(h, T_ThreadQuerySetWin32StartAddress, "QIT(Win32StartAddress)"); CloseIf(op, h); }
}
// 17) ThreadIdealProcessor
static void h_QIT_Ideal(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (h) { QueryScalar(h, T_ThreadIdealProcessor, "QIT(IdealProcessor)", false); CloseIf(op, h); }
}
// 18) ThreadHideFromDebugger
static void h_QIT_Hide(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (h) { QueryScalar(h, T_ThreadHideFromDebugger, "QIT(HideFromDebugger)", false); CloseIf(op, h); }
}
// 19) ThreadIsIoPending
static void h_QIT_IoPending(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (h) { QueryScalar(h, T_ThreadIsIoPending, "QIT(IsIoPending)", false); CloseIf(op, h); }
}
// 20) ThreadLastSystemCall
static void h_QIT_LastSyscall(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (h) { QueryGeneric(h, T_ThreadLastSystemCall, "QIT(LastSystemCall)", 0x40); CloseIf(op, h); }
}
// 21) ThreadSuspendCount
static void h_QIT_SuspendCount(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (h) { QueryScalar(h, T_ThreadSuspendCount, "QIT(SuspendCount)", false); CloseIf(op, h); }
}
// 22) Generic QIT (classNum)
static void h_QIT_Generic(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] tid, classNum gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_LIMITED_INFORMATION, &op);
    if (!h) return;
    ULONG cls = (ULONG)ParseHexOrDec(r[1]);
    char lbl[64]; std::snprintf(lbl, sizeof(lbl), "QIT(class=%lu)", cls);
    QueryGeneric(h, cls, lbl);
    CloseIf(op, h);
}

// ============================================================
// Set Information Thread yardimcilari
// ============================================================
static void SetScalar(HANDLE h, ULONG cls, ULONG_PTR val, const char* label, size_t sz = sizeof(ULONG_PTR)) {
    NTSTATUS st = Inv("NtSetInformationThread", 4,
        (ULONG_PTR)h, (ULONG_PTR)cls, (ULONG_PTR)&val, (ULONG_PTR)sz);
    PrintStatus(st, label);
}

// 23) SIT Priority (hex veya decimal)
static void h_SIT_Priority(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] tid, priority gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_INFORMATION, &op);
    if (!h) return;
    LONG pri = (LONG)ParseHexOrDec(r[1]);
    SetScalar(h, T_ThreadPriority, (ULONG_PTR)pri, "SIT(Priority)", sizeof(LONG));
    CloseIf(op, h);
}
// 24) SIT BasePriority
static void h_SIT_Base(const std::vector<std::string>& r) {
    if (r.size() < 2) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_INFORMATION, &op);
    if (!h) return;
    LONG pri = (LONG)ParseHexOrDec(r[1]);
    SetScalar(h, T_ThreadBasePriority, (ULONG_PTR)pri, "SIT(BasePriority)", sizeof(LONG));
    CloseIf(op, h);
}
// 25) SIT AffinityMask
static void h_SIT_Affinity(const std::vector<std::string>& r) {
    if (r.size() < 2) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_LIMITED_INFORMATION, &op);
    if (!h) return;
    ULONG_PTR m = ParseHexOrDec(r[1], 1);
    SetScalar(h, T_ThreadAffinityMask, m, "SIT(AffinityMask)");
    CloseIf(op, h);
}
// 26) SIT IdealProcessor
static void h_SIT_Ideal(const std::vector<std::string>& r) {
    if (r.size() < 2) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_LIMITED_INFORMATION, &op);
    if (!h) return;
    ULONG p = (ULONG)ParseHexOrDec(r[1]);
    SetScalar(h, T_ThreadIdealProcessor, (ULONG_PTR)p, "SIT(IdealProcessor)", sizeof(ULONG));
    CloseIf(op, h);
}
// 27) SIT HideFromDebugger (parametresiz, value gereksiz ama size=0)
static void h_SIT_Hide(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_INFORMATION, &op);
    if (!h) return;
    NTSTATUS st = Inv("NtSetInformationThread", 4,
        (ULONG_PTR)h, (ULONG_PTR)T_ThreadHideFromDebugger, (ULONG_PTR)nullptr, (ULONG_PTR)0);
    PrintStatus(st, "SIT(HideFromDebugger)");
    CloseIf(op, h);
}
// 28) SIT BreakOnTermination (0|1)
static void h_SIT_BreakTerm(const std::vector<std::string>& r) {
    if (r.size() < 2) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_INFORMATION, &op);
    if (!h) return;
    ULONG v = (ULONG)ParseHexOrDec(r[1]);
    SetScalar(h, T_ThreadBreakOnTermination, (ULONG_PTR)v, "SIT(BreakOnTermination)", sizeof(ULONG));
    CloseIf(op, h);
}
// 29) SIT Generic (classNum, hexValue)
static void h_SIT_Generic(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] tid, classNum, hexVal gerek\n"; return; }
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_SET_INFORMATION, &op);
    if (!h) return;
    ULONG cls = (ULONG)ParseHexOrDec(r[1]);
    ULONG_PTR v = ParseHexOrDec(r[2]);
    char lbl[64]; std::snprintf(lbl, sizeof(lbl), "SIT(class=%lu)", cls);
    SetScalar(h, cls, v, lbl);
    CloseIf(op, h);
}

// ============================================================
// 30) NtDelayExecution (ms, alertable?)
// ============================================================
static void h_Delay(const std::vector<std::string>& r) {
    LONGLONG ms = r.empty() ? 100 : (LONGLONG)ParseHexOrDec(r[0], 100);
    BOOLEAN alert = (r.size() > 1 && (r[1] == "1" || EqualNoCase(r[1], "a"))) ? TRUE : FALSE;
    LARGE_INTEGER t; t.QuadPart = -(ms * 10000LL); // negative = relative, 100ns birim
    NTSTATUS st = Inv("NtDelayExecution", 2, (ULONG_PTR)alert, (ULONG_PTR)&t);
    PrintStatus(st, "NtDelayExecution");
}
// 31) NtYieldExecution
static void h_Yield(const std::vector<std::string>&) {
    NTSTATUS st = Inv("NtYieldExecution", 0);
    PrintStatus(st, "NtYieldExecution");
}
// 32) NtImpersonateThread (serverTid|$in, clientTid|$in)
static void h_Impersonate(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] serverTid, clientTid gerek\n"; return; }
    bool o1 = false, o2 = false;
    HANDLE hS = ResolveThreadHandleInput(Gadget(), r[0], THREAD_IMPERSONATE, &o1);
    HANDLE hC = ResolveThreadHandleInput(Gadget(), r[1], THREAD_DIRECT_IMPERSONATION, &o2);
    if (!hS || !hC) { CloseIf(o1, hS); CloseIf(o2, hC); return; }
    // SECURITY_QUALITY_OF_SERVICE
    struct SQOS { ULONG Length; ULONG ImpersonationLevel; UCHAR ContextTrackingMode; UCHAR EffectiveOnly; };
    SQOS sqos = { sizeof(SQOS), 2 /*SecurityImpersonation*/, 1, FALSE };
    NTSTATUS st = Inv("NtImpersonateThread", 3, (ULONG_PTR)hS, (ULONG_PTR)hC, (ULONG_PTR)&sqos);
    PrintStatus(st, "NtImpersonateThread");
    CloseIf(o1, hS); CloseIf(o2, hC);
}
// 33) NtOpenThreadToken (tid|$in, access?, openAsSelf01?, $out?)
static void h_OpenToken(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_INFORMATION, &op);
    if (!h) return;
    ACCESS_MASK acc = (ACCESS_MASK)(r.size() > 1 ? ParseHexOrDec(r[1], TOKEN_QUERY) : TOKEN_QUERY);
    BOOLEAN asSelf = (r.size() > 2 && (r[2] == "1")) ? TRUE : FALSE;
    HANDLE hTok = nullptr;
    NTSTATUS st = Inv("NtOpenThreadToken", 4, (ULONG_PTR)h, (ULONG_PTR)acc, (ULONG_PTR)asSelf, (ULONG_PTR)&hTok);
    PrintStatus(st, "NtOpenThreadToken");
    if (st == 0 && hTok) {
        std::cout << "  [+] hTok=0x" << std::hex << (ULONG_PTR)hTok << std::dec << "\n";
        MaybeStoreHandle(r, 3, hTok, true);
    }
    CloseIf(op, h);
}
// 34) NtOpenThreadTokenEx (tid|$in, access?, openAsSelf01?, attr?, $out?)
static void h_OpenTokenEx(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_QUERY_INFORMATION, &op);
    if (!h) return;
    ACCESS_MASK acc = (ACCESS_MASK)(r.size() > 1 ? ParseHexOrDec(r[1], TOKEN_QUERY) : TOKEN_QUERY);
    BOOLEAN asSelf = (r.size() > 2 && (r[2] == "1")) ? TRUE : FALSE;
    ULONG attr = r.size() > 3 ? (ULONG)ParseHexOrDec(r[3]) : 0;
    HANDLE hTok = nullptr;
    NTSTATUS st = Inv("NtOpenThreadTokenEx", 5,
        (ULONG_PTR)h, (ULONG_PTR)acc, (ULONG_PTR)asSelf, (ULONG_PTR)attr, (ULONG_PTR)&hTok);
    PrintStatus(st, "NtOpenThreadTokenEx");
    if (st == 0 && hTok) {
        std::cout << "  [+] hTok=0x" << std::hex << (ULONG_PTR)hTok << std::dec << "\n";
        MaybeStoreHandle(r, 4, hTok, true);
    }
    CloseIf(op, h);
}

// 35) NtWaitForSingleObject - thread handle icin (tid|$in, timeoutMs?)
static void h_Wait(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], SYNCHRONIZE, &op);
    if (!h) return;
    LARGE_INTEGER t; LARGE_INTEGER* pt = nullptr;
    if (r.size() > 1) {
        t.QuadPart = -((LONGLONG)ParseHexOrDec(r[1], 1000) * 10000LL);
        pt = &t;
    }
    NTSTATUS st = Inv("NtWaitForSingleObject", 3,
        (ULONG_PTR)h, (ULONG_PTR)FALSE, (ULONG_PTR)pt);
    PrintStatus(st, "NtWaitForSingleObject(thread)");
    CloseIf(op, h);
}

// 36) NtSignalAndWaitForSingleObject (sigH, waitH, alert?, timeoutMs?)
static void h_SignalWait(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    bool o1 = false, o2 = false;
    HANDLE hS = ResolveThreadHandleInput(Gadget(), r[0], SYNCHRONIZE, &o1);
    HANDLE hW = ResolveThreadHandleInput(Gadget(), r[1], SYNCHRONIZE, &o2);
    if (!hS || !hW) { CloseIf(o1, hS); CloseIf(o2, hW); return; }
    BOOLEAN alert = (r.size() > 2 && r[2] == "1") ? TRUE : FALSE;
    LARGE_INTEGER t; LARGE_INTEGER* pt = nullptr;
    if (r.size() > 3) { t.QuadPart = -((LONGLONG)ParseHexOrDec(r[3], 1000) * 10000LL); pt = &t; }
    NTSTATUS st = Inv("NtSignalAndWaitForSingleObject", 4,
        (ULONG_PTR)hS, (ULONG_PTR)hW, (ULONG_PTR)alert, (ULONG_PTR)pt);
    PrintStatus(st, "NtSignalAndWaitForSingleObject");
    CloseIf(o1, hS); CloseIf(o2, hW);
}

// 37) NtCreateThreadStateChange (Win11) - (tid|$in, _, $out?)
static void h_TSC_Create(const std::vector<std::string>& r) {
    if (r.empty()) return; bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[0], THREAD_ALL_ACCESS, &op);
    if (!h) return;
    HANDLE hChg = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    NTSTATUS st = Inv("NtCreateThreadStateChange", 6,
        (ULONG_PTR)&hChg, (ULONG_PTR)THREAD_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0);
    PrintStatus(st, "NtCreateThreadStateChange");
    if (st == 0 && hChg) {
        std::cout << "  [+] hChg=0x" << std::hex << (ULONG_PTR)hChg << std::dec << "\n";
        MaybeStoreHandle(r, 2, hChg, true);
    }
    CloseIf(op, h);
}

// 38) NtChangeThreadState ($in:chg, tid|$in:h, action)
static void h_TSC_Change(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] chg, tid, action gerek\n"; return; }
    HANDLE hChg = ChainState::Instance().GetHandle(
        r[0].rfind("$in:", 0) == 0 ? r[0].substr(4) : r[0]);
    if (!hChg) hChg = (HANDLE)ParseHexOrDec(r[0]);
    bool op = false;
    HANDLE h = ResolveThreadHandleInput(Gadget(), r[1], THREAD_ALL_ACCESS, &op);
    if (!h) return;
    ULONG action = (ULONG)ParseHexOrDec(r[2]);
    NTSTATUS st = Inv("NtChangeThreadState", 6,
        (ULONG_PTR)hChg, (ULONG_PTR)h, (ULONG_PTR)action,
        (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0);
    PrintStatus(st, "NtChangeThreadState");
    CloseIf(op, h);
}

// 39) FULL SNAPSHOT
static void h_FullSnapshot(const std::vector<std::string>& r) {
    if (r.empty()) return;
    std::cout << "  ================================================\n";
    std::cout << "  FULL THREAD SNAPSHOT (QIT 13-21) \n";
    std::cout << "  ================================================\n";
    h_QIT_Basic(r);
    h_QIT_Times(r);
    h_QIT_Priority(r);
    h_QIT_StartAddr(r);
    h_QIT_Ideal(r);
    h_QIT_SuspendCount(r);
    h_QIT_Hide(r);
    h_QIT_IoPending(r);
    std::cout << "  ================================================\n";
}

// 40) Chain Dump / Release / ReleaseAll
static void h_ChainDump(const std::vector<std::string>&) { ChainState::Instance().DumpAll(); }
static void h_ChainReleaseAll(const std::vector<std::string>&) { ChainState::Instance().CloseAll(Gadget()); }
static void h_ChainRelease(const std::vector<std::string>& r) {
    if (r.empty()) return;
    ChainState::Instance().ReleaseHandle(r[0], Gadget());
}

// ============================================================
// Dispatcher
// ============================================================
void Dispatch(Menu* /*menu*/, const std::string& api,
              const std::vector<std::string>& r) {
    if      (api == "CUSTOM_TX_CREATE_THREAD_EX")  h_CreateThreadEx(r);
    else if (api == "CUSTOM_TX_OPEN")              h_OpenThread(r);
    else if (api == "CUSTOM_TX_TERMINATE")         h_Terminate(r);
    else if (api == "CUSTOM_TX_SUSPEND")           h_Suspend(r);
    else if (api == "CUSTOM_TX_RESUME")            h_Resume(r);
    else if (api == "CUSTOM_TX_ALERT")             h_Alert(r);
    else if (api == "CUSTOM_TX_ALERT_RESUME")      h_AlertResume(r);
    else if (api == "CUSTOM_TX_TEST_ALERT")        h_TestAlert(r);
    else if (api == "CUSTOM_TX_GET_CONTEXT")       h_GetContext(r);
    else if (api == "CUSTOM_TX_SET_CONTEXT")       h_SetContext(r);
    else if (api == "CUSTOM_TX_QUEUE_APC")         h_QueueApc(r);
    else if (api == "CUSTOM_TX_QUEUE_APC_EX")      h_QueueApcEx(r);
    else if (api == "CUSTOM_TX_QIT_BASIC")         h_QIT_Basic(r);
    else if (api == "CUSTOM_TX_QIT_TIMES")         h_QIT_Times(r);
    else if (api == "CUSTOM_TX_QIT_PRIORITY")      h_QIT_Priority(r);
    else if (api == "CUSTOM_TX_QIT_START_ADDR")    h_QIT_StartAddr(r);
    else if (api == "CUSTOM_TX_QIT_IDEAL")         h_QIT_Ideal(r);
    else if (api == "CUSTOM_TX_QIT_HIDE_DBG")      h_QIT_Hide(r);
    else if (api == "CUSTOM_TX_QIT_IO_PENDING")    h_QIT_IoPending(r);
    else if (api == "CUSTOM_TX_QIT_LAST_SYSCALL")  h_QIT_LastSyscall(r);
    else if (api == "CUSTOM_TX_QIT_SUSPEND_CNT")   h_QIT_SuspendCount(r);
    else if (api == "CUSTOM_TX_QIT_GENERIC")       h_QIT_Generic(r);
    else if (api == "CUSTOM_TX_SIT_PRIORITY")      h_SIT_Priority(r);
    else if (api == "CUSTOM_TX_SIT_BASE")          h_SIT_Base(r);
    else if (api == "CUSTOM_TX_SIT_AFFINITY")      h_SIT_Affinity(r);
    else if (api == "CUSTOM_TX_SIT_IDEAL")         h_SIT_Ideal(r);
    else if (api == "CUSTOM_TX_SIT_HIDE_DBG")      h_SIT_Hide(r);
    else if (api == "CUSTOM_TX_SIT_BREAK_TERM")    h_SIT_BreakTerm(r);
    else if (api == "CUSTOM_TX_SIT_GENERIC")       h_SIT_Generic(r);
    else if (api == "CUSTOM_TX_DELAY")             h_Delay(r);
    else if (api == "CUSTOM_TX_YIELD")             h_Yield(r);
    else if (api == "CUSTOM_TX_IMPERSONATE")       h_Impersonate(r);
    else if (api == "CUSTOM_TX_OPEN_TOKEN")        h_OpenToken(r);
    else if (api == "CUSTOM_TX_OPEN_TOKEN_EX")     h_OpenTokenEx(r);
    else if (api == "CUSTOM_TX_WAIT")              h_Wait(r);
    else if (api == "CUSTOM_TX_SIGNAL_WAIT")       h_SignalWait(r);
    else if (api == "CUSTOM_TX_TSC_CREATE")        h_TSC_Create(r);
    else if (api == "CUSTOM_TX_TSC_CHANGE")        h_TSC_Change(r);
    else if (api == "CUSTOM_TX_FULL_SNAPSHOT")     h_FullSnapshot(r);
    else if (api == "CUSTOM_TX_CHAIN_DUMP")        h_ChainDump(r);
    else if (api == "CUSTOM_TX_CHAIN_RELEASE_ALL") h_ChainReleaseAll(r);
    else if (api == "CUSTOM_TX_CHAIN_RELEASE")     h_ChainRelease(r);
    else std::cout << "  [!] Bilinmeyen thread handler: " << api << "\n";
}

} // namespace SyscallLab::ThreadHandlers
