// JobHandlers.cpp - 16 handler - by Eren Taha Akkus
#include "JobHandlers.hpp"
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

#ifndef JOB_OBJECT_ALL_ACCESS
#define JOB_OBJECT_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3F)
#endif
#ifndef PROCESS_ALL_ACCESS
#define PROCESS_ALL_ACCESS 0x1FFFFF
#endif

enum : ULONG {
    JC_BasicAccountingInformation = 1,
    JC_BasicLimitInformation = 2,
    JC_BasicProcessIdList = 3,
    JC_BasicUIRestrictions = 4,
    JC_SecurityLimitInformation = 5,
    JC_ExtendedLimitInformation = 9,
    JC_CpuRateControlInformation = 15,
    JC_NetRateControlInformation = 32,
};

namespace SyscallLab::JobHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;
using ProcessHandlers::ResolveProcessHandleInput;

static PVOID Gadget() { return SyscallResolver::Instance().GetSyscallGadget(); }
static DWORD SSN(const char* n) { return SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS Inv(const char* name, int argc, A... args) {
    DWORD ssn = SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi\n"; return (NTSTATUS)0xC0000225; }
    return IndirectSyscall::Invoke(ssn, Gadget(), argc, (ULONG_PTR)args...);
}

static bool EqNC(const std::string& a, const char* b) {
    size_t n = std::strlen(b); if (a.size() != n) return false;
    for (size_t i=0;i<n;++i) {
        char x=a[i]; if(x>='A'&&x<='Z') x=(char)(x-'A'+'a');
        char y=b[i]; if(y>='A'&&y<='Z') y=(char)(y-'A'+'a');
        if(x!=y) return false;
    } return true;
}

static ULONG_PTR ParseVal(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    if (s.rfind("$in:",0)==0) {
        auto& cs = ChainState::Instance();
        std::string k = s.substr(4);
        if (cs.HasVar(k)) return cs.GetVar(k);
        HANDLE h = cs.GetHandle(k);
        if (h) return (ULONG_PTR)h;
        return def;
    }
    return std::strtoull(s.c_str(), nullptr, 0);
}

static std::string OutName(const std::vector<std::string>& r, size_t i) {
    if (i >= r.size()) return {};
    if (r[i].rfind("$out:",0)==0) return r[i].substr(5);
    return {};
}
static void StoreH(const std::vector<std::string>& r, size_t i, HANDLE h) {
    auto n = OutName(r, i); if (!n.empty() && h) ChainState::Instance().StoreHandle(n, h, true);
}
static HANDLE ResolveH(const std::string& s) {
    if (s.rfind("$in:",0)==0) return ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)ParseVal(s);
}

static std::wstring Utf8W(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

struct Oa {
    UNICODE_STRING us; OBJECT_ATTRIBUTES oa; std::wstring w;
    void InitNamed(const std::string& name) {
        if (name.empty()) {
            InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr); return;
        }
        w = L"\\BaseNamedObjects\\" + Utf8W(name);
        us.Buffer = (PWSTR)w.c_str();
        us.Length = (USHORT)(w.size() * sizeof(wchar_t));
        us.MaximumLength = us.Length + sizeof(wchar_t);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    }
};

static HANDLE OpenPid(const std::string& s, ACCESS_MASK acc, bool* opened) {
    *opened = false;
    if (s.empty()||s=="0"||EqNC(s,"$self")||EqNC(s,"cur"))
        return GetCurrentProcess();
    return ResolveProcessHandleInput(Gadget(), s, acc, opened);
}

// 1) NtCreateJobObject
static void h_Create(const std::vector<std::string>& r) {
    Oa oa; oa.InitNamed(r.size()>0?r[0]:"");
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtCreateJobObject", 3,
        (ULONG_PTR)&h, (ULONG_PTR)JOB_OBJECT_ALL_ACCESS, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtCreateJobObject");
    if (st==0 && h) { std::cout << "  hJob=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 1, h); }
}

// 2) NtOpenJobObject
static void h_Open(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.InitNamed(r[0]);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtOpenJobObject", 3,
        (ULONG_PTR)&h, (ULONG_PTR)JOB_OBJECT_ALL_ACCESS, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtOpenJobObject");
    if (st==0 && h) { std::cout << "  hJob=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 1, h); }
}

// 3) NtAssignProcessToJobObject
static void h_Assign(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    bool op = false;
    HANDLE hProc = OpenPid(r[1], PROCESS_ALL_ACCESS, &op);
    if (!hProc) return;
    NTSTATUS st = Inv("NtAssignProcessToJobObject", 2, (ULONG_PTR)hJob, (ULONG_PTR)hProc);
    PrintStatus(st, "NtAssignProcessToJobObject");
    if (op) Inv("NtClose",1,(ULONG_PTR)hProc);
}

// 4) NtTerminateJobObject
static void h_Terminate(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    NTSTATUS exitC = (NTSTATUS)ParseVal(r.size()>1?r[1]:"0", 0);
    NTSTATUS st = Inv("NtTerminateJobObject", 2, (ULONG_PTR)hJob, (ULONG_PTR)exitC);
    PrintStatus(st, "NtTerminateJobObject");
}

// 5) NtIsProcessInJob
static void h_IsIn(const std::vector<std::string>& r) {
    bool op = false;
    HANDLE hProc = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!hProc) return;
    HANDLE hJob = r.size()>1 ? ResolveH(r[1]) : nullptr;
    NTSTATUS st = Inv("NtIsProcessInJob", 2, (ULONG_PTR)hProc, (ULONG_PTR)hJob);
    PrintStatus(st, "NtIsProcessInJob");
    std::cout << "  -> " << (st == 1 ? "EVET (bu job'da)" : st == 0 ? "HAYIR" : "HATA") << "\n";
    if (op) Inv("NtClose",1,(ULONG_PTR)hProc);
}

// 6) Query - BasicAccounting
static void h_QueryAcc(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ai = {};
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationJobObject", 5,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_BasicAccountingInformation,
        (ULONG_PTR)&ai, (ULONG_PTR)sizeof(ai), (ULONG_PTR)&rl);
    PrintStatus(st, "QIJ(BasicAccounting)");
    if (st==0) {
        std::cout << "    TotalUserTime      = " << ai.TotalUserTime.QuadPart << "\n";
        std::cout << "    TotalKernelTime    = " << ai.TotalKernelTime.QuadPart << "\n";
        std::cout << "    TotalPageFaults    = " << ai.TotalPageFaultCount << "\n";
        std::cout << "    TotalProcesses     = " << ai.TotalProcesses << "\n";
        std::cout << "    ActiveProcesses    = " << ai.ActiveProcesses << "\n";
        std::cout << "    TotalTerminated    = " << ai.TotalTerminatedProcesses << "\n";
    }
}

// 7) Query - BasicLimit
static void h_QueryLimit(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    JOBOBJECT_BASIC_LIMIT_INFORMATION li = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationJobObject", 5,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_BasicLimitInformation,
        (ULONG_PTR)&li, (ULONG_PTR)sizeof(li), (ULONG_PTR)&rl);
    PrintStatus(st, "QIJ(BasicLimit)");
    if (st==0) {
        std::cout << "    LimitFlags         = 0x" << std::hex << li.LimitFlags << std::dec << "\n";
        std::cout << "    ActiveProcessLimit = " << li.ActiveProcessLimit << "\n";
        std::cout << "    PriorityClass      = " << li.PriorityClass << "\n";
    }
}

// 8) Query - ProcessIdList (job'daki PID'ler)
static void h_QueryPids(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    std::vector<BYTE> buf(0x1000, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationJobObject", 5,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_BasicProcessIdList,
        (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, "QIJ(ProcessIdList)");
    if (st==0) {
        struct { ULONG NumberOfAssignedProcesses; ULONG NumberOfProcessIdsInList; ULONG_PTR ProcessIdList[1]; } *p =
            (decltype(p))buf.data();
        std::cout << "    " << p->NumberOfAssignedProcesses << " atanmis, "
                  << p->NumberOfProcessIdsInList << " listede:\n";
        for (ULONG i=0; i<p->NumberOfProcessIdsInList && i<32; ++i)
            std::cout << "      PID " << p->ProcessIdList[i] << "\n";
    }
}

// 9) Query - ExtendedLimit
static void h_QueryExt(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ei = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationJobObject", 5,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_ExtendedLimitInformation,
        (ULONG_PTR)&ei, (ULONG_PTR)sizeof(ei), (ULONG_PTR)&rl);
    PrintStatus(st, "QIJ(ExtendedLimit)");
    if (st==0) {
        std::cout << "    JobMemoryLimit   = " << ei.JobMemoryLimit << "\n";
        std::cout << "    ProcessMemLimit  = " << ei.ProcessMemoryLimit << "\n";
        std::cout << "    PeakJobMemUsed   = " << ei.PeakJobMemoryUsed << "\n";
    }
}

// 10) Generic Query
static void h_QueryGeneric(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    ULONG cls = (ULONG)ParseVal(r[1]);
    std::vector<BYTE> buf(0x400, 0); ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationJobObject", 5,
        (ULONG_PTR)hJob, (ULONG_PTR)cls,
        (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    char lbl[32]; std::snprintf(lbl, sizeof(lbl), "QIJ(class=%lu)", cls);
    PrintStatus(st, lbl);
    if (st==0 && rl) PrintHexdump(buf.data(), rl, lbl);
}

// 11) Set - BasicLimit (ActiveProcessLimit)
static void h_SetProcLimit(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    ULONG limit = (ULONG)ParseVal(r[1]);
    JOBOBJECT_BASIC_LIMIT_INFORMATION li = {};
    li.LimitFlags = 0x8 /*JOB_OBJECT_LIMIT_ACTIVE_PROCESS*/;
    li.ActiveProcessLimit = limit;
    NTSTATUS st = Inv("NtSetInformationJobObject", 4,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_BasicLimitInformation,
        (ULONG_PTR)&li, (ULONG_PTR)sizeof(li));
    PrintStatus(st, "SIJ(ActiveProcessLimit)");
}

// 12) Set - KillOnJobClose
static void h_SetKillOnClose(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ei = {};
    ei.BasicLimitInformation.LimitFlags = 0x2000 /*JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE*/;
    NTSTATUS st = Inv("NtSetInformationJobObject", 4,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_ExtendedLimitInformation,
        (ULONG_PTR)&ei, (ULONG_PTR)sizeof(ei));
    PrintStatus(st, "SIJ(KillOnJobClose)");
}

// 13) Set - SilentBreakaway (process kendi job'tan ayrilabilsin)
static void h_SetBreakaway(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    JOBOBJECT_BASIC_LIMIT_INFORMATION li = {};
    li.LimitFlags = 0x1000 /*JOB_OBJECT_LIMIT_BREAKAWAY_OK*/;
    NTSTATUS st = Inv("NtSetInformationJobObject", 4,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_BasicLimitInformation,
        (ULONG_PTR)&li, (ULONG_PTR)sizeof(li));
    PrintStatus(st, "SIJ(Breakaway)");
}

// 14) Set - Generic
static void h_SetGeneric(const std::vector<std::string>& r) {
    if (r.size() < 3) return;
    HANDLE hJob = ResolveH(r[0]); if (!hJob) return;
    ULONG cls = (ULONG)ParseVal(r[1]);
    std::vector<BYTE> d;
    std::string s;
    for (char c : r[2]) if (c!=' '&&c!=','&&c!='\t') s.push_back(c);
    for (size_t i=0; i+1<s.size(); i+=2) {
        char b[3]={s[i],s[i+1],0};
        d.push_back((BYTE)std::strtoul(b, nullptr, 16));
    }
    NTSTATUS st = Inv("NtSetInformationJobObject", 4,
        (ULONG_PTR)hJob, (ULONG_PTR)cls, (ULONG_PTR)d.data(), (ULONG_PTR)d.size());
    char lbl[32]; std::snprintf(lbl, sizeof(lbl), "SIJ(class=%lu)", cls);
    PrintStatus(st, lbl);
}

// 15) NtClose
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveH(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), Gadget());
}

// 16) YUKSEK SEVIYE: Job olustur + kill-on-close + process ekle - tek adim
static void h_Quarantine(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid gerek\n"; return; }
    HANDLE hJob = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    NTSTATUS st = Inv("NtCreateJobObject", 3,
        (ULONG_PTR)&hJob, (ULONG_PTR)JOB_OBJECT_ALL_ACCESS, (ULONG_PTR)&oa);
    if (st != 0) { PrintStatus(st, "Quarantine:Create"); return; }
    // KillOnClose
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ei = {};
    ei.BasicLimitInformation.LimitFlags = 0x2000;
    Inv("NtSetInformationJobObject", 4,
        (ULONG_PTR)hJob, (ULONG_PTR)JC_ExtendedLimitInformation,
        (ULONG_PTR)&ei, (ULONG_PTR)sizeof(ei));
    // Assign
    bool op = false;
    HANDLE hProc = OpenPid(r[0], PROCESS_ALL_ACCESS, &op);
    if (!hProc) { Inv("NtClose",1,(ULONG_PTR)hJob); return; }
    st = Inv("NtAssignProcessToJobObject", 2, (ULONG_PTR)hJob, (ULONG_PTR)hProc);
    PrintStatus(st, "Quarantine:Assign");
    if (st == 0) {
        std::cout << "  [+] PID " << r[0] << " quarantine job'ina alindi\n";
        if (r.size() > 1 && r[1].rfind("$out:",0)==0)
            ChainState::Instance().StoreHandle(r[1].substr(5), hJob, true);
        else {
            std::cout << "  [i] hJob kapatinca process de olecek (kill-on-close)\n";
        }
    }
    if (op) Inv("NtClose",1,(ULONG_PTR)hProc);
}

// ============================================================
void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_JX_CREATE")        h_Create(r);
    else if (api == "CUSTOM_JX_OPEN")          h_Open(r);
    else if (api == "CUSTOM_JX_ASSIGN")        h_Assign(r);
    else if (api == "CUSTOM_JX_TERMINATE")     h_Terminate(r);
    else if (api == "CUSTOM_JX_IS_IN")         h_IsIn(r);
    else if (api == "CUSTOM_JX_Q_ACC")         h_QueryAcc(r);
    else if (api == "CUSTOM_JX_Q_LIMIT")       h_QueryLimit(r);
    else if (api == "CUSTOM_JX_Q_PIDS")        h_QueryPids(r);
    else if (api == "CUSTOM_JX_Q_EXT")         h_QueryExt(r);
    else if (api == "CUSTOM_JX_Q_GENERIC")     h_QueryGeneric(r);
    else if (api == "CUSTOM_JX_S_PROC_LIMIT")  h_SetProcLimit(r);
    else if (api == "CUSTOM_JX_S_KILL_ON_CLS") h_SetKillOnClose(r);
    else if (api == "CUSTOM_JX_S_BREAKAWAY")   h_SetBreakaway(r);
    else if (api == "CUSTOM_JX_S_GENERIC")     h_SetGeneric(r);
    else if (api == "CUSTOM_JX_CLOSE")         h_Close(r);
    else if (api == "CUSTOM_JX_QUARANTINE")    h_Quarantine(r);
    else std::cout << "  [!] Bilinmeyen job handler: " << api << "\n";
}

} // namespace
