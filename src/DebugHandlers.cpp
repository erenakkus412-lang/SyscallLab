// DebugHandlers.cpp - 18 handler - by Eren Taha Akkus
#include "DebugHandlers.hpp"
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

#ifndef DEBUG_ALL_ACCESS
#define DEBUG_ALL_ACCESS 0x1F000F
#endif

namespace SyscallLab::DebugHandlers {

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

static HANDLE OpenPid(const std::string& s, ACCESS_MASK acc, bool* opened) {
    *opened = false;
    if (s.empty()||s=="0"||EqNC(s,"$self")||EqNC(s,"cur"))
        return GetCurrentProcess();
    return ResolveProcessHandleInput(Gadget(), s, acc, opened);
}

// 1) NtCreateDebugObject
static void h_CreateDbg(const std::vector<std::string>& r) {
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    ULONG flags = (ULONG)ParseVal(r.size()>0?r[0]:"1", 1 /*KillOnClose*/);
    NTSTATUS st = Inv("NtCreateDebugObject", 4,
        (ULONG_PTR)&h, (ULONG_PTR)DEBUG_ALL_ACCESS, (ULONG_PTR)&oa, (ULONG_PTR)flags);
    PrintStatus(st, "NtCreateDebugObject");
    if (st==0 && h) {
        std::cout << "  hDbg = 0x" << std::hex << (ULONG_PTR)h << std::dec << "\n";
        StoreH(r, 1, h);
    }
}

// 2) NtDebugActiveProcess
static void h_DebugActive(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] pid, hDbg gerek\n"; return; }
    bool op = false;
    HANDLE hProc = OpenPid(r[0], PROCESS_ALL_ACCESS, &op);
    if (!hProc) return;
    HANDLE hDbg = ResolveH(r[1]);
    NTSTATUS st = Inv("NtDebugActiveProcess", 2, (ULONG_PTR)hProc, (ULONG_PTR)hDbg);
    PrintStatus(st, "NtDebugActiveProcess");
    if (op) Inv("NtClose", 1, (ULONG_PTR)hProc);
}

// 3) NtRemoveProcessDebug
static void h_RemoveDebug(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    bool op = false;
    HANDLE hProc = OpenPid(r[0], PROCESS_ALL_ACCESS, &op);
    if (!hProc) return;
    HANDLE hDbg = ResolveH(r[1]);
    NTSTATUS st = Inv("NtRemoveProcessDebug", 2, (ULONG_PTR)hProc, (ULONG_PTR)hDbg);
    PrintStatus(st, "NtRemoveProcessDebug");
    if (op) Inv("NtClose", 1, (ULONG_PTR)hProc);
}

// 4) NtWaitForDebugEvent (ms)
static void h_WaitEvent(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hDbg = ResolveH(r[0]); if (!hDbg) return;
    LARGE_INTEGER t; LARGE_INTEGER* pt = nullptr;
    if (r.size() > 1) { t.QuadPart = -((LONGLONG)ParseVal(r[1], 1000) * 10000LL); pt = &t; }
    BYTE buf[0x100] = {};
    NTSTATUS st = Inv("NtWaitForDebugEvent", 4,
        (ULONG_PTR)hDbg, (ULONG_PTR)FALSE, (ULONG_PTR)pt, (ULONG_PTR)buf);
    PrintStatus(st, "NtWaitForDebugEvent");
    if (st==0) PrintHexdump(buf, 0x60, "DbgEvent");
}

// 5) NtDebugContinue (hDbg, pid, tid, status)
static void h_Continue(const std::vector<std::string>& r) {
    if (r.size() < 4) return;
    HANDLE hDbg = ResolveH(r[0]); if (!hDbg) return;
    struct { HANDLE P; HANDLE T; } cid = {
        (HANDLE)(ULONG_PTR)ParseVal(r[1]), (HANDLE)(ULONG_PTR)ParseVal(r[2]) };
    NTSTATUS cont = (NTSTATUS)ParseVal(r[3]);
    NTSTATUS st = Inv("NtDebugContinue", 3, (ULONG_PTR)hDbg, (ULONG_PTR)&cid, (ULONG_PTR)cont);
    PrintStatus(st, "NtDebugContinue");
}

// 6) NtSetInformationDebugObject (KillOnClose ayarla)
static void h_SetInfoDbg(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hDbg = ResolveH(r[0]); if (!hDbg) return;
    ULONG kill = (ULONG)ParseVal(r.size()>1?r[1]:"1", 1);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtSetInformationDebugObject", 5,
        (ULONG_PTR)hDbg, (ULONG_PTR)0 /*DebugObjectFlags*/, (ULONG_PTR)&kill,
        (ULONG_PTR)sizeof(kill), (ULONG_PTR)&iosb);
    PrintStatus(st, "NtSetInformationDebugObject");
}

// 7) NtSetDebugFilterState (component, level, state)
static void h_SetFilter(const std::vector<std::string>& r) {
    if (r.size() < 3) return;
    ULONG comp = (ULONG)ParseVal(r[0]);
    ULONG lvl = (ULONG)ParseVal(r[1]);
    BOOLEAN state = (r[2]=="1") ? TRUE : FALSE;
    NTSTATUS st = Inv("NtSetDebugFilterState", 3, (ULONG_PTR)comp, (ULONG_PTR)lvl, (ULONG_PTR)state);
    PrintStatus(st, "NtSetDebugFilterState");
}

// 8) NtQueryDebugFilterState
static void h_QueryFilter(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    ULONG comp = (ULONG)ParseVal(r[0]);
    ULONG lvl = (ULONG)ParseVal(r[1]);
    NTSTATUS st = Inv("NtQueryDebugFilterState", 2, (ULONG_PTR)comp, (ULONG_PTR)lvl);
    std::cout << "  state = " << (st == 1 ? "AKTIF" : st == 0 ? "KAPALI" : "HATA")
              << "  (0x" << std::hex << (ULONG)st << std::dec << ")\n";
}

// 9) DbgUiConnectToDbg (su an ActionEngine icin olmasin - sadece Nt Connect)
// 10) NtRegisterThreadTerminatePort
static void h_RegThreadTerm(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveH(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtRegisterThreadTerminatePort", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtRegisterThreadTerminatePort");
}

// 11) YUKSEK SEVIYE: Debug acma zinciri (CreateDbgObj + Attach)
static void h_Attach(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] pid gerek\n"; return; }
    HANDLE hDbg = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    NTSTATUS st = Inv("NtCreateDebugObject", 4,
        (ULONG_PTR)&hDbg, (ULONG_PTR)DEBUG_ALL_ACCESS, (ULONG_PTR)&oa, (ULONG_PTR)1);
    if (st != 0) { PrintStatus(st, "Attach:CreateDbg"); return; }
    bool op = false;
    HANDLE hProc = OpenPid(r[0], PROCESS_ALL_ACCESS, &op);
    if (!hProc) { Inv("NtClose",1,(ULONG_PTR)hDbg); return; }
    st = Inv("NtDebugActiveProcess", 2, (ULONG_PTR)hProc, (ULONG_PTR)hDbg);
    PrintStatus(st, "Attach:DebugActive");
    if (st == 0) {
        std::cout << "  [+] hDbg = 0x" << std::hex << (ULONG_PTR)hDbg << std::dec << "\n";
        if (r.size() > 1 && r[1].rfind("$out:",0)==0)
            ChainState::Instance().StoreHandle(r[1].substr(5), hDbg, true);
    } else {
        Inv("NtClose",1,(ULONG_PTR)hDbg);
    }
    if (op) Inv("NtClose",1,(ULONG_PTR)hProc);
}

// 12) YUKSEK SEVIYE: Detach
static void h_Detach(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] pid, hDbg gerek\n"; return; }
    bool op = false;
    HANDLE hProc = OpenPid(r[0], PROCESS_ALL_ACCESS, &op); if (!hProc) return;
    HANDLE hDbg = ResolveH(r[1]);
    NTSTATUS st = Inv("NtRemoveProcessDebug", 2, (ULONG_PTR)hProc, (ULONG_PTR)hDbg);
    PrintStatus(st, "Detach");
    if (op) Inv("NtClose",1,(ULONG_PTR)hProc);
}

// 13) NtClose (dbg)
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveH(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), Gadget());
}

// 14) NtTestAlert
static void h_TestAlert(const std::vector<std::string>&) {
    NTSTATUS st = Inv("NtTestAlert", 0);
    PrintStatus(st, "NtTestAlert");
}

// 15) NtQueryInformationProcess(ProcessDebugPort) - debug port adresi
static void h_QueryDbgPort(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    HANDLE port = nullptr; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)7 /*ProcessDebugPort*/, (ULONG_PTR)&port,
        (ULONG_PTR)sizeof(port), (ULONG_PTR)&rl);
    PrintStatus(st, "QIP(DebugPort)");
    if (st == 0) std::cout << "    DebugPort = 0x" << std::hex << (ULONG_PTR)port << std::dec
                           << (port ? "  (debuglaniyor!)" : "  (yok)") << "\n";
    if (op) Inv("NtClose",1,(ULONG_PTR)h);
}

// 16) NtQueryInformationProcess(ProcessDebugObjectHandle)
static void h_QueryDbgObj(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    HANDLE dbg = nullptr; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)30 /*ProcessDebugObjectHandle*/, (ULONG_PTR)&dbg,
        (ULONG_PTR)sizeof(dbg), (ULONG_PTR)&rl);
    PrintStatus(st, "QIP(DebugObjectHandle)");
    if (st == 0) std::cout << "    DebugObj = 0x" << std::hex << (ULONG_PTR)dbg << std::dec << "\n";
    if (op) Inv("NtClose",1,(ULONG_PTR)h);
}

// 17) NtQueryInformationProcess(ProcessDebugFlags) - 0 = debug'siz olusturuldu
static void h_QueryDbgFlags(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    ULONG flags = 0, rl = 0;
    NTSTATUS st = Inv("NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)31 /*ProcessDebugFlags*/, (ULONG_PTR)&flags,
        (ULONG_PTR)sizeof(flags), (ULONG_PTR)&rl);
    PrintStatus(st, "QIP(DebugFlags)");
    if (st == 0) std::cout << "    Flags = 0x" << std::hex << flags << std::dec
                           << (flags==0 ? "  (debug inherit=0; attached possible)" : "") << "\n";
    if (op) Inv("NtClose",1,(ULONG_PTR)h);
}

// 18) FULL SCAN - sistemdeki debug ediliyor olan surecleri bul
static void h_DbgScan(const std::vector<std::string>& r) {
    int cap = (int)ParseVal(r.size()>0?r[0]:"20", 20);
    for (int pid = 4; pid < 100000 && cap > 0; pid += 4) {
        bool op = false;
        char p[16]; std::snprintf(p, sizeof(p), "%d", pid);
        HANDLE h = OpenPid(p, PROCESS_QUERY_INFORMATION, &op);
        if (!h) continue;
        HANDLE port = nullptr; ULONG rl = 0;
        NTSTATUS st = Inv("NtQueryInformationProcess", 5,
            (ULONG_PTR)h, (ULONG_PTR)7, (ULONG_PTR)&port, (ULONG_PTR)sizeof(port), (ULONG_PTR)&rl);
        if (st == 0 && port) {
            std::cout << "  [DBG] PID " << pid << " debug ediliyor (port=0x"
                      << std::hex << (ULONG_PTR)port << std::dec << ")\n";
            --cap;
        }
        if (op) Inv("NtClose",1,(ULONG_PTR)h);
    }
}

// ============================================================
void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_DX_CREATE")        h_CreateDbg(r);
    else if (api == "CUSTOM_DX_ACTIVE")        h_DebugActive(r);
    else if (api == "CUSTOM_DX_REMOVE")        h_RemoveDebug(r);
    else if (api == "CUSTOM_DX_WAIT")          h_WaitEvent(r);
    else if (api == "CUSTOM_DX_CONTINUE")      h_Continue(r);
    else if (api == "CUSTOM_DX_SET_INFO")      h_SetInfoDbg(r);
    else if (api == "CUSTOM_DX_SET_FILTER")    h_SetFilter(r);
    else if (api == "CUSTOM_DX_QUERY_FILTER")  h_QueryFilter(r);
    else if (api == "CUSTOM_DX_REG_TERM")      h_RegThreadTerm(r);
    else if (api == "CUSTOM_DX_ATTACH")        h_Attach(r);
    else if (api == "CUSTOM_DX_DETACH")        h_Detach(r);
    else if (api == "CUSTOM_DX_CLOSE")         h_Close(r);
    else if (api == "CUSTOM_DX_TEST_ALERT")    h_TestAlert(r);
    else if (api == "CUSTOM_DX_Q_DBG_PORT")    h_QueryDbgPort(r);
    else if (api == "CUSTOM_DX_Q_DBG_OBJ")     h_QueryDbgObj(r);
    else if (api == "CUSTOM_DX_Q_DBG_FLAGS")   h_QueryDbgFlags(r);
    else if (api == "CUSTOM_DX_SCAN")          h_DbgScan(r);
    else std::cout << "  [!] Bilinmeyen debug handler: " << api << "\n";
}

} // namespace
