// ============================================================
// SyncHandlers.cpp - Senkronizasyon & IPC - 22 handler
// by Eren Taha Akkus
// ============================================================
#include "SyncHandlers.hpp"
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

#ifndef EVENT_ALL_ACCESS
#define EVENT_ALL_ACCESS 0x1F0003
#endif
#ifndef MUTANT_ALL_ACCESS
#define MUTANT_ALL_ACCESS 0x1F0001
#endif
#ifndef SEMAPHORE_ALL_ACCESS
#define SEMAPHORE_ALL_ACCESS 0x1F0003
#endif
#ifndef TIMER_ALL_ACCESS
#define TIMER_ALL_ACCESS 0x1F0003
#endif
#ifndef SYNCHRONIZE
#define SYNCHRONIZE 0x00100000L
#endif

namespace SyscallLab::SyncHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;

static PVOID Gadget() { return SyscallResolver::Instance().GetSyscallGadget(); }
static DWORD SSN(const char* n) { return SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS Inv(const char* name, int argc, A... args) {
    DWORD ssn = SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi\n"; return (NTSTATUS)0xC0000225; }
    return IndirectSyscall::Invoke(ssn, Gadget(), argc, (ULONG_PTR)args...);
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

static std::wstring Utf8W(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

// Named ise \BaseNamedObjects\<name>, degilse nullptr OA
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

static HANDLE ResolveHandle(const std::string& s) {
    if (s.rfind("$in:",0)==0) return ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)ParseVal(s);
}

// ============================================================
// EVENT
// ============================================================
// 1) NtCreateEvent - (name?, type?, initial?, $out)
static void h_EvCreate(const std::vector<std::string>& r) {
    Oa oa; oa.InitNamed(r.size()>0?r[0]:"");
    ULONG type = (ULONG)ParseVal(r.size()>1?r[1]:"1", 1 /*SynchronizationEvent*/);
    BOOLEAN init = (r.size()>2 && r[2]=="1") ? TRUE : FALSE;
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtCreateEvent", 5,
        (ULONG_PTR)&h, (ULONG_PTR)EVENT_ALL_ACCESS, (ULONG_PTR)&oa.oa,
        (ULONG_PTR)type, (ULONG_PTR)init);
    PrintStatus(st, "NtCreateEvent");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 3, h); }
}
// 2) NtOpenEvent
static void h_EvOpen(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.InitNamed(r[0]);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtOpenEvent", 3,
        (ULONG_PTR)&h, (ULONG_PTR)EVENT_ALL_ACCESS, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtOpenEvent");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 1, h); }
}
// 3) NtSetEvent
static void h_EvSet(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    ULONG prev = 0;
    NTSTATUS st = Inv("NtSetEvent", 2, (ULONG_PTR)h, (ULONG_PTR)&prev);
    PrintStatus(st, "NtSetEvent");
    if (st==0) std::cout << "  prev state = " << prev << "\n";
}
// 4) NtResetEvent
static void h_EvReset(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    ULONG prev = 0;
    NTSTATUS st = Inv("NtResetEvent", 2, (ULONG_PTR)h, (ULONG_PTR)&prev);
    PrintStatus(st, "NtResetEvent");
}
// 5) NtPulseEvent
static void h_EvPulse(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    ULONG prev = 0;
    NTSTATUS st = Inv("NtPulseEvent", 2, (ULONG_PTR)h, (ULONG_PTR)&prev);
    PrintStatus(st, "NtPulseEvent");
}
// 6) NtQueryEvent
static void h_EvQuery(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    struct { ULONG Type; LONG State; } ei = {};
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryEvent", 5,
        (ULONG_PTR)h, (ULONG_PTR)0 /*EventBasicInformation*/,
        (ULONG_PTR)&ei, (ULONG_PTR)sizeof(ei), (ULONG_PTR)&rl);
    PrintStatus(st, "NtQueryEvent");
    if (st==0) std::cout << "  Type=" << ei.Type << "  State=" << ei.State << "\n";
}

// ============================================================
// MUTANT (Mutex)
// ============================================================
// 7) NtCreateMutant
static void h_MxCreate(const std::vector<std::string>& r) {
    Oa oa; oa.InitNamed(r.size()>0?r[0]:"");
    BOOLEAN init = (r.size()>1 && r[1]=="1") ? TRUE : FALSE;
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtCreateMutant", 4,
        (ULONG_PTR)&h, (ULONG_PTR)MUTANT_ALL_ACCESS, (ULONG_PTR)&oa.oa, (ULONG_PTR)init);
    PrintStatus(st, "NtCreateMutant");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 2, h); }
}
// 8) NtOpenMutant
static void h_MxOpen(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.InitNamed(r[0]);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtOpenMutant", 3,
        (ULONG_PTR)&h, (ULONG_PTR)MUTANT_ALL_ACCESS, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtOpenMutant");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 1, h); }
}
// 9) NtReleaseMutant
static void h_MxRelease(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    ULONG prev = 0;
    NTSTATUS st = Inv("NtReleaseMutant", 2, (ULONG_PTR)h, (ULONG_PTR)&prev);
    PrintStatus(st, "NtReleaseMutant");
    if (st==0) std::cout << "  prevCount = " << prev << "\n";
}

// ============================================================
// SEMAPHORE
// ============================================================
// 10) NtCreateSemaphore
static void h_SmCreate(const std::vector<std::string>& r) {
    Oa oa; oa.InitNamed(r.size()>0?r[0]:"");
    LONG initC = (LONG)ParseVal(r.size()>1?r[1]:"0", 0);
    LONG maxC  = (LONG)ParseVal(r.size()>2?r[2]:"1", 1);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtCreateSemaphore", 5,
        (ULONG_PTR)&h, (ULONG_PTR)SEMAPHORE_ALL_ACCESS, (ULONG_PTR)&oa.oa,
        (ULONG_PTR)initC, (ULONG_PTR)maxC);
    PrintStatus(st, "NtCreateSemaphore");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 3, h); }
}
// 11) NtOpenSemaphore
static void h_SmOpen(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.InitNamed(r[0]);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtOpenSemaphore", 3,
        (ULONG_PTR)&h, (ULONG_PTR)SEMAPHORE_ALL_ACCESS, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtOpenSemaphore");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 1, h); }
}
// 12) NtReleaseSemaphore
static void h_SmRelease(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    LONG n = (LONG)ParseVal(r.size()>1?r[1]:"1", 1);
    LONG prev = 0;
    NTSTATUS st = Inv("NtReleaseSemaphore", 3, (ULONG_PTR)h, (ULONG_PTR)n, (ULONG_PTR)&prev);
    PrintStatus(st, "NtReleaseSemaphore");
    if (st==0) std::cout << "  prevCount = " << prev << "\n";
}

// ============================================================
// TIMER
// ============================================================
// 13) NtCreateTimer
static void h_TmCreate(const std::vector<std::string>& r) {
    Oa oa; oa.InitNamed(r.size()>0?r[0]:"");
    ULONG type = (ULONG)ParseVal(r.size()>1?r[1]:"1", 1 /*SynchronizationTimer*/);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtCreateTimer", 4,
        (ULONG_PTR)&h, (ULONG_PTR)TIMER_ALL_ACCESS, (ULONG_PTR)&oa.oa, (ULONG_PTR)type);
    PrintStatus(st, "NtCreateTimer");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 2, h); }
}
// 14) NtOpenTimer
static void h_TmOpen(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.InitNamed(r[0]);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtOpenTimer", 3,
        (ULONG_PTR)&h, (ULONG_PTR)TIMER_ALL_ACCESS, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtOpenTimer");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 1, h); }
}
// 15) NtSetTimer (ms baslangic + periodMs)
static void h_TmSet(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    LARGE_INTEGER due;
    due.QuadPart = -((LONGLONG)ParseVal(r.size()>1?r[1]:"1000", 1000) * 10000LL);
    LONG period = (LONG)ParseVal(r.size()>2?r[2]:"0", 0);
    BOOLEAN prev = FALSE;
    NTSTATUS st = Inv("NtSetTimer", 7,
        (ULONG_PTR)h, (ULONG_PTR)&due, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr,
        (ULONG_PTR)FALSE, (ULONG_PTR)period, (ULONG_PTR)&prev);
    PrintStatus(st, "NtSetTimer");
}
// 16) NtCancelTimer
static void h_TmCancel(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    BOOLEAN prev = FALSE;
    NTSTATUS st = Inv("NtCancelTimer", 2, (ULONG_PTR)h, (ULONG_PTR)&prev);
    PrintStatus(st, "NtCancelTimer");
}

// ============================================================
// WAIT
// ============================================================
// 17) NtWaitForSingleObject (handle, timeoutMs?)
static void h_WaitOne(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    LARGE_INTEGER t; LARGE_INTEGER* pt = nullptr;
    if (r.size()>1) { t.QuadPart = -((LONGLONG)ParseVal(r[1], 1000) * 10000LL); pt = &t; }
    NTSTATUS st = Inv("NtWaitForSingleObject", 3,
        (ULONG_PTR)h, (ULONG_PTR)FALSE, (ULONG_PTR)pt);
    PrintStatus(st, "NtWaitForSingleObject");
}

// 18) NtWaitForMultipleObjects (handle1, handle2, ..., allOrAny, timeoutMs)
static void h_WaitMulti(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] En az 2 arg: handle, [handle,...], allOrAny\n"; return; }
    std::vector<HANDLE> hs;
    for (size_t i=0; i+1<r.size(); ++i) {
        HANDLE h = ResolveHandle(r[i]);
        if (h) hs.push_back(h);
    }
    if (hs.empty()) { std::cout << "  [!] Handle yok\n"; return; }
    // Son 2 arg: allOrAny, timeout
    ULONG mode = (ULONG)ParseVal(r[r.size()-1], 1 /*WaitAny*/);
    NTSTATUS st = Inv("NtWaitForMultipleObjects", 5,
        (ULONG_PTR)hs.size(), (ULONG_PTR)hs.data(),
        (ULONG_PTR)mode, (ULONG_PTR)FALSE, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtWaitForMultipleObjects");
}

// ============================================================
// IO COMPLETION
// ============================================================
// 19) NtCreateIoCompletion
static void h_IoCreate(const std::vector<std::string>& r) {
    Oa oa; oa.InitNamed(r.size()>0?r[0]:"");
    ULONG cpu = (ULONG)ParseVal(r.size()>1?r[1]:"0", 0);
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtCreateIoCompletion", 4,
        (ULONG_PTR)&h, (ULONG_PTR)0x1F0003, (ULONG_PTR)&oa.oa, (ULONG_PTR)cpu);
    PrintStatus(st, "NtCreateIoCompletion");
    if (st==0 && h) { std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; StoreH(r, 2, h); }
}

// 20) NtClose (generic)
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), Gadget());
}

// 21) NtQueryObject (handle bilgisi)
static void h_QObj(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveHandle(r[0]); if (!h) return;
    BYTE buf[0x200] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryObject", 5,
        (ULONG_PTR)h, (ULONG_PTR)0 /*ObjectBasicInformation*/,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtQueryObject(Basic)");
    if (st==0) PrintHexdump(buf, rl, "Obj");
}

// 22) NtDuplicateObject (ortak yardimci)
static void h_DupObj(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] srcHandle, targetPid gerek\n"; return; }
    HANDLE hS = ResolveHandle(r[0]); if (!hS) return;
    DWORD tgtPid = (DWORD)ParseVal(r[1]);
    HANDLE hTgtProc = nullptr;
    if (tgtPid) {
        OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
        struct { HANDLE P; HANDLE T; } cid = { (HANDLE)(ULONG_PTR)tgtPid, nullptr };
        Inv("NtOpenProcess", 4, (ULONG_PTR)&hTgtProc, (ULONG_PTR)0x1000 /*DUP*/,
            (ULONG_PTR)&oa, (ULONG_PTR)&cid);
    } else hTgtProc = GetCurrentProcess();
    HANDLE hDst = nullptr;
    NTSTATUS st = Inv("NtDuplicateObject", 7,
        (ULONG_PTR)GetCurrentProcess(), (ULONG_PTR)hS,
        (ULONG_PTR)hTgtProc, (ULONG_PTR)&hDst, (ULONG_PTR)0,
        (ULONG_PTR)0, (ULONG_PTR)0x2 /*DUPLICATE_SAME_ACCESS*/);
    PrintStatus(st, "NtDuplicateObject");
    if (st==0 && hDst) {
        std::cout << "  dstHandle = 0x" << std::hex << (ULONG_PTR)hDst << std::dec << "\n";
        StoreH(r, 2, hDst);
    }
    if (tgtPid && hTgtProc) Inv("NtClose", 1, (ULONG_PTR)hTgtProc);
}

// ============================================================
void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_YX_EV_CREATE")   h_EvCreate(r);
    else if (api == "CUSTOM_YX_EV_OPEN")     h_EvOpen(r);
    else if (api == "CUSTOM_YX_EV_SET")      h_EvSet(r);
    else if (api == "CUSTOM_YX_EV_RESET")    h_EvReset(r);
    else if (api == "CUSTOM_YX_EV_PULSE")    h_EvPulse(r);
    else if (api == "CUSTOM_YX_EV_QUERY")    h_EvQuery(r);
    else if (api == "CUSTOM_YX_MX_CREATE")   h_MxCreate(r);
    else if (api == "CUSTOM_YX_MX_OPEN")     h_MxOpen(r);
    else if (api == "CUSTOM_YX_MX_RELEASE")  h_MxRelease(r);
    else if (api == "CUSTOM_YX_SM_CREATE")   h_SmCreate(r);
    else if (api == "CUSTOM_YX_SM_OPEN")     h_SmOpen(r);
    else if (api == "CUSTOM_YX_SM_RELEASE")  h_SmRelease(r);
    else if (api == "CUSTOM_YX_TM_CREATE")   h_TmCreate(r);
    else if (api == "CUSTOM_YX_TM_OPEN")     h_TmOpen(r);
    else if (api == "CUSTOM_YX_TM_SET")      h_TmSet(r);
    else if (api == "CUSTOM_YX_TM_CANCEL")   h_TmCancel(r);
    else if (api == "CUSTOM_YX_WAIT_ONE")    h_WaitOne(r);
    else if (api == "CUSTOM_YX_WAIT_MULTI")  h_WaitMulti(r);
    else if (api == "CUSTOM_YX_IO_CREATE")   h_IoCreate(r);
    else if (api == "CUSTOM_YX_CLOSE")       h_Close(r);
    else if (api == "CUSTOM_YX_Q_OBJ")       h_QObj(r);
    else if (api == "CUSTOM_YX_DUP_OBJ")     h_DupObj(r);
    else std::cout << "  [!] Bilinmeyen sync handler: " << api << "\n";
}

} // namespace
