// Timer2Handlers.cpp - Timer2 (Win10+) - 6 handler - by Eren Taha Akkus
#include "Timer2Handlers.hpp"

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

[[maybe_unused]] static PVOID _Gadget() { return SyscallLab::SyscallResolver::Instance().GetSyscallGadget(); }
[[maybe_unused]] static DWORD _SSN(const char* n) { return SyscallLab::SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS _Inv(const char* name, int argc, A... args) {
    DWORD ssn = _SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi\n"; return (NTSTATUS)0xC0000225; }
    return SyscallLab::IndirectSyscall::Invoke(ssn, _Gadget(), argc, (ULONG_PTR)args...);
}

static ULONG_PTR _P(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    if (s.rfind("$in:",0)==0) {
        auto& cs = SyscallLab::ProcessHandlers::ChainState::Instance();
        std::string k = s.substr(4);
        if (cs.HasVar(k)) return cs.GetVar(k);
        HANDLE h = cs.GetHandle(k);
        if (h) return (ULONG_PTR)h;
        return def;
    }
    return std::strtoull(s.c_str(), nullptr, 0);
}

[[maybe_unused]] static std::string _OutName(const std::vector<std::string>& r, size_t i) {
    if (i >= r.size()) return {};
    if (r[i].rfind("$out:",0)==0) return r[i].substr(5);
    return {};
}
[[maybe_unused]] static void _StoreH(const std::vector<std::string>& r, size_t i, HANDLE h) {
    auto n = _OutName(r, i);
    if (!n.empty() && h) SyscallLab::ProcessHandlers::ChainState::Instance().StoreHandle(n, h, true);
}
[[maybe_unused]] static HANDLE _ResolveH(const std::string& s) {
    if (s.rfind("$in:",0)==0) return SyscallLab::ProcessHandlers::ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)_P(s);
}

[[maybe_unused]] static std::wstring _Utf8W(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

namespace SyscallLab::Timer2Handlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;

// 1) NtCreateTimer2
static void h_Create(const std::vector<std::string>& r) {
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    ULONG attr = (ULONG)_P(r.size()>0?r[0]:"0", 0);
    ULONG options = (ULONG)_P(r.size()>1?r[1]:"0", 0 /*TIMER_NO_HIGH_RES*/);
    NTSTATUS st = _Inv("NtCreateTimer2", 5,
        (ULONG_PTR)&h, (ULONG_PTR)nullptr, (ULONG_PTR)&oa,
        (ULONG_PTR)attr, (ULONG_PTR)options);
    PrintStatus(st, "NtCreateTimer2");
    if (st==0 && h) {
        std::cout << "  h=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n";
        _StoreH(r, 2, h);
    }
}

// 2) NtSetTimer2 (hDue, dueMs, periodMs, attributes?)
static void h_Set(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    LARGE_INTEGER due;
    due.QuadPart = -((LONGLONG)_P(r.size()>1?r[1]:"1000", 1000) * 10000LL);
    LARGE_INTEGER period;
    period.QuadPart = (LONGLONG)_P(r.size()>2?r[2]:"0", 0) * 10000LL;
    struct T2_PARAM { ULONG Version; ULONG Reserved; PVOID Callback; PVOID CallbackCtx; ULONG WindowLength; ULONG Reserved2[4]; } p = {};
    p.Version = 1;
    NTSTATUS st = _Inv("NtSetTimer2", 4,
        (ULONG_PTR)h, (ULONG_PTR)&due, (ULONG_PTR)&period, (ULONG_PTR)&p);
    PrintStatus(st, "NtSetTimer2");
}

// 3) NtCancelTimer2
static void h_Cancel(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    struct T2_CANCEL { ULONG Version; ULONG Reserved; } c = { 1, 0 };
    NTSTATUS st = _Inv("NtCancelTimer2", 2, (ULONG_PTR)h, (ULONG_PTR)&c);
    PrintStatus(st, "NtCancelTimer2");
}

// 4) NtClose
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    NTSTATUS st = _Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), _Gadget());
}

// 5) NtSetTimerResolution (sistem timer cozunurlugunu ayarla)
static void h_SetRes(const std::vector<std::string>& r) {
    ULONG req = (ULONG)_P(r.size()>0?r[0]:"5000", 5000); // 100ns birim
    BOOLEAN set = (r.size()>1 && r[1]=="0") ? FALSE : TRUE;
    ULONG actual = 0;
    NTSTATUS st = _Inv("NtSetTimerResolution", 3, (ULONG_PTR)req, (ULONG_PTR)set, (ULONG_PTR)&actual);
    PrintStatus(st, "NtSetTimerResolution");
    if (st == 0) std::cout << "    Actual = " << actual << " (100ns)\n";
}

// 6) NtQueryTimerResolution
static void h_QueryRes(const std::vector<std::string>&) {
    ULONG mx = 0, mn = 0, cur = 0;
    NTSTATUS st = _Inv("NtQueryTimerResolution", 3, (ULONG_PTR)&mx, (ULONG_PTR)&mn, (ULONG_PTR)&cur);
    PrintStatus(st, "NtQueryTimerResolution");
    if (st == 0) {
        std::cout << "    Max cozunurluk = " << mx << " (100ns)\n";
        std::cout << "    Min cozunurluk = " << mn << " (100ns)\n";
        std::cout << "    Guncel         = " << cur << " (100ns)   ~" << (cur / 10) << " us\n";
    }
}

void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_T2X_CREATE")       h_Create(r);
    else if (api == "CUSTOM_T2X_SET")          h_Set(r);
    else if (api == "CUSTOM_T2X_CANCEL")       h_Cancel(r);
    else if (api == "CUSTOM_T2X_CLOSE")        h_Close(r);
    else if (api == "CUSTOM_T2X_SET_RES")      h_SetRes(r);
    else if (api == "CUSTOM_T2X_QUERY_RES")    h_QueryRes(r);
    else std::cout << "  [!] Bilinmeyen timer2 handler: " << api << "\n";
}

} // namespace
