// AlpcHandlers.cpp - ALPC (Advanced LPC) - 15 handler - by Eren Taha Akkus
#include "AlpcHandlers.hpp"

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

namespace SyscallLab::AlpcHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;

// ALPC_PORT_ATTRIBUTES minimum
struct ALPC_PORT_ATTR {
    ULONG Flags;
    struct { ULONG Length; ULONG ImpersonationLevel; UCHAR CtxTracking; UCHAR EffOnly; } Qos;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
    ULONG Reserved;
};

struct PORT_MSG {
    union {
        struct { SHORT DataLength; SHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { SHORT Type; SHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    union {
        struct { HANDLE P; HANDLE T; } Cid;
        double DoubleData;
    } u3;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    } u4;
    BYTE Data[0x200];
};

// 1) NtAlpcCreatePort
static void h_CreatePort(const std::vector<std::string>& r) {
    std::wstring w = r.size()>0 ? L"\\RPC Control\\" + _Utf8W(r[0]) : std::wstring();
    UNICODE_STRING us = {};
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    if (!w.empty()) {
        us.Buffer = (PWSTR)w.c_str();
        us.Length = (USHORT)(w.size() * sizeof(wchar_t));
        us.MaximumLength = us.Length + sizeof(wchar_t);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    }
    ALPC_PORT_ATTR pa = {};
    pa.MaxMessageLength = 0x1000;
    pa.Qos.Length = sizeof(pa.Qos); pa.Qos.ImpersonationLevel = 2; pa.Qos.CtxTracking = 1;
    HANDLE h = nullptr;
    NTSTATUS st = _Inv("NtAlpcCreatePort", 3,
        (ULONG_PTR)&h, (ULONG_PTR)&oa, (ULONG_PTR)&pa);
    PrintStatus(st, "NtAlpcCreatePort");
    if (st==0 && h) { std::cout << "  hPort=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; _StoreH(r, 1, h); }
}

// 2) NtAlpcConnectPort
static void h_ConnectPort(const std::vector<std::string>& r) {
    if (r.empty()) return;
    std::wstring w = L"\\RPC Control\\" + _Utf8W(r[0]);
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    ALPC_PORT_ATTR pa = {};
    pa.MaxMessageLength = 0x1000;
    pa.Qos.Length = sizeof(pa.Qos); pa.Qos.ImpersonationLevel = 2;
    HANDLE h = nullptr;
    NTSTATUS st = _Inv("NtAlpcConnectPort", 11,
        (ULONG_PTR)&h, (ULONG_PTR)&us, (ULONG_PTR)nullptr, (ULONG_PTR)&pa,
        (ULONG_PTR)0 /*ALPC_MSGFLG_SYNC_REQUEST*/, (ULONG_PTR)nullptr,
        (ULONG_PTR)nullptr, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr,
        (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtAlpcConnectPort");
    if (st==0 && h) { std::cout << "  hPort=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; _StoreH(r, 1, h); }
}

// 3) NtAlpcSendWaitReceivePort
static void h_SendRecv(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    PORT_MSG send = {};
    send.u1.s1.TotalLength = sizeof(PORT_MSG);
    send.u1.s1.DataLength = 0;
    PORT_MSG recv = {};
    ULONG recvLen = sizeof(recv);
    NTSTATUS st = _Inv("NtAlpcSendWaitReceivePort", 8,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)&send, (ULONG_PTR)nullptr,
        (ULONG_PTR)&recv, (ULONG_PTR)&recvLen, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtAlpcSendWaitReceivePort");
    if (st==0) std::cout << "    recv len = " << recvLen << "\n";
}

// 4) NtAlpcAcceptConnectPort (server tarafi)
static void h_Accept(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hPort = _ResolveH(r[0]); if (!hPort) return;
    HANDLE hConn = nullptr;
    PORT_MSG msg = {};
    msg.u1.s1.TotalLength = sizeof(msg);
    ALPC_PORT_ATTR pa = {};
    pa.MaxMessageLength = 0x1000;
    pa.Qos.Length = sizeof(pa.Qos);
    NTSTATUS st = _Inv("NtAlpcAcceptConnectPort", 9,
        (ULONG_PTR)&hConn, (ULONG_PTR)hPort, (ULONG_PTR)0,
        (ULONG_PTR)nullptr, (ULONG_PTR)&pa, (ULONG_PTR)nullptr,
        (ULONG_PTR)&msg, (ULONG_PTR)nullptr, (ULONG_PTR)TRUE);
    PrintStatus(st, "NtAlpcAcceptConnectPort");
    if (st==0 && hConn) { std::cout << "  hConn=0x"<<std::hex<<(ULONG_PTR)hConn<<std::dec<<"\n"; _StoreH(r, 1, hConn); }
}

// 5) NtAlpcDisconnectPort
static void h_Disconnect(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    NTSTATUS st = _Inv("NtAlpcDisconnectPort", 2, (ULONG_PTR)h, (ULONG_PTR)0);
    PrintStatus(st, "NtAlpcDisconnectPort");
}

// 6) NtAlpcCancelMessage
static void h_Cancel(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    ULONG mid = (ULONG)_P(r.size()>1?r[1]:"0");
    NTSTATUS st = _Inv("NtAlpcCancelMessage", 3, (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)&mid);
    PrintStatus(st, "NtAlpcCancelMessage");
}

// 7) NtAlpcImpersonateClientOfPort
static void h_Impersonate(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    PORT_MSG msg = {}; msg.u1.s1.TotalLength = sizeof(msg);
    NTSTATUS st = _Inv("NtAlpcImpersonateClientOfPort", 3,
        (ULONG_PTR)h, (ULONG_PTR)&msg, (ULONG_PTR)0);
    PrintStatus(st, "NtAlpcImpersonateClientOfPort");
}

// 8) NtAlpcQueryInformation (PortBasicInformation)
static void h_QueryInfo(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    ULONG cls = (ULONG)_P(r.size()>1?r[1]:"0", 0);
    BYTE buf[0x200] = {}; ULONG rl = 0;
    NTSTATUS st = _Inv("NtAlpcQueryInformation", 5,
        (ULONG_PTR)h, (ULONG_PTR)cls, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtAlpcQueryInformation");
    if (st==0 && rl) PrintHexdump(buf, rl, "ALPC Info");
}

// 9) NtAlpcQueryInformationMessage
static void h_QueryMsg(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    PORT_MSG msg = {}; msg.u1.s1.TotalLength = sizeof(msg);
    ULONG cls = (ULONG)_P(r.size()>1?r[1]:"0");
    BYTE buf[0x100] = {}; ULONG rl = 0;
    NTSTATUS st = _Inv("NtAlpcQueryInformationMessage", 6,
        (ULONG_PTR)h, (ULONG_PTR)&msg, (ULONG_PTR)cls,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtAlpcQueryInformationMessage");
    if (st==0 && rl) PrintHexdump(buf, rl, "MsgInfo");
}

// 10) NtAlpcCreatePortSection
static void h_CreateSec(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    SIZE_T size = (SIZE_T)_P(r.size()>1?r[1]:"0x10000", 0x10000);
    HANDLE hSec = nullptr; SIZE_T actual = 0;
    NTSTATUS st = _Inv("NtAlpcCreatePortSection", 6,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)size,
        (ULONG_PTR)&hSec, (ULONG_PTR)&actual);
    PrintStatus(st, "NtAlpcCreatePortSection");
    if (st==0) {
        std::cout << "    hSec=0x"<<std::hex<<(ULONG_PTR)hSec<<" actual=0x"<<actual<<std::dec<<"\n";
        _StoreH(r, 2, hSec);
    }
}

// 11) NtAlpcDeletePortSection
static void h_DelSec(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE hP = _ResolveH(r[0]); if (!hP) return;
    HANDLE hSec = _ResolveH(r[1]); if (!hSec) return;
    NTSTATUS st = _Inv("NtAlpcDeletePortSection", 3, (ULONG_PTR)hP, (ULONG_PTR)0, (ULONG_PTR)hSec);
    PrintStatus(st, "NtAlpcDeletePortSection");
}

// 12) NtAlpcCreateResourceReserve
static void h_ResReserve(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    SIZE_T sz = (SIZE_T)_P(r.size()>1?r[1]:"0x1000", 0x1000);
    HANDLE hR = nullptr;
    NTSTATUS st = _Inv("NtAlpcCreateResourceReserve", 4,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)sz, (ULONG_PTR)&hR);
    PrintStatus(st, "NtAlpcCreateResourceReserve");
    if (st==0 && hR) { std::cout << "  hRes=0x"<<std::hex<<(ULONG_PTR)hR<<std::dec<<"\n"; _StoreH(r, 2, hR); }
}

// 13) NtAlpcOpenSenderProcess
static void h_OpenSender(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    PORT_MSG msg = {}; msg.u1.s1.TotalLength = sizeof(msg);
    HANDLE hProc = nullptr;
    NTSTATUS st = _Inv("NtAlpcOpenSenderProcess", 7,
        (ULONG_PTR)&hProc, (ULONG_PTR)h, (ULONG_PTR)&msg,
        (ULONG_PTR)0, (ULONG_PTR)PROCESS_ALL_ACCESS,
        (ULONG_PTR)nullptr, (ULONG_PTR)0);
    PrintStatus(st, "NtAlpcOpenSenderProcess");
    if (st==0 && hProc) { std::cout << "  hProc=0x"<<std::hex<<(ULONG_PTR)hProc<<std::dec<<"\n"; _StoreH(r, 1, hProc); }
}

// 14) NtClose
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    NTSTATUS st = _Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), _Gadget());
}

// 15) \RPC Control Dizinini Listele
static void h_ListPorts(const std::vector<std::string>& r) {
    std::wstring w = L"\\RPC Control";
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hDir = nullptr;
    NTSTATUS st = _Inv("NtOpenDirectoryObject", 3,
        (ULONG_PTR)&hDir, (ULONG_PTR)0x2, (ULONG_PTR)&oa);
    if (st != 0) { PrintStatus(st, "ListPorts:Open"); return; }
    int cap = (int)_P(r.size()>0?r[0]:"40", 40);
    ULONG ctx = 0; BOOLEAN first = TRUE;
    BYTE buf[0x2000];
    int shown = 0;
    while (shown < cap) {
        std::memset(buf, 0, sizeof(buf));
        ULONG rl = 0;
        st = _Inv("NtQueryDirectoryObject", 7,
            (ULONG_PTR)hDir, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
            (ULONG_PTR)FALSE, (ULONG_PTR)first, (ULONG_PTR)&ctx, (ULONG_PTR)&rl);
        if (st != 0) break;
        first = FALSE;
        struct { UNICODE_STRING Name; UNICODE_STRING Type; } *p = (decltype(p))buf;
        while (p->Name.Length && shown < cap) {
            std::wstring nm(p->Name.Buffer, p->Name.Length / 2);
            std::wstring tp(p->Type.Buffer, p->Type.Length / 2);
            char n[256]; n[0]=0; char t[64]; t[0]=0;
            WideCharToMultiByte(CP_UTF8, 0, nm.c_str(), (int)nm.size(), n, sizeof(n)-1, nullptr, nullptr);
            WideCharToMultiByte(CP_UTF8, 0, tp.c_str(), (int)tp.size(), t, sizeof(t)-1, nullptr, nullptr);
            std::cout << "  [" << t << "]  " << n << "\n";
            ++shown; ++p;
        }
    }
    _Inv("NtClose", 1, (ULONG_PTR)hDir);
    std::cout << "  [i] " << shown << " giris\n";
}

void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_LX_CREATE")        h_CreatePort(r);
    else if (api == "CUSTOM_LX_CONNECT")       h_ConnectPort(r);
    else if (api == "CUSTOM_LX_SEND_RECV")     h_SendRecv(r);
    else if (api == "CUSTOM_LX_ACCEPT")        h_Accept(r);
    else if (api == "CUSTOM_LX_DISCONNECT")    h_Disconnect(r);
    else if (api == "CUSTOM_LX_CANCEL")        h_Cancel(r);
    else if (api == "CUSTOM_LX_IMPERSONATE")   h_Impersonate(r);
    else if (api == "CUSTOM_LX_Q_INFO")        h_QueryInfo(r);
    else if (api == "CUSTOM_LX_Q_MSG")         h_QueryMsg(r);
    else if (api == "CUSTOM_LX_CREATE_SEC")    h_CreateSec(r);
    else if (api == "CUSTOM_LX_DEL_SEC")       h_DelSec(r);
    else if (api == "CUSTOM_LX_RES_RESERVE")   h_ResReserve(r);
    else if (api == "CUSTOM_LX_OPEN_SENDER")   h_OpenSender(r);
    else if (api == "CUSTOM_LX_CLOSE")         h_Close(r);
    else if (api == "CUSTOM_LX_LIST")          h_ListPorts(r);
    else std::cout << "  [!] Bilinmeyen ALPC handler: " << api << "\n";
}

} // namespace
