// TransactionHandlers.cpp - KTM Transactions - 12 handler - by Eren Taha Akkus
#include "TransactionHandlers.hpp"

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


#ifndef TRANSACTION_ALL_ACCESS
#define TRANSACTION_ALL_ACCESS 0x1F003F
#endif
#ifndef TRANSACTIONMANAGER_ALL_ACCESS
#define TRANSACTIONMANAGER_ALL_ACCESS 0x1F003F
#endif
#ifndef RESOURCEMANAGER_ALL_ACCESS
#define RESOURCEMANAGER_ALL_ACCESS 0x1F003F
#endif
#ifndef ENLISTMENT_ALL_ACCESS
#define ENLISTMENT_ALL_ACCESS 0x1F003F
#endif

namespace SyscallLab::TransactionHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;

// 1) NtCreateTransactionManager
static void h_CreateTm(const std::vector<std::string>& r) {
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    ULONG options = (ULONG)_P(r.size()>0?r[0]:"4", 4 /*TRANSACTION_MANAGER_VOLATILE*/);
    NTSTATUS st = _Inv("NtCreateTransactionManager", 6,
        (ULONG_PTR)&h, (ULONG_PTR)TRANSACTIONMANAGER_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)nullptr, (ULONG_PTR)options, (ULONG_PTR)0);
    PrintStatus(st, "NtCreateTransactionManager");
    if (st==0 && h) { std::cout << "  hTm=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; _StoreH(r, 1, h); }
}

// 2) NtCreateTransaction
static void h_CreateTx(const std::vector<std::string>& r) {
    HANDLE hTm = r.size()>0 ? _ResolveH(r[0]) : nullptr;
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    GUID guid = {};
    NTSTATUS st = _Inv("NtCreateTransaction", 10,
        (ULONG_PTR)&h, (ULONG_PTR)TRANSACTION_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)&guid, (ULONG_PTR)hTm, (ULONG_PTR)0, (ULONG_PTR)0,
        (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtCreateTransaction");
    if (st==0 && h) { std::cout << "  hTx=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; _StoreH(r, 1, h); }
}

// 3) NtOpenTransaction
static void h_OpenTx(const std::vector<std::string>& r) {
    if (r.empty()) return;
    GUID guid = {};
    sscanf_s(r[0].c_str(), "%x-%hx-%hx", &guid.Data1, &guid.Data2, &guid.Data3);
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    NTSTATUS st = _Inv("NtOpenTransaction", 5,
        (ULONG_PTR)&h, (ULONG_PTR)TRANSACTION_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)&guid, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtOpenTransaction");
    if (st==0 && h) { std::cout << "  hTx=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; _StoreH(r, 1, h); }
}

// 4) NtCommitTransaction
static void h_Commit(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    BOOLEAN wait = (r.size()>1 && r[1]=="1") ? TRUE : FALSE;
    NTSTATUS st = _Inv("NtCommitTransaction", 2, (ULONG_PTR)h, (ULONG_PTR)wait);
    PrintStatus(st, "NtCommitTransaction");
}

// 5) NtRollbackTransaction
static void h_Rollback(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    BOOLEAN wait = (r.size()>1 && r[1]=="1") ? TRUE : FALSE;
    NTSTATUS st = _Inv("NtRollbackTransaction", 2, (ULONG_PTR)h, (ULONG_PTR)wait);
    PrintStatus(st, "NtRollbackTransaction");
}

// 6) NtQueryInformationTransaction (Basic)
static void h_QueryTx(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    struct TXINFO { GUID TransactionId; ULONG State; ULONG Outcome; } ti = {};
    ULONG rl = 0;
    NTSTATUS st = _Inv("NtQueryInformationTransaction", 5,
        (ULONG_PTR)h, (ULONG_PTR)0 /*Basic*/, (ULONG_PTR)&ti, (ULONG_PTR)sizeof(ti), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(Basic)");
    if (st==0) {
        const char* states[] = {"","Normal","Idle","Prepared","Heuristic","Committed","Aborted"};
        std::cout << "    State = " << (ti.State < 7 ? states[ti.State] : "?") << "\n";
    }
}

// 7) NtCreateResourceManager
static void h_CreateRm(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hTm = _ResolveH(r[0]); if (!hTm) return;
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    GUID rmGuid = {};
    NTSTATUS st = _Inv("NtCreateResourceManager", 7,
        (ULONG_PTR)&h, (ULONG_PTR)RESOURCEMANAGER_ALL_ACCESS, (ULONG_PTR)hTm,
        (ULONG_PTR)&rmGuid, (ULONG_PTR)&oa, (ULONG_PTR)0, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtCreateResourceManager");
    if (st==0 && h) { std::cout << "  hRm=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; _StoreH(r, 1, h); }
}

// 8) NtCreateEnlistment
static void h_CreateEnl(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE hRm = _ResolveH(r[0]); if (!hRm) return;
    HANDLE hTx = _ResolveH(r[1]); if (!hTx) return;
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    NTSTATUS st = _Inv("NtCreateEnlistment", 8,
        (ULONG_PTR)&h, (ULONG_PTR)ENLISTMENT_ALL_ACCESS, (ULONG_PTR)hRm, (ULONG_PTR)hTx,
        (ULONG_PTR)&oa, (ULONG_PTR)0, (ULONG_PTR)0xFFFF /*ALL mask*/, (ULONG_PTR)0);
    PrintStatus(st, "NtCreateEnlistment");
    if (st==0 && h) { std::cout << "  hEnl=0x"<<std::hex<<(ULONG_PTR)h<<std::dec<<"\n"; _StoreH(r, 2, h); }
}

// 9) NtPrePrepareEnlistment
static void h_PrePrepare(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    NTSTATUS st = _Inv("NtPrePrepareEnlistment", 2, (ULONG_PTR)h, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtPrePrepareEnlistment");
}

// 10) NtPrepareEnlistment
static void h_Prepare(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    NTSTATUS st = _Inv("NtPrepareEnlistment", 2, (ULONG_PTR)h, (ULONG_PTR)nullptr);
    PrintStatus(st, "NtPrepareEnlistment");
}

// 11) NtClose
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    NTSTATUS st = _Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), _Gadget());
}

// 12) YUKSEK SEVIYE: TRANSACTIONAL OPERATION - demo
//     TmTM olustur + Tx olustur + ($out:tx)
static void h_BeginTx(const std::vector<std::string>& r) {
    HANDLE hTm = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    NTSTATUS st = _Inv("NtCreateTransactionManager", 6,
        (ULONG_PTR)&hTm, (ULONG_PTR)TRANSACTIONMANAGER_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)nullptr, (ULONG_PTR)4 /*VOLATILE*/, (ULONG_PTR)0);
    if (st != 0) { PrintStatus(st, "BeginTx:CreateTm"); return; }
    HANDLE hTx = nullptr;
    GUID g = {};
    st = _Inv("NtCreateTransaction", 10,
        (ULONG_PTR)&hTx, (ULONG_PTR)TRANSACTION_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)&g, (ULONG_PTR)hTm, (ULONG_PTR)0, (ULONG_PTR)0,
        (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "BeginTx:CreateTx");
    if (st==0 && hTx) {
        std::cout << "  [+] Transaction basladi. hTx=0x" << std::hex << (ULONG_PTR)hTx << std::dec << "\n";
        std::cout << "      Dosya islemlerinde CreateFileTransacted ile kullan.\n";
        _StoreH(r, 0, hTx);
    }
}

void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_TXX_CREATE_TM")    h_CreateTm(r);
    else if (api == "CUSTOM_TXX_CREATE")       h_CreateTx(r);
    else if (api == "CUSTOM_TXX_OPEN")         h_OpenTx(r);
    else if (api == "CUSTOM_TXX_COMMIT")       h_Commit(r);
    else if (api == "CUSTOM_TXX_ROLLBACK")     h_Rollback(r);
    else if (api == "CUSTOM_TXX_QUERY")        h_QueryTx(r);
    else if (api == "CUSTOM_TXX_CREATE_RM")    h_CreateRm(r);
    else if (api == "CUSTOM_TXX_CREATE_ENL")   h_CreateEnl(r);
    else if (api == "CUSTOM_TXX_PRE_PREPARE")  h_PrePrepare(r);
    else if (api == "CUSTOM_TXX_PREPARE")      h_Prepare(r);
    else if (api == "CUSTOM_TXX_CLOSE")        h_Close(r);
    else if (api == "CUSTOM_TXX_BEGIN")        h_BeginTx(r);
    else std::cout << "  [!] Bilinmeyen tx handler: " << api << "\n";
}

} // namespace
