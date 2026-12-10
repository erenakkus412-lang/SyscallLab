// EnclaveHandlers.cpp - SGX/VBS Enclaves - 8 handler - by Eren Taha Akkus
#include "EnclaveHandlers.hpp"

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

namespace SyscallLab::EnclaveHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;

// 1) NtCreateEnclave
static void h_Create(const std::vector<std::string>& r) {
    PVOID base = nullptr;
    SIZE_T size = (SIZE_T)_P(r.size()>0?r[0]:"0x1000000", 0x1000000);
    ULONG type = (ULONG)_P(r.size()>1?r[1]:"1", 1 /*ENCLAVE_TYPE_SGX*/);
    ULONG err = 0;
    NTSTATUS st = _Inv("NtCreateEnclave", 9,
        (ULONG_PTR)GetCurrentProcess(), (ULONG_PTR)&base, (ULONG_PTR)0,
        (ULONG_PTR)size, (ULONG_PTR)0, (ULONG_PTR)type,
        (ULONG_PTR)nullptr, (ULONG_PTR)0, (ULONG_PTR)&err);
    PrintStatus(st, "NtCreateEnclave");
    if (st==0) {
        std::cout << "    base=0x"<<std::hex<<(ULONG_PTR)base<<"  size=0x"<<size<<std::dec<<"\n";
        _StoreH(r, 2, (HANDLE)base);
    } else std::cout << "    err=0x" << std::hex << err << std::dec << "\n";
}

// 2) NtLoadEnclaveData
static void h_Load(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] base, hex_data, prot gerek\n"; return; }
    PVOID base = (PVOID)_P(r[0]);
    std::string s;
    for (char c : r[1]) if (c!=' '&&c!=','&&c!='\t') s.push_back(c);
    std::vector<BYTE> d;
    for (size_t i=0; i+1<s.size(); i+=2) {
        char b[3]={s[i],s[i+1],0};
        d.push_back((BYTE)std::strtoul(b, nullptr, 16));
    }
    ULONG prot = (ULONG)_P(r[2], 0x40);
    SIZE_T written = 0; ULONG err = 0;
    NTSTATUS st = _Inv("NtLoadEnclaveData", 9,
        (ULONG_PTR)GetCurrentProcess(), (ULONG_PTR)base, (ULONG_PTR)d.data(),
        (ULONG_PTR)d.size(), (ULONG_PTR)prot, (ULONG_PTR)nullptr, (ULONG_PTR)0,
        (ULONG_PTR)&written, (ULONG_PTR)&err);
    PrintStatus(st, "NtLoadEnclaveData");
    if (st==0) std::cout << "    written=0x" << std::hex << written << std::dec << "\n";
}

// 3) NtInitializeEnclave
static void h_Init(const std::vector<std::string>& r) {
    if (r.empty()) return;
    PVOID base = (PVOID)_P(r[0]);
    ULONG err = 0;
    NTSTATUS st = _Inv("NtInitializeEnclave", 5,
        (ULONG_PTR)GetCurrentProcess(), (ULONG_PTR)base,
        (ULONG_PTR)nullptr, (ULONG_PTR)0, (ULONG_PTR)&err);
    PrintStatus(st, "NtInitializeEnclave");
}

// 4) NtTerminateEnclave
static void h_Terminate(const std::vector<std::string>& r) {
    if (r.empty()) return;
    PVOID base = (PVOID)_P(r[0]);
    BOOLEAN wait = (r.size()>1 && r[1]=="1") ? TRUE : FALSE;
    NTSTATUS st = _Inv("NtTerminateEnclave", 2, (ULONG_PTR)base, (ULONG_PTR)wait);
    PrintStatus(st, "NtTerminateEnclave");
}

// 5) NtCallEnclave
static void h_Call(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    PVOID addr = (PVOID)_P(r[0]);
    ULONG_PTR arg = _P(r[1]);
    BOOLEAN wait = (r.size()>2 && r[2]=="1") ? TRUE : FALSE;
    PVOID out = nullptr;
    NTSTATUS st = _Inv("NtCallEnclave", 4,
        (ULONG_PTR)addr, (ULONG_PTR)arg, (ULONG_PTR)wait, (ULONG_PTR)&out);
    PrintStatus(st, "NtCallEnclave");
    if (st==0) std::cout << "    out = 0x" << std::hex << (ULONG_PTR)out << std::dec << "\n";
}

// 6) IsEnclaveTypeSupported (yardimci)
static void h_IsSupported(const std::vector<std::string>& r) {
    ULONG type = (ULONG)_P(r.size()>0?r[0]:"1", 1);
    // IsEnclaveTypeSupported ntdll'de kernelbase/api-ms-win-core-enclave olabilir
    typedef BOOL (WINAPI *PFN)(ULONG);
    HMODULE m = GetModuleHandleA("kernel32.dll");
    auto fn = (PFN)GetProcAddress(m, "IsEnclaveTypeSupported");
    if (!fn) {
        std::cout << "  [!] IsEnclaveTypeSupported bulunamadi\n"; return;
    }
    BOOL ok = fn(type);
    std::cout << "  Type " << type << " -> " << (ok?"DESTEKLENIYOR":"yok") << "\n";
}

// 7) NtQueryInformationEnclave
static void h_Query(const std::vector<std::string>& r) {
    if (r.empty()) return;
    PVOID base = (PVOID)_P(r[0]);
    ULONG cls = (ULONG)_P(r.size()>1?r[1]:"0");
    BYTE buf[0x200] = {}; SIZE_T rl = 0;
    DWORD ssn = _SSN("NtQueryInformationEnclave");
    NTSTATUS st = ssn
        ? _Inv("NtQueryInformationEnclave", 6,
            (ULONG_PTR)GetCurrentProcess(), (ULONG_PTR)base, (ULONG_PTR)cls,
            (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl)
        : (NTSTATUS)0xC0000225;
    PrintStatus(st, "NtQueryInformationEnclave");
    if (st==0 && rl) PrintHexdump(buf, rl, "EnclaveInfo");
}

// 8) Enclave bilgisi (ozet)
static void h_Info(const std::vector<std::string>&) {
    typedef BOOL (WINAPI *PFN)(ULONG);
    HMODULE m = GetModuleHandleA("kernel32.dll");
    auto fn = (PFN)GetProcAddress(m, "IsEnclaveTypeSupported");
    if (!fn) {
        std::cout << "  [!] Enclave API bu Windows'ta yok\n"; return;
    }
    const char* names[] = {"", "SGX", "", "VBS", "SGX2"};
    for (int t = 1; t <= 4; ++t) {
        if (!names[t][0]) continue;
        BOOL ok = fn(t);
        std::cout << "  " << std::setw(6) << std::left << names[t] << " (type " << t << ") -> "
                  << (ok ? "[AKTIF]" : "[yok]") << "\n";
    }
}

void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_EX_CREATE")       h_Create(r);
    else if (api == "CUSTOM_EX_LOAD")         h_Load(r);
    else if (api == "CUSTOM_EX_INIT")         h_Init(r);
    else if (api == "CUSTOM_EX_TERMINATE")    h_Terminate(r);
    else if (api == "CUSTOM_EX_CALL")         h_Call(r);
    else if (api == "CUSTOM_EX_SUPPORTED")    h_IsSupported(r);
    else if (api == "CUSTOM_EX_QUERY")        h_Query(r);
    else if (api == "CUSTOM_EX_INFO")         h_Info(r);
    else std::cout << "  [!] Bilinmeyen enclave handler: " << api << "\n";
}

} // namespace
