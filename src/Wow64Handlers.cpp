// Wow64Handlers.cpp - Wow64 (32-bit on 64) - 7 handler - by Eren Taha Akkus
#include "Wow64Handlers.hpp"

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

namespace SyscallLab::Wow64Handlers {

using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;
using ProcessHandlers::ResolveProcessHandleInput;

// 1) IsWow64Process - wow64 sorgula
static void h_IsWow64(const std::vector<std::string>& r) {
    bool op = false;
    HANDLE h = (r.empty() || r[0]=="0") ? GetCurrentProcess()
        : ResolveProcessHandleInput(_Gadget(), r[0], PROCESS_QUERY_INFORMATION, &op);
    if (!h) return;
    typedef BOOL (WINAPI *PFN)(HANDLE, PBOOL);
    HMODULE m = GetModuleHandleA("kernel32.dll");
    auto fn = (PFN)GetProcAddress(m, "IsWow64Process");
    if (!fn) { std::cout << "  [!] IsWow64Process yok\n"; return; }
    BOOL wow = FALSE;
    if (fn(h, &wow))
        std::cout << "  WOW64 = " << (wow?"EVET (32-bit process on 64-bit OS)":"HAYIR (native)") << "\n";
    if (op) _Inv("NtClose", 1, (ULONG_PTR)h);
}

// 2) IsWow64Process2 (Windows 10+) - detayli arch
static void h_IsWow64_2(const std::vector<std::string>& r) {
    bool op = false;
    HANDLE h = (r.empty() || r[0]=="0") ? GetCurrentProcess()
        : ResolveProcessHandleInput(_Gadget(), r[0], PROCESS_QUERY_INFORMATION, &op);
    if (!h) return;
    typedef BOOL (WINAPI *PFN)(HANDLE, USHORT*, USHORT*);
    HMODULE m = GetModuleHandleA("kernel32.dll");
    auto fn = (PFN)GetProcAddress(m, "IsWow64Process2");
    if (!fn) { std::cout << "  [!] IsWow64Process2 yok\n"; return; }
    USHORT procMachine = 0, nativeMachine = 0;
    if (fn(h, &procMachine, &nativeMachine)) {
        auto name = [](USHORT m) -> const char* {
            switch (m) {
                case 0: return "UNKNOWN (native)";
                case 0x014c: return "x86";
                case 0x8664: return "x64 (AMD64)";
                case 0xaa64: return "ARM64";
                case 0x01c4: return "ARM";
                case 0x01c0: return "ARM (Thumb)";
                default: return "?";
            }
        };
        std::cout << "  ProcMachine   = " << name(procMachine) << " (0x" << std::hex << procMachine << std::dec << ")\n";
        std::cout << "  NativeMachine = " << name(nativeMachine) << " (0x" << std::hex << nativeMachine << std::dec << ")\n";
    }
    if (op) _Inv("NtClose", 1, (ULONG_PTR)h);
}

// 3) Wow64DisableWow64FsRedirection (SysWOW64 yonlendirmesini kapat)
static void h_DisableFsRedir(const std::vector<std::string>&) {
    typedef BOOL (WINAPI *PFN)(PVOID*);
    HMODULE m = GetModuleHandleA("kernel32.dll");
    auto fn = (PFN)GetProcAddress(m, "Wow64DisableWow64FsRedirection");
    if (!fn) { std::cout << "  [!] API yok (sadece 32-bit process'te var)\n"; return; }
    PVOID oldVal = nullptr;
    BOOL ok = fn(&oldVal);
    std::cout << "  " << (ok ? "[+] FS redirection KAPATILDI" : "[!] Basarisiz") << "\n";
    std::cout << "  (oldVal = 0x" << std::hex << (ULONG_PTR)oldVal << std::dec << ")\n";
}

// 4) Wow64RevertWow64FsRedirection
static void h_RevertFsRedir(const std::vector<std::string>& r) {
    typedef BOOL (WINAPI *PFN)(PVOID);
    HMODULE m = GetModuleHandleA("kernel32.dll");
    auto fn = (PFN)GetProcAddress(m, "Wow64RevertWow64FsRedirection");
    if (!fn) { std::cout << "  [!] API yok\n"; return; }
    PVOID v = (PVOID)_P(r.size()>0?r[0]:"0");
    BOOL ok = fn(v);
    std::cout << "  " << (ok ? "[+] FS redirection eski haline alindi" : "[!] Basarisiz") << "\n";
}

// 5) GetSystemWow64DirectoryA
static void h_GetSysWow64(const std::vector<std::string>&) {
    char p[MAX_PATH] = {};
    typedef UINT (WINAPI *PFN)(LPSTR, UINT);
    HMODULE m = GetModuleHandleA("kernel32.dll");
    auto fn = (PFN)GetProcAddress(m, "GetSystemWow64DirectoryA");
    if (!fn) { std::cout << "  [!] API yok\n"; return; }
    UINT n = fn(p, sizeof(p));
    if (n) std::cout << "  SysWOW64 = " << p << "\n";
    else std::cout << "  [!] Basarisiz (muhtemelen Wow64 yok)\n";
}

// 6) NtWow64QueryInformationProcess64 (sadece 32-bit host'ta anlamli)
static void h_Wow64Qip(const std::vector<std::string>& r) {
    bool op = false;
    HANDLE h = (r.empty() || r[0]=="0") ? GetCurrentProcess()
        : ResolveProcessHandleInput(_Gadget(), r[0], PROCESS_QUERY_INFORMATION, &op);
    if (!h) return;
    BYTE buf[0x100] = {}; ULONG rl = 0;
    DWORD ssn = _SSN("NtWow64QueryInformationProcess64");
    if (!ssn) {
        std::cout << "  [!] Native x64 process'tesin; Wow64 QIP64 sadece 32-bit process'te var\n";
        if (op) _Inv("NtClose", 1, (ULONG_PTR)h);
        return;
    }
    NTSTATUS st = _Inv("NtWow64QueryInformationProcess64", 5,
        (ULONG_PTR)h, (ULONG_PTR)0 /*ProcessBasic*/, (ULONG_PTR)buf,
        (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtWow64QueryInformationProcess64");
    if (st==0 && rl) PrintHexdump(buf, rl, "Wow64PBI64");
    if (op) _Inv("NtClose", 1, (ULONG_PTR)h);
}

// 7) Mimari ozet
static void h_Info(const std::vector<std::string>&) {
    SYSTEM_INFO si = {};
    GetNativeSystemInfo(&si);
    const char* a = "?";
    switch (si.wProcessorArchitecture) {
        case 9: a = "x64 (AMD64)"; break;
        case 0: a = "x86"; break;
        case 5: a = "ARM"; break;
        case 12: a = "ARM64"; break;
    }
    std::cout << "  Native arch = " << a << "\n";
    std::cout << "  Processor count = " << si.dwNumberOfProcessors << "\n";
    std::cout << "  Page size = 0x" << std::hex << si.dwPageSize << std::dec << "\n";
    h_IsWow64({});
    h_IsWow64_2({});
}

void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_WX_IS_WOW64")        h_IsWow64(r);
    else if (api == "CUSTOM_WX_IS_WOW64_2")      h_IsWow64_2(r);
    else if (api == "CUSTOM_WX_DISABLE_FS")      h_DisableFsRedir(r);
    else if (api == "CUSTOM_WX_REVERT_FS")       h_RevertFsRedir(r);
    else if (api == "CUSTOM_WX_SYSWOW64_DIR")    h_GetSysWow64(r);
    else if (api == "CUSTOM_WX_QIP64")           h_Wow64Qip(r);
    else if (api == "CUSTOM_WX_INFO")            h_Info(r);
    else std::cout << "  [!] Bilinmeyen wow64 handler: " << api << "\n";
}

} // namespace
