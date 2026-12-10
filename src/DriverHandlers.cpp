// DriverHandlers.cpp - 10 handler - by Eren Taha Akkus
#include "DriverHandlers.hpp"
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

namespace SyscallLab::DriverHandlers {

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

static std::wstring Utf8W(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

static ULONG_PTR ParseVal(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    return std::strtoull(s.c_str(), nullptr, 0);
}

// 1) NtLoadDriver (ihtiyac: SeLoadDriverPrivilege)
static void h_Load(const std::vector<std::string>& r) {
    if (r.empty()) return;
    // Yol: \Registry\Machine\System\CurrentControlSet\Services\<name>
    std::wstring w = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + Utf8W(r[0]);
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    NTSTATUS st = Inv("NtLoadDriver", 1, (ULONG_PTR)&us);
    PrintStatus(st, "NtLoadDriver");
    if (st == 0) std::cout << "  [+] " << r[0] << " yuklendi\n";
}

// 2) NtUnloadDriver
static void h_Unload(const std::vector<std::string>& r) {
    if (r.empty()) return;
    std::wstring w = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + Utf8W(r[0]);
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    NTSTATUS st = Inv("NtUnloadDriver", 1, (ULONG_PTR)&us);
    PrintStatus(st, "NtUnloadDriver");
}

// 3) Service reg kaydi olustur (driver yuklemeden once)
static void h_CreateService(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] service_name, binary_path gerek\n"; return; }
    std::wstring regPath = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + Utf8W(r[0]);
    UNICODE_STRING us;
    us.Buffer = (PWSTR)regPath.c_str();
    us.Length = (USHORT)(regPath.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hKey = nullptr; ULONG disp = 0;
    NTSTATUS st = Inv("NtCreateKey", 7,
        (ULONG_PTR)&hKey, (ULONG_PTR)0xF003F /*KEY_ALL_ACCESS*/, (ULONG_PTR)&oa,
        (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)&disp);
    if (st != 0) { PrintStatus(st, "CreateService:Key"); return; }
    // ImagePath
    std::wstring imgPath = L"\\??\\" + Utf8W(r[1]);
    UNICODE_STRING vn; std::wstring vnw = L"ImagePath";
    vn.Buffer = (PWSTR)vnw.c_str(); vn.Length = (USHORT)(vnw.size() * sizeof(wchar_t));
    vn.MaximumLength = vn.Length + sizeof(wchar_t);
    std::vector<BYTE> vb((imgPath.size()+1)*sizeof(wchar_t), 0);
    std::memcpy(vb.data(), imgPath.c_str(), imgPath.size()*sizeof(wchar_t));
    st = Inv("NtSetValueKey", 6,
        (ULONG_PTR)hKey, (ULONG_PTR)&vn, (ULONG_PTR)0, (ULONG_PTR)2 /*REG_EXPAND_SZ*/,
        (ULONG_PTR)vb.data(), (ULONG_PTR)vb.size());
    PrintStatus(st, "CreateService:ImagePath");
    // Type = 1 (kernel driver)
    UNICODE_STRING vn2; std::wstring vnw2 = L"Type";
    vn2.Buffer = (PWSTR)vnw2.c_str(); vn2.Length = (USHORT)(vnw2.size() * sizeof(wchar_t));
    vn2.MaximumLength = vn2.Length + sizeof(wchar_t);
    ULONG type = 1;
    Inv("NtSetValueKey", 6,
        (ULONG_PTR)hKey, (ULONG_PTR)&vn2, (ULONG_PTR)0, (ULONG_PTR)4 /*REG_DWORD*/,
        (ULONG_PTR)&type, (ULONG_PTR)sizeof(type));
    // Start = 3 (demand)
    UNICODE_STRING vn3; std::wstring vnw3 = L"Start";
    vn3.Buffer = (PWSTR)vnw3.c_str(); vn3.Length = (USHORT)(vnw3.size() * sizeof(wchar_t));
    vn3.MaximumLength = vn3.Length + sizeof(wchar_t);
    ULONG start = 3;
    Inv("NtSetValueKey", 6,
        (ULONG_PTR)hKey, (ULONG_PTR)&vn3, (ULONG_PTR)0, (ULONG_PTR)4,
        (ULONG_PTR)&start, (ULONG_PTR)sizeof(start));
    // ErrorControl = 1
    UNICODE_STRING vn4; std::wstring vnw4 = L"ErrorControl";
    vn4.Buffer = (PWSTR)vnw4.c_str(); vn4.Length = (USHORT)(vnw4.size() * sizeof(wchar_t));
    vn4.MaximumLength = vn4.Length + sizeof(wchar_t);
    ULONG err = 1;
    Inv("NtSetValueKey", 6,
        (ULONG_PTR)hKey, (ULONG_PTR)&vn4, (ULONG_PTR)0, (ULONG_PTR)4,
        (ULONG_PTR)&err, (ULONG_PTR)sizeof(err));
    std::cout << "  [+] Servis registry kaydi olusturuldu\n";
    Inv("NtClose", 1, (ULONG_PTR)hKey);
}

// 4) Service reg kaydi sil
static void h_DeleteService(const std::vector<std::string>& r) {
    if (r.empty()) return;
    std::wstring regPath = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + Utf8W(r[0]);
    UNICODE_STRING us;
    us.Buffer = (PWSTR)regPath.c_str();
    us.Length = (USHORT)(regPath.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hKey = nullptr;
    NTSTATUS st = Inv("NtOpenKey", 3,
        (ULONG_PTR)&hKey, (ULONG_PTR)0xF003F, (ULONG_PTR)&oa);
    if (st != 0) { PrintStatus(st, "DeleteService:Open"); return; }
    st = Inv("NtDeleteKey", 1, (ULONG_PTR)hKey);
    PrintStatus(st, "DeleteService:Delete");
    Inv("NtClose", 1, (ULONG_PTR)hKey);
}

// 5) YUKSEK SEVIYE: Driver install (reg + load)
static void h_Install(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] service_name, sys_path gerek\n"; return; }
    h_CreateService(r);
    std::cout << "  ---\n";
    h_Load({ r[0] });
}

// 6) YUKSEK SEVIYE: Driver uninstall (unload + reg sil)
static void h_Uninstall(const std::vector<std::string>& r) {
    if (r.empty()) return;
    h_Unload(r);
    std::cout << "  ---\n";
    h_DeleteService(r);
}

// 7) NtOpenDirectoryObject - \Driver dizinini ac
static void h_ListDrivers(const std::vector<std::string>& r) {
    std::wstring w = L"\\Driver";
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hDir = nullptr;
    NTSTATUS st = Inv("NtOpenDirectoryObject", 3,
        (ULONG_PTR)&hDir, (ULONG_PTR)0x2 /*DIRECTORY_QUERY*/, (ULONG_PTR)&oa);
    if (st != 0) { PrintStatus(st, "ListDrivers:Open"); return; }
    int cap = (int)ParseVal(r.size()>0?r[0]:"50", 50);
    ULONG ctx = 0; BOOLEAN first = TRUE;
    BYTE buf[0x1000];
    int shown = 0;
    while (shown < cap) {
        std::memset(buf, 0, sizeof(buf));
        ULONG rl = 0;
        st = Inv("NtQueryDirectoryObject", 7,
            (ULONG_PTR)hDir, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
            (ULONG_PTR)FALSE, (ULONG_PTR)first, (ULONG_PTR)&ctx, (ULONG_PTR)&rl);
        if (st != 0) break;
        first = FALSE;
        struct { UNICODE_STRING Name; UNICODE_STRING Type; } *p =
            (decltype(p))buf;
        while (p->Name.Length && shown < cap) {
            std::wstring nm(p->Name.Buffer, p->Name.Length / 2);
            char n[256]; n[0]=0;
            WideCharToMultiByte(CP_UTF8, 0, nm.c_str(), (int)nm.size(), n, sizeof(n)-1, nullptr, nullptr);
            std::cout << "  " << n << "\n";
            ++shown; ++p;
        }
    }
    std::cout << "  [i] " << shown << " driver\n";
    Inv("NtClose", 1, (ULONG_PTR)hDir);
}

// 8) NtOpenDirectoryObject - \Device dizinini ac
static void h_ListDevices(const std::vector<std::string>& r) {
    std::wstring w = L"\\Device";
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hDir = nullptr;
    NTSTATUS st = Inv("NtOpenDirectoryObject", 3,
        (ULONG_PTR)&hDir, (ULONG_PTR)0x2, (ULONG_PTR)&oa);
    if (st != 0) { PrintStatus(st, "ListDevices:Open"); return; }
    int cap = (int)ParseVal(r.size()>0?r[0]:"40", 40);
    ULONG ctx = 0; BOOLEAN first = TRUE;
    BYTE buf[0x1000];
    int shown = 0;
    while (shown < cap) {
        std::memset(buf, 0, sizeof(buf));
        ULONG rl = 0;
        st = Inv("NtQueryDirectoryObject", 7,
            (ULONG_PTR)hDir, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
            (ULONG_PTR)FALSE, (ULONG_PTR)first, (ULONG_PTR)&ctx, (ULONG_PTR)&rl);
        if (st != 0) break;
        first = FALSE;
        struct { UNICODE_STRING Name; UNICODE_STRING Type; } *p =
            (decltype(p))buf;
        while (p->Name.Length && shown < cap) {
            std::wstring nm(p->Name.Buffer, p->Name.Length / 2);
            char n[256]; n[0]=0;
            WideCharToMultiByte(CP_UTF8, 0, nm.c_str(), (int)nm.size(), n, sizeof(n)-1, nullptr, nullptr);
            std::cout << "  " << n << "\n";
            ++shown; ++p;
        }
    }
    std::cout << "  [i] " << shown << " device\n";
    Inv("NtClose", 1, (ULONG_PTR)hDir);
}

// 9) NtOpenDirectoryObject - \BaseNamedObjects (Event, Mutant, Section vb.)
static void h_ListBNO(const std::vector<std::string>& r) {
    std::wstring w = L"\\BaseNamedObjects";
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hDir = nullptr;
    NTSTATUS st = Inv("NtOpenDirectoryObject", 3,
        (ULONG_PTR)&hDir, (ULONG_PTR)0x2, (ULONG_PTR)&oa);
    if (st != 0) { PrintStatus(st, "ListBNO:Open"); return; }
    int cap = (int)ParseVal(r.size()>0?r[0]:"40", 40);
    ULONG ctx = 0; BOOLEAN first = TRUE;
    BYTE buf[0x2000];
    int shown = 0;
    while (shown < cap) {
        std::memset(buf, 0, sizeof(buf));
        ULONG rl = 0;
        st = Inv("NtQueryDirectoryObject", 7,
            (ULONG_PTR)hDir, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
            (ULONG_PTR)FALSE, (ULONG_PTR)first, (ULONG_PTR)&ctx, (ULONG_PTR)&rl);
        if (st != 0) break;
        first = FALSE;
        struct { UNICODE_STRING Name; UNICODE_STRING Type; } *p =
            (decltype(p))buf;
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
    std::cout << "  [i] " << shown << " object\n";
    Inv("NtClose", 1, (ULONG_PTR)hDir);
}

// 10) NtOpenSymbolicLinkObject + NtQuerySymbolicLinkObject
static void h_QuerySymLink(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] NT yolu gerek (orn: \\??\\C:)\n"; return; }
    std::wstring w = Utf8W(r[0]);
    UNICODE_STRING us;
    us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hLink = nullptr;
    NTSTATUS st = Inv("NtOpenSymbolicLinkObject", 3,
        (ULONG_PTR)&hLink, (ULONG_PTR)0x1 /*SYMBOLIC_LINK_QUERY*/, (ULONG_PTR)&oa);
    PrintStatus(st, "NtOpenSymbolicLinkObject");
    if (st != 0) return;
    wchar_t target[1024] = {};
    UNICODE_STRING t;
    t.Buffer = target; t.Length = 0; t.MaximumLength = sizeof(target) - sizeof(wchar_t);
    ULONG rl = 0;
    st = Inv("NtQuerySymbolicLinkObject", 3,
        (ULONG_PTR)hLink, (ULONG_PTR)&t, (ULONG_PTR)&rl);
    PrintStatus(st, "NtQuerySymbolicLinkObject");
    if (st == 0) {
        char tgt[1024]; tgt[0]=0;
        WideCharToMultiByte(CP_UTF8, 0, target, t.Length / 2, tgt, sizeof(tgt)-1, nullptr, nullptr);
        std::cout << "    Target = " << tgt << "\n";
    }
    Inv("NtClose", 1, (ULONG_PTR)hLink);
}

// ============================================================
void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_DVX_LOAD")        h_Load(r);
    else if (api == "CUSTOM_DVX_UNLOAD")      h_Unload(r);
    else if (api == "CUSTOM_DVX_CREATE_SVC")  h_CreateService(r);
    else if (api == "CUSTOM_DVX_DELETE_SVC")  h_DeleteService(r);
    else if (api == "CUSTOM_DVX_INSTALL")     h_Install(r);
    else if (api == "CUSTOM_DVX_UNINSTALL")   h_Uninstall(r);
    else if (api == "CUSTOM_DVX_LIST_DRV")    h_ListDrivers(r);
    else if (api == "CUSTOM_DVX_LIST_DEV")    h_ListDevices(r);
    else if (api == "CUSTOM_DVX_LIST_BNO")    h_ListBNO(r);
    else if (api == "CUSTOM_DVX_SYMLINK")     h_QuerySymLink(r);
    else std::cout << "  [!] Bilinmeyen driver handler: " << api << "\n";
}

} // namespace
