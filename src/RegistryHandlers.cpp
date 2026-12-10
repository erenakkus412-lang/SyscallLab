// ============================================================
// RegistryHandlers.cpp - Kayit Defteri 22 handler
// by Eren Taha Akkus
// ============================================================
#include "RegistryHandlers.hpp"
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

#ifndef KEY_READ
#define KEY_READ 0x20019
#endif
#ifndef KEY_WRITE
#define KEY_WRITE 0x20006
#endif
#ifndef KEY_ALL_ACCESS
#define KEY_ALL_ACCESS 0xF003F
#endif
#ifndef REG_OPTION_NON_VOLATILE
#define REG_OPTION_NON_VOLATILE 0
#endif
#ifndef REG_OPTION_VOLATILE
#define REG_OPTION_VOLATILE 1
#endif
#ifndef REG_CREATED_NEW_KEY
#define REG_CREATED_NEW_KEY 1
#endif
#ifndef REG_OPENED_EXISTING_KEY
#define REG_OPENED_EXISTING_KEY 2
#endif
#ifndef REG_SZ
#define REG_SZ 1
#endif
#ifndef REG_EXPAND_SZ
#define REG_EXPAND_SZ 2
#endif
#ifndef REG_BINARY
#define REG_BINARY 3
#endif
#ifndef REG_DWORD
#define REG_DWORD 4
#endif
#ifndef REG_QWORD
#define REG_QWORD 11
#endif
#ifndef REG_MULTI_SZ
#define REG_MULTI_SZ 7
#endif

enum : ULONG {
    KeyBasicInformation = 0,
    KeyNodeInformation = 1,
    KeyFullInformation = 2,
    KeyNameInformation = 3,
    KeyCachedInformation = 4,
    KeyFlagsInformation = 5,
    KeyVirtualizationInformation = 6,
    KeyHandleTagsInformation = 7,
};
enum : ULONG {
    KeyValueBasicInformation = 0,
    KeyValueFullInformation = 1,
    KeyValuePartialInformation = 2,
};

namespace SyscallLab::RegistryHandlers {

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
static std::string WideU(const std::wstring& w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    if (n) WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

// DOS registry yolu -> NT yolu
// "HKLM\Software\X" -> "\Registry\Machine\Software\X"
// "HKCU\Software\X" -> "\Registry\User\<sid>\Software\X" - HKCU basit yaklasim: \Registry\User
static std::wstring ToNtReg(const std::string& dos) {
    std::wstring w = Utf8W(dos);
    auto sub = [&](const wchar_t* prefix) {
        size_t p = w.find(L'\\');
        return std::wstring(prefix) + (p == std::wstring::npos ? L"" : w.substr(p+1));
    };
    if (w.rfind(L"\\Registry\\", 0) == 0) return w;
    if (w.rfind(L"HKLM", 0) == 0) return sub(L"\\Registry\\Machine\\");
    if (w.rfind(L"HKEY_LOCAL_MACHINE", 0) == 0) {
        size_t p = w.find(L'\\');
        return L"\\Registry\\Machine\\" + (p == std::wstring::npos ? L"" : w.substr(p+1));
    }
    if (w.rfind(L"HKU", 0) == 0) return sub(L"\\Registry\\User\\");
    if (w.rfind(L"HKCU", 0) == 0) return sub(L"\\Registry\\User\\.Default\\");
    if (w.rfind(L"HKCR", 0) == 0) return sub(L"\\Registry\\Machine\\Software\\Classes\\");
    return w;
}

struct Oa {
    UNICODE_STRING us; OBJECT_ATTRIBUTES oa; std::wstring w;
    void Init(const std::wstring& p, ULONG attr = OBJ_CASE_INSENSITIVE) {
        w = p;
        us.Buffer = (PWSTR)w.c_str();
        us.Length = (USHORT)(w.size() * sizeof(wchar_t));
        us.MaximumLength = us.Length + sizeof(wchar_t);
        InitializeObjectAttributes(&oa, &us, attr, nullptr, nullptr);
    }
};

static HANDLE ResolveKey(const std::string& s) {
    if (s.rfind("$in:",0)==0) return ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)ParseVal(s);
}

static std::vector<BYTE> HexToBytes(const std::string& h) {
    std::vector<BYTE> out; std::string s;
    for (char c : h) if (c!=' '&&c!=','&&c!='\t') s.push_back(c);
    for (size_t i=0; i+1<s.size(); i+=2) {
        char b[3]={s[i],s[i+1],0};
        out.push_back((BYTE)std::strtoul(b, nullptr, 16));
    }
    return out;
}

// ============================================================
// 1) NtCreateKey
// ============================================================
static void h_Create(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtReg(r[0]));
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"", KEY_ALL_ACCESS);
    if (!acc) acc = KEY_ALL_ACCESS;
    ULONG opt = (ULONG)ParseVal(r.size()>2?r[2]:"0", REG_OPTION_NON_VOLATILE);
    HANDLE hKey = nullptr; ULONG disp = 0;
    NTSTATUS st = Inv("NtCreateKey", 7,
        (ULONG_PTR)&hKey, (ULONG_PTR)acc, (ULONG_PTR)&oa.oa,
        (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)opt, (ULONG_PTR)&disp);
    PrintStatus(st, "NtCreateKey");
    if (st==0 && hKey) {
        std::cout << "  hKey = 0x" << std::hex << (ULONG_PTR)hKey << std::dec
                  << "  disp = " << (disp==REG_CREATED_NEW_KEY?"CREATED":"OPENED") << "\n";
        StoreH(r, 3, hKey);
    }
}

// 2) NtOpenKey
static void h_Open(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtReg(r[0]));
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"", KEY_READ|KEY_WRITE);
    if (!acc) acc = KEY_READ|KEY_WRITE;
    HANDLE hKey = nullptr;
    NTSTATUS st = Inv("NtOpenKey", 3,
        (ULONG_PTR)&hKey, (ULONG_PTR)acc, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtOpenKey");
    if (st==0 && hKey) {
        std::cout << "  hKey = 0x" << std::hex << (ULONG_PTR)hKey << std::dec << "\n";
        StoreH(r, 2, hKey);
    }
}

// 3) NtOpenKeyEx
static void h_OpenEx(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtReg(r[0]));
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"", KEY_READ|KEY_WRITE);
    if (!acc) acc = KEY_READ|KEY_WRITE;
    ULONG opt = (ULONG)ParseVal(r.size()>2?r[2]:"0", 0);
    HANDLE hKey = nullptr;
    NTSTATUS st = Inv("NtOpenKeyEx", 4,
        (ULONG_PTR)&hKey, (ULONG_PTR)acc, (ULONG_PTR)&oa.oa, (ULONG_PTR)opt);
    PrintStatus(st, "NtOpenKeyEx");
    if (st==0 && hKey) {
        std::cout << "  hKey = 0x" << std::hex << (ULONG_PTR)hKey << std::dec << "\n";
        StoreH(r, 3, hKey);
    }
}

// 4) NtClose
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), Gadget());
}

// 5) NtDeleteKey
static void h_DeleteKey(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtDeleteKey", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtDeleteKey");
}

// 6) NtSetValueKey - REG_SZ
static void h_SetSz(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] key, name, string gerek\n"; return; }
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    std::wstring wv = Utf8W(r[2]);
    std::vector<BYTE> buf((wv.size()+1)*sizeof(wchar_t), 0);
    std::memcpy(buf.data(), wv.c_str(), wv.size()*sizeof(wchar_t));
    NTSTATUS st = Inv("NtSetValueKey", 6,
        (ULONG_PTR)h, (ULONG_PTR)&un, (ULONG_PTR)0, (ULONG_PTR)REG_SZ,
        (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size());
    PrintStatus(st, "NtSetValueKey(SZ)");
}

// 7) NtSetValueKey - REG_DWORD
static void h_SetDword(const std::vector<std::string>& r) {
    if (r.size() < 3) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    DWORD v = (DWORD)ParseVal(r[2]);
    NTSTATUS st = Inv("NtSetValueKey", 6,
        (ULONG_PTR)h, (ULONG_PTR)&un, (ULONG_PTR)0, (ULONG_PTR)REG_DWORD,
        (ULONG_PTR)&v, (ULONG_PTR)sizeof(v));
    PrintStatus(st, "NtSetValueKey(DWORD)");
}

// 8) NtSetValueKey - REG_QWORD
static void h_SetQword(const std::vector<std::string>& r) {
    if (r.size() < 3) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    ULONGLONG v = (ULONGLONG)ParseVal(r[2]);
    NTSTATUS st = Inv("NtSetValueKey", 6,
        (ULONG_PTR)h, (ULONG_PTR)&un, (ULONG_PTR)0, (ULONG_PTR)REG_QWORD,
        (ULONG_PTR)&v, (ULONG_PTR)sizeof(v));
    PrintStatus(st, "NtSetValueKey(QWORD)");
}

// 9) NtSetValueKey - REG_BINARY
static void h_SetBin(const std::vector<std::string>& r) {
    if (r.size() < 3) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    auto d = HexToBytes(r[2]);
    NTSTATUS st = Inv("NtSetValueKey", 6,
        (ULONG_PTR)h, (ULONG_PTR)&un, (ULONG_PTR)0, (ULONG_PTR)REG_BINARY,
        (ULONG_PTR)d.data(), (ULONG_PTR)d.size());
    PrintStatus(st, "NtSetValueKey(BIN)");
}

// 10) NtSetValueKey - Generic (type parametreli)
static void h_SetGeneric(const std::vector<std::string>& r) {
    if (r.size() < 4) { std::cout << "  [!] key, name, type, hex gerek\n"; return; }
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    ULONG type = (ULONG)ParseVal(r[2]);
    auto d = HexToBytes(r[3]);
    NTSTATUS st = Inv("NtSetValueKey", 6,
        (ULONG_PTR)h, (ULONG_PTR)&un, (ULONG_PTR)0, (ULONG_PTR)type,
        (ULONG_PTR)d.data(), (ULONG_PTR)d.size());
    PrintStatus(st, "NtSetValueKey(Generic)");
}

// 11) NtQueryValueKey (Partial - type + data)
static void h_QueryVal(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    BYTE buf[0x800] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryValueKey", 6,
        (ULONG_PTR)h, (ULONG_PTR)&un, (ULONG_PTR)KeyValuePartialInformation,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtQueryValueKey");
    if (st==0) {
        struct KVPI { ULONG TitleIndex; ULONG Type; ULONG DataLength; BYTE Data[1]; } *p =
            (KVPI*)buf;
        std::cout << "    Type   = " << p->Type << "\n";
        std::cout << "    Length = " << p->DataLength << "\n";
        if (p->Type == REG_SZ || p->Type == REG_EXPAND_SZ) {
            std::wstring w((wchar_t*)p->Data, p->DataLength / 2);
            while (!w.empty() && w.back()==L'\0') w.pop_back();
            std::cout << "    Value  = " << WideU(w) << "\n";
        } else if (p->Type == REG_DWORD && p->DataLength >= 4) {
            std::cout << "    Value  = " << *(DWORD*)p->Data
                      << " (0x" << std::hex << *(DWORD*)p->Data << std::dec << ")\n";
        } else if (p->Type == REG_QWORD && p->DataLength >= 8) {
            std::cout << "    Value  = " << *(ULONGLONG*)p->Data << "\n";
        } else {
            PrintHexdump(p->Data, p->DataLength, "Data");
        }
    }
}

// 12) NtDeleteValueKey
static void h_DeleteVal(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    NTSTATUS st = Inv("NtDeleteValueKey", 2, (ULONG_PTR)h, (ULONG_PTR)&un);
    PrintStatus(st, "NtDeleteValueKey");
}

// 13) NtEnumerateKey (alt anahtarlari listele)
static void h_EnumKey(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    int cap = (int)ParseVal(r.size()>1?r[1]:"50", 50);
    for (int i=0; i<cap; ++i) {
        BYTE buf[0x200] = {}; ULONG rl = 0;
        NTSTATUS st = Inv("NtEnumerateKey", 5,
            (ULONG_PTR)h, (ULONG_PTR)i, (ULONG_PTR)KeyBasicInformation,
            (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
        if (st != 0) break;
        struct KBI { LARGE_INTEGER LastWrite; ULONG TitleIndex; ULONG NameLen; wchar_t Name[1]; } *p =
            (KBI*)buf;
        std::wstring w(p->Name, p->NameLen / 2);
        std::cout << "  [" << i << "] " << WideU(w) << "\n";
    }
}

// 14) NtEnumerateValueKey (degerleri listele)
static void h_EnumVal(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    int cap = (int)ParseVal(r.size()>1?r[1]:"50", 50);
    for (int i=0; i<cap; ++i) {
        BYTE buf[0x200] = {}; ULONG rl = 0;
        NTSTATUS st = Inv("NtEnumerateValueKey", 5,
            (ULONG_PTR)h, (ULONG_PTR)i, (ULONG_PTR)KeyValueBasicInformation,
            (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
        if (st != 0) break;
        struct KVBI { ULONG TitleIndex; ULONG Type; ULONG NameLen; wchar_t Name[1]; } *p =
            (KVBI*)buf;
        std::wstring w(p->Name, p->NameLen / 2);
        std::cout << "  [" << i << "] type=" << p->Type << "  name=" << WideU(w) << "\n";
    }
}

// 15) NtQueryKey (Basic info)
static void h_QueryKey(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    BYTE buf[0x200] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryKey", 5,
        (ULONG_PTR)h, (ULONG_PTR)KeyFullInformation,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtQueryKey(Full)");
    if (st==0) {
        struct KFI { LARGE_INTEGER LastWrite; ULONG TitleIndex; ULONG ClassOff; ULONG ClassLen;
            ULONG SubKeys; ULONG MaxNameLen; ULONG MaxClassLen;
            ULONG Values; ULONG MaxValNameLen; ULONG MaxValDataLen; } *p = (KFI*)buf;
        std::cout << "    SubKeys = " << p->SubKeys << "\n";
        std::cout << "    Values  = " << p->Values  << "\n";
        std::cout << "    MaxValName = " << p->MaxValNameLen << "  MaxValData = " << p->MaxValDataLen << "\n";
    }
}

// 16) NtFlushKey
static void h_FlushKey(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtFlushKey", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtFlushKey");
}

// 17) NtSaveKey (hive dosyaya kaydet)
static void h_SaveKey(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE hKey = ResolveKey(r[0]); if (!hKey) return;
    std::wstring w = L"\\??\\" + Utf8W(r[1]);
    UNICODE_STRING us; us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size()*sizeof(wchar_t)); us.MaximumLength = us.Length+sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hFile = nullptr; IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtCreateFile", 11,
        (ULONG_PTR)&hFile, (ULONG_PTR)(0x40000000|0x100000), /*GENERIC_WRITE|SYNCHRONIZE*/
        (ULONG_PTR)&oa, (ULONG_PTR)&iosb, (ULONG_PTR)0,
        (ULONG_PTR)0x80, (ULONG_PTR)0, (ULONG_PTR)5 /*OVERWRITE_IF*/,
        (ULONG_PTR)0x20, (ULONG_PTR)0, (ULONG_PTR)0);
    if (st != 0) { PrintStatus(st, "SaveKey:Create"); return; }
    st = Inv("NtSaveKey", 2, (ULONG_PTR)hKey, (ULONG_PTR)hFile);
    PrintStatus(st, "NtSaveKey");
    Inv("NtClose", 1, (ULONG_PTR)hFile);
}

// 18) NtLoadKey (hive yukle)
static void h_LoadKey(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] target_regpath, file_path gerek\n"; return; }
    Oa oa1; oa1.Init(ToNtReg(r[0]));
    std::wstring wf = L"\\??\\" + Utf8W(r[1]);
    UNICODE_STRING us2; us2.Buffer = (PWSTR)wf.c_str();
    us2.Length = (USHORT)(wf.size()*sizeof(wchar_t)); us2.MaximumLength = us2.Length+sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa2; InitializeObjectAttributes(&oa2, &us2, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    NTSTATUS st = Inv("NtLoadKey", 2, (ULONG_PTR)&oa1.oa, (ULONG_PTR)&oa2);
    PrintStatus(st, "NtLoadKey");
}

// 19) NtUnloadKey
static void h_UnloadKey(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtReg(r[0]));
    NTSTATUS st = Inv("NtUnloadKey", 1, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtUnloadKey");
}

// 20) NtNotifyChangeKey (deger izle)
static void h_Notify(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveKey(r[0]); if (!h) return;
    IO_STATUS_BLOCK iosb = {};
    ULONG filter = (ULONG)ParseVal(r.size()>1?r[1]:"0xF", 0xF);
    BOOLEAN watchSub = (r.size()>2 && r[2]=="1") ? TRUE : FALSE;
    NTSTATUS st = Inv("NtNotifyChangeKey", 10,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)&iosb,
        (ULONG_PTR)filter, (ULONG_PTR)watchSub, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)FALSE);
    PrintStatus(st, "NtNotifyChangeKey");
}

// 21) YUKSEK SEVIYE: Kolay Yaz (HKLM\... \ADI = DEGER otomatik olustur+ac+yaz+kapa)
static void h_EasyWrite(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] key_path, value_name, value_sz gerek\n"; return; }
    Oa oa; oa.Init(ToNtReg(r[0]));
    HANDLE hKey = nullptr; ULONG disp = 0;
    NTSTATUS st = Inv("NtCreateKey", 7,
        (ULONG_PTR)&hKey, (ULONG_PTR)KEY_ALL_ACCESS, (ULONG_PTR)&oa.oa,
        (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)REG_OPTION_NON_VOLATILE, (ULONG_PTR)&disp);
    if (st != 0) { PrintStatus(st, "Easy:CreateKey"); return; }
    std::wstring wn = Utf8W(r[1]);
    UNICODE_STRING un; un.Buffer = (PWSTR)wn.c_str();
    un.Length = (USHORT)(wn.size()*sizeof(wchar_t)); un.MaximumLength = un.Length+sizeof(wchar_t);
    std::wstring wv = Utf8W(r[2]);
    std::vector<BYTE> buf((wv.size()+1)*sizeof(wchar_t), 0);
    std::memcpy(buf.data(), wv.c_str(), wv.size()*sizeof(wchar_t));
    st = Inv("NtSetValueKey", 6,
        (ULONG_PTR)hKey, (ULONG_PTR)&un, (ULONG_PTR)0, (ULONG_PTR)REG_SZ,
        (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size());
    PrintStatus(st, "Easy:SetValue(SZ)");
    Inv("NtClose", 1, (ULONG_PTR)hKey);
}

// 22) YUKSEK SEVIYE: Alt anahtarlari + degerleri recursive say
static void h_CountAll(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtReg(r[0]));
    HANDLE hKey = nullptr;
    NTSTATUS st = Inv("NtOpenKey", 3,
        (ULONG_PTR)&hKey, (ULONG_PTR)KEY_READ, (ULONG_PTR)&oa.oa);
    if (st != 0) { PrintStatus(st, "CountAll:Open"); return; }
    BYTE buf[0x200]; ULONG rl=0;
    struct KFI { LARGE_INTEGER lw; ULONG ti; ULONG co; ULONG cl;
        ULONG sub; ULONG mn; ULONG mc; ULONG val; ULONG mvn; ULONG mvd; } *p = (KFI*)buf;
    std::memset(buf, 0, sizeof(buf));
    Inv("NtQueryKey", 5, (ULONG_PTR)hKey, (ULONG_PTR)KeyFullInformation,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    std::cout << "  [+] " << r[0] << " -> " << p->sub << " subkey, " << p->val << " value\n";
    Inv("NtClose", 1, (ULONG_PTR)hKey);
}

// ============================================================
void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_RX_CREATE")       h_Create(r);
    else if (api == "CUSTOM_RX_OPEN")         h_Open(r);
    else if (api == "CUSTOM_RX_OPEN_EX")      h_OpenEx(r);
    else if (api == "CUSTOM_RX_CLOSE")        h_Close(r);
    else if (api == "CUSTOM_RX_DELETE_KEY")   h_DeleteKey(r);
    else if (api == "CUSTOM_RX_SET_SZ")       h_SetSz(r);
    else if (api == "CUSTOM_RX_SET_DWORD")    h_SetDword(r);
    else if (api == "CUSTOM_RX_SET_QWORD")    h_SetQword(r);
    else if (api == "CUSTOM_RX_SET_BIN")      h_SetBin(r);
    else if (api == "CUSTOM_RX_SET_GENERIC")  h_SetGeneric(r);
    else if (api == "CUSTOM_RX_QUERY_VAL")    h_QueryVal(r);
    else if (api == "CUSTOM_RX_DELETE_VAL")   h_DeleteVal(r);
    else if (api == "CUSTOM_RX_ENUM_KEY")     h_EnumKey(r);
    else if (api == "CUSTOM_RX_ENUM_VAL")     h_EnumVal(r);
    else if (api == "CUSTOM_RX_QUERY_KEY")    h_QueryKey(r);
    else if (api == "CUSTOM_RX_FLUSH")        h_FlushKey(r);
    else if (api == "CUSTOM_RX_SAVE")         h_SaveKey(r);
    else if (api == "CUSTOM_RX_LOAD")         h_LoadKey(r);
    else if (api == "CUSTOM_RX_UNLOAD")       h_UnloadKey(r);
    else if (api == "CUSTOM_RX_NOTIFY")       h_Notify(r);
    else if (api == "CUSTOM_RX_EASY_WRITE")   h_EasyWrite(r);
    else if (api == "CUSTOM_RX_COUNT_ALL")    h_CountAll(r);
    else std::cout << "  [!] Bilinmeyen registry handler: " << api << "\n";
}

} // namespace
