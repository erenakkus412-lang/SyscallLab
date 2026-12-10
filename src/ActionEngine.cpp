#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "SyscallResolver.hpp"
#include "IndirectSyscall.hpp"
#include "StackSpoofer.hpp"
#include <iostream>
#include <iomanip>
#include <vector>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <string>
#include <sstream>

// ============================================================
// Eksik Yapılar + Fallback Sabitleri
// ============================================================
typedef struct _FILE_DISPOSITION_INFORMATION {
    BOOLEAN DeleteFile;
} FILE_DISPOSITION_INFORMATION, *PFILE_DISPOSITION_INFORMATION;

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

#ifndef PS_ATTRIBUTE_LIST_DEFINED
#define PS_ATTRIBUTE_LIST_DEFINED
typedef struct _PS_ATTRIBUTE {
    ULONG_PTR Attribute;
    SIZE_T    Size;
    union { ULONG_PTR Value; PVOID ValuePtr; };
    PSIZE_T   ReturnLength;
} PS_ATTRIBUTE, *PPS_ATTRIBUTE;
typedef struct _PS_ATTRIBUTE_LIST {
    SIZE_T TotalLength;
    PS_ATTRIBUTE Attributes[1];
} PS_ATTRIBUTE_LIST, *PPS_ATTRIBUTE_LIST;
#endif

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

namespace SyscallLab::ActionEngine {

    // ==========================================
    // Genel Yardımcılar
    // ==========================================
    std::string ReadInput(const char* prompt) {
        std::cout << prompt;
        std::string s; std::getline(std::cin, s);
        size_t a = s.find_first_not_of(" \t\r\n");
        if (a == std::string::npos) return "";
        size_t b = s.find_last_not_of(" \t\r\n");
        return s.substr(a, b - a + 1);
    }

    std::wstring ToWide(const std::string& str) {
        if (str.empty()) return L"";
        int size = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), NULL, 0);
        if (size <= 0) return L"";
        std::wstring result(size, 0);
        MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), &result[0], size);
        return result;
    }

    std::vector<BYTE> ParseHex(const std::string& hexStr) {
        std::string clean;
        for (char c : hexStr) if (!std::isspace((unsigned char)c)) clean += c;
        if (clean.empty()) return {};
        if (clean.size() % 2) clean = "0" + clean;
        std::vector<BYTE> out;
        for (size_t i = 0; i < clean.size(); i += 2) {
            if (!std::isxdigit((unsigned char)clean[i]) ||
                !std::isxdigit((unsigned char)clean[i+1])) return {};
            char buf[3] = { clean[i], clean[i+1], 0 };
            out.push_back((BYTE)std::strtoul(buf, nullptr, 16));
        }
        return out;
    }

    void InitUniStr(UNICODE_STRING& us, const std::wstring& wstr, PVOID& buf) {
        us.Length = (USHORT)(wstr.length() * sizeof(wchar_t));
        us.MaximumLength = us.Length + sizeof(wchar_t);
        buf = calloc(1, us.MaximumLength);
        if (!buf) { us.Buffer = nullptr; return; }
        if (us.Length) memcpy(buf, wstr.c_str(), us.Length);
        us.Buffer = (PWSTR)buf;
    }

    static std::wstring StripQuotesW(const std::string& s) {
        if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
            return ToWide(s.substr(1, s.size() - 2));
        return ToWide(s);
    }

    static std::wstring BuildNtFilePath(const std::wstring& w) {
        if (w.empty()) return w;
        if (w.rfind(L"\\??\\", 0) == 0) return w;
        if (w.rfind(L"\\Device\\", 0) == 0) return w;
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

    static void SafeParams(const std::vector<ULONG_PTR>& src, ULONG_PTR out[11]) {
        for (int k = 0; k < 11; ++k) out[k] = 0;
        for (size_t k = 0; k < src.size() && k < 11; ++k) out[k] = src[k];
    }

    DWORD AskPid(const char* prompt) {
        while (true) {
            std::string s = ReadInput(prompt);
            try {
                long long v = std::stoll(s);
                if (v < 0 || v > 0xFFFFFFFFLL) {
                    std::cout << "  [!] PID 0..4294967295 araliginda olmali.\n";
                    continue;
                }
                return (DWORD)v;
            } catch (...) {
                std::cout << "  [!] Gecersiz PID! Tekrar deneyin.\n";
            }
        }
    }

    ULONG_PTR AskHex(const char* prompt) {
        while (true) {
            std::string s = ReadInput(prompt);
            try { return std::stoull(s, nullptr, 16); }
            catch (...) { std::cout << "  [!] Gecersiz hex! Tekrar deneyin.\n"; }
        }
    }

    // ==========================================
    // YENİ: Handle & String Yardımcıları
    // ==========================================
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

    static HANDLE OpenProcHandle(PVOID gadget, DWORD pid, ACCESS_MASK access, NTSTATUS* pst = nullptr) {
        // 0 veya -1 → kendi süreç
        if (pid == 0 || pid == (DWORD)-1) {
            if (pst) *pst = 0;
            return GetCurrentProcess();
        }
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
            IndirectSyscall::Invoke(SyscallResolver::Instance().Resolve("NtClose"),
                gadget, 1, (ULONG_PTR)h);
    }

    static void EnablePrivilege(PVOID gadget, ULONG luidValue) {
        HANDLE hToken = nullptr;
        NTSTATUS st = IndirectSyscall::Invoke(
            SyscallResolver::Instance().Resolve("NtOpenProcessToken"), gadget, 3,
            (ULONG_PTR)GetCurrentProcess(),
            (ULONG_PTR)(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY),
            (ULONG_PTR)&hToken);
        if (st != 0 || !hToken) return;

        struct {
            ULONG PrivilegeCount;
            LUID_AND_ATTRIBUTES Privs[1];
        } tp = {};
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
    // AskAction — Direkt çalıştır (tüm CUSTOM handler'lar)
    // ============================================================
    void AskAction(Menu* menu, const std::string& apiName, DWORD ssn,
                   const std::vector<ULONG_PTR>& params,
                   const std::vector<std::string>& rawInputs,
                   bool isCustom) {
        std::cout << "\n  [1] Kuyruga Ekle\n";
        std::cout << "  [2] Direkt Calistir\n";
        std::cout << "  [0] Iptal\n";
        std::string c = ReadInput("  Secim: ");

        if (c == "1") {
            if (!menu) { std::cout << "  [!] Menu null!\n"; return; }
            menu->AddToQueue(apiName, ssn, params, rawInputs);
            std::cout << "  [+] Kuyruga eklendi!\n";
            return;
        }
        if (c != "2") return;

        PVOID gadget = SyscallResolver::Instance().GetSyscallGadget();
        if (!gadget) { std::cout << "  [!] Gadget yok\n"; return; }
        NTSTATUS st = 0;

        auto R = [&](const char* name) {
            return SyscallResolver::Instance().Resolve(name);
        };
        auto In = [&](const char* name, DWORD n,
                      ULONG_PTR a0 = 0, ULONG_PTR a1 = 0, ULONG_PTR a2 = 0,
                      ULONG_PTR a3 = 0, ULONG_PTR a4 = 0, ULONG_PTR a5 = 0,
                      ULONG_PTR a6 = 0, ULONG_PTR a7 = 0, ULONG_PTR a8 = 0,
                      ULONG_PTR a9 = 0, ULONG_PTR a10 = 0) {
            return IndirectSyscall::Invoke(R(name), gadget, n,
                a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10);
        };

        auto raw = [&](size_t i) -> std::string {
            return i < rawInputs.size() ? rawInputs[i] : "";
        };

        // ============================================================
        // CUSTOM_CREATE_PROCESS
        // ============================================================
        if (isCustom && apiName == "CUSTOM_CREATE_PROCESS") {
            if (rawInputs.empty()) { std::cout << "  [!] path yok\n"; return; }
            std::wstring dosPath = StripQuotesW(rawInputs[0]);
            std::wstring ntPath =
                (dosPath.rfind(L"\\??\\", 0) == 0 || dosPath.rfind(L"\\Device\\", 0) == 0)
                ? dosPath : (L"\\??\\" + dosPath);
            std::wstring curDir = dosPath;
            size_t slash = curDir.find_last_of(L'\\');
            curDir = (slash != std::wstring::npos) ? curDir.substr(0, slash + 1) : std::wstring(L"C:\\");

            auto mkUS = [](const std::wstring& w) {
                UNICODE_STRING u; u.Buffer = (PWSTR)w.c_str();
                u.Length = (USHORT)(w.length() * sizeof(wchar_t));
                u.MaximumLength = u.Length + sizeof(wchar_t); return u;
            };
            UNICODE_STRING uDos = mkUS(dosPath), uNt = mkUS(ntPath), uCur = mkUS(curDir);

            typedef NTSTATUS(NTAPI* pRtlCPPE)(PRTL_USER_PROCESS_PARAMETERS*, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PVOID, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, ULONG);
            typedef VOID(NTAPI* pRtlDPP)(PRTL_USER_PROCESS_PARAMETERS);
            typedef NTSTATUS(NTAPI* pRtlCUP)(PUNICODE_STRING, ULONG, PRTL_USER_PROCESS_PARAMETERS, PVOID, PVOID, HANDLE, BOOLEAN, HANDLE, HANDLE, PVOID);
            HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
            auto RtlCPPE = (pRtlCPPE)GetProcAddress(hNtdll, "RtlCreateProcessParametersEx");
            auto RtlDPP  = (pRtlDPP )GetProcAddress(hNtdll, "RtlDestroyProcessParameters");
            auto RtlCUP  = (pRtlCUP )GetProcAddress(hNtdll, "RtlCreateUserProcess");
            if (!RtlCPPE || !RtlCUP) { std::cout << "  [!] ntdll fonksiyonlari bulunamadi\n"; return; }

            // Process parametreleri: image = NT yolu (\??\), komut satiri = DOS yolu
            PRTL_USER_PROCESS_PARAMETERS pp = nullptr;
            // ImagePathName = DOS yolu (yeni surecin PEB'i icin; yoksa Chrome gibi
            // programlar kendi klasorunu bulup yanindaki DLL'leri -chrome_elf.dll-
            // yukleyemez). Kernel tarafina (RtlCreateUserProcess) NT yolu verilir.
            RtlCPPE(&pp, &uDos, nullptr, &uCur, &uDos, nullptr, nullptr, nullptr, nullptr, nullptr, 0);
            if (!pp) { std::cout << "  [!] RtlCreateProcessParametersEx basarisiz\n"; return; }

            // RTL_USER_PROCESS_INFORMATION (DOGAL hizalama; packed OLMAZ, yoksa
            // ProcessHandle/ThreadHandle yanlis offset'ten okunur).
            struct RTL_UPI {
                ULONG     Length;
                HANDLE    ProcessHandle;
                HANDLE    ThreadHandle;
                CLIENT_ID ClientId;
                BYTE      ImageInformation[0x48];
            };
            RTL_UPI pi; memset(&pi, 0, sizeof(pi)); pi.Length = sizeof(pi);

            // RtlCreateUserProcess surec/thread'i dogru kurar (NtCreateUserProcess'i
            // dogru PS_CREATE_INFO/PS_ATTRIBUTE_LIST ile ntdll icinden cagirir).
            // Surec ASKIDA olusur; thread'i indirect NtResumeThread ile baslatiriz.
            st = RtlCUP(&uNt, 0, pp, nullptr, nullptr, nullptr, FALSE, nullptr, nullptr, &pi);
            if (st == 0) {
                NTSTATUS rt = In("NtResumeThread", 2, (ULONG_PTR)pi.ThreadHandle, (ULONG_PTR)0);
                DWORD newPid = (DWORD)(ULONG_PTR)pi.ClientId.UniqueProcess;
                std::cout << "  [+] Surec olusturuldu. PID=" << newPid
                          << " (resume=0x" << std::hex << (DWORD)rt << std::dec << ")\n";
                if (pi.ThreadHandle)  CloseNt(gadget, pi.ThreadHandle);
                if (pi.ProcessHandle) CloseNt(gadget, pi.ProcessHandle);
            }
            if (RtlDPP) RtlDPP(pp);
        }
                                // CUSTOM_OPEN_PROCESS — handle testi
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_OPEN_PROCESS") {
            DWORD pid = DecVal(raw(0));
            ACCESS_MASK access = (ACCESS_MASK)HexVal(raw(1), PROCESS_ALL_ACCESS);
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid, access, &stOpen);
            st = stOpen;
            if (h) {
                std::cout << "  [+] hProcess = 0x" << std::hex << (ULONG_PTR)h << std::dec << "\n";
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_TERMINATE_PROCESS
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_TERMINATE_PROCESS") {
            DWORD pid = DecVal(raw(0));
            NTSTATUS exitCode = (NTSTATUS)HexVal(raw(1), 0);
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_TERMINATE, &stOpen);
            if (!h) { st = stOpen; }
            else {
                st = In("NtTerminateProcess", 2, (ULONG_PTR)h, (ULONG_PTR)exitCode);
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_SUSPEND_PROCESS / CUSTOM_RESUME_PROCESS
        // ============================================================
        else if (isCustom && (apiName == "CUSTOM_SUSPEND_PROCESS" || apiName == "CUSTOM_RESUME_PROCESS")) {
            DWORD pid = DecVal(raw(0));
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_SUSPEND_RESUME, &stOpen);
            if (!h) { st = stOpen; }
            else {
                const char* fn = (apiName == "CUSTOM_SUSPEND_PROCESS") ? "NtSuspendProcess" : "NtResumeProcess";
                st = In(fn, 1, (ULONG_PTR)h);
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_QUERY_PROCESS_INFO
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_QUERY_PROCESS_INFO") {
            DWORD pid = DecVal(raw(0));
            ULONG infoClass = (ULONG)HexVal(raw(1), 0);
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, &stOpen);
            if (!h) { st = stOpen; }
            else {
                BYTE buf[256] = {};
                ULONG retLen = 0;
                st = In("NtQueryInformationProcess", 5,
                    (ULONG_PTR)h, (ULONG_PTR)infoClass,
                    (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&retLen);
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_SET_PROCESS_INFO
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_SET_PROCESS_INFO") {
            DWORD pid = DecVal(raw(0));
            ULONG infoClass = (ULONG)HexVal(raw(1), 0);
            std::vector<BYTE> data = ParseHex(raw(2));
            if (data.empty()) { std::cout << "  [!] veri bos\n"; return; }
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_SET_INFORMATION, &stOpen);
            if (!h) { st = stOpen; }
            else {
                st = In("NtSetInformationProcess", 4,
                    (ULONG_PTR)h, (ULONG_PTR)infoClass,
                    (ULONG_PTR)data.data(), (ULONG_PTR)data.size());
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_DEBUG_PROCESS
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_DEBUG_PROCESS") {
            DWORD pid = DecVal(raw(0));
            EnablePrivilege(gadget, SE_DEBUG_PRIVILEGE);
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid, PROCESS_ALL_ACCESS, &stOpen);
            if (!h) { st = stOpen; }
            else {
                // NtDebugActiveProcess gecerli bir debug-object handle ister;
                // NULL gecilirse 0xC000000D doner. Once debug nesnesi olustur.
                HANDLE hDbg = nullptr;
                OBJECT_ATTRIBUTES oaDbg; InitializeObjectAttributes(&oaDbg, nullptr, 0, nullptr, nullptr);
                NTSTATUS stDbg = In("NtCreateDebugObject", 4,
                    (ULONG_PTR)&hDbg, (ULONG_PTR)0x1F000F, (ULONG_PTR)&oaDbg, (ULONG_PTR)0);
                if (stDbg != 0 || !hDbg) { st = stDbg; }
                else {
                    st = In("NtDebugActiveProcess", 2, (ULONG_PTR)h, (ULONG_PTR)hDbg);
                    CloseNt(gadget, hDbg);
                }
                CloseNt(gadget, h);
            }
        }
                // CUSTOM_INJECT_SHELLCODE
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_INJECT_SHELLCODE") {
            if (rawInputs.size() < 2) { std::cout << "  [!] pid/hex yok\n"; return; }
            DWORD pid = (DWORD)std::strtoul(rawInputs[0].c_str(), nullptr, 0);
            std::vector<BYTE> shellcode = ParseHex(rawInputs[1]);
            if (shellcode.empty()) { std::cout << "  [!] Gecersiz shellcode hex\n"; return; }

            NTSTATUS stOpen = 0;
            HANDLE hProc = OpenProcHandle(gadget, pid,
                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION, &stOpen);
            if (!hProc) { st = stOpen; }
            else {
                PVOID base = nullptr; SIZE_T size = shellcode.size();
                st = In("NtAllocateVirtualMemory", 6,
                    (ULONG_PTR)hProc, (ULONG_PTR)&base, 0, (ULONG_PTR)&size,
                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (st == 0) {
                    SIZE_T written = 0;
                    st = In("NtWriteVirtualMemory", 5,
                        (ULONG_PTR)hProc, (ULONG_PTR)base,
                        (ULONG_PTR)shellcode.data(), (ULONG_PTR)shellcode.size(),
                        (ULONG_PTR)&written);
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
        // ============================================================
        // CUSTOM_APC_INJECTION
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_APC_INJECTION") {
            DWORD tid = DecVal(raw(0));
            ULONG_PTR apcAddr = HexVal(raw(1));
            if (!apcAddr) { std::cout << "  [!] APC adresi 0\n"; return; }
            NTSTATUS stOpen = 0;
            HANDLE hThread = OpenThreadHandle(gadget, tid,
                THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, &stOpen);
            if (!hThread) { st = stOpen; }
            else {
                st = In("NtQueueApcThread", 5,
                    (ULONG_PTR)hThread, apcAddr, 0, 0, 0);
                CloseNt(gadget, hThread);
            }
        }
        // ============================================================
        // CUSTOM_SUSPEND_THREAD / CUSTOM_RESUME_THREAD / CUSTOM_ALERT_RESUME_THREAD
        // ============================================================
        else if (isCustom && (apiName == "CUSTOM_SUSPEND_THREAD" ||
                              apiName == "CUSTOM_RESUME_THREAD"  ||
                              apiName == "CUSTOM_ALERT_RESUME_THREAD")) {
            DWORD tid = DecVal(raw(0));
            NTSTATUS stOpen = 0;
            HANDLE hThread = OpenThreadHandle(gadget, tid, THREAD_SUSPEND_RESUME, &stOpen);
            if (!hThread) { st = stOpen; }
            else {
                ULONG prev = 0;
                if (apiName == "CUSTOM_SUSPEND_THREAD")
                    st = In("NtSuspendThread", 2, (ULONG_PTR)hThread, (ULONG_PTR)&prev);
                else if (apiName == "CUSTOM_RESUME_THREAD")
                    st = In("NtResumeThread", 2, (ULONG_PTR)hThread, (ULONG_PTR)&prev);
                else
                    st = In("NtAlertResumeThread", 2, (ULONG_PTR)hThread, (ULONG_PTR)&prev);
                CloseNt(gadget, hThread);
            }
        }
        // ============================================================
        // CUSTOM_GET_THREAD_CONTEXT / CUSTOM_SET_THREAD_CONTEXT
        // ============================================================
        else if (isCustom && (apiName == "CUSTOM_GET_THREAD_CONTEXT" ||
                              apiName == "CUSTOM_SET_THREAD_CONTEXT")) {
            DWORD tid = DecVal(raw(0));
            NTSTATUS stOpen = 0;
            ACCESS_MASK acc = (apiName == "CUSTOM_GET_THREAD_CONTEXT")
                ? THREAD_GET_CONTEXT : THREAD_SET_CONTEXT;
            HANDLE hThread = OpenThreadHandle(gadget, tid, acc, &stOpen);
            if (!hThread) { st = stOpen; }
            else {
                CONTEXT ctx = {}; ctx.ContextFlags = CONTEXT_FULL;
                const char* fn = (apiName == "CUSTOM_GET_THREAD_CONTEXT")
                    ? "NtGetContextThread" : "NtSetContextThread";
                st = In(fn, 2, (ULONG_PTR)hThread, (ULONG_PTR)&ctx);
                CloseNt(gadget, hThread);
            }
        }
        // ============================================================
        // CUSTOM_ALLOC_MEM: [pid, size_hex, prot_hex]
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_ALLOC_MEM") {
            DWORD pid = DecVal(raw(0));
            SIZE_T sz = SizeVal(raw(1), 0x1000);
            ULONG prot = (ULONG)HexVal(raw(2), PAGE_READWRITE);
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
                &stOpen);
            if (!h) { st = stOpen; }
            else {
                PVOID base = nullptr; SIZE_T regionSize = sz;
                st = In("NtAllocateVirtualMemory", 6,
                    (ULONG_PTR)h, (ULONG_PTR)&base, 0, (ULONG_PTR)&regionSize,
                    MEM_COMMIT | MEM_RESERVE, prot);
                if (st == 0)
                    std::cout << "  [+] base = 0x" << std::hex << (ULONG_PTR)base
                              << " size = 0x" << sz << std::dec << "\n";
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_PROTECT_MEM: [pid, addr_hex, size_hex, prot_hex]
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_PROTECT_MEM") {
            DWORD pid = DecVal(raw(0));
            ULONG_PTR addr = HexVal(raw(1));
            SIZE_T sz = SizeVal(raw(2), 0x1000);
            ULONG prot = (ULONG)HexVal(raw(3), PAGE_READWRITE);
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, &stOpen);
            if (!h) { st = stOpen; }
            else {
                ULONG oldProt = 0;
                st = In("NtProtectVirtualMemory", 5,
                    (ULONG_PTR)h, (ULONG_PTR)&addr, (ULONG_PTR)&sz,
                    (ULONG_PTR)prot, (ULONG_PTR)&oldProt);
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_READ_MEM: [pid, addr_hex, size_hex]
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_READ_MEM") {
            DWORD pid = DecVal(raw(0));
            ULONG_PTR addr = HexVal(raw(1));
            SIZE_T sz = SizeVal(raw(2), 0x100);
            std::vector<BYTE> buf(sz, 0);
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, &stOpen);
            if (!h) { st = stOpen; }
            else {
                SIZE_T br = 0;
                st = In("NtReadVirtualMemory", 5,
                    (ULONG_PTR)h, addr, (ULONG_PTR)buf.data(),
                    (ULONG_PTR)sz, (ULONG_PTR)&br);
                if (st == 0) {
                    std::cout << "  [+] Okunan (" << br << " bayt): ";
                    for (SIZE_T k = 0; k < br && k < 32; ++k) {
                        char hx[4]; snprintf(hx, sizeof(hx), "%02X ", buf[k]); std::cout << hx;
                    }
                    std::cout << "\n";
                }
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_WRITE_MEM: [pid, addr_hex, data_hex]
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_WRITE_MEM") {
            DWORD pid = DecVal(raw(0));
            ULONG_PTR addr = HexVal(raw(1));
            std::vector<BYTE> data = ParseHex(raw(2));
            if (data.empty()) { std::cout << "  [!] veri bos\n"; return; }
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, &stOpen);
            if (!h) { st = stOpen; }
            else {
                SIZE_T bw = 0;
                st = In("NtWriteVirtualMemory", 5,
                    (ULONG_PTR)h, addr, (ULONG_PTR)data.data(),
                    (ULONG_PTR)data.size(), (ULONG_PTR)&bw);
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_QUERY_MEM: [pid, addr_hex]
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_QUERY_MEM") {
            DWORD pid = DecVal(raw(0));
            ULONG_PTR addr = HexVal(raw(1));
            NTSTATUS stOpen = 0;
            HANDLE h = OpenProcHandle(gadget, pid,
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, &stOpen);
            if (!h) { st = stOpen; }
            else {
                BYTE buf[0x30] = {}; SIZE_T rl = 0;
                st = In("NtQueryVirtualMemory", 6,
                    (ULONG_PTR)h, addr, 0, (ULONG_PTR)buf,
                    (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
                CloseNt(gadget, h);
            }
        }
        // ============================================================
        // CUSTOM_DELETE_FILE
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_DELETE_FILE") {
            if (rawInputs.empty()) { std::cout << "  [!] path yok\n"; return; }
            std::wstring ntPath = BuildNtFilePath(StripQuotesW(rawInputs[0]));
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
        // ============================================================
        // CUSTOM_DELETE_KEY
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_DELETE_KEY") {
            if (rawInputs.empty()) { std::cout << "  [!] key yok\n"; return; }
            std::wstring ntKey = BuildNtRegPath(StripQuotesW(rawInputs[0]));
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
        // ============================================================
        // CUSTOM_SET_VALUE_KEY: [key_path, value_name, type, data_hex]
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_SET_VALUE_KEY") {
            if (rawInputs.size() < 4) { std::cout << "  [!] eksik arg\n"; return; }
            std::wstring ntKey = BuildNtRegPath(StripQuotesW(raw(0)));
            std::wstring wName = StripQuotesW(raw(1));
            ULONG type = (ULONG)HexVal(raw(2), REG_SZ);
            std::vector<BYTE> data = ParseHex(raw(3));
            if (data.empty()) { std::cout << "  [!] veri bos\n"; return; }

            UNICODE_STRING uKey, uName;
            uKey.Buffer = (PWSTR)ntKey.c_str();
            uKey.Length = uKey.MaximumLength = (USHORT)(ntKey.length() * sizeof(wchar_t));
            uName.Buffer = (PWSTR)wName.c_str();
            uName.Length = uName.MaximumLength = (USHORT)(wName.length() * sizeof(wchar_t));
            OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &uKey, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
            HANDLE hKey = nullptr;

            st = In("NtOpenKey", 3, (ULONG_PTR)&hKey, KEY_SET_VALUE, (ULONG_PTR)&oa);
            if (st == 0) {
                st = In("NtSetValueKey", 6,
                    (ULONG_PTR)hKey, (ULONG_PTR)&uName, 0, (ULONG_PTR)type,
                    (ULONG_PTR)data.data(), (ULONG_PTR)data.size());
                CloseNt(gadget, hKey);
            }
        }
        // ============================================================
        // CUSTOM_DEBUG_PRIVILEGE (kendi token'ı)
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_DEBUG_PRIVILEGE") {
            EnablePrivilege(gadget, SE_DEBUG_PRIVILEGE);
            st = 0;
        }
        // ============================================================
        // CUSTOM_CREATE_EVENT: [type, initial_state]
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_CREATE_EVENT") {
            ULONG type = (ULONG)HexVal(raw(0), 1); // 0=Notification, 1=Synchronization
            ULONG initialState = (ULONG)HexVal(raw(1), 0);
            OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
            HANDLE hEvent = nullptr;
            st = In("NtCreateEvent", 5,
                (ULONG_PTR)&hEvent, (ULONG_PTR)EVENT_ALL_ACCESS, (ULONG_PTR)&oa,
                (ULONG_PTR)type, (ULONG_PTR)initialState);
            if (hEvent) CloseNt(gadget, hEvent);
        }
        // ============================================================
        // CUSTOM_SHUTDOWN: [action] 1=Sleep 2=Shutdown 6=Hibernate
        // ============================================================
        else if (isCustom && apiName == "CUSTOM_SHUTDOWN") {
            ULONG action = (ULONG)HexVal(raw(0), 2);
            EnablePrivilege(gadget, SE_SHUTDOWN_PRIVILEGE);
            st = In("NtShutdownSystem", 1, (ULONG_PTR)action);
        }
        // ============================================================
        // Bilinmeyen CUSTOM_
        // ============================================================
        else if (isCustom) {
            std::cout << "  [!] Bilinmeyen ozel islem: " << apiName << "\n";
            return;
        }
        // ============================================================
        // STANDART SYSCALL — kullanıcı özel parametre girdiği için
        // olduğu gibi çağırır. Artık menu fonksiyonları handle-gerektiren
        // işlemler için CUSTOM_* handler'ları kullanıyor.
        // ============================================================
        else {
            if (!ssn) { std::cout << "  [!] SSN cozulemedi: " << apiName << "\n"; return; }
            ULONG_PTR sp[11]; SafeParams(params, sp);
            st = IndirectSyscall::Invoke(ssn, gadget, (DWORD)params.size(),
                sp[0], sp[1], sp[2], sp[3], sp[4], sp[5],
                sp[6], sp[7], sp[8], sp[9], sp[10]);
        }

        std::cout << "  NTSTATUS = 0x" << std::hex << (DWORD)st << std::dec
                  << (st == 0 ? "  [OK]" : "  [FAIL]") << "\n";
    }

    // ==========================================
    // ANA MENÜ
    // ==========================================
    void ShowMenu(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== EYLEM MOTORU (Tum Islemler) ===\n";
            std::cout << " [1] Surec (Process) Islemleri\n";
            std::cout << " [2] Is Parcacigi (Thread) Islemleri\n";
            std::cout << " [3] Sanal Bellek (Memory) Islemleri\n";
            std::cout << " [4] Dosya Sistemi (File) Islemleri\n";
            std::cout << " [5] Kayit Defteri (Registry) Islemleri\n";
            std::cout << " [6] Yetkilendirme (Token) & Privilege\n";
            std::cout << " [7] Senkronizasyon (Sync) & IPC\n";
            std::cout << " [8] Section (Memory Mapping) Islemleri\n";
            std::cout << " [9] Sistem Kontrolu (Shutdown/Debug)\n";
            std::cout << " [10] Debug & Anti-Debug\n";
            std::cout << " [11] Job Object\n";
            std::cout << " [12] Driver / Service / Namespace\n";
            std::cout << " [13] ALPC (Advanced LPC)\n";
            std::cout << " [14] Transactions (KTM)\n";
            std::cout << " [15] Enclaves (SGX/VBS)\n";
            std::cout << " [16] Wow64 (32-bit on 64)\n";
            std::cout << " [17] Power & Batarya\n";
            std::cout << " [18] Timer2 & Resolution\n";
            std::cout << " [19] GENIS KATALOG (420+ Nt* API)\n";
            std::cout << " [0] Geri Don\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            else if (c == "1") MenuProcess(menu);
            else if (c == "2") MenuThread(menu);
            else if (c == "3") MenuMemory(menu);
            else if (c == "4") MenuFile(menu);
            else if (c == "5") MenuRegistry(menu);
            else if (c == "6") MenuToken(menu);
            else if (c == "7") MenuSync(menu);
            else if (c == "8") MenuSection();
            else if (c == "9") MenuSystem(menu);
            else if (c == "10") MenuDebugFull(menu);
            else if (c == "11") MenuJobFull(menu);
            else if (c == "12") MenuDriverFull(menu);
            else if (c == "13") MenuAlpcFull(menu);
            else if (c == "14") MenuTransactionFull(menu);
            else if (c == "15") MenuEnclaveFull(menu);
            else if (c == "16") MenuWow64Full(menu);
            else if (c == "17") MenuPowerFull(menu);
            else if (c == "18") MenuTimer2Full(menu);
            else if (c == "19") MenuAdvanced(menu);
        }
    }

    // ==========================================
    // 1. SÜREÇ — tüm handle-gerektiren çağrılar CUSTOM_*
    // ==========================================
    void MenuProcess(Menu* menu) {
        // Tam islevli, 40+ islemli yeni menuye yonlendir.
        MenuProcessFull(menu);
    }

    // ==========================================
    // 2. THREAD — Tam katmanli menuye yonlendir (40+ islem)
    // ==========================================
    void MenuThread(Menu* menu) {
        MenuThreadFull(menu);
    }

    // ESKI MENU ARTIK KULLANILMIYOR - MenuThreadFull'a yonlendirildi
#if 0
    static void MenuThreadLegacyUnused(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== THREAD ISLEMLERI ===\n";
            std::cout << " [1] Thread Askıya Al (NtSuspendThread)\n";
            std::cout << " [2] Thread Devam Ettir (NtResumeThread)\n";
            std::cout << " [3] APC Injection (NtQueueApcThread)\n";
            std::cout << " [4] Thread Context Oku (NtGetContextThread)\n";
            std::cout << " [5] Thread Context Yaz (NtSetContextThread)\n";
            std::cout << " [6] APC ile Uyandir (NtAlertResumeThread)\n";
            std::cout << " [0] Geri Don\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;

            if (c == "1") {
                DWORD tid = AskPid(" Hedef TID: ");
                AskAction(menu, "CUSTOM_SUSPEND_THREAD", 0, { tid },
                    { std::to_string(tid) }, true);
                system("pause");
            }
            else if (c == "2") {
                DWORD tid = AskPid(" Hedef TID: ");
                AskAction(menu, "CUSTOM_RESUME_THREAD", 0, { tid },
                    { std::to_string(tid) }, true);
                system("pause");
            }
            else if (c == "3") {
                DWORD tid = AskPid(" Hedef TID: ");
                ULONG_PTR addr = AskHex(" APC Fonksiyon Adresi (Hex): ");
                char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)addr);
                AskAction(menu, "CUSTOM_APC_INJECTION", 0,
                    { tid, addr }, { std::to_string(tid), b }, true);
                system("pause");
            }
            else if (c == "4") {
                DWORD tid = AskPid(" Hedef TID: ");
                AskAction(menu, "CUSTOM_GET_THREAD_CONTEXT", 0, { tid },
                    { std::to_string(tid) }, true);
                system("pause");
            }
            else if (c == "5") {
                DWORD tid = AskPid(" Hedef TID: ");
                AskAction(menu, "CUSTOM_SET_THREAD_CONTEXT", 0, { tid },
                    { std::to_string(tid) }, true);
                system("pause");
            }
            else if (c == "6") {
                DWORD tid = AskPid(" Hedef TID: ");
                AskAction(menu, "CUSTOM_ALERT_RESUME_THREAD", 0, { tid },
                    { std::to_string(tid) }, true);
                system("pause");
            }
        }
    }
#endif

    // ==========================================
    // 3. BELLEK - Tam katmanli menuye yonlendir (30 islem)
    // ==========================================
    void MenuMemory(Menu* menu) {
        MenuMemoryFull(menu);
    }

#if 0
    static void MenuMemoryLegacyUnused(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== BELLEK ISLEMLERI ===\n";
            std::cout << " [1] Bellek Ayir (NtAllocateVirtualMemory)\n";
            std::cout << " [2] Korumasini Degistir (NtProtectVirtualMemory)\n";
            std::cout << " [3] Bellekten Oku (NtReadVirtualMemory)\n";
            std::cout << " [4] Bellege Yaz (NtWriteVirtualMemory)\n";
            std::cout << " [5] Sanal Bellek Sorgula (NtQueryVirtualMemory)\n";
            std::cout << " [0] Geri Don\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;

            if (c == "1") {
                DWORD pid = AskPid(" Hedef PID: ");
                std::string szS = ReadInput(" Boyut (0x1000): ");
                std::string prS = ReadInput(" Protection (0x04): ");
                AskAction(menu, "CUSTOM_ALLOC_MEM", 0, { pid },
                    { std::to_string(pid), szS.empty() ? "0x1000" : szS,
                      prS.empty() ? "0x04" : prS }, true);
                system("pause");
            }
            else if (c == "2") {
                DWORD pid = AskPid(" Hedef PID: ");
                ULONG_PTR addr = AskHex(" Adres (Hex): ");
                std::string szS = ReadInput(" Boyut (0x1000): ");
                std::string prS = ReadInput(" Yeni Protection (0x20): ");
                char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)addr);
                AskAction(menu, "CUSTOM_PROTECT_MEM", 0, { pid, addr },
                    { std::to_string(pid), b, szS.empty() ? "0x1000" : szS,
                      prS.empty() ? "0x20" : prS }, true);
                system("pause");
            }
            else if (c == "3") {
                DWORD pid = AskPid(" Hedef PID: ");
                ULONG_PTR addr = AskHex(" Adres (Hex): ");
                std::string szS = ReadInput(" Boyut (0x100): ");
                char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)addr);
                AskAction(menu, "CUSTOM_READ_MEM", 0, { pid, addr },
                    { std::to_string(pid), b, szS.empty() ? "0x100" : szS }, true);
                system("pause");
            }
            else if (c == "4") {
                DWORD pid = AskPid(" Hedef PID: ");
                ULONG_PTR addr = AskHex(" Adres (Hex): ");
                std::string hexData = ReadInput(" Hex Data: ");
                char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)addr);
                AskAction(menu, "CUSTOM_WRITE_MEM", 0, { pid, addr },
                    { std::to_string(pid), b, hexData }, true);
                system("pause");
            }
            else if (c == "5") {
                DWORD pid = AskPid(" Hedef PID: ");
                ULONG_PTR addr = AskHex(" Adres (Hex): ");
                char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)addr);
                AskAction(menu, "CUSTOM_QUERY_MEM", 0, { pid, addr },
                    { std::to_string(pid), b }, true);
                system("pause");
            }
        }
    }
#endif

    // ==========================================
    // 4. DOSYA - Tam katmanli menuye yonlendir (28 islem)
    // ==========================================
    void MenuFile(Menu* menu) {
        MenuFileFull(menu);
    }

#if 0
    static void MenuFileLegacyUnused(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== DOSYA ISLEMLERI ===\n";
            std::cout << " [1] Dosya Sil\n";
            std::cout << " [2] Sablonlardan dosya islemi (Menu 3)\n";
            std::cout << " [0] Geri Don\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;

            if (c == "1") {
                std::string path = ReadInput(" Dosya Yolu: ");
                AskAction(menu, "CUSTOM_DELETE_FILE", 0, { 0 }, { path }, true);
                system("pause");
            }
            else if (c == "2") {
                std::cout << "  Menu [3] > [1] Sablondan sec bolumunu kullanin.\n";
                system("pause");
            }
        }
    }
#endif

    // ==========================================
    // 5. REGISTRY - Tam katmanli menuye yonlendir (22 islem)
    // ==========================================
    void MenuRegistry(Menu* menu) {
        MenuRegistryFull(menu);
    }

#if 0
    static void MenuRegistryLegacyUnused(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== REGISTRY ISLEMLERI ===\n";
            std::cout << " [1] Anahtar Sil (NtDeleteKey)\n";
            std::cout << " [2] Deger Yaz (NtSetValueKey)\n";
            std::cout << " [0] Geri Don\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;

            if (c == "1") {
                std::string keyPath = ReadInput(" Anahtar (HKLM\\Software\\Test): ");
                AskAction(menu, "CUSTOM_DELETE_KEY", 0, { 0 }, { keyPath }, true);
                system("pause");
            }
            else if (c == "2") {
                std::string keyPath   = ReadInput(" Anahtar Yolu: ");
                std::string valueName = ReadInput(" Deger Adi: ");
                std::string typeS     = ReadInput(" Tip (1=REG_SZ, 3=REG_BINARY): ");
                std::string dataHex   = ReadInput(" Veri (hex, orn: 48656C6C6F00): ");
                AskAction(menu, "CUSTOM_SET_VALUE_KEY", 0, { 0 },
                    { keyPath, valueName, typeS.empty() ? "1" : typeS, dataHex }, true);
                system("pause");
            }
        }
    }
#endif

    // ==========================================
    // 6. TOKEN - Tam katmanli menuye yonlendir (32 islem)
    // ==========================================
    void MenuToken(Menu* menu) {
        MenuTokenFull(menu);
    }

    // ==========================================
    // 7. SYNC - Tam katmanli menuye yonlendir (22 islem)
    // ==========================================
    void MenuSync(Menu* menu) {
        MenuSyncFull(menu);
    }

#if 0
    // ESKI KISA MENULER - KULLANILMIYOR
    static void MenuTokenLegacyUnused(Menu* menu) {
        while (true) {
            if (false) {
                AskAction(menu, "CUSTOM_DEBUG_PRIVILEGE", 0, { 0 }, { "" }, true);
            }
            break;
        }
    }
    static void MenuSyncLegacyUnused(Menu* menu) {
        while (true) {
            if (false) {
                AskAction(menu, "CUSTOM_CREATE_EVENT", 0, { 0 }, { "", "" }, true);
            }
            break;
        }
    }
#endif

    // ==========================================
    // 8. SECTION (eski placeholder — Bellek menusunde (3) de var)
    // ==========================================
    void MenuSection(Menu* /*menu*/) {
        system("cls");
        std::cout << "\n=== SECTION ===\n (Yapim asamasinda...)\n";
        system("pause");
    }

    // ==========================================
    // 9. SISTEM - Tam katmanli menuye yonlendir (26 islem)
    // ==========================================
    void MenuSystem(Menu* menu) {
        MenuSystemFull(menu);
    }

#if 0
    static void MenuSystemLegacyUnused(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== SISTEM ISLEMLERI ===\n";
            std::cout << " [1] Bilgisayari Kapat (NtShutdownSystem, 2)\n";
            std::cout << " [2] Uyku Moduna Al (NtShutdownSystem, 1)\n";
            std::cout << " [0] Geri Don\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;

            if (c == "1" || c == "2") {
                std::string act = (c == "1") ? "2" : "1";
                AskAction(menu, "CUSTOM_SHUTDOWN", 0, { 0 }, { act }, true);
                system("pause");
            }
        }
    }
#endif

} // namespace SyscallLab::ActionEngine