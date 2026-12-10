#pragma once
// ============================================================
// ProcessHandlers.hpp
//   SyscallLab Surec (Process) Kategorisi - TAM Islevli Handler'lar
//
//   Her handler:
//     - Gerekli handle'lari kendi acar/kapar
//     - Syscall'u indirect/CET/spoof yolla calistirir
//     - Sonucu okunabilir sekilde ekrana basar (struct decode, NTSTATUS map)
//     - $out:name formatinda sonucu ChainState'e kaydedebilir
//     - $in:name formatinda onceki adimdan handle/deger alabilir
//
//   Menu:
//     MenuProcessFull(Menu*) — 40+ secenekli tam katmanli menu
// ============================================================
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winternl.h>
#include <string>
#include <map>
#include <vector>
#include <cstdint>

namespace SyscallLab {
    class Menu;
}

namespace SyscallLab::ProcessHandlers {

    // ============================================================
    // ChainState — zincirleme calismalar icin handle/degisken deposu
    // ============================================================
    class ChainState {
    public:
        static ChainState& Instance();

        // Handle operasyonlari
        void   StoreHandle(const std::string& name, HANDLE h, bool ownsIt = true);
        HANDLE GetHandle  (const std::string& name) const;   // null = yok
        bool   HasHandle  (const std::string& name) const;
        void   ReleaseHandle(const std::string& name, PVOID gadget); // NtClose + sil
        void   CloseAll(PVOID gadget);                        // temizlik

        // Degisken (ULONG_PTR) operasyonlari — adresler, PID'ler, boyutlar
        void      StoreVar(const std::string& name, ULONG_PTR v);
        ULONG_PTR GetVar  (const std::string& name, ULONG_PTR def = 0) const;
        bool      HasVar  (const std::string& name) const;

        // Yardimci: $in:xxx → stored handle, $out:xxx → kaydet
        // Isimler kullanici tarafindan girilir, ornek: "hProc1", "peb", "pid123"
        void DumpAll() const; // konsola tum degerleri bas

    private:
        struct HEntry { HANDLE h; bool owned; };
        std::map<std::string, HEntry>    m_handles;
        std::map<std::string, ULONG_PTR> m_vars;
    };

    // ============================================================
    // Pretty-Print Yardimcilari (ekrana insan-okur sekilde yaz)
    // ============================================================
    const char* NtStatusName(NTSTATUS st);
    void PrintStatus(NTSTATUS st, const char* op);
    void PrintHexdump(const void* data, size_t len, const char* label);
    void PrintPbi   (const void* pbi);                        // PROCESS_BASIC_INFORMATION
    void PrintPeb   (PVOID gadget, HANDLE hProc, PVOID pebAddr);
    void PrintImageFileName(PVOID gadget, HANDLE hProc);
    void PrintCommandLine  (PVOID gadget, HANDLE hProc);
    void PrintSessionId    (PVOID gadget, HANDLE hProc);
    void PrintHandleCount  (PVOID gadget, HANDLE hProc);
    void PrintPriorityClass(PVOID gadget, HANDLE hProc);
    void PrintProtection   (PVOID gadget, HANDLE hProc);
    void PrintMitigationPolicy(PVOID gadget, HANDLE hProc);
    void PrintWorkingSet   (PVOID gadget, HANDLE hProc);
    void PrintTokenUserOf  (PVOID gadget, HANDLE hProc);
    void PrintProcessTimes (PVOID gadget, HANDLE hProc);

    // ============================================================
    // Girdi cozme: PID / Handle / Hex / $in:... yardimcilari
    // ============================================================
    // "$in:hProc"  → chain'den handle al
    // "$self"      → GetCurrentProcess()
    // "$cur"       → GetCurrentProcess()
    // "<decimal>"  → PID
    // "0x..."      → hex deger (handle veya adres)
    HANDLE    ResolveProcessHandleInput(PVOID gadget, const std::string& s,
                                        ACCESS_MASK access, bool* opened);
    HANDLE    ResolveHandleRef(const std::string& s);       // sadece $in: veya 0x..
    ULONG_PTR ResolveAddrInput(const std::string& s);       // $in:var, 0x..
    DWORD     ResolvePidInput (const std::string& s);       // decimal ya da $in:var

    // ============================================================
    // Ana dispatcher ve menu
    // ============================================================
    // ActionEngineExtra.cpp icindeki MenuProcessFull ce cagrilir.
    // apiName: "CUSTOM_PX_*" formatinda (bu alt-dispatcher'i isaret eder)
    void Dispatch(Menu* menu, const std::string& apiName,
                  const std::vector<std::string>& rawInputs);

} // namespace SyscallLab::ProcessHandlers
