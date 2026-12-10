#pragma once
#include <windows.h>
#include <string>
#include <unordered_map>
#include <vector>

namespace SyscallLab {

    struct SyscallEntry {
        DWORD ssn      = 0;
        PVOID address  = nullptr;
        bool  hooked   = false;
    };

    class SyscallResolver {
    public:
        static SyscallResolver& Instance();

        bool  Initialize();
        DWORD Resolve(const std::string& name) const;
        PVOID GetSyscallGadget() const noexcept { return m_gadget; }
        PVOID GetNtdllBase()     const noexcept { return m_ntdll; }
        const std::unordered_map<std::string, SyscallEntry>& Table() const noexcept { return m_table; }

        struct Stats {
            DWORD totalNtExports = 0;
            DWORD hellsGateHits  = 0;
            DWORD halosGateHits  = 0;
            DWORD unresolved     = 0;
        };
        const Stats& GetStats() const noexcept { return m_stats; }

    private:
        SyscallResolver() = default;
        SyscallResolver(const SyscallResolver&) = delete;
        SyscallResolver& operator=(const SyscallResolver&) = delete;

        bool  InitializeNtdll();
        bool  BuildStubTable(BYTE* textStart, SIZE_T textSize);
        bool  ParseExports();
        PVOID FindGadget(BYTE* start, SIZE_T size) const;
        DWORD ResolveViaHalosGate(PVOID hookedStub) const;

        HMODULE       m_ntdll  = nullptr;
        PVOID         m_gadget = nullptr;
        Stats         m_stats{};
        std::unordered_map<std::string, SyscallEntry> m_table;
        struct StubInfo { DWORD_PTR addr; DWORD ssn; };
        std::vector<StubInfo> m_stubs;
    };

} // namespace SyscallLab