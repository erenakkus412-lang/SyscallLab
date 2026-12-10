#pragma once
#include <windows.h>
#include <winternl.h>          // NTSTATUS için gerekli
#include <cstdarg>

namespace SyscallLab {

    // SilentMoonwalk DESYNC tarzi sentetik yigin
    class StackSpoofer {
    public:
        static bool  Initialize();
        static bool  IsReady() noexcept;
        static void  Shutdown();

        // Sentetik yigin ile syscall
        static NTSTATUS Invoke(DWORD ssn, PVOID gadget,
                               DWORD argCount, ...);

        struct Stats {
            PVOID btitAddr   = nullptr;   // BaseThreadInitThunk
            PVOID rutsAddr   = nullptr;   // RtlUserThreadStart
            PVOID jmpRbxAddr = nullptr;   // jmp qword ptr [rbx]
            PVOID gadgetAddr = nullptr;   // syscall;ret
        };
        static const Stats& GetStats() noexcept;
    };

    extern "C" {
        // Asm stub'inin okudugu globaller
        extern PVOID g_SpoofBTIT;
        extern PVOID g_SpoofRUTS;
        extern PVOID g_SpoofJmpRbx;
        extern PVOID g_SpoofGadget;

        NTSTATUS DoSpoofedSyscall(DWORD ssn, PVOID gadget,
            ULONG_PTR a1,  ULONG_PTR a2,  ULONG_PTR a3,  ULONG_PTR a4,
            ULONG_PTR a5,  ULONG_PTR a6,  ULONG_PTR a7,  ULONG_PTR a8,
            ULONG_PTR a9,  ULONG_PTR a10, ULONG_PTR a11);
    }
}