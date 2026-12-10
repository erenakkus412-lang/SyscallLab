#pragma once
#include <windows.h>
#include <winternl.h>          // NTSTATUS için gerekli

namespace SyscallLab {
    extern "C" {
        NTSTATUS DoIndirectSyscall(DWORD ssn, PVOID gadget,
            ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4,
            ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8,
            ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11);
    }

    class IndirectSyscall {
    public:
        static NTSTATUS Invoke(DWORD ssn, PVOID gadget, DWORD argCount, ...);
    };
}