#pragma once
#include <windows.h>
#include <winternl.h>          // NTSTATUS için gerekli

namespace SyscallLab::CET {

    // CET-uyumlu syscall çağrısı.
    // 'jmp' tabanlı bağlam değişimi ve gölge yığın senkronizasyonu kullanır.
    NTSTATUS InvokeCETSafe(DWORD ssn, PVOID syscallGadget, DWORD argCount, ...);

    // Assembly stub'ı (CETStub.asm içinde tanımlı)
    extern "C" NTSTATUS DoCETSafeSyscall(
        DWORD ssn,
        PVOID syscallGadget,
        ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4,
        ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8,
        ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11
    );

} // namespace SyscallLab::CET