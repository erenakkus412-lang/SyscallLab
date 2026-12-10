#pragma once
#include <windows.h>
#include <winternl.h>          // NTSTATUS için gerekli

namespace SyscallLab::CETEnum {
    // Windows 11 CET korumasını atlatmak için Thread Pool kullanır
    bool Initialize();
    NTSTATUS Invoke(DWORD ssn, PVOID syscallGadget, DWORD argCount, ...);
}