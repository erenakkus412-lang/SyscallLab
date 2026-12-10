#pragma once
#include <windows.h>

// ============================================================
//  HellsGate - Hook'suz stub'tan SSN okuma
//  Stub formati: 4C 8B D1 B8 XX XX XX XX  (mov r10, rcx; mov eax, SSN)
// ============================================================
namespace SyscallLab::HellsGate {

    // Stub'in hook'lu olup olmadigini kontrol eder
    // true = hook'lu (HellsGate kullanilamaz), false = temiz
    bool IsHooked(PVOID stubAddress);

    // Temiz stub'tan SSN'i okur. Hook'lu ise 0 doner.
    DWORD ExtractSSN(PVOID stubAddress);

} // namespace SyscallLab::HellsGate