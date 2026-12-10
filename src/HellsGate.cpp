#include "HellsGate.hpp"

namespace SyscallLab::HellsGate {

    bool IsHooked(PVOID stubAddress) {
        if (!stubAddress) return true;
        BYTE* p = static_cast<BYTE*>(stubAddress);

        // Beklenen prolog: 4C 8B D1 B8 (mov r10, rcx; mov eax, imm32)
        // EDR bu byte'lardan herhangi birini JMP (E9) ile degistirdiyse hook'ludur.
        return !(p[0] == 0x4C && p[1] == 0x8B &&
                 p[2] == 0xD1 && p[3] == 0xB8);
    }

    DWORD ExtractSSN(PVOID stubAddress) {
        if (!stubAddress || IsHooked(stubAddress)) return 0;

        // SSN, stub'in +4 offset'indedir (B8'den hemen sonraki 4 byte)
        return *reinterpret_cast<DWORD*>(
            static_cast<BYTE*>(stubAddress) + 4
        );
    }

} // namespace SyscallLab::HellsGate