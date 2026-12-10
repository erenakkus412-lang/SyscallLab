#include "IndirectSyscall.hpp"
#include <cstdarg>
#include <vector>

namespace SyscallLab {
    NTSTATUS IndirectSyscall::Invoke(DWORD ssn, PVOID gadget, DWORD argCount, ...) {
        if (!ssn || !gadget) return STATUS_INVALID_PARAMETER;
        va_list args; va_start(args, argCount);
        std::vector<ULONG_PTR> v;
        for (DWORD i = 0; i < argCount; ++i) v.push_back(va_arg(args, ULONG_PTR));
        va_end(args);
        while (v.size() < 11) v.push_back(0);
        return DoIndirectSyscall(ssn, gadget,
            v[0], v[1], v[2], v[3], v[4], v[5],
            v[6], v[7], v[8], v[9], v[10]);
    }
}