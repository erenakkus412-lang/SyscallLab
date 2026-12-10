#include "CETStub.hpp"
#include <cstdarg>
#include <vector>

namespace SyscallLab::CET {

    NTSTATUS InvokeCETSafe(DWORD ssn, PVOID syscallGadget, DWORD argCount, ...) {
        if (!ssn || !syscallGadget) return STATUS_INVALID_PARAMETER;

        va_list args;
        va_start(args, argCount);
        std::vector<ULONG_PTR> v;
        v.reserve(argCount);
        for (DWORD i = 0; i < argCount; ++i) {
            v.push_back(va_arg(args, ULONG_PTR));
        }
        va_end(args);
        while (v.size() < 11) v.push_back(0);

        return DoCETSafeSyscall(ssn, syscallGadget,
            v[0], v[1], v[2], v[3], v[4], v[5],
            v[6], v[7], v[8], v[9], v[10]);
    }

} // namespace SyscallLab::CET