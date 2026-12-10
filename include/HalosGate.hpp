#pragma once
#include <windows.h>
#include <vector>

// ============================================================
//  HalosGate - Hook'lu stub icin komsu stub'lardan SSN turetme
//  Mantik: ntdll'deki stub'lar 32 byte araliklarla dizilir ve
//  SSN'ler stub sirasina gore ART ARDA artar/azalir.
//  Hook'lu stub'in kac stub ilerisinde/gerisinde temiz bir stub
//  varsa, o stub'in SSN'inden offset kadar ekle/cikar.
// ============================================================
namespace SyscallLab::HalosGate {

    struct StubInfo {
        DWORD_PTR address;  // Stub'in ntdll'deki adresi
        DWORD     ssn;      // Stub'in SSN'i
    };

    // ntdll .text'ini tarayip TUM temiz stub'lari toplar.
    // SyscallResolver::Initialize() tarafindan bir kere cagrilir.
    bool BuildStubTable(std::vector<StubInfo>& outStubs,
                        PVOID ntdllBase);

    // Hook'lu bir stub icin en yakin temiz komsuyu bulup SSN'i hesaplar.
    // Basarisizsa 0 doner.
    DWORD ResolveFromNeighbors(PVOID hookedStub,
                               const std::vector<StubInfo>& stubs);

} // namespace SyscallLab::HalosGate