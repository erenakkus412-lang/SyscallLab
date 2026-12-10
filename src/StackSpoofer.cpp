#include "StackSpoofer.hpp"
#include <ntstatus.h>
#include <cstdarg>
#include <vector>
#include <cstdio>

namespace SyscallLab {

    // Asm tarafindan okunan globaller
    PVOID g_SpoofBTIT   = nullptr;
    PVOID g_SpoofRUTS   = nullptr;
    PVOID g_SpoofJmpRbx = nullptr;
    PVOID g_SpoofGadget = nullptr;

    static StackSpoofer::Stats g_stats{};

    const StackSpoofer::Stats& StackSpoofer::GetStats() noexcept { return g_stats; }

    static PVOID FindJmpRbx(HMODULE hModule) {
        if (!hModule) return nullptr;
        BYTE* base = reinterpret_cast<BYTE*>(hModule);
        auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;

        auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

        auto sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
            if (!(sec->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;

            BYTE* s = base + sec->VirtualAddress;
            SIZE_T sz = sec->Misc.VirtualSize;

            for (SIZE_T j = 0; j + 2 <= sz; ++j) {
                // FF 23 = jmp qword ptr [rbx]
                if (s[j] == 0xFF && s[j + 1] == 0x23) {
                    return s + j;
                }
            }
        }
        return nullptr;
    }

    bool StackSpoofer::Initialize() {
        if (IsReady()) return true;

        HMODULE hK32 = GetModuleHandleA("kernel32.dll");
        HMODULE hKB  = GetModuleHandleA("kernelbase.dll");
        HMODULE hNt  = GetModuleHandleA("ntdll.dll");
        if (!hK32 || !hNt) return false;

        g_stats.btitAddr = reinterpret_cast<PVOID>(
            GetProcAddress(hK32, "BaseThreadInitThunk"));
        g_stats.rutsAddr = reinterpret_cast<PVOID>(
            GetProcAddress(hNt, "RtlUserThreadStart"));

        if (!g_stats.btitAddr || !g_stats.rutsAddr) return false;

        // jmp [rbx] gadget'ini once kernel32'de ara, yoksa kernelbase
        g_stats.jmpRbxAddr = FindJmpRbx(hK32);
        if (!g_stats.jmpRbxAddr && hKB)
            g_stats.jmpRbxAddr = FindJmpRbx(hKB);

        if (!g_stats.jmpRbxAddr) return false;

        // Globalleri doldur
        g_SpoofBTIT   = g_stats.btitAddr;
        g_SpoofRUTS   = g_stats.rutsAddr;
        g_SpoofJmpRbx = g_stats.jmpRbxAddr;

        return true;
    }

    bool StackSpoofer::IsReady() noexcept {
        return g_SpoofBTIT && g_SpoofRUTS && g_SpoofJmpRbx;
    }

    void StackSpoofer::Shutdown() {
        g_SpoofBTIT = nullptr;
        g_SpoofRUTS = nullptr;
        g_SpoofJmpRbx = nullptr;
        g_SpoofGadget = nullptr;
        g_stats = {};
    }

    NTSTATUS StackSpoofer::Invoke(DWORD ssn, PVOID gadget,
                                   DWORD argCount, ...) {
        if (!IsReady() || !ssn || !gadget) return STATUS_UNSUCCESSFUL;

        g_SpoofGadget = gadget;

        va_list args;
        va_start(args, argCount);
        std::vector<ULONG_PTR> v;
        v.reserve(argCount);
        for (DWORD i = 0; i < argCount; ++i)
            v.push_back(va_arg(args, ULONG_PTR));
        va_end(args);
        while (v.size() < 11) v.push_back(0);

        return DoSpoofedSyscall(ssn, gadget,
            v[0],  v[1],  v[2],  v[3],  v[4],  v[5],
            v[6],  v[7],  v[8],  v[9],  v[10]);
    }

} // namespace SyscallLab