#include "HalosGate.hpp"
#include <cstring>
#include <algorithm>
#include <climits>

namespace SyscallLab::HalosGate {

    static constexpr DWORD_PTR STUB_ALIGNMENT = 32; // ntdll x64 stub araligi

    bool BuildStubTable(std::vector<StubInfo>& outStubs, PVOID ntdllBase) {
        outStubs.clear();
        if (!ntdllBase) return false;

        BYTE* base = static_cast<BYTE*>(ntdllBase);
        auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

        auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

        // .text section'ini bul
        BYTE*  textStart = nullptr;
        SIZE_T textSize  = 0;
        auto section = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
            if (strncmp(reinterpret_cast<const char*>(section->Name),
                        ".text", 5) == 0) {
                textStart = base + section->VirtualAddress;
                textSize  = section->Misc.VirtualSize;
                break;
            }
        }
        if (!textStart || textSize < 8) return false;

        // Tum stub prolog'larini tara: 4C 8B D1 B8 XX XX XX XX
        for (SIZE_T i = 0; i + 8 <= textSize; ++i) {
            BYTE* p = textStart + i;
            if (p[0] == 0x4C && p[1] == 0x8B &&
                p[2] == 0xD1 && p[3] == 0xB8) {
                DWORD ssn = *reinterpret_cast<DWORD*>(p + 4);
                outStubs.push_back({ reinterpret_cast<DWORD_PTR>(p), ssn });
            }
        }

        // Adrese gore sirala (komsuluk hesabi icin sart)
        std::sort(outStubs.begin(), outStubs.end(),
            [](const StubInfo& a, const StubInfo& b) {
                return a.address < b.address;
            });

        return !outStubs.empty();
    }

    DWORD ResolveFromNeighbors(PVOID hookedStub,
                               const std::vector<StubInfo>& stubs) {
        if (!hookedStub || stubs.empty()) return 0;

        DWORD_PTR target = reinterpret_cast<DWORD_PTR>(hookedStub);
        DWORD_PTR bestDist = SIZE_MAX;
        DWORD     bestSSN  = 0;
        bool      neighborIsBefore = false;

        for (const auto& stub : stubs) {
            if (stub.address == target) continue; // kendisini atla

            DWORD_PTR dist = (stub.address > target)
                ? stub.address - target
                : target - stub.address;

            // Komsu, 32-byte hizali olmali
            if (dist == 0 || dist % STUB_ALIGNMENT != 0) continue;

            if (dist < bestDist) {
                bestDist         = dist;
                bestSSN          = stub.ssn;
                neighborIsBefore = (stub.address < target);
            }
        }

        if (bestDist == SIZE_MAX) return 0; // hic komsu bulunamadi

        DWORD offset = static_cast<DWORD>(bestDist / STUB_ALIGNMENT);

        // Komsu hedefin GERISINDE ise: hedefSSN = komsuSSN + offset
        // Komsu hedefin ILERISINDE ise: hedefSSN = komsuSSN - offset
        if (neighborIsBefore) {
            return bestSSN + offset;
        }
        return (bestSSN >= offset) ? (bestSSN - offset) : 0;
    }

} // namespace SyscallLab::HalosGate