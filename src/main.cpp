#include "SyscallResolver.hpp"
#include "IndirectSyscall.hpp"
#include "StackSpoofer.hpp"
#include "CETEnumSpoofer.hpp"
#include "Menu.hpp"
#include "ActionEngine.hpp" // <-- EYLEM MOTORU

#include <windows.h>
#include <cstdio>
#include <iostream>
#include <string>

using namespace SyscallLab;

static std::string TrimLine(std::string v) {
    size_t a = v.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = v.find_last_not_of(" \t\r\n");
    return v.substr(a, b - a + 1);
}

static void ClearScreen() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (!GetConsoleScreenBufferInfo(h, &csbi)) return;
    DWORD cells = csbi.dwSize.X * csbi.dwSize.Y;
    COORD home = { 0, 0 };
    DWORD written;
    FillConsoleOutputCharacterA(h, ' ', cells, home, &written);
    FillConsoleOutputAttribute(h, csbi.wAttributes, cells, home, &written);
    SetConsoleCursorPosition(h, home);
}

static void Pause() {
    std::cout << "\n  [Enter]...";
    std::string d; std::getline(std::cin, d);
}

static int RunQuickTest() {
    if (!SyscallResolver::Instance().Initialize()) {
        std::cout << "[!] Resolver fail\n"; Pause(); return 1;
    }
    const auto& s = SyscallResolver::Instance().GetStats();
    std::cout << "[+] Nt*=" << s.totalNtExports
              << " Hell's=" << s.hellsGateHits
              << " Halo's=" << s.halosGateHits
              << " Fail="   << s.unresolved << "\n\n";

    DWORD ssn = SyscallResolver::Instance().Resolve("NtAllocateVirtualMemory");
    PVOID g = SyscallResolver::Instance().GetSyscallGadget();
    std::cout << "[+] SSN=0x" << std::hex << ssn << std::dec
              << " Gadget=" << g << "\n";
    if (!ssn || !g) { Pause(); return 1; }

    HANDLE hProc = GetCurrentProcess();
    PVOID base = nullptr; SIZE_T size = 0x1000;

    // 1) Düz indirect
    NTSTATUS st = IndirectSyscall::Invoke(ssn, g, 6,
        (ULONG_PTR)hProc, (ULONG_PTR)&base, 0, (ULONG_PTR)&size,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    std::cout << "[+] Indirect: NTSTATUS=0x" << std::hex << (DWORD)st
              << " base=" << base << std::dec
              << (st == 0 && base ? "  [OK]" : "  [FAIL]") << "\n";

    // 2) Stack spoofing
    if (StackSpoofer::Initialize()) {
        PVOID b2 = nullptr; SIZE_T s2 = 0x1000;
        NTSTATUS st2 = StackSpoofer::Invoke(ssn, g, 6,
            (ULONG_PTR)hProc, (ULONG_PTR)&b2, 0, (ULONG_PTR)&s2,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        std::cout << "[+] Spoofed: NTSTATUS=0x" << std::hex << (DWORD)st2
                  << " base=" << b2 << std::dec
                  << (st2 == 0 && b2 ? "  [OK]" : "  [FAIL]") << "\n";
    } else {
        std::cout << "[!] StackSpoofer hazir degil / not ready\n";
    }

    // 3) CET-Enum
    if (CETEnum::Initialize()) {
        PVOID b3 = nullptr; SIZE_T s3 = 0x1000;
        NTSTATUS st3 = CETEnum::Invoke(ssn, g, 6,
            (ULONG_PTR)hProc, (ULONG_PTR)&b3, 0, (ULONG_PTR)&s3,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        std::cout << "[+] CET-Enum: NTSTATUS=0x" << std::hex << (DWORD)st3
                  << " base=" << b3 << std::dec
                  << (st3 == 0 && b3 ? "  [OK]" : "  [FAIL]") << "\n";
    }

    // 4) NtQuerySystemTime testi
    LARGE_INTEGER sysTime = {};
    DWORD qstSsn = SyscallResolver::Instance().Resolve("NtQuerySystemTime");
    if (qstSsn) {
        NTSTATUS st4 = CETEnum::Invoke(qstSsn, g, 1, (ULONG_PTR)&sysTime);
        std::cout << "[+] NtQuerySystemTime: NTSTATUS=0x" << std::hex << (DWORD)st4
                  << std::dec << " time=" << (long long)sysTime.QuadPart
                  << (st4 == 0 ? "  [OK]" : "  [FAIL]") << "\n";
    }

    Pause();
    return 0;
}

int main() {
    std::cout << "====================================\n";
    std::cout << " Dil Secimi / Language Selection\n";
    std::cout << " [1] Turkce (UTF-8)\n";
    std::cout << " [2] English\n";
    std::cout << "====================================\n";
    std::cout << " Secim/Choice: ";

    std::string langChoice;
    if (!std::getline(std::cin, langChoice)) return 0;
    langChoice = TrimLine(langChoice);
    bool isTurkish = (langChoice != "2");

    if (isTurkish) {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
    } else {
        SetConsoleOutputCP(437);
        SetConsoleCP(437);
    }

    // NOT: sync_with_stdio burada cagrilmiyordu -> ilk getline'dan sonra
    // cagrilinca pipe/redirect ile beslenen girdi kayboluyordu. Kaldirildi.

    if (!SyscallResolver::Instance().Initialize()) {
        std::cerr << "[!] SyscallResolver baslatilamadi / failed to initialize\n";
        return 1;
    }
    StackSpoofer::Initialize();
    CETEnum::Initialize();

    while (true) {
        ClearScreen();
        std::cout << "╔══════════════════════════════════════════════════╗\n";
        std::cout << "║     SyscallLab — Indirect + Spoofing + CET       ║\n";
        std::cout << "║              by Eren Taha Akkuş                  ║\n";
        std::cout << "╚══════════════════════════════════════════════════╝\n\n";

        if (isTurkish) {
            std::cout << "  [1] Hizli Test (Tum Sistemler)\n";
            std::cout << "  [2] Interaktif Menu (Eylem Motoru Dahil)\n";
            std::cout << "  [0] Cikis\n\n  Secim: ";
        } else {
            std::cout << "  [1] Quick Test (All Systems)\n";
            std::cout << "  [2] Interactive Menu (Action Engine Included)\n";
            std::cout << "  [0] Exit\n\n  Choice: ";
        }

        std::string c;
        if (!std::getline(std::cin, c)) return 0;   // EOF -> temiz cikis
        c = TrimLine(c);
        if      (c == "0") return 0;
        else if (c == "1") RunQuickTest();
        else if (c == "2") { Menu m; m.Run(isTurkish); }
    }
}