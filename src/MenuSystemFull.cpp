// MenuSystemFull.cpp - 26 handler - by Eren Taha Akkus
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "SystemHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunS(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        SystemHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuSystemFull(Menu*) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("SISTEM KONTROLU - TAM KATALOG (26 islem)");
            std::cout <<
                " [ QUERY SYSTEM INFORMATION (17 class) ]\n"
                "  [ 1] Basic (CPU, Sayfa, Processor sayisi)\n"
                "  [ 2] TimeOfDay (boot zamani, now)\n"
                "  [ 3] Processes (TUM surecler listele)\n"
                "  [ 4] Modules (kernel modulleri)\n"
                "  [ 5] Handles (sistemdeki tum handles)\n"
                "  [ 6] Performance\n"
                "  [ 7] Processor (arch, features)\n"
                "  [ 8] PageFile\n"
                "  [ 9] FileCache\n"
                "  [10] Interrupt\n"
                "  [11] KernelDebugger (KD aktif mi?)\n"
                "  [12] CodeIntegrity (CI/DSE durum)\n"
                "  [13] SecureBoot (politika)\n"
                "  [14] HypervisorDetail (VM altinda mi?)\n"
                "  [15] BootEnvironment (UEFI/BIOS)\n"
                "  [16] LogicalProcessor (NUMA)\n"
                "  [17] FirmwareTable (SMBIOS/ACPI enum)\n"
                "  [18] Generic QSI (classNum)\n"
                " [ ZAMAN & GOSTERGE ]\n"
                "  [19] NtQuerySystemTime (sade)\n"
                "  [20] NtSetSystemTime (admin)\n"
                "  [21] NtDisplayString (kernel debugger'a yaz)\n"
                " [ GUCLU KOMUTLAR ]\n"
                "  [22] NtShutdownSystem (DIKKAT: kapatir!)\n"
                "  [23] NtRaiseHardError (sistem bildirimi)\n"
                "  [24] NtQuerySystemEnvironmentValueEx (UEFI var)\n"
                "  [25] NtSystemDebugControl\n"
                " [ UST DUZEY ]\n"
                "  [26] SISTEM SNAPSHOT (onemli bilgileri tek adimda)\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1")  RunS("CUSTOM_SX_QSI_BASIC", {});
            else if (c == "2")  RunS("CUSTOM_SX_QSI_TIME", {});
            else if (c == "3")  RunS("CUSTOM_SX_QSI_PROCS", { F{"Max surec", "30", ""} });
            else if (c == "4")  RunS("CUSTOM_SX_QSI_MODULES", { F{"Max modul", "20", ""} });
            else if (c == "5")  RunS("CUSTOM_SX_QSI_HANDLES", { F{"Max handle", "20", ""} });
            else if (c == "6")  RunS("CUSTOM_SX_QSI_PERF", {});
            else if (c == "7")  RunS("CUSTOM_SX_QSI_PROC", {});
            else if (c == "8")  RunS("CUSTOM_SX_QSI_PAGE", {});
            else if (c == "9")  RunS("CUSTOM_SX_QSI_CACHE", {});
            else if (c == "10") RunS("CUSTOM_SX_QSI_INT", {});
            else if (c == "11") RunS("CUSTOM_SX_QSI_KDBG", {});
            else if (c == "12") RunS("CUSTOM_SX_QSI_CI", {});
            else if (c == "13") RunS("CUSTOM_SX_QSI_SECBOOT", {});
            else if (c == "14") RunS("CUSTOM_SX_QSI_HYPERV", {});
            else if (c == "15") RunS("CUSTOM_SX_QSI_BOOT", {});
            else if (c == "16") RunS("CUSTOM_SX_QSI_LOGICAL", {});
            else if (c == "17") RunS("CUSTOM_SX_QSI_FIRMWARE", {
                F{"Provider", "RSMB", "RSMB=SMBIOS, ACPI, FIRM"}
            });
            else if (c == "18") RunS("CUSTOM_SX_QSI_GENERIC", { F{"Class no", nullptr, "ondalik"} });
            else if (c == "19") RunS("CUSTOM_SX_QUERY_TIME", {});
            else if (c == "20") RunS("CUSTOM_SX_SET_TIME", { F{"Zaman (FILETIME 64bit)", nullptr, ""} });
            else if (c == "21") RunS("CUSTOM_SX_DISPLAY", { F{"String", nullptr, ""} });
            else if (c == "22") RunS("CUSTOM_SX_SHUTDOWN", {
                F{"Action", "0", "0=Shutdown, 1=Reboot, 2=PowerOff"}
            });
            else if (c == "23") RunS("CUSTOM_SX_RAISE_HARD_ERR", {
                F{"Error code", "0x80000000", ""}
            });
            else if (c == "24") RunS("CUSTOM_SX_QUERY_ENV", {
                F{"Var adi", nullptr, ""}, F{"GUID", nullptr, "XXXXXXXX-XXXX-XXXX-..."}
            });
            else if (c == "25") RunS("CUSTOM_SX_SYSDBG", {
                F{"Command", "0", "dikkatli ol, cogu system-only"}
            });
            else if (c == "26") RunS("CUSTOM_SX_SNAPSHOT", {});
        }
    }

} // namespace
