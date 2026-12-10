// MenuDriverFull.cpp - 10 handler - by Eren Taha Akkus
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "DriverHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunDv(const std::string& api,
                      std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        DriverHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuDriverFull(Menu*) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("DRIVER / SERVICE / NAMESPACE - 10 islem");
            std::cout <<
                " [ DRIVER YUKLE / KALDIR ]\n"
                "  [ 1] NtLoadDriver          (service_name)\n"
                "  [ 2] NtUnloadDriver        (service_name)\n"
                "  [ 3] Service Reg Kaydi Olustur (name, sys_path)\n"
                "  [ 4] Service Reg Kaydi Sil\n"
                " [ UST DUZEY ]\n"
                "  [ 5] INSTALL (reg + load tek adim)\n"
                "  [ 6] UNINSTALL (unload + reg sil)\n"
                " [ OBJECT NAMESPACE ]\n"
                "  [ 7] \\Driver Dizinini Listele\n"
                "  [ 8] \\Device Dizinini Listele\n"
                "  [ 9] \\BaseNamedObjects Listele (Events, Mutex, Section)\n"
                "  [10] Symbolic Link Sorgula (\\??\\C: nereye bakiyor?)\n"
                "  [ 0] Geri\n\n"
                " NOT: Driver yukleme icin SeLoadDriverPrivilege ve test-signing gerekir.\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunDv("CUSTOM_DVX_LOAD", { F{"Service adi", nullptr, ""} });
            else if (c == "2") RunDv("CUSTOM_DVX_UNLOAD", { F{"Service adi", nullptr, ""} });
            else if (c == "3") RunDv("CUSTOM_DVX_CREATE_SVC", {
                F{"Service adi", nullptr, ""}, F{"Sys dosyasi DOS yolu", nullptr, "C:\\path\\x.sys"},
            });
            else if (c == "4") RunDv("CUSTOM_DVX_DELETE_SVC", { F{"Service adi", nullptr, ""} });
            else if (c == "5") RunDv("CUSTOM_DVX_INSTALL", {
                F{"Service adi", nullptr, ""}, F{"Sys yolu", nullptr, ""},
            });
            else if (c == "6") RunDv("CUSTOM_DVX_UNINSTALL", { F{"Service adi", nullptr, ""} });
            else if (c == "7") RunDv("CUSTOM_DVX_LIST_DRV", { F{"Max", "50", ""} });
            else if (c == "8") RunDv("CUSTOM_DVX_LIST_DEV", { F{"Max", "40", ""} });
            else if (c == "9") RunDv("CUSTOM_DVX_LIST_BNO", { F{"Max", "40", ""} });
            else if (c == "10") RunDv("CUSTOM_DVX_SYMLINK", {
                F{"NT yolu", nullptr, "orn: \\??\\C:  veya  \\GLOBAL??\\C:"},
            });
        }
    }

} // namespace
