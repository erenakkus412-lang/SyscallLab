// MenuDebugFull.cpp - 17 handler - by Eren Taha Akkus
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "DebugHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunD(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        DebugHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuDebugFull(Menu*) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("DEBUG & ANTI-DEBUG - TAM KATALOG (17 islem)");
            std::cout <<
                " [ DEBUG OBJECT ]\n"
                "  [ 1] NtCreateDebugObject   (flags?, $out)\n"
                "  [ 2] NtDebugActiveProcess  (pid, hDbg)\n"
                "  [ 3] NtRemoveProcessDebug  (pid, hDbg)\n"
                "  [ 4] NtWaitForDebugEvent   (hDbg, timeoutMs?)\n"
                "  [ 5] NtDebugContinue       (hDbg, pid, tid, contStatus)\n"
                "  [ 6] NtSetInformationDebugObject (KillOnClose)\n"
                "  [ 7] NtClose\n"
                " [ DEBUG FILTER (kernel) ]\n"
                "  [ 8] NtSetDebugFilterState\n"
                "  [ 9] NtQueryDebugFilterState\n"
                " [ THREAD TERMINATE PORT ]\n"
                "  [10] NtRegisterThreadTerminatePort\n"
                "  [11] NtTestAlert\n"
                " [ ANTI-DEBUG KONTROL ]\n"
                "  [12] Debug Port Sorgula    (process debug ediliyor mu?)\n"
                "  [13] Debug Object Sorgula  (hangi hDbg ile?)\n"
                "  [14] Debug Flags Sorgula   (debug inherit?)\n"
                "  [15] TUM SISTEMI TARA (debug edilen surecleri bul)\n"
                " [ UST DUZEY ]\n"
                "  [16] ATTACH (create+debug_active tek adim)\n"
                "  [17] DETACH\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunD("CUSTOM_DX_CREATE", {
                F{"Flags", "1", "1=KillOnClose"}, F{"$out:ad", "", ""},
            });
            else if (c == "2") RunD("CUSTOM_DX_ACTIVE", {
                F{"Hedef PID", nullptr, ""}, F{"Debug handle", nullptr, ""},
            });
            else if (c == "3") RunD("CUSTOM_DX_REMOVE", {
                F{"PID", nullptr, ""}, F{"Debug handle", nullptr, ""},
            });
            else if (c == "4") RunD("CUSTOM_DX_WAIT", {
                F{"Debug handle", nullptr, ""}, F{"Timeout ms", "1000", ""},
            });
            else if (c == "5") RunD("CUSTOM_DX_CONTINUE", {
                F{"Debug handle", nullptr, ""}, F{"PID", nullptr, ""},
                F{"TID", nullptr, ""}, F{"Continue status", "0x10002", "DBG_CONTINUE"},
            });
            else if (c == "6") RunD("CUSTOM_DX_SET_INFO", {
                F{"Debug handle", nullptr, ""}, F{"KillOnClose", "1", ""},
            });
            else if (c == "7") RunD("CUSTOM_DX_CLOSE", { F{"Debug handle", nullptr, ""} });
            else if (c == "8") RunD("CUSTOM_DX_SET_FILTER", {
                F{"Component", nullptr, ""}, F{"Level", nullptr, ""}, F{"State (0/1)", "1", ""},
            });
            else if (c == "9") RunD("CUSTOM_DX_QUERY_FILTER", {
                F{"Component", nullptr, ""}, F{"Level", nullptr, ""},
            });
            else if (c == "10") RunD("CUSTOM_DX_REG_TERM", { F{"Port handle", nullptr, ""} });
            else if (c == "11") RunD("CUSTOM_DX_TEST_ALERT", {});
            else if (c == "12") RunD("CUSTOM_DX_Q_DBG_PORT", { F{"PID (0=self)", "0", ""} });
            else if (c == "13") RunD("CUSTOM_DX_Q_DBG_OBJ",  { F{"PID (0=self)", "0", ""} });
            else if (c == "14") RunD("CUSTOM_DX_Q_DBG_FLAGS",{ F{"PID (0=self)", "0", ""} });
            else if (c == "15") RunD("CUSTOM_DX_SCAN", {
                F{"Max bulgu", "20", ""},
            });
            else if (c == "16") RunD("CUSTOM_DX_ATTACH", {
                F{"Hedef PID", nullptr, ""}, F{"$out:ad (hDbg)", "", ""},
            });
            else if (c == "17") RunD("CUSTOM_DX_DETACH", {
                F{"PID", nullptr, ""}, F{"Debug handle", nullptr, ""},
            });
        }
    }

} // namespace
