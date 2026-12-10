// MenuJobFull.cpp - 16 handler - by Eren Taha Akkus
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "JobHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunJ(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        JobHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuJobFull(Menu*) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("JOB OBJECT - TAM KATALOG (16 islem)");
            std::cout <<
                " [ OLUSTUR / AC ]\n"
                "  [ 1] NtCreateJobObject         (name?, $out)\n"
                "  [ 2] NtOpenJobObject           (name, $out)\n"
                "  [ 3] NtAssignProcessToJobObject (hJob, pid)\n"
                "  [ 4] NtTerminateJobObject      (hJob, exitCode?)\n"
                "  [ 5] NtIsProcessInJob          (pid, hJob?)\n"
                " [ QUERY ]\n"
                "  [ 6] Basic Accounting (zaman, surec sayilari)\n"
                "  [ 7] Basic Limits\n"
                "  [ 8] Process ID List (job'daki PID'ler)\n"
                "  [ 9] Extended Limits (bellek limit)\n"
                "  [10] Generic (classNum)\n"
                " [ SET ]\n"
                "  [11] Active Process Limit\n"
                "  [12] KillOnJobClose (job kapatinca processleri oldur)\n"
                "  [13] Breakaway OK\n"
                "  [14] Generic (classNum, hex)\n"
                " [ CHAIN ]\n"
                "  [15] NtClose\n"
                " [ UST DUZEY ]\n"
                "  [16] QUARANTINE - Yeni job + kill-on-close + process ekle\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunJ("CUSTOM_JX_CREATE", {
                F{"Job adi (bos=isimsiz)", "", ""}, F{"$out:ad", "", ""},
            });
            else if (c == "2") RunJ("CUSTOM_JX_OPEN", {
                F{"Job adi", nullptr, ""}, F{"$out:ad", "", ""},
            });
            else if (c == "3") RunJ("CUSTOM_JX_ASSIGN", {
                F{"Job handle", nullptr, ""}, F{"Process PID", nullptr, ""},
            });
            else if (c == "4") RunJ("CUSTOM_JX_TERMINATE", {
                F{"Job handle", nullptr, ""}, F{"Exit code", "0", ""},
            });
            else if (c == "5") RunJ("CUSTOM_JX_IS_IN", {
                F{"PID (0=self)", "0", ""}, F{"Job handle (bos=herhangi)", "", ""},
            });
            else if (c == "6") RunJ("CUSTOM_JX_Q_ACC",     { F{"Job handle", nullptr, ""} });
            else if (c == "7") RunJ("CUSTOM_JX_Q_LIMIT",   { F{"Job handle", nullptr, ""} });
            else if (c == "8") RunJ("CUSTOM_JX_Q_PIDS",    { F{"Job handle", nullptr, ""} });
            else if (c == "9") RunJ("CUSTOM_JX_Q_EXT",     { F{"Job handle", nullptr, ""} });
            else if (c == "10") RunJ("CUSTOM_JX_Q_GENERIC",{ F{"Job handle", nullptr, ""}, F{"Class no", nullptr, ""} });
            else if (c == "11") RunJ("CUSTOM_JX_S_PROC_LIMIT", {
                F{"Job handle", nullptr, ""}, F{"Max process", "10", ""},
            });
            else if (c == "12") RunJ("CUSTOM_JX_S_KILL_ON_CLS", { F{"Job handle", nullptr, ""} });
            else if (c == "13") RunJ("CUSTOM_JX_S_BREAKAWAY",   { F{"Job handle", nullptr, ""} });
            else if (c == "14") RunJ("CUSTOM_JX_S_GENERIC", {
                F{"Job handle", nullptr, ""}, F{"Class no", nullptr, ""}, F{"Hex veri", nullptr, ""},
            });
            else if (c == "15") RunJ("CUSTOM_JX_CLOSE", { F{"Job handle", nullptr, ""} });
            else if (c == "16") RunJ("CUSTOM_JX_QUARANTINE", {
                F{"Hedef PID", nullptr, ""},
                F{"$out:ad (hJob)", "", "bos ise kapat kapanmaz; bos degilse $in:ad ile sonra kapatabilirsin"},
            });
        }
    }

} // namespace
