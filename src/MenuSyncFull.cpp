// ============================================================
// MenuSyncFull.cpp - 22 handler - by Eren Taha Akkus
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "SyncHandlers.hpp"
#include "ProcessHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunY(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        SyncHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuSyncFull(Menu*) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("SENKRONIZASYON & IPC - TAM KATALOG (22 islem)");
            std::cout <<
                " [ EVENT ]\n"
                "  [ 1] NtCreateEvent     (name?, type?, initial?, $out)\n"
                "  [ 2] NtOpenEvent       (name, $out)\n"
                "  [ 3] NtSetEvent\n"
                "  [ 4] NtResetEvent\n"
                "  [ 5] NtPulseEvent\n"
                "  [ 6] NtQueryEvent\n"
                " [ MUTANT / MUTEX ]\n"
                "  [ 7] NtCreateMutant    (name?, initial?, $out)\n"
                "  [ 8] NtOpenMutant      (name, $out)\n"
                "  [ 9] NtReleaseMutant\n"
                " [ SEMAPHORE ]\n"
                "  [10] NtCreateSemaphore (name?, initial, max, $out)\n"
                "  [11] NtOpenSemaphore   (name, $out)\n"
                "  [12] NtReleaseSemaphore\n"
                " [ TIMER ]\n"
                "  [13] NtCreateTimer     (name?, type?, $out)\n"
                "  [14] NtOpenTimer       (name, $out)\n"
                "  [15] NtSetTimer        (handle, dueMs, periodMs)\n"
                "  [16] NtCancelTimer\n"
                " [ WAIT ]\n"
                "  [17] NtWaitForSingleObject    (handle, timeoutMs?)\n"
                "  [18] NtWaitForMultipleObjects (handle1, handle2, ..., mode)\n"
                " [ IO COMPLETION ]\n"
                "  [19] NtCreateIoCompletion (name?, maxCpu?, $out)\n"
                " [ GENEL ]\n"
                "  [20] NtClose\n"
                "  [21] NtQueryObject (handle bilgisi)\n"
                "  [22] NtDuplicateObject (handle->baska PID)\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunY("CUSTOM_YX_EV_CREATE", {
                F{"Event adi (bos=isimsiz)", "", ""},
                F{"Tip", "1", "0=Notification, 1=Synchronization"},
                F{"Baslangic (0/1)", "0", ""},
                F{"$out:ad", "", ""},
            });
            else if (c == "2") RunY("CUSTOM_YX_EV_OPEN", {
                F{"Event adi", nullptr, ""}, F{"$out:ad", "", ""},
            });
            else if (c == "3") RunY("CUSTOM_YX_EV_SET",   { F{"Handle", nullptr, ""} });
            else if (c == "4") RunY("CUSTOM_YX_EV_RESET", { F{"Handle", nullptr, ""} });
            else if (c == "5") RunY("CUSTOM_YX_EV_PULSE", { F{"Handle", nullptr, ""} });
            else if (c == "6") RunY("CUSTOM_YX_EV_QUERY", { F{"Handle", nullptr, ""} });
            else if (c == "7") RunY("CUSTOM_YX_MX_CREATE", {
                F{"Mutex adi", "", ""}, F{"Baslangicta sahiplik (0/1)", "0", ""}, F{"$out:ad", "", ""},
            });
            else if (c == "8") RunY("CUSTOM_YX_MX_OPEN", {
                F{"Mutex adi", nullptr, ""}, F{"$out:ad", "", ""},
            });
            else if (c == "9") RunY("CUSTOM_YX_MX_RELEASE", { F{"Handle", nullptr, ""} });
            else if (c == "10") RunY("CUSTOM_YX_SM_CREATE", {
                F{"Semaphore adi", "", ""}, F{"Baslangic sayisi", "0", ""},
                F{"Max sayi", "1", ""}, F{"$out:ad", "", ""},
            });
            else if (c == "11") RunY("CUSTOM_YX_SM_OPEN", {
                F{"Adi", nullptr, ""}, F{"$out:ad", "", ""},
            });
            else if (c == "12") RunY("CUSTOM_YX_SM_RELEASE", {
                F{"Handle", nullptr, ""}, F{"Artis", "1", ""},
            });
            else if (c == "13") RunY("CUSTOM_YX_TM_CREATE", {
                F{"Timer adi", "", ""}, F{"Tip", "1", "0=Notify 1=Sync"}, F{"$out:ad", "", ""},
            });
            else if (c == "14") RunY("CUSTOM_YX_TM_OPEN", {
                F{"Adi", nullptr, ""}, F{"$out:ad", "", ""},
            });
            else if (c == "15") RunY("CUSTOM_YX_TM_SET", {
                F{"Handle", nullptr, ""}, F{"Due ms", "1000", ""}, F{"Period ms", "0", "0 = tek atim"},
            });
            else if (c == "16") RunY("CUSTOM_YX_TM_CANCEL", { F{"Handle", nullptr, ""} });
            else if (c == "17") RunY("CUSTOM_YX_WAIT_ONE", {
                F{"Handle", nullptr, ""}, F{"Timeout ms", "1000", "bos = sonsuz"},
            });
            else if (c == "18") RunY("CUSTOM_YX_WAIT_MULTI", {
                F{"Handle 1", nullptr, ""},
                F{"Handle 2", nullptr, ""},
                F{"Mode", "1", "0=All 1=Any"},
            });
            else if (c == "19") RunY("CUSTOM_YX_IO_CREATE", {
                F{"Adi", "", ""}, F{"Max CPU", "0", "0=tum"}, F{"$out:ad", "", ""},
            });
            else if (c == "20") RunY("CUSTOM_YX_CLOSE", { F{"Handle", nullptr, ""} });
            else if (c == "21") RunY("CUSTOM_YX_Q_OBJ", { F{"Handle", nullptr, ""} });
            else if (c == "22") RunY("CUSTOM_YX_DUP_OBJ", {
                F{"Kaynak handle", nullptr, ""},
                F{"Hedef PID (0=self)", "0", ""},
                F{"$out:ad", "", ""},
            });
        }
    }

} // namespace
