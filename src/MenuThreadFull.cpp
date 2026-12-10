// ============================================================
// MenuThreadFull.cpp
//   Tum thread islemlerini tek menuden sunan buyutulmus menu.
//   ActionEngine::MenuThread() artik bunu cagirir.
//   by Eren Taha Akkus
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "ThreadHandlers.hpp"
#include "ProcessHandlers.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static std::vector<std::string> SplitArgsT(const std::string& line) {
        std::vector<std::string> out; std::string cur; bool inQ = false;
        for (char c : line) {
            if (c == '"') { inQ = !inQ; continue; }
            if (c == ',' && !inQ) {
                size_t a = cur.find_first_not_of(" \t");
                size_t b = cur.find_last_not_of(" \t");
                out.push_back(a == std::string::npos ? "" : cur.substr(a, b - a + 1));
                cur.clear(); continue;
            }
            cur.push_back(c);
        }
        if (!cur.empty()) {
            size_t a = cur.find_first_not_of(" \t");
            size_t b = cur.find_last_not_of(" \t");
            out.push_back(a == std::string::npos ? "" : cur.substr(a, b - a + 1));
        }
        return out;
    }

    static void RunOpT(const char* op, const char* help, const std::string& cn) {
        std::cout << "\n=== " << op << " ===\n  " << help << "\n";
        std::string line = ReadInput("  arg> ");
        auto args = SplitArgsT(line);
        ThreadHandlers::Dispatch(nullptr, cn, args);
        system("pause");
    }

    void MenuThreadFull(Menu* /*menu*/) {
        while (true) {
            system("cls");
            std::cout << "\n============================================================\n";
            std::cout <<   " THREAD ISLEMLERI — TAM KATALOG (40+ islem)\n";
            std::cout <<   "                                             by Eren Taha Akkus\n";
            std::cout <<   "============================================================\n";
            std::cout << " [ ARGUMAN SOZDIZIMI ]\n";
            std::cout << "   - Virgulle ayir: 1234, 0x1FFFFF, hTh1\n";
            std::cout << "   - TID : ondalik (1234)  veya  $in:<ad>\n";
            std::cout << "   - Handle: 0x..  veya  $in:<ad>\n";
            std::cout << "   - Kendi thread: $self   (veya $cur)\n";
            std::cout << "   - Sonucu sakla: son arg  $out:<ad>  (ornek: $out:hTh1)\n";
            std::cout << "------------------------------------------------------------\n";
            std::cout << " [ OLUSTURMA / HANDLE ]\n";
            std::cout << "  [ 1] NtCreateThreadEx (remote)   (pid, startAddr, arg?, susp01?, $out?)\n";
            std::cout << "  [ 2] NtOpenThread                (tid, access?, $out?)\n";
            std::cout << " [ YASAM DONGUSU ]\n";
            std::cout << "  [ 3] NtTerminateThread           (tid|$in, exitCode?)\n";
            std::cout << "  [ 4] NtSuspendThread             (tid|$in)\n";
            std::cout << "  [ 5] NtResumeThread              (tid|$in)\n";
            std::cout << "  [ 6] NtAlertThread               (tid|$in)\n";
            std::cout << "  [ 7] NtAlertResumeThread         (tid|$in)\n";
            std::cout << "  [ 8] NtTestAlert                 ()\n";
            std::cout << " [ CONTEXT & APC ]\n";
            std::cout << "  [ 9] NtGetContextThread          (tid|$in)\n";
            std::cout << "  [10] NtSetContextThread (echo)   (tid|$in)\n";
            std::cout << "  [11] NtQueueApcThread            (tid|$in, apcAddr, a1?, a2?, a3?)\n";
            std::cout << "  [12] NtQueueApcThreadEx          (tid|$in, apcAddr, a1?, a2?, a3?)\n";
            std::cout << " [ QUERY INFORMATION ]\n";
            std::cout << "  [13] QIT - BasicInformation+TEB  (tid|$in)\n";
            std::cout << "  [14] QIT - ThreadTimes           (tid|$in)\n";
            std::cout << "  [15] QIT - BasePriority          (tid|$in)\n";
            std::cout << "  [16] QIT - Win32StartAddress     (tid|$in)\n";
            std::cout << "  [17] QIT - IdealProcessor        (tid|$in)\n";
            std::cout << "  [18] QIT - HideFromDebugger      (tid|$in)\n";
            std::cout << "  [19] QIT - IsIoPending           (tid|$in)\n";
            std::cout << "  [20] QIT - LastSystemCall        (tid|$in)\n";
            std::cout << "  [21] QIT - SuspendCount          (tid|$in)\n";
            std::cout << "  [22] QIT - GENERIC (classNo)     (tid|$in, classNum)\n";
            std::cout << "  [23] FULL SNAPSHOT (13-21 hepsi) (tid|$in)\n";
            std::cout << " [ SET INFORMATION ]\n";
            std::cout << "  [24] SIT - Priority              (tid|$in, priority)\n";
            std::cout << "  [25] SIT - BasePriority          (tid|$in, priority)\n";
            std::cout << "  [26] SIT - AffinityMask          (tid|$in, mask)\n";
            std::cout << "  [27] SIT - IdealProcessor        (tid|$in, cpu)\n";
            std::cout << "  [28] SIT - HideFromDebugger      (tid|$in)\n";
            std::cout << "  [29] SIT - BreakOnTermination    (tid|$in, 0|1)\n";
            std::cout << "  [30] SIT - GENERIC               (tid|$in, classNum, hexVal)\n";
            std::cout << " [ EXECUTION CONTROL ]\n";
            std::cout << "  [31] NtDelayExecution            (ms, alertable01?)\n";
            std::cout << "  [32] NtYieldExecution            ()\n";
            std::cout << " [ TOKEN & IMPERSONATION ]\n";
            std::cout << "  [33] NtImpersonateThread         (serverTid, clientTid)\n";
            std::cout << "  [34] NtOpenThreadToken           (tid|$in, access?, asSelf01?, $out?)\n";
            std::cout << "  [35] NtOpenThreadTokenEx         (tid|$in, access?, asSelf01?, attr?, $out?)\n";
            std::cout << " [ WAIT / SYNC ]\n";
            std::cout << "  [36] NtWaitForSingleObject       (tid|$in, timeoutMs?)\n";
            std::cout << "  [37] NtSignalAndWaitForSingleObj (sigTid, waitTid, alert01?, timeoutMs?)\n";
            std::cout << " [ THREAD STATE CHANGE (Win11) ]\n";
            std::cout << "  [38] NtCreateThreadStateChange   (tid|$in, _, $out?)\n";
            std::cout << "  [39] NtChangeThreadState         ($in:chg, tid|$in, action)\n";
            std::cout << " [ CHAIN YONETIMI ]\n";
            std::cout << "  [40] Chain State Dump\n";
            std::cout << "  [41] Chain Release (tek isim)\n";
            std::cout << "  [42] Chain Close-All\n";
            std::cout << " [ 0] Geri\n";
            std::string c = ReadInput("  Secim: ");
            if (c == "0") break;

            if      (c == "1")  RunOpT("CreateThreadEx",       "pid, startAddr, arg?, susp01?, $out?",         "CUSTOM_TX_CREATE_THREAD_EX");
            else if (c == "2")  RunOpT("OpenThread",           "tid, access?, $out?",                           "CUSTOM_TX_OPEN");
            else if (c == "3")  RunOpT("TerminateThread",      "tid|$in, exitCode?",                            "CUSTOM_TX_TERMINATE");
            else if (c == "4")  RunOpT("SuspendThread",        "tid|$in",                                       "CUSTOM_TX_SUSPEND");
            else if (c == "5")  RunOpT("ResumeThread",         "tid|$in",                                       "CUSTOM_TX_RESUME");
            else if (c == "6")  RunOpT("AlertThread",          "tid|$in",                                       "CUSTOM_TX_ALERT");
            else if (c == "7")  RunOpT("AlertResumeThread",    "tid|$in",                                       "CUSTOM_TX_ALERT_RESUME");
            else if (c == "8")  RunOpT("TestAlert",            "()",                                            "CUSTOM_TX_TEST_ALERT");
            else if (c == "9")  RunOpT("GetContextThread",     "tid|$in",                                       "CUSTOM_TX_GET_CONTEXT");
            else if (c == "10") RunOpT("SetContextThread",     "tid|$in",                                       "CUSTOM_TX_SET_CONTEXT");
            else if (c == "11") RunOpT("QueueApcThread",       "tid|$in, apcAddr, a1?, a2?, a3?",               "CUSTOM_TX_QUEUE_APC");
            else if (c == "12") RunOpT("QueueApcThreadEx",     "tid|$in, apcAddr, a1?, a2?, a3?",               "CUSTOM_TX_QUEUE_APC_EX");
            else if (c == "13") RunOpT("QIT_Basic+TEB",        "tid|$in",                                       "CUSTOM_TX_QIT_BASIC");
            else if (c == "14") RunOpT("QIT_Times",            "tid|$in",                                       "CUSTOM_TX_QIT_TIMES");
            else if (c == "15") RunOpT("QIT_Priority",         "tid|$in",                                       "CUSTOM_TX_QIT_PRIORITY");
            else if (c == "16") RunOpT("QIT_StartAddress",     "tid|$in",                                       "CUSTOM_TX_QIT_START_ADDR");
            else if (c == "17") RunOpT("QIT_IdealProcessor",   "tid|$in",                                       "CUSTOM_TX_QIT_IDEAL");
            else if (c == "18") RunOpT("QIT_HideDebugger",     "tid|$in",                                       "CUSTOM_TX_QIT_HIDE_DBG");
            else if (c == "19") RunOpT("QIT_IsIoPending",      "tid|$in",                                       "CUSTOM_TX_QIT_IO_PENDING");
            else if (c == "20") RunOpT("QIT_LastSyscall",      "tid|$in",                                       "CUSTOM_TX_QIT_LAST_SYSCALL");
            else if (c == "21") RunOpT("QIT_SuspendCount",     "tid|$in",                                       "CUSTOM_TX_QIT_SUSPEND_CNT");
            else if (c == "22") RunOpT("QIT_Generic",          "tid|$in, classNum",                             "CUSTOM_TX_QIT_GENERIC");
            else if (c == "23") RunOpT("FULL SNAPSHOT",        "tid|$in",                                       "CUSTOM_TX_FULL_SNAPSHOT");
            else if (c == "24") RunOpT("SIT_Priority",         "tid|$in, priority",                             "CUSTOM_TX_SIT_PRIORITY");
            else if (c == "25") RunOpT("SIT_BasePriority",     "tid|$in, priority",                             "CUSTOM_TX_SIT_BASE");
            else if (c == "26") RunOpT("SIT_Affinity",         "tid|$in, mask",                                 "CUSTOM_TX_SIT_AFFINITY");
            else if (c == "27") RunOpT("SIT_IdealProcessor",   "tid|$in, cpu",                                  "CUSTOM_TX_SIT_IDEAL");
            else if (c == "28") RunOpT("SIT_HideDebugger",     "tid|$in",                                       "CUSTOM_TX_SIT_HIDE_DBG");
            else if (c == "29") RunOpT("SIT_BreakOnTerm",      "tid|$in, 0|1",                                  "CUSTOM_TX_SIT_BREAK_TERM");
            else if (c == "30") RunOpT("SIT_Generic",          "tid|$in, classNum, hexVal",                     "CUSTOM_TX_SIT_GENERIC");
            else if (c == "31") RunOpT("DelayExecution",       "ms, alertable01?",                              "CUSTOM_TX_DELAY");
            else if (c == "32") RunOpT("YieldExecution",       "()",                                            "CUSTOM_TX_YIELD");
            else if (c == "33") RunOpT("ImpersonateThread",    "serverTid, clientTid",                          "CUSTOM_TX_IMPERSONATE");
            else if (c == "34") RunOpT("OpenThreadToken",      "tid|$in, access?, asSelf01?, $out?",            "CUSTOM_TX_OPEN_TOKEN");
            else if (c == "35") RunOpT("OpenThreadTokenEx",    "tid|$in, access?, asSelf01?, attr?, $out?",     "CUSTOM_TX_OPEN_TOKEN_EX");
            else if (c == "36") RunOpT("WaitForSingleObject",  "tid|$in, timeoutMs?",                           "CUSTOM_TX_WAIT");
            else if (c == "37") RunOpT("SignalAndWait",        "sigTid, waitTid, alert01?, timeoutMs?",         "CUSTOM_TX_SIGNAL_WAIT");
            else if (c == "38") RunOpT("CreateThreadStateChg", "tid|$in, _, $out?",                             "CUSTOM_TX_TSC_CREATE");
            else if (c == "39") RunOpT("ChangeThreadState",    "$in:chg, tid|$in, action",                      "CUSTOM_TX_TSC_CHANGE");
            else if (c == "40") { ProcessHandlers::ChainState::Instance().DumpAll(); system("pause"); }
            else if (c == "41") RunOpT("Chain Release (tek)",  "ad",                                            "CUSTOM_TX_CHAIN_RELEASE");
            else if (c == "42") RunOpT("Chain Close-All",      "",                                              "CUSTOM_TX_CHAIN_RELEASE_ALL");
        }
    }

} // namespace SyscallLab::ActionEngine
