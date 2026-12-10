// ============================================================
// MenuProcessFull.cpp
//   Tum surec islemlerini tek menuden sunan buyutulmus menu.
//   ActionEngine::MenuProcess() artik bunu cagirir.
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "ProcessHandlers.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>
#include <sstream>

namespace SyscallLab::ActionEngine {

    static std::vector<std::string> SplitArgs(const std::string& line) {
        // Virgulle ayir; " " ile sarilmis parcalari koru.
        std::vector<std::string> out;
        std::string cur;
        bool inQ = false;
        for (char c : line) {
            if (c == '"') { inQ = !inQ; continue; }
            if (c == ',' && !inQ) {
                // trim
                size_t a = cur.find_first_not_of(" \t");
                size_t b = cur.find_last_not_of(" \t");
                out.push_back(a == std::string::npos ? "" : cur.substr(a, b - a + 1));
                cur.clear();
                continue;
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

    static void PromptArgs(const char* op, const char* help) {
        std::cout << "\n=== " << op << " ===\n";
        std::cout << "  " << help << "\n";
    }

    // Tek-satir arg okuma + handler cagri
    static void RunOp(const char* op, const char* help,
                      const std::string& customName) {
        PromptArgs(op, help);
        std::string line = ReadInput("  arg> ");
        auto args = SplitArgs(line);
        ProcessHandlers::Dispatch(nullptr, customName, args);
        system("pause");
    }

    // ============================================================
    // MenuProcessFull — ESKI MenuProcess yerine gecen devasa menu
    // ============================================================
    void MenuProcessFull(Menu* /*menu*/) {
        while (true) {
            system("cls");
            std::cout << "\n============================================================\n";
            std::cout <<   " SUREC (PROCESS) ISLEMLERI — TAM KATALOG (40+ islem)\n";
            std::cout <<   "============================================================\n";
            std::cout << " [ ARGUMAN SOZDIZIMI ]\n";
            std::cout << "   - Argumanlari virgulle ayir: 1234, 0x1FFFFF, hProc1\n";
            std::cout << "   - PID : ondalik  (ornek: 1234)   veya  $in:<ad>\n";
            std::cout << "   - Handle : 0x...  veya  $in:<ad>  (chain'den)\n";
            std::cout << "   - Kendi surec icin: $self  (veya cur)\n";
            std::cout << "   - Sonucu sakla   : son arg olarak isim (ornek: hProc1)\n";
            std::cout << "   - String icin tirnak: \"C:\\\\Windows\\\\System32\\\\notepad.exe\"\n";
            std::cout << "------------------------------------------------------------\n";
            std::cout << " [ OLUSTURMA / HANDLE ACMA ]\n";
            std::cout << "  [ 1] NtCreateUserProcess        (path, cmdline?, susp01?, $outP?, $outT?)\n";
            std::cout << "  [ 2] NtCreateProcess            (parent?, section, inh01?, $out?)\n";
            std::cout << "  [ 3] NtCreateProcessEx          (parent?, section, flags?, $out?)\n";
            std::cout << "  [ 4] NtOpenProcess              (pid, access?, $out?)\n";
            std::cout << "  [ 5] NtGetNextProcess           (startH?, access?, $out?)\n";
            std::cout << "  [ 6] NtOpenProcessToken         (pid, access?, $out?)\n";
            std::cout << "  [ 7] NtOpenProcessTokenEx       (pid, access?, attr?, $out?)\n";
            std::cout << " [ YASAM DONGUSU ]\n";
            std::cout << "  [ 8] NtTerminateProcess         (pid|$in:h, exitCode?)\n";
            std::cout << "  [ 9] NtSuspendProcess           (pid|$in:h)\n";
            std::cout << "  [10] NtResumeProcess            (pid|$in:h)\n";
            std::cout << "  [11] NtCompareObjects           (h1, h2)\n";
            std::cout << " [ QUERY INFORMATION PROCESS ]\n";
            std::cout << "  [12] QIP - ProcessBasicInfo+PEB (pid|$in:h)\n";
            std::cout << "  [13] QIP - ImageFileName        (pid|$in:h)\n";
            std::cout << "  [14] QIP - CommandLine          (pid|$in:h)\n";
            std::cout << "  [15] QIP - SessionId            (pid|$in:h)\n";
            std::cout << "  [16] QIP - HandleCount          (pid|$in:h)\n";
            std::cout << "  [17] QIP - PriorityClass        (pid|$in:h)\n";
            std::cout << "  [18] QIP - Protection           (pid|$in:h)\n";
            std::cout << "  [19] QIP - MitigationPolicy     (pid|$in:h)\n";
            std::cout << "  [20] QIP - VmCounters           (pid|$in:h)\n";
            std::cout << "  [21] QIP - Times                (pid|$in:h)\n";
            std::cout << "  [22] QIP - TokenUser            (pid|$in:h)\n";
            std::cout << "  [23] QIP - GENERIC (classNo)    (pid|$in:h, classNum)\n";
            std::cout << "  [24] FULL SNAPSHOT (12-22 hepsi)(pid|$in:h)\n";
            std::cout << " [ SET INFORMATION PROCESS ]\n";
            std::cout << "  [25] SIP - GENERIC              (pid|$in:h, classNum, hex)\n";
            std::cout << "  [26] SIP - PriorityClass        (pid|$in:h, 1..6)\n";
            std::cout << " [ THREAD CREATION ]\n";
            std::cout << "  [27] NtCreateThreadEx (remote)  (pid|$in:h, startAddr, arg?, susp01?, $out?)\n";
            std::cout << " [ JOB OBJECT ]\n";
            std::cout << "  [28] NtCreateJobObject          (name?, $out?)\n";
            std::cout << "  [29] NtOpenJobObject            (name, $out?)\n";
            std::cout << "  [30] NtAssignProcessToJob       ($in:job, pid|$in:h)\n";
            std::cout << "  [31] NtTerminateJobObject       ($in:job, exitCode?)\n";
            std::cout << "  [32] NtQueryInformationJob      ($in:job, classNum)\n";
            std::cout << "  [33] NtSetInformationJob        ($in:job, classNum, hex)\n";
            std::cout << "  [34] NtIsProcessInJob           (pid|$in:h, $in:job?)\n";
            std::cout << " [ DEBUG ]\n";
            std::cout << "  [35] NtCreateDebugObject        ($out?)\n";
            std::cout << "  [36] NtDebugActiveProcess       (pid|$in:h, $in:dbg?)\n";
            std::cout << "  [37] NtRemoveProcessDebug       (pid|$in:h, $in:dbg)\n";
            std::cout << "  [38] NtWaitForDebugEvent        ($in:dbg, timeoutMs?)\n";
            std::cout << "  [39] NtDebugContinue            ($in:dbg, pid, tid, status)\n";
            std::cout << "  [40] NtSetDebugFilterState      (comp, level, 0|1)\n";
            std::cout << "  [41] NtQueryDebugFilterState    (comp, level)\n";
            std::cout << " [ PROCESS STATE CHANGE (Win11) ]\n";
            std::cout << "  [42] NtCreateProcessStateChange (pid|$in:h, _, $out?)\n";
            std::cout << "  [43] NtChangeProcessState       ($in:chg, pid|$in:h, action)\n";
            std::cout << "  [44] NtQueryProcessState        (pid|$in:h)\n";
            std::cout << " [ DIGER / UTILITY ]\n";
            std::cout << "  [45] NtTestAlert                ()\n";
            std::cout << "  [46] NtFlushProcessWriteBuffers ()\n";
            std::cout << "  [47] NtYieldExecution           ()\n";
            std::cout << "  [48] NtDuplicateObject          (srcPid, srcH, tgtPid, acc?, opt?, $out?)\n";
            std::cout << "  [49] NtRaiseHardError           (status, response?)\n";
            std::cout << " [ CHAIN YONETIMI ]\n";
            std::cout << "  [50] Chain State Dump\n";
            std::cout << "  [51] Chain Release (tek isim)\n";
            std::cout << "  [52] Chain Close-All\n";
            std::cout << "  [53] SeDebugPrivilege Aktive Et\n";
            std::cout << " [ 0] Geri\n";
            std::string c = ReadInput("  Secim: ");
            if (c == "0") break;

            if      (c == "1")  RunOp("CreateUserProcess",        "path, cmdline?, susp01?, $outP?, $outT?", "CUSTOM_PX_CREATE_USER");
            else if (c == "2")  RunOp("CreateProcess",             "parent?, section, inh01?, $out?",       "CUSTOM_PX_CREATE");
            else if (c == "3")  RunOp("CreateProcessEx",           "parent?, section, flags?, $out?",       "CUSTOM_PX_CREATE_EX");
            else if (c == "4")  RunOp("OpenProcess",               "pid, access?, $out?",                   "CUSTOM_PX_OPEN");
            else if (c == "5")  RunOp("GetNextProcess",            "startH?, access?, $out?",               "CUSTOM_PX_GET_NEXT");
            else if (c == "6")  RunOp("OpenProcessToken",          "pid, access?, $out?",                   "CUSTOM_PX_OPEN_TOKEN");
            else if (c == "7")  RunOp("OpenProcessTokenEx",        "pid, access?, attr?, $out?",            "CUSTOM_PX_OPEN_TOKEN_EX");
            else if (c == "8")  RunOp("TerminateProcess",          "pid|$in:h, exitCode?",                  "CUSTOM_PX_TERMINATE");
            else if (c == "9")  RunOp("SuspendProcess",            "pid|$in:h",                             "CUSTOM_PX_SUSPEND");
            else if (c == "10") RunOp("ResumeProcess",             "pid|$in:h",                             "CUSTOM_PX_RESUME");
            else if (c == "11") RunOp("CompareObjects",            "h1, h2",                                "CUSTOM_PX_COMPARE_OBJECTS");
            else if (c == "12") RunOp("QIP_Basic+PEB",             "pid|$in:h",                             "CUSTOM_PX_QIP_BASIC");
            else if (c == "13") RunOp("QIP_ImageFileName",         "pid|$in:h",                             "CUSTOM_PX_QIP_IMAGE");
            else if (c == "14") RunOp("QIP_CommandLine",           "pid|$in:h",                             "CUSTOM_PX_QIP_CMDLINE");
            else if (c == "15") RunOp("QIP_SessionId",             "pid|$in:h",                             "CUSTOM_PX_QIP_SESSION");
            else if (c == "16") RunOp("QIP_HandleCount",           "pid|$in:h",                             "CUSTOM_PX_QIP_HANDLES");
            else if (c == "17") RunOp("QIP_Priority",              "pid|$in:h",                             "CUSTOM_PX_QIP_PRIORITY");
            else if (c == "18") RunOp("QIP_Protection",            "pid|$in:h",                             "CUSTOM_PX_QIP_PROTECTION");
            else if (c == "19") RunOp("QIP_Mitigation",            "pid|$in:h",                             "CUSTOM_PX_QIP_MITIGATION");
            else if (c == "20") RunOp("QIP_VmCounters",            "pid|$in:h",                             "CUSTOM_PX_QIP_VM");
            else if (c == "21") RunOp("QIP_Times",                 "pid|$in:h",                             "CUSTOM_PX_QIP_TIMES");
            else if (c == "22") RunOp("QIP_TokenUser",             "pid|$in:h",                             "CUSTOM_PX_QIP_TOKEN_USER");
            else if (c == "23") RunOp("QIP_Generic",               "pid|$in:h, classNum",                   "CUSTOM_PX_QIP_GENERIC");
            else if (c == "24") RunOp("FULL SNAPSHOT",             "pid|$in:h",                             "CUSTOM_PX_FULL_SNAPSHOT");
            else if (c == "25") RunOp("SIP_Generic",               "pid|$in:h, classNum, hex",              "CUSTOM_PX_SIP_GENERIC");
            else if (c == "26") RunOp("SIP_Priority",              "pid|$in:h, 1..6",                       "CUSTOM_PX_SIP_PRIORITY");
            else if (c == "27") RunOp("CreateThreadEx",            "pid|$in:h, startAddr, arg?, susp01?, $out?", "CUSTOM_PX_CREATE_THREAD_EX");
            else if (c == "28") RunOp("CreateJobObject",           "name?, $out?",                          "CUSTOM_PX_CREATE_JOB");
            else if (c == "29") RunOp("OpenJobObject",             "name, $out?",                           "CUSTOM_PX_OPEN_JOB");
            else if (c == "30") RunOp("AssignProcessToJob",        "$in:job, pid|$in:h",                    "CUSTOM_PX_ASSIGN_JOB");
            else if (c == "31") RunOp("TerminateJobObject",        "$in:job, exitCode?",                    "CUSTOM_PX_TERMINATE_JOB");
            else if (c == "32") RunOp("QueryInformationJob",       "$in:job, classNum",                     "CUSTOM_PX_QUERY_JOB");
            else if (c == "33") RunOp("SetInformationJob",         "$in:job, classNum, hex",                "CUSTOM_PX_SET_JOB");
            else if (c == "34") RunOp("IsProcessInJob",            "pid|$in:h, $in:job?",                   "CUSTOM_PX_IS_IN_JOB");
            else if (c == "35") RunOp("CreateDebugObject",         "$out?",                                 "CUSTOM_PX_CREATE_DBG");
            else if (c == "36") RunOp("DebugActiveProcess",        "pid|$in:h, $in:dbg?",                   "CUSTOM_PX_DEBUG_ACTIVE");
            else if (c == "37") RunOp("RemoveProcessDebug",        "pid|$in:h, $in:dbg",                    "CUSTOM_PX_REMOVE_DEBUG");
            else if (c == "38") RunOp("WaitForDebugEvent",         "$in:dbg, timeoutMs?",                   "CUSTOM_PX_WAIT_DBG_EVT");
            else if (c == "39") RunOp("DebugContinue",             "$in:dbg, pid, tid, status",             "CUSTOM_PX_DEBUG_CONT");
            else if (c == "40") RunOp("SetDebugFilterState",       "comp, level, 0|1",                      "CUSTOM_PX_SET_DBG_FILTER");
            else if (c == "41") RunOp("QueryDebugFilterState",     "comp, level",                           "CUSTOM_PX_QUERY_DBG_FILTER");
            else if (c == "42") RunOp("CreateProcessStateChange",  "pid|$in:h, _, $out?",                   "CUSTOM_PX_PSC_CREATE");
            else if (c == "43") RunOp("ChangeProcessState",        "$in:chg, pid|$in:h, action",            "CUSTOM_PX_PSC_CHANGE");
            else if (c == "44") RunOp("QueryProcessState",         "pid|$in:h",                             "CUSTOM_PX_PSC_QUERY");
            else if (c == "45") RunOp("TestAlert",                 "()",                                    "CUSTOM_PX_TEST_ALERT");
            else if (c == "46") RunOp("FlushProcessWriteBuffers",  "()",                                    "CUSTOM_PX_FLUSH_BUFFERS");
            else if (c == "47") RunOp("YieldExecution",            "()",                                    "CUSTOM_PX_YIELD");
            else if (c == "48") RunOp("DuplicateObject",           "srcPid, srcH, tgtPid, acc?, opt?, $out?","CUSTOM_PX_DUP_OBJECT");
            else if (c == "49") RunOp("RaiseHardError",            "status, response?",                     "CUSTOM_PX_RAISE_HARD_ERR");
            else if (c == "50") { ProcessHandlers::ChainState::Instance().DumpAll(); system("pause"); }
            else if (c == "51") RunOp("Chain Release (tek)",       "ad",                                    "CUSTOM_PX_CHAIN_RELEASE");
            else if (c == "52") RunOp("Chain Close-All",           "",                                      "CUSTOM_PX_CHAIN_RELEASE_ALL");
            else if (c == "53") RunOp("EnableSeDebug",             "()",                                    "CUSTOM_PX_ENABLE_DEBUG");
        }
    }

} // namespace SyscallLab::ActionEngine
