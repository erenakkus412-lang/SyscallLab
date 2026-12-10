// ============================================================
// MenuExtrasFull.cpp - ALPC + Transaction + Enclave + Wow64 + Power + Timer2
// 58 handler toplam - by Eren Taha Akkus
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "AlpcHandlers.hpp"
#include "TransactionHandlers.hpp"
#include "EnclaveHandlers.hpp"
#include "Wow64Handlers.hpp"
#include "PowerHandlers.hpp"
#include "Timer2Handlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

#define R_IMPL(kat, HND) \
    static void Run##kat(const std::string& api, std::initializer_list<SyscallLab::IP::Field> f) { \
        auto args = SyscallLab::IP::Ask(api.c_str(), f); \
        SyscallLab::HND::Dispatch(nullptr, api, args); \
        system("pause"); \
    }

R_IMPL(Al, AlpcHandlers)
R_IMPL(Tx, TransactionHandlers)
R_IMPL(En, EnclaveHandlers)
R_IMPL(Wo, Wow64Handlers)
R_IMPL(Pw, PowerHandlers)
R_IMPL(T2, Timer2Handlers)

// ============================================================
// 1) ALPC Menu
// ============================================================
void MenuAlpcFull(Menu*) {
    using F = SyscallLab::IP::Field;
    while (true) {
        system("cls");
        SyscallLab::IP::PrintHeader("ALPC (Advanced LPC) - 15 islem");
        std::cout <<
            "  [ 1] NtAlpcCreatePort           (name?, $out)\n"
            "  [ 2] NtAlpcConnectPort          (name, $out)\n"
            "  [ 3] NtAlpcSendWaitReceivePort  (hPort)\n"
            "  [ 4] NtAlpcAcceptConnectPort    (hPort, $out)\n"
            "  [ 5] NtAlpcDisconnectPort\n"
            "  [ 6] NtAlpcCancelMessage        (hPort, msgId)\n"
            "  [ 7] NtAlpcImpersonateClientOfPort\n"
            "  [ 8] NtAlpcQueryInformation     (hPort, classNo?)\n"
            "  [ 9] NtAlpcQueryInformationMessage\n"
            "  [10] NtAlpcCreatePortSection    (hPort, size?, $out)\n"
            "  [11] NtAlpcDeletePortSection    (hPort, hSec)\n"
            "  [12] NtAlpcCreateResourceReserve\n"
            "  [13] NtAlpcOpenSenderProcess    (hPort, $out:hProc)\n"
            "  [14] NtClose\n"
            "  [15] \\RPC Control Dizinini Listele (sistemdeki ALPC portlari)\n"
            "  [ 0] Geri\n";
        std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
        if (c == "0") break;
        if      (c == "1")  RunAl("CUSTOM_LX_CREATE", { F{"Port adi (bos=unnamed)", "", ""}, F{"$out:ad", "", ""} });
        else if (c == "2")  RunAl("CUSTOM_LX_CONNECT", { F{"Port adi", nullptr, ""}, F{"$out:ad", "", ""} });
        else if (c == "3")  RunAl("CUSTOM_LX_SEND_RECV", { F{"Port handle", nullptr, ""} });
        else if (c == "4")  RunAl("CUSTOM_LX_ACCEPT", { F{"Port handle", nullptr, ""}, F{"$out:hConn", "", ""} });
        else if (c == "5")  RunAl("CUSTOM_LX_DISCONNECT", { F{"Port handle", nullptr, ""} });
        else if (c == "6")  RunAl("CUSTOM_LX_CANCEL", { F{"Port handle", nullptr, ""}, F{"MessageId", "0", ""} });
        else if (c == "7")  RunAl("CUSTOM_LX_IMPERSONATE", { F{"Port handle", nullptr, ""} });
        else if (c == "8")  RunAl("CUSTOM_LX_Q_INFO", { F{"Port handle", nullptr, ""}, F{"Class no", "0", ""} });
        else if (c == "9")  RunAl("CUSTOM_LX_Q_MSG", { F{"Port handle", nullptr, ""}, F{"Class no", "0", ""} });
        else if (c == "10") RunAl("CUSTOM_LX_CREATE_SEC", { F{"Port handle", nullptr, ""}, F{"Boyut", "0x10000", ""}, F{"$out:hSec", "", ""} });
        else if (c == "11") RunAl("CUSTOM_LX_DEL_SEC", { F{"Port handle", nullptr, ""}, F{"Section handle", nullptr, ""} });
        else if (c == "12") RunAl("CUSTOM_LX_RES_RESERVE", { F{"Port handle", nullptr, ""}, F{"Boyut", "0x1000", ""}, F{"$out:hRes", "", ""} });
        else if (c == "13") RunAl("CUSTOM_LX_OPEN_SENDER", { F{"Port handle", nullptr, ""}, F{"$out:hProc", "", ""} });
        else if (c == "14") RunAl("CUSTOM_LX_CLOSE", { F{"Handle", nullptr, ""} });
        else if (c == "15") RunAl("CUSTOM_LX_LIST", { F{"Max", "40", ""} });
    }
}

// ============================================================
// 2) Transaction Menu
// ============================================================
void MenuTransactionFull(Menu*) {
    using F = SyscallLab::IP::Field;
    while (true) {
        system("cls");
        SyscallLab::IP::PrintHeader("TRANSACTIONS (KTM - Kernel Transaction Manager) - 12 islem");
        std::cout <<
            "  [ 1] NtCreateTransactionManager  (opts?, $out:hTm)\n"
            "  [ 2] NtCreateTransaction         (hTm?, $out:hTx)\n"
            "  [ 3] NtOpenTransaction           (GUID, $out:hTx)\n"
            "  [ 4] NtCommitTransaction         (hTx, wait01?)\n"
            "  [ 5] NtRollbackTransaction       (hTx, wait01?)\n"
            "  [ 6] NtQueryInformationTransaction (Basic)\n"
            "  [ 7] NtCreateResourceManager     (hTm, $out:hRm)\n"
            "  [ 8] NtCreateEnlistment          (hRm, hTx, $out:hEnl)\n"
            "  [ 9] NtPrePrepareEnlistment      (hEnl)\n"
            "  [10] NtPrepareEnlistment         (hEnl)\n"
            "  [11] NtClose\n"
            "  [12] BEGIN_TX (TmTM+Tx tek adim, $out:hTx)\n"
            "  [ 0] Geri\n";
        std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
        if (c == "0") break;
        if      (c == "1")  RunTx("CUSTOM_TXX_CREATE_TM", { F{"Options", "4", "4=VOLATILE"}, F{"$out:hTm", "", ""} });
        else if (c == "2")  RunTx("CUSTOM_TXX_CREATE", { F{"TM handle (bos=auto)", "", ""}, F{"$out:hTx", "", ""} });
        else if (c == "3")  RunTx("CUSTOM_TXX_OPEN", { F{"GUID", nullptr, ""}, F{"$out:hTx", "", ""} });
        else if (c == "4")  RunTx("CUSTOM_TXX_COMMIT", { F{"Tx handle", nullptr, ""}, F{"Wait (0/1)", "0", ""} });
        else if (c == "5")  RunTx("CUSTOM_TXX_ROLLBACK", { F{"Tx handle", nullptr, ""}, F{"Wait (0/1)", "0", ""} });
        else if (c == "6")  RunTx("CUSTOM_TXX_QUERY", { F{"Tx handle", nullptr, ""} });
        else if (c == "7")  RunTx("CUSTOM_TXX_CREATE_RM", { F{"TM handle", nullptr, ""}, F{"$out:hRm", "", ""} });
        else if (c == "8")  RunTx("CUSTOM_TXX_CREATE_ENL", { F{"RM handle", nullptr, ""}, F{"Tx handle", nullptr, ""}, F{"$out:hEnl", "", ""} });
        else if (c == "9")  RunTx("CUSTOM_TXX_PRE_PREPARE", { F{"Enl handle", nullptr, ""} });
        else if (c == "10") RunTx("CUSTOM_TXX_PREPARE", { F{"Enl handle", nullptr, ""} });
        else if (c == "11") RunTx("CUSTOM_TXX_CLOSE", { F{"Handle", nullptr, ""} });
        else if (c == "12") RunTx("CUSTOM_TXX_BEGIN", { F{"$out:hTx", "", ""} });
    }
}

// ============================================================
// 3) Enclave Menu
// ============================================================
void MenuEnclaveFull(Menu*) {
    using F = SyscallLab::IP::Field;
    while (true) {
        system("cls");
        SyscallLab::IP::PrintHeader("ENCLAVES (SGX / VBS) - 8 islem");
        std::cout <<
            "  [ 1] NtCreateEnclave          (size?, type?, $out:base)\n"
            "  [ 2] NtLoadEnclaveData        (base, hex_data, prot)\n"
            "  [ 3] NtInitializeEnclave      (base)\n"
            "  [ 4] NtTerminateEnclave       (base, wait01?)\n"
            "  [ 5] NtCallEnclave            (addr, arg, wait01?)\n"
            "  [ 6] IsEnclaveTypeSupported   (type)\n"
            "  [ 7] NtQueryInformationEnclave\n"
            "  [ 8] ENCLAVE INFO (desteklenen tipler)\n"
            "  [ 0] Geri\n";
        std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
        if (c == "0") break;
        if      (c == "1") RunEn("CUSTOM_EX_CREATE", { F{"Boyut", "0x1000000", "16MB default"}, F{"Tip", "1", "1=SGX, 3=VBS"}, F{"$out:base", "", ""} });
        else if (c == "2") RunEn("CUSTOM_EX_LOAD", { F{"Base", nullptr, ""}, F{"Hex data", nullptr, ""}, F{"Koruma", "0x40", ""} });
        else if (c == "3") RunEn("CUSTOM_EX_INIT", { F{"Base", nullptr, ""} });
        else if (c == "4") RunEn("CUSTOM_EX_TERMINATE", { F{"Base", nullptr, ""}, F{"Wait (0/1)", "1", ""} });
        else if (c == "5") RunEn("CUSTOM_EX_CALL", { F{"Fonksiyon adres", nullptr, ""}, F{"Argument", "0", ""}, F{"Wait (0/1)", "1", ""} });
        else if (c == "6") RunEn("CUSTOM_EX_SUPPORTED", { F{"Tip", "1", "1=SGX, 3=VBS, 4=SGX2"} });
        else if (c == "7") RunEn("CUSTOM_EX_QUERY", { F{"Base", nullptr, ""}, F{"Class no", "0", ""} });
        else if (c == "8") RunEn("CUSTOM_EX_INFO", {});
    }
}

// ============================================================
// 4) Wow64 Menu
// ============================================================
void MenuWow64Full(Menu*) {
    using F = SyscallLab::IP::Field;
    while (true) {
        system("cls");
        SyscallLab::IP::PrintHeader("WOW64 (32-bit on 64-bit) - 7 islem");
        std::cout <<
            "  [ 1] IsWow64Process            (pid)\n"
            "  [ 2] IsWow64Process2           (pid)  [Win10+]\n"
            "  [ 3] Wow64DisableFsRedirection (SysWOW64 yonlendirmesini kapat)\n"
            "  [ 4] Wow64RevertFsRedirection  (eski haline al)\n"
            "  [ 5] GetSystemWow64Directory\n"
            "  [ 6] NtWow64QueryInformationProcess64 (32-bit only)\n"
            "  [ 7] MIMARI OZETI (hepsi)\n"
            "  [ 0] Geri\n";
        std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
        if (c == "0") break;
        if      (c == "1") RunWo("CUSTOM_WX_IS_WOW64", { F{"PID (0=self)", "0", ""} });
        else if (c == "2") RunWo("CUSTOM_WX_IS_WOW64_2", { F{"PID (0=self)", "0", ""} });
        else if (c == "3") RunWo("CUSTOM_WX_DISABLE_FS", {});
        else if (c == "4") RunWo("CUSTOM_WX_REVERT_FS", { F{"Eski deger (hex)", "0", ""} });
        else if (c == "5") RunWo("CUSTOM_WX_SYSWOW64_DIR", {});
        else if (c == "6") RunWo("CUSTOM_WX_QIP64", { F{"PID (0=self)", "0", ""} });
        else if (c == "7") RunWo("CUSTOM_WX_INFO", {});
    }
}

// ============================================================
// 5) Power Menu
// ============================================================
void MenuPowerFull(Menu*) {
    using F = SyscallLab::IP::Field;
    while (true) {
        system("cls");
        SyscallLab::IP::PrintHeader("POWER & BATARYA & UYKU - 10 islem");
        std::cout <<
            " [ SORGU ]\n"
            "  [ 1] Power Capabilities (sistem neler destekliyor)\n"
            "  [ 2] Batarya Durumu (yuzde, kalan sure)\n"
            "  [ 3] Processor Power Info (MHz, idle state)\n"
            "  [ 4] Son Uyanis Zamani\n"
            "  [ 5] Son Uyku Zamani\n"
            " [ ISLEM (admin) ]\n"
            "  [ 6] NtInitiatePowerAction (Sleep/Hibernate/Shutdown)\n"
            "  [ 7] NtSetSystemPowerState\n"
            "  [ 8] NtRequestWakeupLatency\n"
            "  [ 9] NtGetDevicePowerState\n"
            " [ UST DUZEY ]\n"
            "  [10] GUC OZETI (hepsi)\n"
            "  [ 0] Geri\n";
        std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
        if (c == "0") break;
        if      (c == "1")  RunPw("CUSTOM_PWX_CAP", {});
        else if (c == "2")  RunPw("CUSTOM_PWX_BATTERY", {});
        else if (c == "3")  RunPw("CUSTOM_PWX_PROC", {});
        else if (c == "4")  RunPw("CUSTOM_PWX_LAST_WAKE", {});
        else if (c == "5")  RunPw("CUSTOM_PWX_LAST_SLEEP", {});
        else if (c == "6")  RunPw("CUSTOM_PWX_INITIATE", { F{"Action", "2", "2=Sleep 3=Hiber 4=Shutdown 6=Off"}, F{"Lightest", "0", ""}, F{"Flags", "0", ""} });
        else if (c == "7")  RunPw("CUSTOM_PWX_SET_STATE", { F{"Action", "2", "2=Sleep 3=Hibernate"}, F{"Lightest", "3", "3=S3 4=S4"}, F{"Flags", "4", ""} });
        else if (c == "8")  RunPw("CUSTOM_PWX_WAKE_LAT", { F{"Latency", "0", ""} });
        else if (c == "9")  RunPw("CUSTOM_PWX_DEV_STATE", { F{"Device handle", nullptr, ""} });
        else if (c == "10") RunPw("CUSTOM_PWX_SUMMARY", {});
    }
}

// ============================================================
// 6) Timer2 Menu
// ============================================================
void MenuTimer2Full(Menu*) {
    using F = SyscallLab::IP::Field;
    while (true) {
        system("cls");
        SyscallLab::IP::PrintHeader("TIMER2 (Win10+) & RESOLUTION - 6 islem");
        std::cout <<
            "  [ 1] NtCreateTimer2            (attr?, options?, $out)\n"
            "  [ 2] NtSetTimer2               (handle, dueMs, periodMs)\n"
            "  [ 3] NtCancelTimer2            (handle)\n"
            "  [ 4] NtClose                   (handle)\n"
            "  [ 5] NtSetTimerResolution      (request, enable)\n"
            "  [ 6] NtQueryTimerResolution    (mevcut cozunurluk)\n"
            "  [ 0] Geri\n";
        std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
        if (c == "0") break;
        if      (c == "1") RunT2("CUSTOM_T2X_CREATE", { F{"Attr", "0", ""}, F{"Options", "0", "0=NO_HIGH_RES"}, F{"$out:ad", "", ""} });
        else if (c == "2") RunT2("CUSTOM_T2X_SET", { F{"Handle", nullptr, ""}, F{"DueMs", "1000", ""}, F{"PeriodMs", "0", ""} });
        else if (c == "3") RunT2("CUSTOM_T2X_CANCEL", { F{"Handle", nullptr, ""} });
        else if (c == "4") RunT2("CUSTOM_T2X_CLOSE", { F{"Handle", nullptr, ""} });
        else if (c == "5") RunT2("CUSTOM_T2X_SET_RES", { F{"Istenen (100ns)", "5000", "5000=0.5ms"}, F{"Enable (0/1)", "1", ""} });
        else if (c == "6") RunT2("CUSTOM_T2X_QUERY_RES", {});
    }
}

} // namespace
