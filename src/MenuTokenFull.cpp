// ============================================================
// MenuTokenFull.cpp - 32 handler - by Eren Taha Akkus
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "TokenHandlers.hpp"
#include "ProcessHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunK(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        TokenHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuTokenFull(Menu*) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("TOKEN & PRIVILEGE - TAM KATALOG (32 islem)");
            std::cout <<
                " [ ACMA / KAPAMA ]\n"
                "  [ 1] NtOpenProcessToken        (pid, access?, $out:ad)\n"
                "  [ 2] NtOpenProcessTokenEx      (pid, access?, attr?, $out)\n"
                "  [ 3] NtDuplicateToken          (tok, access?, lvl?, type?, $out)\n"
                "  [ 4] NtClose\n"
                " [ SORGU (NtQueryInformationToken - 16 class) ]\n"
                "  [ 5] TokenUser (SID)\n"
                "  [ 6] TokenGroups (uyeligi)\n"
                "  [ 7] TokenPrivileges (hepsini listele + acik/kapali)\n"
                "  [ 8] TokenSessionId\n"
                "  [ 9] TokenType (Primary/Impersonation)\n"
                "  [10] TokenImpersonationLevel\n"
                "  [11] TokenStatistics (id, luid, count)\n"
                "  [12] TokenElevation (yukseltilmis mi?)\n"
                "  [13] TokenElevationType (full/limited)\n"
                "  [14] TokenIntegrityLevel (RID + Low/Medium/High/System)\n"
                "  [15] TokenOrigin\n"
                "  [16] TokenSource (SourceName)\n"
                "  [17] TokenLinkedToken (admin split token)\n"
                "  [18] TokenIsAppContainer\n"
                "  [19] TokenUIAccess\n"
                "  [20] Generic Query (classNo)\n"
                " [ YAZMA (NtSetInformationToken) ]\n"
                "  [21] Set SessionId\n"
                "  [22] Set IntegrityLevel (low/medium/high/system)\n"
                "  [23] Set Generic (classNo, hex)\n"
                " [ PRIVILEGE AYARLA ]\n"
                "  [24] Privilege AC (SeDebugPrivilege, SeTcbPrivilege...)\n"
                "  [25] Privilege KAPAT\n"
                "  [26] TUM Privileges KAPAT\n"
                "  [27] Groups KAPAT (NtAdjustGroupsToken)\n"
                " [ IMPERSONATE ]\n"
                "  [28] Anonymous Impersonate\n"
                "  [29] Token'u Thread'e Ata (impersonate)\n"
                "  [30] RevertToSelf\n"
                " [ UST DUZEY (ARAC OTOMATIK YAPAR) ]\n"
                "  [31] UNLOCK_STD - standart 8 red-team privileges hepsini ac\n"
                " [ CHAIN ]\n"
                "  [32] Chain State Dump\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunK("CUSTOM_KX_OPEN", {
                F{"Hedef PID (0=kendim)", "0", ""},
                F{"Erisim",               "",  "bos=QUERY+ADJ_PRIVS"},
                F{"$out:ad",              "",  "orn: $out:myTok"},
            });
            else if (c == "2") RunK("CUSTOM_KX_OPEN_EX", {
                F{"Hedef PID", "0", ""}, F{"Erisim", "", ""}, F{"Attr", "0", ""}, F{"$out:ad", "", ""},
            });
            else if (c == "3") RunK("CUSTOM_KX_DUP", {
                F{"Kaynak token ($in:ad)", nullptr, ""},
                F{"Erisim", "", ""},
                F{"Impersonation Level", "2", "1=Ident 2=Imper 3=Delegation"},
                F{"Token tipi", "2", "1=Primary 2=Impersonation"},
                F{"$out:ad", "", ""},
            });
            else if (c == "4")  RunK("CUSTOM_KX_CLOSE",         { F{"Token handle", nullptr, ""} });
            else if (c == "5")  RunK("CUSTOM_KX_QIT_USER",      { F{"Token handle", nullptr, ""} });
            else if (c == "6")  RunK("CUSTOM_KX_QIT_GROUPS",    { F{"Token handle", nullptr, ""} });
            else if (c == "7")  RunK("CUSTOM_KX_QIT_PRIVS",     { F{"Token handle", nullptr, ""} });
            else if (c == "8")  RunK("CUSTOM_KX_QIT_SESSION",   { F{"Token handle", nullptr, ""} });
            else if (c == "9")  RunK("CUSTOM_KX_QIT_TYPE",      { F{"Token handle", nullptr, ""} });
            else if (c == "10") RunK("CUSTOM_KX_QIT_IMPER_LVL", { F{"Token handle", nullptr, ""} });
            else if (c == "11") RunK("CUSTOM_KX_QIT_STATS",     { F{"Token handle", nullptr, ""} });
            else if (c == "12") RunK("CUSTOM_KX_QIT_ELEV",      { F{"Token handle", nullptr, ""} });
            else if (c == "13") RunK("CUSTOM_KX_QIT_ELEV_TYPE", { F{"Token handle", nullptr, ""} });
            else if (c == "14") RunK("CUSTOM_KX_QIT_INTEGRITY", { F{"Token handle", nullptr, ""} });
            else if (c == "15") RunK("CUSTOM_KX_QIT_ORIGIN",    { F{"Token handle", nullptr, ""} });
            else if (c == "16") RunK("CUSTOM_KX_QIT_SOURCE",    { F{"Token handle", nullptr, ""} });
            else if (c == "17") RunK("CUSTOM_KX_QIT_LINKED", {
                F{"Token handle", nullptr, ""}, F{"$out:ad (linked)", "", ""},
            });
            else if (c == "18") RunK("CUSTOM_KX_QIT_APPCONT",   { F{"Token handle", nullptr, ""} });
            else if (c == "19") RunK("CUSTOM_KX_QIT_UIACCESS",  { F{"Token handle", nullptr, ""} });
            else if (c == "20") RunK("CUSTOM_KX_QIT_GENERIC", {
                F{"Token handle", nullptr, ""}, F{"Class no", nullptr, "ondalik"},
            });
            else if (c == "21") RunK("CUSTOM_KX_SIT_SESSION", {
                F{"Token handle", nullptr, ""}, F{"Yeni SessionId", nullptr, ""},
            });
            else if (c == "22") RunK("CUSTOM_KX_SIT_INTEGRITY", {
                F{"Token handle", nullptr, ""},
                F{"Seviye",       nullptr, "untrusted/low/medium/high/system"},
            });
            else if (c == "23") RunK("CUSTOM_KX_SIT_GENERIC", {
                F{"Token handle", nullptr, ""},
                F{"Class no",     nullptr, ""},
                F{"Hex veri",     nullptr, ""},
            });
            else if (c == "24") RunK("CUSTOM_KX_PRIV_ENABLE", {
                F{"Token handle", nullptr, ""},
                F{"Priv adi",     nullptr, "orn: SeDebugPrivilege"},
            });
            else if (c == "25") RunK("CUSTOM_KX_PRIV_DISABLE", {
                F{"Token handle", nullptr, ""},
                F{"Priv adi",     nullptr, ""},
            });
            else if (c == "26") RunK("CUSTOM_KX_PRIV_DIS_ALL",     { F{"Token handle", nullptr, ""} });
            else if (c == "27") RunK("CUSTOM_KX_GROUPS_DIS_ALL",   { F{"Token handle", nullptr, ""} });
            else if (c == "28") RunK("CUSTOM_KX_IMPER_ANON",       {});
            else if (c == "29") RunK("CUSTOM_KX_IMPER_THREAD",     { F{"Token handle", nullptr, ""} });
            else if (c == "30") RunK("CUSTOM_KX_REVERT",           {});
            else if (c == "31") RunK("CUSTOM_KX_UNLOCK_STD", {
                F{"Token handle (bos=kendi)", "", ""},
            });
            else if (c == "32") { ProcessHandlers::ChainState::Instance().DumpAll(); system("pause"); }
        }
    }

} // namespace
