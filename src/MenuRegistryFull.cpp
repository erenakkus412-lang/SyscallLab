// ============================================================
// MenuRegistryFull.cpp - 22 handler - by Eren Taha Akkus
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "RegistryHandlers.hpp"
#include "ProcessHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunR(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        RegistryHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuRegistryFull(Menu*) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("REGISTRY (KAYIT DEFTERI) - TAM KATALOG (22 islem)");
            std::cout <<
                " [ YOL FORMATI ] HKLM\\Software\\X  veya  HKCU\\...  (DOS -> otomatik NT yolu)\n\n"
                " [ ANAHTAR ]\n"
                "  [ 1] NtCreateKey (olustur/ac)\n"
                "  [ 2] NtOpenKey\n"
                "  [ 3] NtOpenKeyEx (options ile)\n"
                "  [ 4] NtClose\n"
                "  [ 5] NtDeleteKey (handle)\n"
                " [ DEGER YAZMA ]\n"
                "  [ 6] NtSetValueKey - REG_SZ\n"
                "  [ 7] NtSetValueKey - REG_DWORD\n"
                "  [ 8] NtSetValueKey - REG_QWORD\n"
                "  [ 9] NtSetValueKey - REG_BINARY\n"
                "  [10] NtSetValueKey - Generic (type sec)\n"
                " [ DEGER OKUMA / SILME ]\n"
                "  [11] NtQueryValueKey (otomatik tip tespit)\n"
                "  [12] NtDeleteValueKey\n"
                " [ ENUM & QUERY ]\n"
                "  [13] NtEnumerateKey (alt anahtarlar)\n"
                "  [14] NtEnumerateValueKey (degerler)\n"
                "  [15] NtQueryKey (ozet)\n"
                " [ IO ]\n"
                "  [16] NtFlushKey\n"
                "  [17] NtSaveKey (hive -> dosya)\n"
                "  [18] NtLoadKey (dosya -> yol)\n"
                "  [19] NtUnloadKey\n"
                "  [20] NtNotifyChangeKey (izle)\n"
                " [ UST DUZEY (ARAC OTOMATIK YAPAR) ]\n"
                "  [21] EASY_WRITE - path + ad + SZ deger, hepsi tek adim\n"
                "  [22] COUNT_ALL  - yolun altindaki subkey/value sayisi\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunR("CUSTOM_RX_CREATE", {
                F{"Yol (HKLM\\...)", nullptr, ""},
                F{"Erisim",          "",      "bos=ALL_ACCESS"},
                F{"Options",         "0",     "0=NON_VOLATILE, 1=VOLATILE"},
                F{"$out:ad",         "",      "orn: $out:hK1"},
            });
            else if (c == "2") RunR("CUSTOM_RX_OPEN", {
                F{"Yol", nullptr, ""}, F{"Erisim", "", ""}, F{"$out:ad", "", ""},
            });
            else if (c == "3") RunR("CUSTOM_RX_OPEN_EX", {
                F{"Yol", nullptr, ""}, F{"Erisim", "", ""}, F{"Options", "0", ""}, F{"$out:ad", "", ""},
            });
            else if (c == "4") RunR("CUSTOM_RX_CLOSE", { F{"Key handle", nullptr, ""} });
            else if (c == "5") RunR("CUSTOM_RX_DELETE_KEY", { F{"Key handle (DELETE yetkili)", nullptr, ""} });
            else if (c == "6") RunR("CUSTOM_RX_SET_SZ", {
                F{"Key handle", nullptr, ""}, F{"Deger adi", nullptr, ""}, F{"String", nullptr, ""},
            });
            else if (c == "7") RunR("CUSTOM_RX_SET_DWORD", {
                F{"Key handle", nullptr, ""}, F{"Deger adi", nullptr, ""}, F{"DWORD", nullptr, "ondalik veya 0x.."},
            });
            else if (c == "8") RunR("CUSTOM_RX_SET_QWORD", {
                F{"Key handle", nullptr, ""}, F{"Deger adi", nullptr, ""}, F{"QWORD", nullptr, ""},
            });
            else if (c == "9") RunR("CUSTOM_RX_SET_BIN", {
                F{"Key handle", nullptr, ""}, F{"Deger adi", nullptr, ""}, F{"Hex veri", nullptr, ""},
            });
            else if (c == "10") RunR("CUSTOM_RX_SET_GENERIC", {
                F{"Key handle", nullptr, ""}, F{"Deger adi", nullptr, ""},
                F{"Type no", nullptr, "1=SZ, 3=BIN, 4=DWORD, 7=MULTI_SZ, 11=QWORD"},
                F{"Hex veri", nullptr, ""},
            });
            else if (c == "11") RunR("CUSTOM_RX_QUERY_VAL", {
                F{"Key handle", nullptr, ""}, F{"Deger adi", nullptr, ""},
            });
            else if (c == "12") RunR("CUSTOM_RX_DELETE_VAL", {
                F{"Key handle", nullptr, ""}, F{"Deger adi", nullptr, ""},
            });
            else if (c == "13") RunR("CUSTOM_RX_ENUM_KEY", {
                F{"Key handle", nullptr, ""}, F{"Max adet", "50", ""},
            });
            else if (c == "14") RunR("CUSTOM_RX_ENUM_VAL", {
                F{"Key handle", nullptr, ""}, F{"Max adet", "50", ""},
            });
            else if (c == "15") RunR("CUSTOM_RX_QUERY_KEY", { F{"Key handle", nullptr, ""} });
            else if (c == "16") RunR("CUSTOM_RX_FLUSH",     { F{"Key handle", nullptr, ""} });
            else if (c == "17") RunR("CUSTOM_RX_SAVE", {
                F{"Key handle", nullptr, ""}, F{"Hedef dosya (DOS yolu)", nullptr, ""},
            });
            else if (c == "18") RunR("CUSTOM_RX_LOAD", {
                F{"Hedef yol (HKLM\\...)", nullptr, ""}, F{"Hive dosyasi (DOS yolu)", nullptr, ""},
            });
            else if (c == "19") RunR("CUSTOM_RX_UNLOAD", { F{"Yol", nullptr, ""} });
            else if (c == "20") RunR("CUSTOM_RX_NOTIFY", {
                F{"Key handle", nullptr, ""}, F{"Filter mask", "0xF", ""}, F{"Alt dallari da (1/0)", "0", ""},
            });
            else if (c == "21") RunR("CUSTOM_RX_EASY_WRITE", {
                F{"Tam yol (HKLM\\...)", nullptr, ""},
                F{"Deger adi",           nullptr, ""},
                F{"String deger",        nullptr, ""},
            });
            else if (c == "22") RunR("CUSTOM_RX_COUNT_ALL", {
                F{"Tam yol", nullptr, ""},
            });
        }
    }

} // namespace
