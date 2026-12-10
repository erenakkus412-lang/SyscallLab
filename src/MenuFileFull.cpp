// ============================================================
// MenuFileFull.cpp - 28 handler, her alan tek tek sorulur
// by Eren Taha Akkus
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "FileHandlers.hpp"
#include "ProcessHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunF(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        FileHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuFileFull(Menu* /*menu*/) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("DOSYA SISTEMI (FILE) ISLEMLERI - TAM KATALOG (28 islem)");
            std::cout <<
                " [ TEMEL ]\n"
                "  [ 1] Dosya Olustur / Ac        (NtCreateFile)\n"
                "  [ 2] Sadece Ac                 (NtOpenFile)\n"
                "  [ 3] Oku                       (NtReadFile)\n"
                "  [ 4] Yaz                       (NtWriteFile)\n"
                "  [ 5] Kapat                     (NtClose)\n"
                " [ SILME / TASIMA ]\n"
                "  [ 6] Yoldan Sil                (NtDeleteFile)\n"
                "  [ 7] Handle Uzerinden Sil      (DispositionInfo)\n"
                "  [ 8] Yeniden Adlandir / Tasi   (RenameInfo)\n"
                "  [ 9] Boyut Ayarla              (EndOfFileInfo)\n"
                "  [10] Pozisyon Ayarla           (PositionInfo)\n"
                " [ SORGU (handle uzerinden) ]\n"
                "  [11] QIF - Basic (zaman+attr)\n"
                "  [12] QIF - Standard (boyut+link)\n"
                "  [13] QIF - Name (dosyanin yolu)\n"
                "  [14] QIF - Generic (classNo)\n"
                " [ SORGU (yol uzerinden) ]\n"
                "  [15] QueryAttributes (sade)\n"
                "  [16] QueryFullAttributes (+boyut)\n"
                " [ IO ]\n"
                "  [17] Buffers Flush             (FlushBuffersFile)\n"
                "  [18] Kilit Koy (Lock)\n"
                "  [19] Kilit Kaldir (Unlock)\n"
                "  [20] Dizin Listele             (NtQueryDirectoryFile)\n"
                "  [21] FS Control (FSCTL)\n"
                "  [22] Device IO Control (IOCTL)\n"
                " [ VOLUME / SURUCU ]\n"
                "  [23] FileSystem Turu (NTFS vb)\n"
                "  [24] Disk Boyutu (Size)\n"
                " [ DIGER ]\n"
                "  [25] Cancel IO\n"
                "  [26] Named Pipe Olustur\n"
                " [ UST DUZEY (ARAC OTOMATIK YAPAR) ]\n"
                "  [27] DOSYA KOPYALA (src -> dst)\n"
                "  [28] GUVENLI SIL (sifir yaz + sil)\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunF("CUSTOM_FX_CREATE", {
                F{"DOS yolu (C:\\...)",         nullptr,  "orn: C:\\temp\\x.txt"},
                F{"Erisim hakki",               "",       "bos=OKU+YAZ+SIL, 0x80000000=R, 0x40000000=W"},
                F{"Olusturma disp",             "",       "bos=OPEN_IF, 1=OPEN, 2=CREATE, 5=OVERWRITE_IF"},
                F{"Opsiyonlar",                 "",       "bos=SYNC+FILE"},
                F{"$out:ad",                    "",       "orn: $out:hF1"},
            });
            else if (c == "2") RunF("CUSTOM_FX_OPEN", {
                F{"DOS yolu",                   nullptr,  ""},
                F{"Erisim",                     "",       "bos=OKU+SYNC"},
                F{"Opsiyonlar",                 "",       ""},
                F{"$out:ad",                    "",       ""},
            });
            else if (c == "3") RunF("CUSTOM_FX_READ", {
                F{"Dosya handle ($in:ad veya 0x..)", nullptr, ""},
                F{"Byte sayisi",                "0x200",  "max 0x10000"},
            });
            else if (c == "4") RunF("CUSTOM_FX_WRITE", {
                F{"Dosya handle",               nullptr,  ""},
                F{"Hex veri",                   nullptr,  "orn: 48 65 6c 6c 6f"},
            });
            else if (c == "5") RunF("CUSTOM_FX_CLOSE", {
                F{"Dosya handle",               nullptr,  ""},
            });
            else if (c == "6") RunF("CUSTOM_FX_DELETE_PATH", {
                F{"DOS yolu",                   nullptr,  "KALICI SILER"},
            });
            else if (c == "7") RunF("CUSTOM_FX_DELETE_H", {
                F{"Dosya handle (DELETE yetkili)", nullptr, ""},
            });
            else if (c == "8") RunF("CUSTOM_FX_RENAME", {
                F{"Kaynak handle (DELETE+SYNC)", nullptr, ""},
                F{"Yeni DOS yolu",              nullptr,  ""},
            });
            else if (c == "9") RunF("CUSTOM_FX_SET_EOF", {
                F{"Dosya handle",               nullptr,  ""},
                F{"Yeni EOF (bayt)",            "0",      ""},
            });
            else if (c == "10") RunF("CUSTOM_FX_SET_POS", {
                F{"Dosya handle",               nullptr,  ""},
                F{"Yeni pozisyon",              "0",      ""},
            });
            else if (c == "11") RunF("CUSTOM_FX_Q_BASIC", { F{"Dosya handle", nullptr, ""} });
            else if (c == "12") RunF("CUSTOM_FX_Q_STD",   { F{"Dosya handle", nullptr, ""} });
            else if (c == "13") RunF("CUSTOM_FX_Q_NAME",  { F{"Dosya handle", nullptr, ""} });
            else if (c == "14") RunF("CUSTOM_FX_Q_GENERIC", {
                F{"Dosya handle", nullptr, ""},
                F{"Class no",     nullptr, "ondalik"},
            });
            else if (c == "15") RunF("CUSTOM_FX_Q_ATTR",      { F{"DOS yolu", nullptr, ""} });
            else if (c == "16") RunF("CUSTOM_FX_Q_FULL_ATTR", { F{"DOS yolu", nullptr, ""} });
            else if (c == "17") RunF("CUSTOM_FX_FLUSH",       { F{"Dosya handle", nullptr, ""} });
            else if (c == "18") RunF("CUSTOM_FX_LOCK", {
                F{"Dosya handle", nullptr, ""},
                F{"Offset",       "0",     ""},
                F{"Uzunluk",      "0x100", ""},
            });
            else if (c == "19") RunF("CUSTOM_FX_UNLOCK", {
                F{"Dosya handle", nullptr, ""},
                F{"Offset",       "0",     ""},
                F{"Uzunluk",      "0x100", ""},
            });
            else if (c == "20") RunF("CUSTOM_FX_DIR", {
                F{"Dizin yolu (DOS)", nullptr,  "orn: C:\\Windows\\System32"},
                F{"Max giris",        "50",     ""},
            });
            else if (c == "21") RunF("CUSTOM_FX_FSCTL", {
                F{"Dosya handle", nullptr,  ""},
                F{"FSCTL kodu",   nullptr,  "hex, orn: 0x90078"},
                F{"Giris (hex)",  "",       "opsiyonel"},
            });
            else if (c == "22") RunF("CUSTOM_FX_IOCTL", {
                F{"Dosya handle", nullptr,  ""},
                F{"IOCTL kodu",   nullptr,  "hex"},
                F{"Giris (hex)",  "",       "opsiyonel"},
            });
            else if (c == "23") RunF("CUSTOM_FX_FS_ATTR", { F{"Dosya handle (volume)", nullptr, ""} });
            else if (c == "24") RunF("CUSTOM_FX_FS_SIZE", { F{"Dosya handle (volume)", nullptr, ""} });
            else if (c == "25") RunF("CUSTOM_FX_CANCEL",  { F{"Dosya handle", nullptr, ""} });
            else if (c == "26") RunF("CUSTOM_FX_PIPE", {
                F{"Pipe adi (\\\\.\\pipe\\X)", nullptr, "sadece X kismini yaz"},
                F{"$out:ad",                   "",      ""},
            });
            else if (c == "27") RunF("CUSTOM_FX_COPY", {
                F{"Kaynak DOS yolu", nullptr, ""},
                F{"Hedef DOS yolu",  nullptr, "varsa UZERINE YAZAR"},
            });
            else if (c == "28") RunF("CUSTOM_FX_SECURE_DEL", {
                F{"DOS yolu", nullptr, "icerigi sifirla + kalicin sil"},
            });
        }
    }

} // namespace
