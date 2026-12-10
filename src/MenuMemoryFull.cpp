// ============================================================
// MenuMemoryFull.cpp - 30 handler, her alan tek tek sorulur
// by Eren Taha Akkus
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "MemoryHandlers.hpp"
#include "ProcessHandlers.hpp"
#include "InteractivePrompt.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>

namespace SyscallLab::ActionEngine {

    static void RunM(const std::string& api,
                     std::initializer_list<SyscallLab::IP::Field> f) {
        auto args = SyscallLab::IP::Ask(api.c_str(), f);
        MemoryHandlers::Dispatch(nullptr, api, args);
        system("pause");
    }

    void MenuMemoryFull(Menu* /*menu*/) {
        using F = SyscallLab::IP::Field;
        while (true) {
            system("cls");
            SyscallLab::IP::PrintHeader("BELLEK (MEMORY) ISLEMLERI - TAM KATALOG (30 islem)");
            std::cout <<
                " [ TEMEL ]\n"
                "  [ 1] Bellek Ayir               (NtAllocateVirtualMemory)\n"
                "  [ 2] Bellek Ayir Ex (Win10+)   (NtAllocateVirtualMemoryEx)\n"
                "  [ 3] Bellek Serbest Birak      (NtFreeVirtualMemory)\n"
                "  [ 4] Koruma Degistir           (NtProtectVirtualMemory)\n"
                "  [ 5] Bellek Oku                (NtReadVirtualMemory)\n"
                "  [ 6] Bellek Yaz                (NtWriteVirtualMemory)\n"
                " [ SORGU (QueryVirtualMemory) ]\n"
                "  [ 7] QVM - BasicInfo (decode)  (region bilgisi)\n"
                "  [ 8] QVM - MappedFilename      (eslesen dosya yolu)\n"
                "  [ 9] QVM - RegionInformation\n"
                "  [10] QVM - WorkingSetEx\n"
                "  [11] QVM - ImageInformation\n"
                "  [12] QVM - Generic (classNum)\n"
                " [ KILITLEME / FLUSH ]\n"
                "  [13] Bellek Kilitle            (NtLockVirtualMemory)\n"
                "  [14] Bellek Kilit Ac           (NtUnlockVirtualMemory)\n"
                "  [15] Flush Virtual Memory\n"
                " [ SECTION (BELLEK ESLEMESI) ]\n"
                "  [16] Section Olustur           (NtCreateSection)\n"
                "  [17] Section Ac (named)        (NtOpenSection)\n"
                "  [18] Map View                  (NtMapViewOfSection)\n"
                "  [19] Unmap View                (NtUnmapViewOfSection)\n"
                "  [20] Extend Section\n"
                "  [21] Query Section (Basic)\n"
                "  [22] Mapped Files Ayni Mi?     (AreMappedFilesTheSame)\n"
                " [ UST DUZEY (ARAC OTOMATIK YAPAR) ]\n"
                "  [23] RWX Bellek Ayir (self)    -> sadece boyut sorar\n"
                "  [24] SHELLCODE INJECT          -> alloc+write+protect zincirlemesi\n"
                "  [25] Adres Uzayi Tara          -> commit region'lari listele, RWX isaretle\n"
                "  [26] Pattern Ara               -> uzak bellekte byte dizisi\n"
                "  [27] HOLLOW (yerinde yaz)      -> protect(RW)+write+protect(restore)\n"
                " [ IZLEME ]\n"
                "  [28] GetWriteWatch             (yazilan sayfalari al)\n"
                "  [29] ResetWriteWatch\n"
                " [ CHAIN ]\n"
                "  [30] Chain State Dump\n"
                "  [ 0] Geri\n";
            std::string c = SyscallLab::ActionEngine::ReadInput("  Secim: ");
            if (c == "0") break;

            if (c == "1") RunM("CUSTOM_MX_ALLOC", {
                F{"Hedef PID (enter=kendim)",  "0",       "ondalik, veya $self"},
                F{"Istenen base adres (hex)",  "0",       "0 = sistem secsin"},
                F{"Boyut (hex)",               "0x1000",  ""},
                F{"Alloc tipi",                "0x3000",  "COMMIT|RESERVE"},
                F{"Koruma",                    "0x4",     "0x4=RW, 0x40=RWX, 0x20=RX"},
                F{"Sonucu kaydet ($out:ad)",   "",        "ornek: $out:myBuf"},
            });
            else if (c == "2") RunM("CUSTOM_MX_ALLOC_EX", {
                F{"Hedef PID",                 "0",       ""},
                F{"Istenen base (hex)",        "0",       ""},
                F{"Boyut",                     "0x1000",  ""},
                F{"Alloc tipi",                "0x3000",  ""},
                F{"Koruma",                    "0x4",     ""},
                F{"$out:ad",                   "",        ""},
            });
            else if (c == "3") RunM("CUSTOM_MX_FREE", {
                F{"Hedef PID",                 "0",       ""},
                F{"Base adres",                nullptr,   "zorunlu"},
                F{"Boyut (MEM_RELEASE icin 0)","0",       ""},
                F{"Tip",                       "0x8000",  "0x8000=RELEASE, 0x4000=DECOMMIT"},
            });
            else if (c == "4") RunM("CUSTOM_MX_PROTECT", {
                F{"Hedef PID",                 "0",       ""},
                F{"Adres",                     nullptr,   ""},
                F{"Boyut",                     "0x1000",  ""},
                F{"Yeni koruma",               "0x40",    "0x40=RWX, 0x20=RX, 0x4=RW"},
            });
            else if (c == "5") RunM("CUSTOM_MX_READ", {
                F{"Hedef PID",                 "0",       ""},
                F{"Adres",                     nullptr,   ""},
                F{"Boyut (max 0x10000)",       "0x100",   ""},
            });
            else if (c == "6") RunM("CUSTOM_MX_WRITE", {
                F{"Hedef PID",                 "0",       ""},
                F{"Adres",                     nullptr,   ""},
                F{"Hex veri (bosluk/virgul ok)",nullptr,  "orn: 90 90 CC veya 9090CC"},
            });
            else if (c == "7") RunM("CUSTOM_MX_QUERY_BASIC", {
                F{"Hedef PID",                 "0",       ""},
                F{"Adres",                     nullptr,   ""},
            });
            else if (c == "8") RunM("CUSTOM_MX_QUERY_MAPPED", {
                F{"Hedef PID",                 "0",       ""},
                F{"Adres",                     nullptr,   ""},
            });
            else if (c == "9") RunM("CUSTOM_MX_QUERY_REGION", {
                F{"Hedef PID","0",""},F{"Adres",nullptr,""},
            });
            else if (c == "10") RunM("CUSTOM_MX_QUERY_WSEX", {
                F{"Hedef PID","0",""},F{"Adres",nullptr,""},
            });
            else if (c == "11") RunM("CUSTOM_MX_QUERY_IMAGE", {
                F{"Hedef PID","0",""},F{"Adres",nullptr,""},
            });
            else if (c == "12") RunM("CUSTOM_MX_QUERY_GENERIC", {
                F{"Hedef PID","0",""},F{"Adres",nullptr,""},F{"Class no",nullptr,"ondalik"},
            });
            else if (c == "13") RunM("CUSTOM_MX_LOCK", {
                F{"Hedef PID","0",""},F{"Base",nullptr,""},F{"Boyut","0x1000",""},F{"Map","1","1=process, 2=system"},
            });
            else if (c == "14") RunM("CUSTOM_MX_UNLOCK", {
                F{"Hedef PID","0",""},F{"Base",nullptr,""},F{"Boyut","0x1000",""},F{"Map","1",""},
            });
            else if (c == "15") RunM("CUSTOM_MX_FLUSH", {
                F{"Hedef PID","0",""},F{"Base",nullptr,""},F{"Boyut","0x1000",""},
            });
            else if (c == "16") RunM("CUSTOM_MX_SEC_CREATE", {
                F{"Max size",          "0x1000", ""},
                F{"Sayfa korumasi",    "0x40",   "RWX=0x40"},
                F{"Alloc attr",        "0x8000000","SEC_COMMIT"},
                F{"$out:ad",           "",       "ornek: $out:hSec"},
            });
            else if (c == "17") RunM("CUSTOM_MX_SEC_OPEN", {
                F{"Section adi",       nullptr,  "BaseNamedObjects altinda"},
                F{"$out:ad",           "",       ""},
            });
            else if (c == "18") RunM("CUSTOM_MX_SEC_MAP", {
                F{"Section ($in:ad)",  nullptr,  ""},
                F{"Hedef PID",         "0",      ""},
                F{"Istenen size",      "0",      "0=sectionun kendisi"},
                F{"Offset",            "0",      ""},
                F{"Koruma",            "0x40",   ""},
                F{"$out:ad",           "",       ""},
            });
            else if (c == "19") RunM("CUSTOM_MX_SEC_UNMAP", {
                F{"Hedef PID",         "0",      ""},
                F{"Base adres",        nullptr,  ""},
            });
            else if (c == "20") RunM("CUSTOM_MX_SEC_EXTEND", {
                F{"Section ($in:ad)",  nullptr,  ""},
                F{"Yeni size",         "0x2000", ""},
            });
            else if (c == "21") RunM("CUSTOM_MX_SEC_QUERY", {
                F{"Section ($in:ad)",  nullptr,  ""},
            });
            else if (c == "22") RunM("CUSTOM_MX_SEC_SAME", {
                F{"Adres A",           nullptr,  ""},
                F{"Adres B",           nullptr,  ""},
            });
            else if (c == "23") RunM("CUSTOM_MX_RWX_ALLOC", {
                F{"Boyut (hex)",       "0x1000", ""},
                F{"$out:ad",           "",       "ornek: $out:rwx"},
            });
            else if (c == "24") RunM("CUSTOM_MX_INJECT", {
                F{"Hedef PID",         nullptr,  ""},
                F{"Shellcode (hex)",   nullptr,  "orn: 90 90 90 C3"},
                F{"$out:ad (base)",    "",       ""},
            });
            else if (c == "25") RunM("CUSTOM_MX_SCAN", {
                F{"Hedef PID",         "0",      ""},
                F{"Max region sayisi", "32",     ""},
            });
            else if (c == "26") RunM("CUSTOM_MX_PATTERN", {
                F{"Hedef PID",         nullptr,  ""},
                F{"Baslangic adres",   nullptr,  ""},
                F{"Hex pattern",       nullptr,  ""},
                F{"Tarama boyutu",     "0x10000",""},
            });
            else if (c == "27") RunM("CUSTOM_MX_HOLLOW", {
                F{"Hedef PID",         nullptr,  ""},
                F{"Adres",             nullptr,  ""},
                F{"Hex data",          nullptr,  ""},
            });
            else if (c == "28") RunM("CUSTOM_MX_GET_WW", {
                F{"Hedef PID",         "0",      ""},
                F{"Base",              nullptr,  ""},
                F{"Boyut",             "0x10000",""},
            });
            else if (c == "29") RunM("CUSTOM_MX_RESET_WW", {
                F{"Hedef PID",         "0",      ""},
                F{"Base",              nullptr,  ""},
                F{"Boyut",             "0x10000",""},
            });
            else if (c == "30") { ProcessHandlers::ChainState::Instance().DumpAll(); system("pause"); }
        }
    }

} // namespace
