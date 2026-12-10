#pragma once
// ============================================================
// InteractivePrompt.hpp
//   Her alan icin ayri sorgu. Enter = varsayilan.
//   Tum Menu*Full dosyalarinda kullanim kolayligi icin.
//   by Eren Taha Akkus
// ============================================================
#include <string>
#include <vector>
#include <initializer_list>

namespace SyscallLab::IP {

    struct Field {
        const char* label;    // Ornek: "Hedef PID"
        const char* defVal;   // nullptr = zorunlu, "" = opsiyonel bos, "0x1000" = varsayilan metin
        const char* help;     // Opsiyonel aciklama. Ornek: "ondalik, veya $self"
    };

    // Baslik + alan listesi sor. Her alan kendi satirinda. Enter ile atla.
    // Dondurulen vektor, Dispatch'e gecirilecek args listesi.
    std::vector<std::string> Ask(const char* title,
                                  std::initializer_list<Field> fields);

    // Ayni ama tek alan icin kisayol. Enter -> defVal.
    std::string AskOne(const char* label, const char* defVal = nullptr,
                       const char* help = nullptr);

    // Menu basligi (icerigini ortalar, by Eren Taha Akkus footer)
    void PrintHeader(const char* title);

    // Islem arasi ayirici baslik
    void PrintSection(const char* label);

} // namespace SyscallLab::IP
