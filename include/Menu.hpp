#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winternl.h>            // NTSTATUS, UNICODE_STRING, OBJECT_ATTRIBUTES

#include <cstddef>               // std::size_t
#include <cstdint>               // std::uint64_t (yardımcı aritmetik)
#include <string>
#include <vector>

namespace SyscallLab {

    // ============================================================
    // API Şablon Meta Verisi
    // ============================================================
    //
    // Desteklenen hint prefix'leri (PanelPrefixHelp'te de gösteriliyor):
    //
    //   auto              : 256 bayt zeroed heap buffer
    //   cur               : GetCurrentProcess() pseudo-handle
    //   fill:0xVALUE      : heap buffer içine 8-byte değer yaz
    //   cid:<pid>         : CLIENT_ID yapısı (UniqueProcess = pid)
    //   ctid:<tid>        : CLIENT_ID yapısı (UniqueThread  = tid)
    //   str:"Hello"       : UNICODE_STRING
    //   ntpath:"C:\\x"    : UNICODE_STRING, otomatik \??\ öneki
    //   obj:"C:\\x"       : OBJECT_ATTRIBUTES (dosya)
    //   obj:"HKLM\\..."   : OBJECT_ATTRIBUTES (registry)
    //   arr:1,2,3         : ULONG_PTR dizisi
    //   hex:DEADBEEF      : ham baytlar
    //   0x...             : düz sayısal
    //
    struct ParamSpec {
        std::string name;        // Örn: "&BaseAddress"
        std::string hint;        // Örn: "auto", "fill:0x1000", "obj:\"...\""
    };

    struct ApiSpec {
        std::string name;                // Örn: "NtAllocateVirtualMemory"
        std::vector<ParamSpec> params;
        // Gelecek kullanım için — şu an tüm şablonlar için true.
        bool isTemplate = true;
    };

    // ============================================================
    // Kuyruk Elemanları
    // ============================================================
    struct QueuedCall {
        std::string              apiName;       // Nt* veya CUSTOM_*
        DWORD                    ssn      = 0;  // CUSTOM_* için 0
        std::vector<ULONG_PTR>   params;        // 11 elemana kadar padded
        std::vector<std::string> rawInputs;     // Kullanıcı girdileri (prefix'li)
        std::vector<std::string> parsedDesc;    // Debug gösterimi
        std::string              note;          // Açıklama
    };

    struct QueuedEntry {
        QueuedCall           call;
        std::vector<PVOID>   allocations;       // Bu entry'ye özel malloc'lar
    };

    // ============================================================
    // Menu — Ana Sınıf
    // ============================================================
    class Menu {
    public:
        Menu();
        ~Menu();

        // ---- KOPYALAMA / TAŞIMA YASAK ----
        // Sınıf, m_sessionBuffers içinde HAM POINTER yönetiyor.
        // Kopyalama yapılırsa iki nesne aynı pointer'ları tutar ve
        // destructor'da ÇİFT FREE → crash olur. Aşağıdakiler bunu engeller.
        Menu(const Menu&)            = delete;
        Menu& operator=(const Menu&) = delete;
        Menu(Menu&&)                 = delete;
        Menu& operator=(Menu&&)      = delete;

        // Ana giriş noktası — TR/EN dil seçimine göre menü döngüsü
        int Run(bool isTurkish);

        // ---- EYLEM MOTORU İÇİN PUBLIC API ----
        // ActionEngine::AskAction() → menu->AddToQueue(...) çağırır.
        // Parametreler:
        //   apiName    : "Nt*" veya "CUSTOM_*"
        //   ssn        : CUSTOM_* için 0 geçilebilir
        //   params     : syscall için ULONG_PTR değerleri (11'e kadar)
        //   rawInputs  : kuyruktan yeniden çalıştırma için prefix'li girdiler
        void AddToQueue(const std::string& apiName,
                        DWORD ssn,
                        const std::vector<ULONG_PTR>& params,
                        const std::vector<std::string>& rawInputs);

    private:
        bool m_tr = true;                          // true = Türkçe, false = English

        // ---------------- Şablon / Queue ----------------
        void BuildKnownTemplates();                // 43 Nt* şablonunu doldurur

        // ---------------- Paneller ----------------
        void PanelDashboard();
        void PanelApiBrowser();
        void PanelComposeCall();
        void PanelAddFromTemplate();
        void PanelAddCustom();
        void PanelQueueView();
        void PanelExecute(int mode);               // 0=Indirect  1=StackSpoof  2=CET-Enum
        void PanelClearQueue();
        void PanelPrefixHelp();
        void GeneratePayload();                    // src/payload.cpp üret + cmake --build

        // ---------------- Yardımcılar ----------------
        // Prefix'li kullanıcı girdisini gerçek pointer/değere çevirir.
        // malloc'lanan bellek `allocations` ve `m_sessionBuffers`'a kaydedilir.
        //
        // Desteklenen prefix'ler:
        //   auto, cur, fill:, cid:, ctid:, str:, ntpath:, obj:, arr:, hex:
        ULONG_PTR ParseValue(const std::string& input,
                             std::vector<PVOID>& allocations,
                             std::string& desc);

        std::string ReadLine(const char* prompt);
        void        ShowHeader(const char* title);
        void        ShowQueueTable();
        bool        FilterMatch(const std::string& name, const std::string& filter);

        // Hem entry'nin allocations'ını hem de m_sessionBuffers'taki
        // eşleşen pointer'ları free eder → çift free riski yok.
        void        FreeQueuedEntry(QueuedEntry& e);

        void        DumpBuffer(PVOID buf, const char* label);

        // TR/EN seçici — salt okunur
        const char* T(const char* tr, const char* en) const {
            return m_tr ? tr : en;
        }

        // ---------------- Üyeler ----------------
        std::vector<ApiSpec>     m_apis;           // Şablonlar
        std::vector<QueuedEntry> m_queue;          // Çalıştırma kuyruğu
        std::vector<PVOID>       m_sessionBuffers; // Oturum boyu sahiplenilen malloc'lar
    };

} // namespace SyscallLab