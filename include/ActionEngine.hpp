#pragma once

// windows.h'nin min/max makrolarını devre dışı bırak
// (Menu.cpp <algorithm> içinde std::min/std::max kullanıyor — çakışma olmasın)
#ifndef NOMINMAX
#define NOMINMAX
#endif

// windows.h'nin winsock / shell / gdi vb. ağır başlıklarını çekmesini engelle
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winternl.h>

#include <cstddef>      // std::size_t
#include <cstdint>      // std::uint64_t
#include <string>
#include <vector>

// Forward declaration — tam tanım (Menu::AddToQueue vb.) için .cpp tarafında
// "Menu.hpp" include edilir. Burada sadece pointer parametresi için gerekli.
namespace SyscallLab { class Menu; }

namespace SyscallLab::ActionEngine {

    // ==================================================
    // Ana Menü
    // ==================================================
    // Tüm kategorileri tek bir döngüde sunar.
    // Geri dönüş: ana Menu::Run() döngüsüne döner.
    void ShowMenu(Menu* menu);

    // ==================================================
    // Kategoriler
    // ==================================================
    void MenuProcess(Menu* menu);
    void MenuThread(Menu* menu);
    void MenuMemory(Menu* menu);
    void MenuFile(Menu* menu);
    void MenuRegistry(Menu* menu);
    void MenuToken(Menu* menu);
    void MenuSync(Menu* menu);

    // Parametresiz — "yapım aşamasında" placeholder.
    // İleride diğerleri gibi `Menu*` alabilir; default argümanla geriye
    // dönük uyumluluk korunuyor.
    void MenuSection(Menu* menu = nullptr);

    void MenuSystem(Menu* menu);

    // ==================================================
    // EK KATEGORILER (ActionEngineExtra.cpp)
    // ==================================================
    void MenuAdvanced(Menu* menu);   // Ust-menu
    void MenuJob(Menu* menu);
    void MenuSectionEx(Menu* menu);
    void MenuDebug(Menu* menu);
    void MenuIpcAlpc(Menu* menu);
    void MenuTx(Menu* menu);
    void MenuWnf(Menu* menu);
    void MenuEnclave(Menu* menu);
    void MenuWow64(Menu* menu);
    void MenuModern(Menu* menu);
    void MenuDriver(Menu* menu);
    void MenuTimerSem(Menu* menu);
    void MenuPower(Menu* menu);
    void MenuProcessFull(Menu* menu);  // Tam katmanli surec menusu
    void MenuThreadFull(Menu* menu);   // Tam katmanli thread menusu (40+)
    void MenuMemoryFull(Menu* menu);   // Tam katmanli bellek menusu (30)
    void MenuFileFull(Menu* menu);     // Tam katmanli dosya menusu (28)
    void MenuRegistryFull(Menu* menu); // Tam katmanli registry menusu (22)
    void MenuTokenFull(Menu* menu);    // Tam katmanli token menusu (32)
    void MenuSyncFull(Menu* menu);     // Tam katmanli sync & IPC menusu (22)
    void MenuSystemFull(Menu* menu);   // Tam katmanli system menusu (26)
    void MenuDebugFull(Menu* menu);    // Tam katmanli debug menusu (17)
    void MenuJobFull(Menu* menu);      // Tam katmanli job menusu (16)
    void MenuDriverFull(Menu* menu);   // Tam katmanli driver menusu (10)
    void MenuAlpcFull(Menu* menu);     // ALPC (15)
    void MenuTransactionFull(Menu* menu); // KTM Transactions (12)
    void MenuEnclaveFull(Menu* menu);  // SGX/VBS Enclaves (8)
    void MenuWow64Full(Menu* menu);    // Wow64 (7)
    void MenuPowerFull(Menu* menu);    // Power/Battery (10)
    void MenuTimer2Full(Menu* menu);   // Timer2 + Resolution (6)

    // ==================================================
    // Yardımcı Fonksiyonlar
    // ==================================================
    std::string       ReadInput(const char* prompt);
    std::wstring      ToWide(const std::string& str);
    std::vector<BYTE> ParseHex(const std::string& hexStr);

    // UNICODE_STRING'i heap üzerinde tahsis edilen buffer ile doldurur.
    // `buf` çağıran tarafından `free()` edilmelidir.
    void InitUniStr(UNICODE_STRING& us, const std::wstring& wstr, PVOID& buf);

    // ==================================================
    // Kullanıcı Girdisi Doğrulama
    // ==================================================
    // AskPid: negatif ve 0xFFFFFFFF üstü reddedilir.
    // AskHex: 16'lık taban, "0x" öneki opsiyonel.
    DWORD     AskPid(const char* prompt);
    ULONG_PTR AskHex(const char* prompt);

    // ==================================================
    // Kuyruk / Çalıştırma Kararı
    // ==================================================
    // isCustom = true  → CUSTOM_* özel eylem (SSN göz ardı edilir)
    // isCustom = false → standart Nt* syscall (SSN zorunlu, 0 ise hata)
    //
    // "Direkt çalıştır" yolunda aşağıdaki CUSTOM_* handler'ları
    // handle açma/kapama işini otomatik yapar — PID/TID asla
    // doğrudan syscall'a geçirilmez:
    //
    //   CUSTOM_OPEN_PROCESS        : NtOpenProcess + handle yazdır + NtClose
    //   CUSTOM_TERMINATE_PROCESS   : open(TERMINATE) + NtTerminateProcess + close
    //   CUSTOM_SUSPEND_PROCESS     : open(SUSPEND_RESUME) + NtSuspendProcess + close
    //   CUSTOM_RESUME_PROCESS      : open(SUSPEND_RESUME) + NtResumeProcess + close
    //   CUSTOM_QUERY_PROCESS_INFO  : open(QUERY|VM_READ) + NtQueryInformationProcess
    //   CUSTOM_SET_PROCESS_INFO    : open(SET) + NtSetInformationProcess
    //   CUSTOM_DEBUG_PROCESS       : EnablePriv(DEBUG) + open + NtDebugActiveProcess
    //   CUSTOM_INJECT_SHELLCODE    : open(VM|CREATE_THREAD) + Alloc + Write + CreateThreadEx
    //   CUSTOM_APC_INJECTION       : open(TID) + NtQueueApcThread + close
    //   CUSTOM_SUSPEND_THREAD      : open(TID) + NtSuspendThread + close
    //   CUSTOM_RESUME_THREAD       : open(TID) + NtResumeThread + close
    //   CUSTOM_ALERT_RESUME_THREAD : open(TID) + NtAlertResumeThread + close
    //   CUSTOM_GET_THREAD_CONTEXT  : open(TID) + NtGetContextThread + close
    //   CUSTOM_SET_THREAD_CONTEXT  : open(TID) + NtSetContextThread + close
    //   CUSTOM_ALLOC_MEM           : open(VM) + NtAllocateVirtualMemory + close
    //   CUSTOM_PROTECT_MEM         : open(VM) + NtProtectVirtualMemory + close
    //   CUSTOM_READ_MEM            : open(VM_READ) + NtReadVirtualMemory + close
    //   CUSTOM_WRITE_MEM           : open(VM_WRITE) + NtWriteVirtualMemory + close
    //   CUSTOM_QUERY_MEM           : open(QUERY) + NtQueryVirtualMemory + close
    //   CUSTOM_CREATE_PROCESS      : RtlCreateProcessParametersEx + NtCreateUserProcess
    //   CUSTOM_DELETE_FILE         : NtOpenFile + NtSetInformationFile(Disposition)
    //   CUSTOM_DELETE_KEY          : NtOpenKey + NtDeleteKey
    //   CUSTOM_SET_VALUE_KEY       : NtOpenKey(SET_VALUE) + NtSetValueKey
    //   CUSTOM_DEBUG_PRIVILEGE     : EnablePriv(SE_DEBUG_PRIVILEGE)
    //   CUSTOM_CREATE_EVENT        : NtCreateEvent + NtClose (test)
    //   CUSTOM_SHUTDOWN            : EnablePriv(SHUTDOWN) + NtShutdownSystem
    //
    // "Kuyruğa ekle" yolunda ise rawInputs (prefix'li kullanıcı girdileri)
    // Menu::AddToQueue'ya aktarılır; sonra Menu::PanelExecute veya
    // Menu::GeneratePayload aynı semantiği yeniden uygular.
    void AskAction(Menu* menu,
                   const std::string& apiName,
                   DWORD ssn,
                   const std::vector<ULONG_PTR>& params,
                   const std::vector<std::string>& rawInputs,
                   bool isCustom = false);

} // namespace SyscallLab::ActionEngine