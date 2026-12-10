// ============================================================
// ActionEngineExtra.cpp
//   SyscallLab'in surec-islemleri (ActionEngine) menusune eklenen
//   GENIS Nt*/Zw* API kategorileri.
//
//   - MenuAdvanced  : Bir ust-menu — tum yeni kategorileri gosterir
//   - MenuJob       : Job Object (NtCreateJobObject, NtTerminate... vb.)
//   - MenuSectionEx : Section ileri islemleri (NtCreateSection vb.)
//   - MenuDebug     : Debug object + attach/continue
//   - MenuIpcAlpc   : ALPC / Port cagrilari
//   - MenuTx        : Transaction/TM/Enlistment
//   - MenuWnf       : Windows Notification Facility
//   - MenuEnclave   : SGX/VBS Enclave
//   - MenuWow64     : Wow64 (32bit on 64bit)
//   - MenuModern    : Win11 modern (IoRing, StateChange)
//   - MenuDriver    : Driver yukleme/sistem envanteri
//   - MenuTimerSem  : Timer / Semaphore / KeyedEvent
//   - MenuPower     : Guc yonetimi
//
//   Her entry, m_apis katalogundaki Nt* sablonunu baslangic degeri
//   olarak kullanir; kullanici parametreleri "auto" ve "fill:..."
//   on-ayarlariyla hazir goruur, istedigini degistirir.
// ============================================================
#include "ActionEngine.hpp"
#include "Menu.hpp"
#include "SyscallResolver.hpp"
#include "ApiCatalog.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>
#include <sstream>

namespace SyscallLab::ActionEngine {

    // ---- Yardimci: Sadece Nt* adi al, SSN cozumle, bos parametrelerle calistir
    static void LaunchGeneric(Menu* menu, const std::string& apiName,
                              const std::vector<ULONG_PTR>& params,
                              const std::vector<std::string>& rawInputs)
    {
        DWORD ssn = SyscallResolver::Instance().Resolve(apiName);
        if (!ssn) {
            std::cout << "  [!] " << apiName
                      << " SSN cozumlenemedi (ntdll'de export yok)\n";
            return;
        }
        AskAction(menu, apiName, ssn, params, rawInputs, false);
    }

    // ---- Kullaniciya API adi sor, sabit sablonla calistir
    static void PromptAndRun(Menu* menu, const char* label, const char* defaultApi) {
        std::cout << "  " << label << "\n";
        std::string name = ReadInput(std::string(" API adi [").append(defaultApi).append("]: ").c_str());
        if (name.empty()) name = defaultApi;
        LaunchGeneric(menu, name, { 0 }, { "auto" });
    }

    // ============================================================
    // JOB OBJECT
    // ============================================================
    void MenuJob(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== JOB OBJECT ===\n";
            std::cout << " [1]  Job Olustur (NtCreateJobObject)\n";
            std::cout << " [2]  Job Ac (NtOpenJobObject)\n";
            std::cout << " [3]  Sureci Job'a Ekle (NtAssignProcessToJobObject)\n";
            std::cout << " [4]  Job Oldur (NtTerminateJobObject)\n";
            std::cout << " [5]  Job Bilgisi Sorgula (NtQueryInformationJobObject)\n";
            std::cout << " [6]  Job Bilgisi Yaz (NtSetInformationJobObject)\n";
            std::cout << " [7]  Surec Job'da mi? (NtIsProcessInJob)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;

            if (c == "1") LaunchGeneric(menu, "NtCreateJobObject", { 0, 0x1F001F, 0 },
                { "auto", "0x1F001F", "0" });
            else if (c == "2") {
                std::string n = ReadInput(" Job Adi (\\BaseNamedObjects\\MyJob): ");
                if (n.empty()) n = "\\BaseNamedObjects\\MyJob";
                LaunchGeneric(menu, "NtOpenJobObject", { 0, 0x1F001F, 0 },
                    { "auto", "0x1F001F", "obj:\"" + n + "\"" });
            }
            else if (c == "3") {
                ULONG_PTR job = AskHex(" Job Handle (hex): ");
                ULONG_PTR proc = AskHex(" Process Handle (hex): ");
                char jb[32], pb[32];
                snprintf(jb, sizeof(jb), "0x%llX", (unsigned long long)job);
                snprintf(pb, sizeof(pb), "0x%llX", (unsigned long long)proc);
                LaunchGeneric(menu, "NtAssignProcessToJobObject", { job, proc }, { jb, pb });
            }
            else if (c == "4") {
                ULONG_PTR job = AskHex(" Job Handle (hex): ");
                char jb[32]; snprintf(jb, sizeof(jb), "0x%llX", (unsigned long long)job);
                LaunchGeneric(menu, "NtTerminateJobObject", { job, 0 }, { jb, "0" });
            }
            else if (c == "5") PromptAndRun(menu, "Job Query", "NtQueryInformationJobObject");
            else if (c == "6") PromptAndRun(menu, "Job Set",   "NtSetInformationJobObject");
            else if (c == "7") PromptAndRun(menu, "Is Proc In Job", "NtIsProcessInJob");
            system("pause");
        }
    }

    // ============================================================
    // SECTION (ileri)
    // ============================================================
    void MenuSectionEx(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== SECTION (ILERI) ===\n";
            std::cout << " [1]  Section Olustur (NtCreateSection)\n";
            std::cout << " [2]  Section Ac (NtOpenSection)\n";
            std::cout << " [3]  Map View (NtMapViewOfSection)\n";
            std::cout << " [4]  Unmap View (NtUnmapViewOfSection)\n";
            std::cout << " [5]  Section Sorgula (NtQuerySection)\n";
            std::cout << " [6]  Section Genislet (NtExtendSection)\n";
            std::cout << " [7]  Temporary Obj (NtMakeTemporaryObject)\n";
            std::cout << " [8]  Permanent Obj (NtMakePermanentObject)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Create Section", "NtCreateSection");
            else if (c == "2") PromptAndRun(menu, "Open Section",   "NtOpenSection");
            else if (c == "3") PromptAndRun(menu, "Map View",       "NtMapViewOfSection");
            else if (c == "4") PromptAndRun(menu, "Unmap View",     "NtUnmapViewOfSection");
            else if (c == "5") PromptAndRun(menu, "Query Section",  "NtQuerySection");
            else if (c == "6") PromptAndRun(menu, "Extend Section", "NtExtendSection");
            else if (c == "7") PromptAndRun(menu, "Make Temporary", "NtMakeTemporaryObject");
            else if (c == "8") PromptAndRun(menu, "Make Permanent", "NtMakePermanentObject");
            system("pause");
        }
    }

    // ============================================================
    // DEBUG
    // ============================================================
    void MenuDebug(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== DEBUG ===\n";
            std::cout << " [1]  Debug Object Olustur (NtCreateDebugObject)\n";
            std::cout << " [2]  Sureci Debug'a Ekle (NtDebugActiveProcess)\n";
            std::cout << " [3]  Debug'dan Cikar (NtRemoveProcessDebug)\n";
            std::cout << " [4]  Debug Event Bekle (NtWaitForDebugEvent)\n";
            std::cout << " [5]  Devam Et (NtDebugContinue)\n";
            std::cout << " [6]  Debug Filter Ayarla (NtSetDebugFilterState)\n";
            std::cout << " [7]  Debug Filter Sorgula (NtQueryDebugFilterState)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Create Debug Obj", "NtCreateDebugObject");
            else if (c == "2") PromptAndRun(menu, "Debug Active",     "NtDebugActiveProcess");
            else if (c == "3") PromptAndRun(menu, "Remove Debug",     "NtRemoveProcessDebug");
            else if (c == "4") PromptAndRun(menu, "Wait Debug Evt",   "NtWaitForDebugEvent");
            else if (c == "5") PromptAndRun(menu, "Debug Continue",   "NtDebugContinue");
            else if (c == "6") PromptAndRun(menu, "Set Filter",       "NtSetDebugFilterState");
            else if (c == "7") PromptAndRun(menu, "Query Filter",     "NtQueryDebugFilterState");
            system("pause");
        }
    }

    // ============================================================
    // IPC / ALPC
    // ============================================================
    void MenuIpcAlpc(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== IPC / ALPC ===\n";
            std::cout << " [1]  ALPC Port Olustur (NtAlpcCreatePort)\n";
            std::cout << " [2]  ALPC Baglan (NtAlpcConnectPort)\n";
            std::cout << " [3]  Mesaj Gonder/Al (NtAlpcSendWaitReceivePort)\n";
            std::cout << " [4]  Baglantiyi Kes (NtAlpcDisconnectPort)\n";
            std::cout << " [5]  LPC Port Olustur (NtCreatePort)\n";
            std::cout << " [6]  LPC Baglan (NtConnectPort)\n";
            std::cout << " [7]  LPC Request (NtRequestPort)\n";
            std::cout << " [8]  LPC Request+Wait (NtRequestWaitReplyPort)\n";
            std::cout << " [9]  ALPC Sender Process (NtAlpcOpenSenderProcess)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Create Port",   "NtAlpcCreatePort");
            else if (c == "2") PromptAndRun(menu, "Connect Port",  "NtAlpcConnectPort");
            else if (c == "3") PromptAndRun(menu, "Send/Recv",     "NtAlpcSendWaitReceivePort");
            else if (c == "4") PromptAndRun(menu, "Disconnect",    "NtAlpcDisconnectPort");
            else if (c == "5") PromptAndRun(menu, "LPC Create",    "NtCreatePort");
            else if (c == "6") PromptAndRun(menu, "LPC Connect",   "NtConnectPort");
            else if (c == "7") PromptAndRun(menu, "LPC Request",   "NtRequestPort");
            else if (c == "8") PromptAndRun(menu, "LPC Wait",      "NtRequestWaitReplyPort");
            else if (c == "9") PromptAndRun(menu, "Sender Process","NtAlpcOpenSenderProcess");
            system("pause");
        }
    }

    // ============================================================
    // TRANSACTION
    // ============================================================
    void MenuTx(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== TRANSACTION ===\n";
            std::cout << " [1]  Transaction Olustur (NtCreateTransaction)\n";
            std::cout << " [2]  Transaction Ac (NtOpenTransaction)\n";
            std::cout << " [3]  Commit (NtCommitTransaction)\n";
            std::cout << " [4]  Rollback (NtRollbackTransaction)\n";
            std::cout << " [5]  TM Olustur (NtCreateTransactionManager)\n";
            std::cout << " [6]  TM Ac (NtOpenTransactionManager)\n";
            std::cout << " [7]  Enlistment Olustur (NtCreateEnlistment)\n";
            std::cout << " [8]  Resource Manager (NtCreateResourceManager)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Create Tx",   "NtCreateTransaction");
            else if (c == "2") PromptAndRun(menu, "Open Tx",     "NtOpenTransaction");
            else if (c == "3") PromptAndRun(menu, "Commit",      "NtCommitTransaction");
            else if (c == "4") PromptAndRun(menu, "Rollback",    "NtRollbackTransaction");
            else if (c == "5") PromptAndRun(menu, "Create TM",   "NtCreateTransactionManager");
            else if (c == "6") PromptAndRun(menu, "Open TM",     "NtOpenTransactionManager");
            else if (c == "7") PromptAndRun(menu, "Create Enl",  "NtCreateEnlistment");
            else if (c == "8") PromptAndRun(menu, "Create RM",   "NtCreateResourceManager");
            system("pause");
        }
    }

    // ============================================================
    // WNF
    // ============================================================
    void MenuWnf(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== WNF (Windows Notification Facility) ===\n";
            std::cout << " [1]  State Data Sorgula (NtQueryWnfStateData)\n";
            std::cout << " [2]  State Data Guncelle (NtUpdateWnfStateData)\n";
            std::cout << " [3]  State Degisimine Abone Ol (NtSubscribeWnfStateChange)\n";
            std::cout << " [4]  Aboneligi Kaldir (NtUnsubscribeWnfStateChange)\n";
            std::cout << " [5]  State Name Olustur (NtCreateWnfStateName)\n";
            std::cout << " [6]  State Name Sil (NtDeleteWnfStateName)\n";
            std::cout << " [7]  State Name'leri Listele (NtEnumerateWnfStateName)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Query WNF",       "NtQueryWnfStateData");
            else if (c == "2") PromptAndRun(menu, "Update WNF",      "NtUpdateWnfStateData");
            else if (c == "3") PromptAndRun(menu, "Subscribe",       "NtSubscribeWnfStateChange");
            else if (c == "4") PromptAndRun(menu, "Unsubscribe",     "NtUnsubscribeWnfStateChange");
            else if (c == "5") PromptAndRun(menu, "Create Name",     "NtCreateWnfStateName");
            else if (c == "6") PromptAndRun(menu, "Delete Name",     "NtDeleteWnfStateName");
            else if (c == "7") PromptAndRun(menu, "Enumerate Names", "NtEnumerateWnfStateName");
            system("pause");
        }
    }

    // ============================================================
    // ENCLAVE
    // ============================================================
    void MenuEnclave(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== ENCLAVE (SGX / VBS) ===\n";
            std::cout << " [1]  Enclave Olustur (NtCreateEnclave)\n";
            std::cout << " [2]  Enclave Baslat (NtInitializeEnclave)\n";
            std::cout << " [3]  Veri Yukle (NtLoadEnclaveData)\n";
            std::cout << " [4]  Enclave Sonlandir (NtTerminateEnclave)\n";
            std::cout << " [5]  Enclave Cagri (NtCallEnclave)\n";
            std::cout << " [6]  Enclave Tip Destek (NtIsEnclaveTypeSupported)\n";
            std::cout << " [7]  Bilgi Sorgula (NtQueryInformationEnclave)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Create Enclave",   "NtCreateEnclave");
            else if (c == "2") PromptAndRun(menu, "Init Enclave",     "NtInitializeEnclave");
            else if (c == "3") PromptAndRun(menu, "Load Data",        "NtLoadEnclaveData");
            else if (c == "4") PromptAndRun(menu, "Terminate",        "NtTerminateEnclave");
            else if (c == "5") PromptAndRun(menu, "Call Enclave",     "NtCallEnclave");
            else if (c == "6") PromptAndRun(menu, "Type Supported",   "NtIsEnclaveTypeSupported");
            else if (c == "7") PromptAndRun(menu, "Query Info",       "NtQueryInformationEnclave");
            system("pause");
        }
    }

    // ============================================================
    // WOW64
    // ============================================================
    void MenuWow64(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== WOW64 (32bit/64bit koprusu) ===\n";
            std::cout << " [1]  64bit Bellek Ayir (NtWow64AllocateVirtualMemory64)\n";
            std::cout << " [2]  64bit Bellekten Oku (NtWow64ReadVirtualMemory64)\n";
            std::cout << " [3]  64bit Bellege Yaz (NtWow64WriteVirtualMemory64)\n";
            std::cout << " [4]  64bit Surec Sorgula (NtWow64QueryInformationProcess64)\n";
            std::cout << " [5]  64bit VM Sorgula (NtWow64QueryVirtualMemory64)\n";
            std::cout << " [6]  Native Sys Info (NtWow64GetNativeSystemInformation)\n";
            std::cout << " [7]  Thread Context (NtWow64GetThreadContext)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "W64 Alloc",   "NtWow64AllocateVirtualMemory64");
            else if (c == "2") PromptAndRun(menu, "W64 Read",    "NtWow64ReadVirtualMemory64");
            else if (c == "3") PromptAndRun(menu, "W64 Write",   "NtWow64WriteVirtualMemory64");
            else if (c == "4") PromptAndRun(menu, "W64 Query P", "NtWow64QueryInformationProcess64");
            else if (c == "5") PromptAndRun(menu, "W64 Query V", "NtWow64QueryVirtualMemory64");
            else if (c == "6") PromptAndRun(menu, "W64 Sys Info","NtWow64GetNativeSystemInformation");
            else if (c == "7") PromptAndRun(menu, "W64 Context", "NtWow64GetThreadContext");
            system("pause");
        }
    }

    // ============================================================
    // MODERN (Win11)
    // ============================================================
    void MenuModern(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== MODERN WIN11 ===\n";
            std::cout << " [1]  IoRing Olustur (NtCreateIoRing)\n";
            std::cout << " [2]  IoRing Gonder (NtSubmitIoRing)\n";
            std::cout << " [3]  IoRing Iptal (NtCancelIoRing)\n";
            std::cout << " [4]  IoRing Capabilities (NtQueryIoRingCapabilities)\n";
            std::cout << " [5]  ProcState Change Olustur (NtCreateProcessStateChange)\n";
            std::cout << " [6]  ProcState Degistir (NtChangeProcessState)\n";
            std::cout << " [7]  ProcState Sorgula (NtQueryProcessState)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Create IoRing",    "NtCreateIoRing");
            else if (c == "2") PromptAndRun(menu, "Submit IoRing",    "NtSubmitIoRing");
            else if (c == "3") PromptAndRun(menu, "Cancel IoRing",    "NtCancelIoRing");
            else if (c == "4") PromptAndRun(menu, "Capabilities",     "NtQueryIoRingCapabilities");
            else if (c == "5") PromptAndRun(menu, "PS Create",        "NtCreateProcessStateChange");
            else if (c == "6") PromptAndRun(menu, "PS Change",        "NtChangeProcessState");
            else if (c == "7") PromptAndRun(menu, "PS Query",         "NtQueryProcessState");
            system("pause");
        }
    }

    // ============================================================
    // DRIVER / SYSTEM
    // ============================================================
    void MenuDriver(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== DRIVER / SISTEM ===\n";
            std::cout << " [1]  Driver Yukle (NtLoadDriver)\n";
            std::cout << " [2]  Driver Boyalt (NtUnloadDriver)\n";
            std::cout << " [3]  Sistem Bilgisi Sorgula (NtQuerySystemInformation)\n";
            std::cout << " [4]  Sistem Bilgisi Yaz (NtSetSystemInformation)\n";
            std::cout << " [5]  Boot Options Oku (NtQueryBootOptions)\n";
            std::cout << " [6]  Boot Entries Listele (NtEnumerateBootEntries)\n";
            std::cout << " [7]  Boot Entry Ekle (NtAddBootEntry)\n";
            std::cout << " [8]  Boot Entry Sil (NtDeleteBootEntry)\n";
            std::cout << " [9]  Env Variable Oku (NtQuerySystemEnvironmentValue)\n";
            std::cout << " [10] Env Variable Yaz (NtSetSystemEnvironmentValue)\n";
            std::cout << " [11] Default Locale Ayarla (NtSetDefaultLocale)\n";
            std::cout << " [12] Timer Resolution Ayarla (NtSetTimerResolution)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Load Driver",   "NtLoadDriver");
            else if (c == "2") PromptAndRun(menu, "Unload Driver", "NtUnloadDriver");
            else if (c == "3") PromptAndRun(menu, "Sys Query",     "NtQuerySystemInformation");
            else if (c == "4") PromptAndRun(menu, "Sys Set",       "NtSetSystemInformation");
            else if (c == "5") PromptAndRun(menu, "Boot Query",    "NtQueryBootOptions");
            else if (c == "6") PromptAndRun(menu, "Boot Enum",     "NtEnumerateBootEntries");
            else if (c == "7") PromptAndRun(menu, "Boot Add",      "NtAddBootEntry");
            else if (c == "8") PromptAndRun(menu, "Boot Delete",   "NtDeleteBootEntry");
            else if (c == "9") PromptAndRun(menu, "Env Query",     "NtQuerySystemEnvironmentValue");
            else if (c == "10") PromptAndRun(menu, "Env Set",      "NtSetSystemEnvironmentValue");
            else if (c == "11") PromptAndRun(menu, "Set Locale",   "NtSetDefaultLocale");
            else if (c == "12") PromptAndRun(menu, "Timer Res",    "NtSetTimerResolution");
            system("pause");
        }
    }

    // ============================================================
    // TIMER / SEMAPHORE / KEYEDEVENT
    // ============================================================
    void MenuTimerSem(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== TIMER / SEMAPHORE / KEYEDEVENT ===\n";
            std::cout << " [1]  Semaphore Olustur (NtCreateSemaphore)\n";
            std::cout << " [2]  Semaphore Ac (NtOpenSemaphore)\n";
            std::cout << " [3]  Semaphore Birak (NtReleaseSemaphore)\n";
            std::cout << " [4]  Timer Olustur (NtCreateTimer)\n";
            std::cout << " [5]  Timer Ayarla (NtSetTimer)\n";
            std::cout << " [6]  Timer Iptal (NtCancelTimer)\n";
            std::cout << " [7]  KeyedEvent Olustur (NtCreateKeyedEvent)\n";
            std::cout << " [8]  Birden Fazla Nesneyi Bekle (NtWaitForMultipleObjects)\n";
            std::cout << " [9]  Mutant Olustur (NtCreateMutant)\n";
            std::cout << " [10] Mutant Birak (NtReleaseMutant)\n";
            std::cout << " [11] IoCompletion Olustur (NtCreateIoCompletion)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Create Sem",       "NtCreateSemaphore");
            else if (c == "2") PromptAndRun(menu, "Open Sem",         "NtOpenSemaphore");
            else if (c == "3") PromptAndRun(menu, "Release Sem",      "NtReleaseSemaphore");
            else if (c == "4") PromptAndRun(menu, "Create Timer",     "NtCreateTimer");
            else if (c == "5") PromptAndRun(menu, "Set Timer",        "NtSetTimer");
            else if (c == "6") PromptAndRun(menu, "Cancel Timer",     "NtCancelTimer");
            else if (c == "7") PromptAndRun(menu, "Keyed Event",      "NtCreateKeyedEvent");
            else if (c == "8") PromptAndRun(menu, "Wait Multi",       "NtWaitForMultipleObjects");
            else if (c == "9") PromptAndRun(menu, "Create Mutant",    "NtCreateMutant");
            else if (c == "10") PromptAndRun(menu, "Release Mutant",  "NtReleaseMutant");
            else if (c == "11") PromptAndRun(menu, "Create IoCompl",  "NtCreateIoCompletion");
            system("pause");
        }
    }

    // ============================================================
    // POWER
    // ============================================================
    void MenuPower(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== POWER ===\n";
            std::cout << " [1]  Guc Bilgisi (NtPowerInformation)\n";
            std::cout << " [2]  Guc Aksiyon Baslat (NtInitiatePowerAction)\n";
            std::cout << " [3]  Sistem Guc Durumu (NtSetSystemPowerState)\n";
            std::cout << " [4]  Device Wakeup Iste (NtRequestDeviceWakeup)\n";
            std::cout << " [5]  Device Power Durum (NtGetDevicePowerState)\n";
            std::cout << " [6]  Thread Exec State (NtSetThreadExecutionState)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1") PromptAndRun(menu, "Power Info",     "NtPowerInformation");
            else if (c == "2") PromptAndRun(menu, "Initiate",       "NtInitiatePowerAction");
            else if (c == "3") PromptAndRun(menu, "Set Power",      "NtSetSystemPowerState");
            else if (c == "4") PromptAndRun(menu, "Wakeup",         "NtRequestDeviceWakeup");
            else if (c == "5") PromptAndRun(menu, "Device State",   "NtGetDevicePowerState");
            else if (c == "6") PromptAndRun(menu, "Thread Exec",    "NtSetThreadExecutionState");
            system("pause");
        }
    }

    // ============================================================
    // UST-MENU: TUM GENIS KATEGORILERI SUNAR
    // ============================================================
    void MenuAdvanced(Menu* menu) {
        while (true) {
            system("cls");
            std::cout << "\n=== GENIS Nt* API KATEGORILERI (420+) ===\n";
            std::cout << " [1]  Job Object\n";
            std::cout << " [2]  Section (ileri)\n";
            std::cout << " [3]  Debug\n";
            std::cout << " [4]  IPC / ALPC\n";
            std::cout << " [5]  Transaction / TM\n";
            std::cout << " [6]  WNF (Notification Facility)\n";
            std::cout << " [7]  Enclave (SGX / VBS)\n";
            std::cout << " [8]  WOW64\n";
            std::cout << " [9]  Modern Win11 (IoRing / StateChange)\n";
            std::cout << " [10] Driver / Sistem\n";
            std::cout << " [11] Timer / Semaphore / KeyedEvent / Mutant\n";
            std::cout << " [12] Power\n";
            std::cout << " [13] Jenerik Nt* Caller (adini sen yaz)\n";
            std::cout << " [0]  Geri\n";
            std::string c = ReadInput(" Secim: ");
            if (c == "0") break;
            if      (c == "1")  MenuJob(menu);
            else if (c == "2")  MenuSectionEx(menu);
            else if (c == "3")  MenuDebug(menu);
            else if (c == "4")  MenuIpcAlpc(menu);
            else if (c == "5")  MenuTx(menu);
            else if (c == "6")  MenuWnf(menu);
            else if (c == "7")  MenuEnclave(menu);
            else if (c == "8")  MenuWow64(menu);
            else if (c == "9")  MenuModern(menu);
            else if (c == "10") MenuDriver(menu);
            else if (c == "11") MenuTimerSem(menu);
            else if (c == "12") MenuPower(menu);
            else if (c == "13") {
                std::string name = ReadInput(" Nt* API adi: ");
                if (!name.empty()) {
                    LaunchGeneric(menu, name, { 0 }, { "auto" });
                    system("pause");
                }
            }
        }
    }

} // namespace SyscallLab::ActionEngine
