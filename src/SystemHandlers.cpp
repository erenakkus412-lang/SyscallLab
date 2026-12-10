// ============================================================
// SystemHandlers.cpp - Sistem bilgi + kontrol - 26 handler
// by Eren Taha Akkus
// ============================================================
#include "SystemHandlers.hpp"
#include "ProcessHandlers.hpp"
#include "Menu.hpp"
#include "SyscallResolver.hpp"
#include "IndirectSyscall.hpp"

#include <iostream>
#include <iomanip>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <vector>
#include <string>

enum : ULONG {
    SC_BasicInformation = 0,
    SC_ProcessorInformation = 1,
    SC_PerformanceInformation = 2,
    SC_TimeOfDayInformation = 3,
    SC_ProcessInformation = 5,
    SC_CallCountInformation = 6,
    SC_DeviceInformation = 7,
    SC_HandleInformation = 16,
    SC_ObjectInformation = 17,
    SC_PageFileInformation = 18,
    SC_VdmInstemulInformation = 19,
    SC_FileCacheInformation = 21,
    SC_PoolTagInformation = 22,
    SC_InterruptInformation = 23,
    SC_DpcBehaviorInformation = 24,
    SC_FullMemoryInformation = 25,
    SC_ModuleInformation = 11,
    SC_LogicalProcessorInformation = 73,
    SC_FirmwareTableInformation = 76,
    SC_KernelDebuggerInformation = 35,
    SC_CodeIntegrityInformation = 103,
    SC_BootEnvironmentInformation = 90,
    SC_HypervisorDetailInformation = 134,
    SC_SecureBootPolicyInformation = 141,
};

namespace SyscallLab::SystemHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;

static PVOID Gadget() { return SyscallResolver::Instance().GetSyscallGadget(); }
static DWORD SSN(const char* n) { return SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS Inv(const char* name, int argc, A... args) {
    DWORD ssn = SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi\n"; return (NTSTATUS)0xC0000225; }
    return IndirectSyscall::Invoke(ssn, Gadget(), argc, (ULONG_PTR)args...);
}

static ULONG_PTR ParseVal(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    if (s.rfind("$in:",0)==0) {
        auto& cs = ChainState::Instance();
        std::string k = s.substr(4);
        if (cs.HasVar(k)) return cs.GetVar(k);
        return def;
    }
    return std::strtoull(s.c_str(), nullptr, 0);
}

static std::wstring Utf8W(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

// Generic QSI buffer sorgusu + dump
static void QsiDump(ULONG cls, const char* label, size_t sz = 0x1000) {
    std::vector<BYTE> buf(sz, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)cls, (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    if (st == 0xC0000004 /*INFO_LENGTH_MISMATCH*/ && rl > 0 && rl < 0x1000000) {
        buf.assign(rl, 0);
        st = Inv("NtQuerySystemInformation", 4,
            (ULONG_PTR)cls, (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    }
    PrintStatus(st, label);
    if (st == 0 && rl) PrintHexdump(buf.data(), rl > 0x200 ? 0x200 : rl, label);
}

// ============================================================
// 1) SC_BasicInformation - CPU sayisi, sayfa boyutu vb
// ============================================================
static void h_QsiBasic(const std::vector<std::string>&) {
    struct SBI { ULONG Reserved; ULONG TimerResolution; ULONG PageSize;
        ULONG NumberOfPhysicalPages; ULONG LowestPhysicalPageNumber;
        ULONG HighestPhysicalPageNumber; ULONG AllocationGranularity;
        ULONG_PTR MinimumUserModeAddress; ULONG_PTR MaximumUserModeAddress;
        ULONG_PTR ActiveProcessorsAffinityMask; CCHAR NumberOfProcessors; } sbi = {};
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_BasicInformation, (ULONG_PTR)&sbi,
        (ULONG_PTR)sizeof(sbi), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(Basic)");
    if (st == 0) {
        std::cout << "    TimerResolution       = " << sbi.TimerResolution << " (100ns)\n";
        std::cout << "    PageSize              = " << sbi.PageSize << "\n";
        std::cout << "    NumberOfPhysicalPages = " << sbi.NumberOfPhysicalPages << "\n";
        std::cout << "    AllocGranularity      = 0x" << std::hex << sbi.AllocationGranularity << std::dec << "\n";
        std::cout << "    MinUserAddr           = 0x" << std::hex << sbi.MinimumUserModeAddress << std::dec << "\n";
        std::cout << "    MaxUserAddr           = 0x" << std::hex << sbi.MaximumUserModeAddress << std::dec << "\n";
        std::cout << "    NumberOfProcessors    = " << (int)sbi.NumberOfProcessors << "\n";
    }
}

// 2) SystemTimeOfDay
static void h_QsiTime(const std::vector<std::string>&) {
    struct STOD { LARGE_INTEGER BootTime; LARGE_INTEGER CurrentTime; LARGE_INTEGER TimeZoneBias;
        ULONG TimeZoneId; ULONG Reserved; ULONGLONG BootTimeBias; ULONGLONG SleepTimeBias; } s = {};
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_TimeOfDayInformation, (ULONG_PTR)&s, (ULONG_PTR)sizeof(s), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(TimeOfDay)");
    if (st == 0) {
        SYSTEMTIME st1 = {}, st2 = {};
        FileTimeToSystemTime((FILETIME*)&s.BootTime, &st1);
        FileTimeToSystemTime((FILETIME*)&s.CurrentTime, &st2);
        std::cout << "    BootTime (UTC) = " << st1.wYear << "-" << st1.wMonth << "-" << st1.wDay
                  << " " << st1.wHour << ":" << st1.wMinute << ":" << st1.wSecond << "\n";
        std::cout << "    Now (UTC)      = " << st2.wYear << "-" << st2.wMonth << "-" << st2.wDay
                  << " " << st2.wHour << ":" << st2.wMinute << ":" << st2.wSecond << "\n";
        std::cout << "    TimeZoneId     = " << s.TimeZoneId << "\n";
    }
}

// 3) SC_ProcessInformation - tum surecleri listele
static void h_QsiProcs(const std::vector<std::string>& r) {
    int cap = (int)ParseVal(r.size()>0?r[0]:"30", 30);
    std::vector<BYTE> buf(0x100000, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_ProcessInformation, (ULONG_PTR)buf.data(),
        (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(Processes)");
    if (st != 0) return;
    struct SPI { ULONG NextEntryOffset; ULONG NumberOfThreads;
        LARGE_INTEGER Reserved[3]; LARGE_INTEGER CreateTime; LARGE_INTEGER UserTime;
        LARGE_INTEGER KernelTime; UNICODE_STRING ImageName; LONG BasePriority;
        HANDLE UniqueProcessId; HANDLE InheritedFromUniqueProcessId; } *p = (SPI*)buf.data();
    int shown = 0;
    while (p && shown < cap) {
        std::wstring w = p->ImageName.Buffer ? std::wstring(p->ImageName.Buffer, p->ImageName.Length/2) : L"[idle/system]";
        char nm[256]; nm[0]=0;
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nm, sizeof(nm)-1, nullptr, nullptr);
        std::cout << "  PID " << std::setw(6) << (ULONG_PTR)p->UniqueProcessId
                  << "  PPID " << std::setw(6) << (ULONG_PTR)p->InheritedFromUniqueProcessId
                  << "  Thr " << std::setw(4) << p->NumberOfThreads
                  << "  " << nm << "\n";
        ++shown;
        if (!p->NextEntryOffset) break;
        p = (SPI*)((BYTE*)p + p->NextEntryOffset);
    }
    std::cout << "  [i] " << shown << " surec gosterildi\n";
}

// 4) SC_ModuleInformation - yuklu kernel modulleri
static void h_QsiModules(const std::vector<std::string>& r) {
    int cap = (int)ParseVal(r.size()>0?r[0]:"20", 20);
    std::vector<BYTE> buf(0x100000, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_ModuleInformation, (ULONG_PTR)buf.data(),
        (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(Modules)");
    if (st != 0) return;
    ULONG count = *(ULONG*)buf.data();
    struct SMI { HANDLE Section; PVOID MappedBase; PVOID ImageBase; ULONG ImageSize;
        ULONG Flags; USHORT LoadOrderIndex; USHORT InitOrderIndex; USHORT LoadCount;
        USHORT OffsetToFileName; UCHAR FullPathName[256]; } *mods =
        (SMI*)(buf.data() + sizeof(ULONG_PTR));
    std::cout << "  [i] Toplam " << count << " kernel modul:\n";
    for (ULONG i = 0; i < count && (int)i < cap; ++i) {
        std::cout << "  base 0x" << std::hex << std::setw(12) << std::setfill('0') << (ULONG_PTR)mods[i].ImageBase
                  << "  size 0x" << std::setw(8) << mods[i].ImageSize
                  << std::setfill(' ') << std::dec
                  << "  " << (char*)(mods[i].FullPathName + mods[i].OffsetToFileName) << "\n";
    }
}

// 5) SC_HandleInformation - tum handle'lari listele
static void h_QsiHandles(const std::vector<std::string>& r) {
    int cap = (int)ParseVal(r.size()>0?r[0]:"20", 20);
    std::vector<BYTE> buf(0x400000, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_HandleInformation, (ULONG_PTR)buf.data(),
        (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(Handles)");
    if (st != 0) return;
    ULONG count = *(ULONG*)buf.data();
    struct SHI { USHORT UniqueProcessId; USHORT CreatorBackTraceIndex; UCHAR ObjectTypeIndex;
        UCHAR HandleAttributes; USHORT HandleValue; PVOID Object; ULONG GrantedAccess; } *h =
        (SHI*)(buf.data() + sizeof(ULONG));
    std::cout << "  [i] " << count << " handle; ilk " << cap << ":\n";
    for (ULONG i = 0; i < count && (int)i < cap; ++i) {
        std::cout << "  PID " << std::setw(5) << h[i].UniqueProcessId
                  << "  H 0x" << std::setw(4) << std::hex << h[i].HandleValue
                  << "  Obj 0x" << std::setw(12) << (ULONG_PTR)h[i].Object
                  << "  Type " << std::setw(3) << std::dec << (int)h[i].ObjectTypeIndex
                  << "  Acc 0x" << std::hex << h[i].GrantedAccess << std::dec << "\n";
    }
}

// 6) SC_PerformanceInformation
static void h_QsiPerf(const std::vector<std::string>&) {
    QsiDump(SC_PerformanceInformation, "QSI(Performance)");
}

// 7) SC_ProcessorInformation
static void h_QsiProc(const std::vector<std::string>&) {
    struct SPI { USHORT Arch; USHORT Level; USHORT Rev; USHORT Reserved; ULONG FeatureBits; } s = {};
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_ProcessorInformation, (ULONG_PTR)&s, (ULONG_PTR)sizeof(s), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(Processor)");
    if (st == 0) {
        const char* a = s.Arch==9?"x64":s.Arch==0?"x86":s.Arch==5?"ARM":s.Arch==12?"ARM64":"?";
        std::cout << "    Arch=" << a << "  Level=0x" << std::hex << s.Level
                  << "  Rev=0x" << s.Rev << "  Features=0x" << s.FeatureBits << std::dec << "\n";
    }
}

// 8) SC_PageFileInformation
static void h_QsiPageFile(const std::vector<std::string>&) {
    QsiDump(SC_PageFileInformation, "QSI(PageFile)");
}

// 9) SC_FileCacheInformation
static void h_QsiFileCache(const std::vector<std::string>&) {
    QsiDump(SC_FileCacheInformation, "QSI(FileCache)");
}

// 10) SC_InterruptInformation
static void h_QsiInterrupt(const std::vector<std::string>&) {
    QsiDump(SC_InterruptInformation, "QSI(Interrupt)");
}

// 11) SC_KernelDebuggerInformation - KD etkin mi?
static void h_QsiKdbg(const std::vector<std::string>&) {
    struct { BOOLEAN Enabled; BOOLEAN NotPresent; } s = {};
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_KernelDebuggerInformation, (ULONG_PTR)&s, (ULONG_PTR)sizeof(s), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(KernelDebugger)");
    if (st == 0) {
        std::cout << "    Kernel debugger: Enabled=" << (s.Enabled?"EVET":"hayir")
                  << "  NotPresent=" << (s.NotPresent?"EVET":"hayir") << "\n";
        std::cout << (s.Enabled && !s.NotPresent ? "  *** KD AKTIF ***\n" : "");
    }
}

// 12) SC_CodeIntegrityInformation - CI (DSE) durumu
static void h_QsiCi(const std::vector<std::string>&) {
    struct { ULONG Length; ULONG CodeIntegrityOptions; } s = { 8, 0 };
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_CodeIntegrityInformation, (ULONG_PTR)&s, (ULONG_PTR)sizeof(s), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(CodeIntegrity)");
    if (st == 0) {
        std::cout << "    Options = 0x" << std::hex << s.CodeIntegrityOptions << std::dec << "\n";
        if (s.CodeIntegrityOptions & 0x01) std::cout << "    [+] CI ENABLED\n";
        if (s.CodeIntegrityOptions & 0x02) std::cout << "    [+] CI TESTSIGN\n";
        if (s.CodeIntegrityOptions & 0x08) std::cout << "    [+] CI UMCI_ENABLED\n";
    }
}

// 13) SC_SecureBootPolicyInformation
static void h_QsiSecureBoot(const std::vector<std::string>&) {
    QsiDump(SC_SecureBootPolicyInformation, "QSI(SecureBoot)", 0x400);
}

// 14) SC_HypervisorDetailInformation
static void h_QsiHyperv(const std::vector<std::string>&) {
    QsiDump(SC_HypervisorDetailInformation, "QSI(HypervisorDetail)", 0x100);
}

// 15) SC_BootEnvironmentInformation
static void h_QsiBoot(const std::vector<std::string>&) {
    QsiDump(SC_BootEnvironmentInformation, "QSI(BootEnvironment)");
}

// 16) SC_LogicalProcessorInformation
static void h_QsiLogical(const std::vector<std::string>&) {
    QsiDump(SC_LogicalProcessorInformation, "QSI(LogicalProc)");
}

// 17) SC_FirmwareTableInformation - SMBIOS/ACPI listesi
static void h_QsiFirmware(const std::vector<std::string>& r) {
    ULONG provider = (ULONG)ParseVal(r.size()>0?r[0]:"RSMB", 0x52534D42); // 'RSMB'
    if (r.size() > 0 && r[0].size() == 4) {
        provider = (r[0][3]<<24) | (r[0][2]<<16) | (r[0][1]<<8) | r[0][0];
    }
    struct SFI { ULONG Provider; ULONG Action; ULONG TableID; ULONG TableBufferLength; UCHAR Table[1]; };
    std::vector<BYTE> buf(0x4000, 0);
    SFI* in = (SFI*)buf.data();
    in->Provider = provider; in->Action = 1 /*Enumerate*/;
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQuerySystemInformation", 4,
        (ULONG_PTR)SC_FirmwareTableInformation, (ULONG_PTR)buf.data(),
        (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, "QSI(Firmware:enum)");
    if (st == 0) {
        std::cout << "    " << in->TableBufferLength / 4 << " tablo:\n";
        for (ULONG i = 0; i < in->TableBufferLength && i < 128; i += 4) {
            char c[5] = {}; std::memcpy(c, in->Table + i, 4);
            std::cout << "      " << c << "\n";
        }
    }
}

// 18) Generic QSI (classNo)
static void h_QsiGeneric(const std::vector<std::string>& r) {
    if (r.empty()) return;
    ULONG cls = (ULONG)ParseVal(r[0]);
    char lbl[32]; std::snprintf(lbl, sizeof(lbl), "QSI(class=%lu)", cls);
    QsiDump(cls, lbl);
}

// ============================================================
// 19) NtQuerySystemTime - sadece zaman
// ============================================================
static void h_QueryTime(const std::vector<std::string>&) {
    LARGE_INTEGER t;
    NTSTATUS st = Inv("NtQuerySystemTime", 1, (ULONG_PTR)&t);
    PrintStatus(st, "NtQuerySystemTime");
    if (st == 0) {
        SYSTEMTIME s = {};
        FileTimeToSystemTime((FILETIME*)&t, &s);
        std::cout << "    UTC = " << s.wYear << "-" << s.wMonth << "-" << s.wDay
                  << " " << s.wHour << ":" << s.wMinute << ":" << s.wSecond << "\n";
    }
}

// 20) NtSetSystemTime (admin)
static void h_SetTime(const std::vector<std::string>& r) {
    if (r.empty()) return;
    LARGE_INTEGER t; t.QuadPart = (LONGLONG)ParseVal(r[0]);
    LARGE_INTEGER prev = {};
    NTSTATUS st = Inv("NtSetSystemTime", 2, (ULONG_PTR)&t, (ULONG_PTR)&prev);
    PrintStatus(st, "NtSetSystemTime");
}

// 21) NtDisplayString - kernel debugger'a string yaz
static void h_Display(const std::vector<std::string>& r) {
    if (r.empty()) return;
    std::wstring w = Utf8W(r[0]);
    UNICODE_STRING us; us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size()*sizeof(wchar_t)); us.MaximumLength = us.Length;
    NTSTATUS st = Inv("NtDisplayString", 1, (ULONG_PTR)&us);
    PrintStatus(st, "NtDisplayString");
}

// 22) NtShutdownSystem (admin - DIKKAT)
static void h_Shutdown(const std::vector<std::string>& r) {
    ULONG action = (ULONG)ParseVal(r.size()>0?r[0]:"0", 0);
    // 0=NoReboot, 1=Reboot, 2=PowerOff
    NTSTATUS st = Inv("NtShutdownSystem", 1, (ULONG_PTR)action);
    PrintStatus(st, "NtShutdownSystem");
}

// 23) NtRaiseHardError - sistemde bildiirim
static void h_RaiseHardError(const std::vector<std::string>& r) {
    NTSTATUS err = (NTSTATUS)ParseVal(r.size()>0?r[0]:"0x80000000", 0x80000000);
    ULONG resp = 0;
    NTSTATUS st = Inv("NtRaiseHardError", 6,
        (ULONG_PTR)err, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)nullptr,
        (ULONG_PTR)0, (ULONG_PTR)&resp);
    PrintStatus(st, "NtRaiseHardError");
    if (st == 0) std::cout << "    Response = " << resp << "\n";
}

// 24) NtQuerySystemEnvironmentValueEx
static void h_QueryEnv(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] name, GUID gerek\n"; return; }
    std::wstring w = Utf8W(r[0]);
    UNICODE_STRING us; us.Buffer = (PWSTR)w.c_str();
    us.Length = (USHORT)(w.size()*sizeof(wchar_t)); us.MaximumLength = us.Length;
    GUID g = {};
    sscanf_s(r[1].c_str(), "%x-%hx-%hx-%hhx%hhx-%hhx%hhx%hhx%hhx%hhx%hhx",
        &g.Data1, &g.Data2, &g.Data3, &g.Data4[0], &g.Data4[1],
        &g.Data4[2], &g.Data4[3], &g.Data4[4], &g.Data4[5], &g.Data4[6], &g.Data4[7]);
    BYTE buf[0x200] = {}; ULONG sz = sizeof(buf); ULONG attr = 0;
    NTSTATUS st = Inv("NtQuerySystemEnvironmentValueEx", 5,
        (ULONG_PTR)&us, (ULONG_PTR)&g, (ULONG_PTR)buf, (ULONG_PTR)&sz, (ULONG_PTR)&attr);
    PrintStatus(st, "NtQuerySystemEnvironmentValueEx");
    if (st == 0) PrintHexdump(buf, sz, "EnvValue");
}

// 25) NtSystemDebugControl - sadece guvenli bir query olarak
static void h_SysDbg(const std::vector<std::string>& r) {
    ULONG cmd = (ULONG)ParseVal(r.size()>0?r[0]:"0", 0);
    BYTE buf[0x200] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtSystemDebugControl", 6,
        (ULONG_PTR)cmd, (ULONG_PTR)nullptr, (ULONG_PTR)0,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "NtSystemDebugControl");
    if (st == 0 && rl) PrintHexdump(buf, rl, "SysDbg");
}

// 26) YUKSEK SEVIYE: Snapshot - cok onemli sistem bilgilerini topla
static void h_Snapshot(const std::vector<std::string>&) {
    std::cout << "  =========== SISTEM SNAPSHOT ===========\n";
    h_QsiBasic({});
    std::cout << "\n";
    h_QsiProc({});
    std::cout << "\n";
    h_QsiTime({});
    std::cout << "\n";
    h_QsiKdbg({});
    std::cout << "\n";
    h_QsiCi({});
    std::cout << "  =======================================\n";
}

// ============================================================
void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_SX_QSI_BASIC")      h_QsiBasic(r);
    else if (api == "CUSTOM_SX_QSI_TIME")       h_QsiTime(r);
    else if (api == "CUSTOM_SX_QSI_PROCS")      h_QsiProcs(r);
    else if (api == "CUSTOM_SX_QSI_MODULES")    h_QsiModules(r);
    else if (api == "CUSTOM_SX_QSI_HANDLES")    h_QsiHandles(r);
    else if (api == "CUSTOM_SX_QSI_PERF")       h_QsiPerf(r);
    else if (api == "CUSTOM_SX_QSI_PROC")       h_QsiProc(r);
    else if (api == "CUSTOM_SX_QSI_PAGE")       h_QsiPageFile(r);
    else if (api == "CUSTOM_SX_QSI_CACHE")      h_QsiFileCache(r);
    else if (api == "CUSTOM_SX_QSI_INT")        h_QsiInterrupt(r);
    else if (api == "CUSTOM_SX_QSI_KDBG")       h_QsiKdbg(r);
    else if (api == "CUSTOM_SX_QSI_CI")         h_QsiCi(r);
    else if (api == "CUSTOM_SX_QSI_SECBOOT")    h_QsiSecureBoot(r);
    else if (api == "CUSTOM_SX_QSI_HYPERV")     h_QsiHyperv(r);
    else if (api == "CUSTOM_SX_QSI_BOOT")       h_QsiBoot(r);
    else if (api == "CUSTOM_SX_QSI_LOGICAL")    h_QsiLogical(r);
    else if (api == "CUSTOM_SX_QSI_FIRMWARE")   h_QsiFirmware(r);
    else if (api == "CUSTOM_SX_QSI_GENERIC")    h_QsiGeneric(r);
    else if (api == "CUSTOM_SX_QUERY_TIME")     h_QueryTime(r);
    else if (api == "CUSTOM_SX_SET_TIME")       h_SetTime(r);
    else if (api == "CUSTOM_SX_DISPLAY")        h_Display(r);
    else if (api == "CUSTOM_SX_SHUTDOWN")       h_Shutdown(r);
    else if (api == "CUSTOM_SX_RAISE_HARD_ERR") h_RaiseHardError(r);
    else if (api == "CUSTOM_SX_QUERY_ENV")      h_QueryEnv(r);
    else if (api == "CUSTOM_SX_SYSDBG")         h_SysDbg(r);
    else if (api == "CUSTOM_SX_SNAPSHOT")       h_Snapshot(r);
    else std::cout << "  [!] Bilinmeyen system handler: " << api << "\n";
}

} // namespace
