// PowerHandlers.cpp - Power / Thermal / Sleep - 10 handler - by Eren Taha Akkus
#include "PowerHandlers.hpp"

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

[[maybe_unused]] static PVOID _Gadget() { return SyscallLab::SyscallResolver::Instance().GetSyscallGadget(); }
[[maybe_unused]] static DWORD _SSN(const char* n) { return SyscallLab::SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS _Inv(const char* name, int argc, A... args) {
    DWORD ssn = _SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi\n"; return (NTSTATUS)0xC0000225; }
    return SyscallLab::IndirectSyscall::Invoke(ssn, _Gadget(), argc, (ULONG_PTR)args...);
}

static ULONG_PTR _P(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    if (s.rfind("$in:",0)==0) {
        auto& cs = SyscallLab::ProcessHandlers::ChainState::Instance();
        std::string k = s.substr(4);
        if (cs.HasVar(k)) return cs.GetVar(k);
        HANDLE h = cs.GetHandle(k);
        if (h) return (ULONG_PTR)h;
        return def;
    }
    return std::strtoull(s.c_str(), nullptr, 0);
}

[[maybe_unused]] static std::string _OutName(const std::vector<std::string>& r, size_t i) {
    if (i >= r.size()) return {};
    if (r[i].rfind("$out:",0)==0) return r[i].substr(5);
    return {};
}
[[maybe_unused]] static void _StoreH(const std::vector<std::string>& r, size_t i, HANDLE h) {
    auto n = _OutName(r, i);
    if (!n.empty() && h) SyscallLab::ProcessHandlers::ChainState::Instance().StoreHandle(n, h, true);
}
[[maybe_unused]] static HANDLE _ResolveH(const std::string& s) {
    if (s.rfind("$in:",0)==0) return SyscallLab::ProcessHandlers::ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)_P(s);
}

[[maybe_unused]] static std::wstring _Utf8W(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}


#ifndef PowerSystemWorking
#define PowerSystemWorking 0
#endif
#ifndef PowerSystemSleeping1
#define PowerSystemSleeping1 1
#endif
#ifndef PowerSystemHibernate
#define PowerSystemHibernate 4
#endif
#ifndef PowerSystemShutdown
#define PowerSystemShutdown 5
#endif

enum : ULONG {
    PWR_SystemPowerCapabilities = 4,
    PWR_SystemBatteryState = 5,
    PWR_SystemExecutionState = 16,
    PWR_ProcessorPowerInformation = 11,
    PWR_LastWakeTime = 14,
    PWR_LastSleepTime = 15,
};

namespace SyscallLab::PowerHandlers {

using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;

// 1) Power capabilities - sistem neler destekliyor
static void h_Capabilities(const std::vector<std::string>&) {
    struct PC { BOOLEAN PowerButtonPresent, SleepButtonPresent, LidPresent, SystemS1, SystemS2, SystemS3, SystemS4, SystemS5, HiberFilePresent, FullWake, VideoDimPresent, ApmPresent, UpsPresent, ThermalControl, ProcessorThrottle; UCHAR ProcessorMinThrottle, ProcessorMaxThrottle; BOOLEAN FastSystemS4, Hiberboot, WakeAlarmPresent, AoAc, DiskSpinDown; UCHAR HiberFileType, AoAcConnectivitySupported; BYTE reserved[6]; BOOLEAN SystemBatteriesPresent, BatteriesAreShortTerm; } pc = {};
    ULONG rl = 0;
    NTSTATUS st = _Inv("NtPowerInformation", 5,
        (ULONG_PTR)PWR_SystemPowerCapabilities, (ULONG_PTR)nullptr, (ULONG_PTR)0,
        (ULONG_PTR)&pc, (ULONG_PTR)sizeof(pc));
    PrintStatus(st, "PowerCapabilities");
    if (st == 0) {
        std::cout << "    PowerButton = " << (pc.PowerButtonPresent?"EVET":"hayir") << "\n";
        std::cout << "    SleepButton = " << (pc.SleepButtonPresent?"EVET":"hayir") << "\n";
        std::cout << "    LidPresent  = " << (pc.LidPresent?"EVET":"hayir") << "\n";
        std::cout << "    S3 (sleep)  = " << (pc.SystemS3?"destekli":"yok") << "\n";
        std::cout << "    S4 (hiber)  = " << (pc.SystemS4?"destekli":"yok") << "\n";
        std::cout << "    HiberFile   = " << (pc.HiberFilePresent?"var":"yok") << "\n";
        std::cout << "    ThermalCtrl = " << (pc.ThermalControl?"var":"yok") << "\n";
        std::cout << "    UpsPresent  = " << (pc.UpsPresent?"var":"yok") << "\n";
        std::cout << "    Batteries   = " << (pc.SystemBatteriesPresent?"var":"yok") << "\n";
    }
}

// 2) Batarya durumu
static void h_Battery(const std::vector<std::string>&) {
    struct SBS { BOOLEAN AcOnLine, BatteryPresent, Charging, Discharging; UCHAR Spare1[3]; UCHAR Tag; ULONG MaxCapacity, RemainingCapacity; LONG Rate; ULONG EstimatedTime, DefaultAlert1, DefaultAlert2; } sbs = {};
    NTSTATUS st = _Inv("NtPowerInformation", 5,
        (ULONG_PTR)PWR_SystemBatteryState, (ULONG_PTR)nullptr, (ULONG_PTR)0,
        (ULONG_PTR)&sbs, (ULONG_PTR)sizeof(sbs));
    PrintStatus(st, "BatteryState");
    if (st == 0) {
        std::cout << "    AC bagli     = " << (sbs.AcOnLine?"EVET":"hayir") << "\n";
        std::cout << "    Batarya var  = " << (sbs.BatteryPresent?"EVET":"hayir") << "\n";
        if (sbs.BatteryPresent) {
            std::cout << "    Sarj ediliyor= " << (sbs.Charging?"EVET":"hayir") << "\n";
            std::cout << "    MaxCapacity  = " << sbs.MaxCapacity << " mWh\n";
            std::cout << "    Remaining    = " << sbs.RemainingCapacity << " mWh\n";
            if (sbs.MaxCapacity > 0)
                std::cout << "    Yuzde        = " << (sbs.RemainingCapacity * 100 / sbs.MaxCapacity) << "%\n";
            std::cout << "    Rate         = " << sbs.Rate << " mW\n";
            std::cout << "    KalanSure    = " << sbs.EstimatedTime << " sn\n";
        }
    }
}

// 3) Processor power info
static void h_ProcPower(const std::vector<std::string>&) {
    struct PPI { ULONG Number; ULONG MaxMhz; ULONG CurrentMhz; ULONG MhzLimit; ULONG MaxIdleState; ULONG CurrentIdleState; };
    SYSTEM_INFO si = {}; GetSystemInfo(&si);
    std::vector<PPI> buf(si.dwNumberOfProcessors);
    NTSTATUS st = _Inv("NtPowerInformation", 5,
        (ULONG_PTR)PWR_ProcessorPowerInformation, (ULONG_PTR)nullptr, (ULONG_PTR)0,
        (ULONG_PTR)buf.data(), (ULONG_PTR)(buf.size() * sizeof(PPI)));
    PrintStatus(st, "PWR_ProcessorPowerInformation");
    if (st == 0) {
        for (size_t i = 0; i < buf.size(); ++i) {
            std::cout << "  CPU " << i
                      << "  Max=" << buf[i].MaxMhz << "MHz"
                      << "  Cur=" << buf[i].CurrentMhz << "MHz"
                      << "  Limit=" << buf[i].MhzLimit << "MHz"
                      << "  IdleState=" << buf[i].CurrentIdleState << "/" << buf[i].MaxIdleState << "\n";
        }
    }
}

// 4) Last wake time
static void h_LastWake(const std::vector<std::string>&) {
    ULONGLONG lwt = 0;
    NTSTATUS st = _Inv("NtPowerInformation", 5,
        (ULONG_PTR)PWR_LastWakeTime, (ULONG_PTR)nullptr, (ULONG_PTR)0,
        (ULONG_PTR)&lwt, (ULONG_PTR)sizeof(lwt));
    PrintStatus(st, "PWR_LastWakeTime");
    if (st == 0) std::cout << "    LastWake (100ns units from boot) = " << lwt << "\n";
}

// 5) Last sleep time
static void h_LastSleep(const std::vector<std::string>&) {
    ULONGLONG lst = 0;
    NTSTATUS st = _Inv("NtPowerInformation", 5,
        (ULONG_PTR)PWR_LastSleepTime, (ULONG_PTR)nullptr, (ULONG_PTR)0,
        (ULONG_PTR)&lst, (ULONG_PTR)sizeof(lst));
    PrintStatus(st, "PWR_LastSleepTime");
    if (st == 0) std::cout << "    LastSleep (100ns from boot) = " << lst << "\n";
}

// 6) NtInitiatePowerAction - Sleep/Hibernate/Shutdown
static void h_InitiateAction(const std::vector<std::string>& r) {
    ULONG action = (ULONG)_P(r.size()>0?r[0]:"0", 0);
    // 0=None, 1=Reserved, 2=Sleep, 3=Hibernate, 4=Shutdown, 5=Reset, 6=Off, 7=Warm, 8=Cold
    ULONG lightest = (ULONG)_P(r.size()>1?r[1]:"0", 0 /*PowerSystemWorking*/);
    ULONG flags = (ULONG)_P(r.size()>2?r[2]:"0", 0);
    NTSTATUS st = _Inv("NtInitiatePowerAction", 4,
        (ULONG_PTR)action, (ULONG_PTR)lightest, (ULONG_PTR)flags, (ULONG_PTR)FALSE);
    PrintStatus(st, "NtInitiatePowerAction");
}

// 7) NtSetSystemPowerState (sleep veya hibernate'e dogrudan gec)
static void h_SetPowerState(const std::vector<std::string>& r) {
    ULONG action = (ULONG)_P(r.size()>0?r[0]:"2", 2 /*Sleep*/);
    ULONG lightest = (ULONG)_P(r.size()>1?r[1]:"3", 3 /*S3*/);
    ULONG flags = (ULONG)_P(r.size()>2?r[2]:"4", 4 /*POWER_ACTION_UI_ALLOWED*/);
    NTSTATUS st = _Inv("NtSetSystemPowerState", 3,
        (ULONG_PTR)action, (ULONG_PTR)lightest, (ULONG_PTR)flags);
    PrintStatus(st, "NtSetSystemPowerState");
}

// 8) NtRequestWakeupLatency
static void h_RequestWakeup(const std::vector<std::string>& r) {
    ULONG lat = (ULONG)_P(r.size()>0?r[0]:"0", 0);
    NTSTATUS st = _Inv("NtRequestWakeupLatency", 1, (ULONG_PTR)lat);
    PrintStatus(st, "NtRequestWakeupLatency");
}

// 9) NtGetDevicePowerState
static void h_GetDevState(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = _ResolveH(r[0]); if (!h) return;
    ULONG state = 0;
    NTSTATUS st = _Inv("NtGetDevicePowerState", 2, (ULONG_PTR)h, (ULONG_PTR)&state);
    PrintStatus(st, "NtGetDevicePowerState");
    if (st == 0) std::cout << "    DevicePowerState D" << (state - 1) << "\n";
}

// 10) GUC OZETI (tek tusla hepsi)
static void h_Summary(const std::vector<std::string>&) {
    std::cout << "  =========== GUC OZETI ===========\n";
    h_Capabilities({}); std::cout << "\n";
    h_Battery({});      std::cout << "\n";
    h_ProcPower({});    std::cout << "\n";
    h_LastWake({});     std::cout << "\n";
    h_LastSleep({});
    std::cout << "  ==================================\n";
}

void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_PWX_CAP")         h_Capabilities(r);
    else if (api == "CUSTOM_PWX_BATTERY")     h_Battery(r);
    else if (api == "CUSTOM_PWX_PROC")        h_ProcPower(r);
    else if (api == "CUSTOM_PWX_LAST_WAKE")   h_LastWake(r);
    else if (api == "CUSTOM_PWX_LAST_SLEEP")  h_LastSleep(r);
    else if (api == "CUSTOM_PWX_INITIATE")    h_InitiateAction(r);
    else if (api == "CUSTOM_PWX_SET_STATE")   h_SetPowerState(r);
    else if (api == "CUSTOM_PWX_WAKE_LAT")    h_RequestWakeup(r);
    else if (api == "CUSTOM_PWX_DEV_STATE")   h_GetDevState(r);
    else if (api == "CUSTOM_PWX_SUMMARY")     h_Summary(r);
    else std::cout << "  [!] Bilinmeyen power handler: " << api << "\n";
}

} // namespace
