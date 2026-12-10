// ============================================================
// TokenHandlers.cpp - Token & Privilege - 30 handler
// by Eren Taha Akkus
// ============================================================
#include "TokenHandlers.hpp"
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
#include <sddl.h>

#ifndef TOKEN_QUERY
#define TOKEN_QUERY 0x0008
#endif
#ifndef TOKEN_ADJUST_PRIVILEGES
#define TOKEN_ADJUST_PRIVILEGES 0x0020
#endif
#ifndef TOKEN_ADJUST_DEFAULT
#define TOKEN_ADJUST_DEFAULT 0x0080
#endif
#ifndef TOKEN_ADJUST_GROUPS
#define TOKEN_ADJUST_GROUPS 0x0040
#endif
#ifndef TOKEN_ADJUST_SESSIONID
#define TOKEN_ADJUST_SESSIONID 0x0100
#endif
#ifndef TOKEN_ASSIGN_PRIMARY
#define TOKEN_ASSIGN_PRIMARY 0x0001
#endif
#ifndef TOKEN_DUPLICATE
#define TOKEN_DUPLICATE 0x0002
#endif
#ifndef TOKEN_IMPERSONATE
#define TOKEN_IMPERSONATE 0x0004
#endif
#ifndef TOKEN_ALL_ACCESS
#define TOKEN_ALL_ACCESS 0xF01FF
#endif
#ifndef SE_PRIVILEGE_ENABLED
#define SE_PRIVILEGE_ENABLED 0x2
#endif
#ifndef SE_PRIVILEGE_REMOVED
#define SE_PRIVILEGE_REMOVED 0x4
#endif

// TOKEN_INFORMATION_CLASS (ihtiyac duyduklarimiz)
enum : ULONG {
    TC_User = 1,
    TC_Groups = 2,
    TC_Privileges = 3,
    TC_Owner = 4,
    TC_PrimaryGroup = 5,
    TC_DefaultDacl = 6,
    TC_Source = 7,
    TC_Type = 8,
    TC_ImpersonationLevel = 9,
    TC_Statistics = 10,
    TC_RestrictedSids = 11,
    TC_SessionId = 12,
    TC_GroupsAndPrivileges = 13,
    TC_SandBoxInert = 15,
    TC_Origin = 17,
    TC_ElevationType = 18,
    TC_LinkedToken = 19,
    TC_Elevation = 20,
    TC_HasRestrictions = 21,
    TC_AccessInformation = 22,
    TC_VirtualizationAllowed = 23,
    TC_VirtualizationEnabled = 24,
    TC_IntegrityLevel = 25,
    TC_UIAccess = 26,
    TC_MandatoryPolicy = 27,
    TC_LogonSid = 28,
    TC_IsAppContainer = 29,
    TC_Capabilities = 30,
    TC_AppContainerSid = 31,
    TC_AppContainerNumber = 32,
};

namespace SyscallLab::TokenHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::PrintHexdump;
using ProcessHandlers::ResolveProcessHandleInput;

static PVOID Gadget() { return SyscallResolver::Instance().GetSyscallGadget(); }
static DWORD SSN(const char* n) { return SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS Inv(const char* name, int argc, A... args) {
    DWORD ssn = SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi\n"; return (NTSTATUS)0xC0000225; }
    return IndirectSyscall::Invoke(ssn, Gadget(), argc, (ULONG_PTR)args...);
}

static bool EqNC(const std::string& a, const char* b) {
    size_t n = std::strlen(b); if (a.size() != n) return false;
    for (size_t i=0;i<n;++i) {
        char x=a[i]; if(x>='A'&&x<='Z') x=(char)(x-'A'+'a');
        char y=b[i]; if(y>='A'&&y<='Z') y=(char)(y-'A'+'a');
        if(x!=y) return false;
    } return true;
}

static ULONG_PTR ParseVal(const std::string& s, ULONG_PTR def = 0) {
    if (s.empty()) return def;
    if (s.rfind("$in:",0)==0) {
        auto& cs = ChainState::Instance();
        std::string k = s.substr(4);
        if (cs.HasVar(k)) return cs.GetVar(k);
        HANDLE h = cs.GetHandle(k);
        if (h) return (ULONG_PTR)h;
        return def;
    }
    return std::strtoull(s.c_str(), nullptr, 0);
}

static std::string OutName(const std::vector<std::string>& r, size_t i) {
    if (i >= r.size()) return {};
    if (r[i].rfind("$out:",0)==0) return r[i].substr(5);
    return {};
}
static void StoreH(const std::vector<std::string>& r, size_t i, HANDLE h) {
    auto n = OutName(r, i); if (!n.empty() && h) ChainState::Instance().StoreHandle(n, h, true);
}

// PID -> process handle (0/kendi self)
static HANDLE OpenPid(const std::string& s, ACCESS_MASK acc, bool* opened) {
    *opened = false;
    if (s.empty() || s=="0" || EqNC(s,"$self") || EqNC(s,"cur") || EqNC(s,"$cur"))
        return GetCurrentProcess();
    return ResolveProcessHandleInput(Gadget(), s, acc, opened);
}

// Kendi process token'imiz tek bir kez acilir, tum $self cagrilari bunu kullanir.
// Process bitince OS otomatik kapatir.
static HANDLE GetCachedSelfToken() {
    static HANDLE cached = nullptr;
    if (!cached) {
        Inv("NtOpenProcessToken", 3,
            (ULONG_PTR)GetCurrentProcess(),
            (ULONG_PTR)(TOKEN_QUERY|TOKEN_ADJUST_PRIVILEGES|TOKEN_ADJUST_DEFAULT|TOKEN_DUPLICATE),
            (ULONG_PTR)&cached);
    }
    return cached;
}

// $self / $cur / cur / bos -> kendi process token'ini otomatik ac
// $in:ad -> ChainState'den handle
// 0x... / sayi -> ham handle
static HANDLE ResolveToken(const std::string& s) {
    if (s.empty() || EqNC(s,"$self") || EqNC(s,"cur") || EqNC(s,"$cur"))
        return GetCachedSelfToken();
    if (s.rfind("$in:",0)==0) return ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)ParseVal(s);
}

// Bilinen ayrucaliklarin LUID tablosu (kullanici kolayligi)
static LUID LookupPrivilege(const std::string& name) {
    LUID l = {};
    std::wstring w(name.begin(), name.end());
    LookupPrivilegeValueW(nullptr, w.c_str(), &l);
    return l;
}

// SID -> okunabilir string
static std::string SidToStr(PSID sid) {
    LPSTR s = nullptr;
    if (!sid || !ConvertSidToStringSidA(sid, &s)) return "(invalid)";
    std::string r(s); LocalFree(s); return r;
}

// ============================================================
// 1) NtOpenProcessToken - (pid, access?, $out:ad)
// ============================================================
static void h_OpenProcToken(const std::vector<std::string>& r) {
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"", TOKEN_QUERY|TOKEN_ADJUST_PRIVILEGES);
    if (!acc) acc = TOKEN_QUERY|TOKEN_ADJUST_PRIVILEGES;
    bool op=false;
    HANDLE hProc = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op);
    if (!hProc) return;
    HANDLE hTok = nullptr;
    NTSTATUS st = Inv("NtOpenProcessToken", 3,
        (ULONG_PTR)hProc, (ULONG_PTR)acc, (ULONG_PTR)&hTok);
    PrintStatus(st, "NtOpenProcessToken");
    if (st==0 && hTok) {
        std::cout << "  hTok = 0x" << std::hex << (ULONG_PTR)hTok << std::dec << "\n";
        StoreH(r, 2, hTok);
    }
    if (op) Inv("NtClose", 1, (ULONG_PTR)hProc);
}

// 2) NtOpenProcessTokenEx
static void h_OpenProcTokenEx(const std::vector<std::string>& r) {
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"", TOKEN_ALL_ACCESS);
    if (!acc) acc = TOKEN_ALL_ACCESS;
    ULONG attr = (ULONG)ParseVal(r.size()>2?r[2]:"0", 0);
    bool op=false;
    HANDLE hProc = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op);
    if (!hProc) return;
    HANDLE hTok = nullptr;
    NTSTATUS st = Inv("NtOpenProcessTokenEx", 4,
        (ULONG_PTR)hProc, (ULONG_PTR)acc, (ULONG_PTR)attr, (ULONG_PTR)&hTok);
    PrintStatus(st, "NtOpenProcessTokenEx");
    if (st==0 && hTok) {
        std::cout << "  hTok = 0x" << std::hex << (ULONG_PTR)hTok << std::dec << "\n";
        StoreH(r, 3, hTok);
    }
    if (op) Inv("NtClose", 1, (ULONG_PTR)hProc);
}

// 3) NtDuplicateToken (token kopyala)
static void h_Duplicate(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hSrc = ResolveToken(r[0]); if (!hSrc) return;
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"", TOKEN_ALL_ACCESS);
    if (!acc) acc = TOKEN_ALL_ACCESS;
    ULONG lvl = (ULONG)ParseVal(r.size()>2?r[2]:"2", 2 /*Impersonation*/);
    ULONG type = (ULONG)ParseVal(r.size()>3?r[3]:"2", 2 /*Impersonation*/);
    HANDLE hDst = nullptr;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    struct SQOS { ULONG Length; ULONG Lvl; UCHAR Ctx; UCHAR Eff; };
    SQOS sqos = { sizeof(SQOS), lvl, 1, FALSE };
    oa.SecurityQualityOfService = &sqos;
    NTSTATUS st = Inv("NtDuplicateToken", 6,
        (ULONG_PTR)hSrc, (ULONG_PTR)acc, (ULONG_PTR)&oa,
        (ULONG_PTR)FALSE, (ULONG_PTR)type, (ULONG_PTR)&hDst);
    PrintStatus(st, "NtDuplicateToken");
    if (st==0 && hDst) {
        std::cout << "  hDup = 0x" << std::hex << (ULONG_PTR)hDst << std::dec << "\n";
        StoreH(r, 4, hDst);
    }
}

// 4) NtClose
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), Gadget());
}

// ============================================================
// Query Information Token yardimcisi
// ============================================================
static void QueryGeneric(HANDLE h, ULONG cls, const char* label, size_t sz = 0x400) {
    std::vector<BYTE> buf(sz, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)cls, (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, label);
    if (st == 0 && rl) PrintHexdump(buf.data(), rl, label);
}

// 5) QIT - TC_User (kullanici SID)
static void h_QitUser(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    BYTE buf[0x200] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_User, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(TC_User)");
    if (st == 0) {
        TOKEN_USER* tu = (TOKEN_USER*)buf;
        std::cout << "    User SID = " << SidToStr(tu->User.Sid) << "\n";
        std::cout << "    Attr     = 0x" << std::hex << tu->User.Attributes << std::dec << "\n";
    }
}

// 6) QIT - TC_Groups
static void h_QitGroups(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    std::vector<BYTE> buf(0x1000, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_Groups, (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(TC_Groups)");
    if (st == 0) {
        TOKEN_GROUPS* tg = (TOKEN_GROUPS*)buf.data();
        std::cout << "    " << tg->GroupCount << " grup:\n";
        for (DWORD i=0; i<tg->GroupCount && i<32; ++i) {
            std::cout << "      " << SidToStr(tg->Groups[i].Sid)
                      << "  attr=0x" << std::hex << tg->Groups[i].Attributes << std::dec << "\n";
        }
    }
}

// 7) QIT - TC_Privileges
static void h_QitPrivs(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    std::vector<BYTE> buf(0x1000, 0);
    ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_Privileges, (ULONG_PTR)buf.data(), (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(TC_Privileges)");
    if (st == 0) {
        TOKEN_PRIVILEGES* tp = (TOKEN_PRIVILEGES*)buf.data();
        std::cout << "    " << tp->PrivilegeCount << " privilege:\n";
        for (DWORD i=0; i<tp->PrivilegeCount && i<64; ++i) {
            char name[64] = {}; DWORD nl = sizeof(name);
            LookupPrivilegeNameA(nullptr, &tp->Privileges[i].Luid, name, &nl);
            std::cout << "      " << name
                      << (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED ? "  [AKTIF]" : "  [kapali]")
                      << "\n";
        }
    }
}

// 8) QIT - TC_SessionId
static void h_QitSession(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG sid = 0, rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_SessionId, (ULONG_PTR)&sid, (ULONG_PTR)sizeof(sid), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(SessionId)");
    if (st == 0) std::cout << "    SessionId = " << sid << "\n";
}

// 9) QIT - TC_Type (1=Primary, 2=Impersonation)
static void h_QitType(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG tp = 0, rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_Type, (ULONG_PTR)&tp, (ULONG_PTR)sizeof(tp), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(Type)");
    if (st == 0)
        std::cout << "    Type = " << (tp==1?"Primary":tp==2?"Impersonation":"Unknown") << "\n";
}

// 10) QIT - TC_ImpersonationLevel
static void h_QitImperLvl(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG lvl = 0, rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_ImpersonationLevel, (ULONG_PTR)&lvl, (ULONG_PTR)sizeof(lvl), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(ImpersonationLevel)");
    if (st == 0) {
        const char* names[] = {"Anonymous","Identification","Impersonation","Delegation"};
        std::cout << "    Level = " << (lvl<4?names[lvl]:"Unknown") << "\n";
    }
}

// 11) QIT - TC_Statistics
static void h_QitStats(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    TOKEN_STATISTICS ts = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_Statistics, (ULONG_PTR)&ts, (ULONG_PTR)sizeof(ts), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(Statistics)");
    if (st == 0) {
        std::cout << std::hex
            << "    TokenId        = " << ts.TokenId.LowPart << "\n"
            << "    AuthenticationId = " << ts.AuthenticationId.LowPart << "\n"
            << std::dec
            << "    PrivilegeCount = " << ts.PrivilegeCount << "\n"
            << "    GroupCount     = " << ts.GroupCount << "\n";
    }
}

// 12) QIT - TC_Elevation (yukseltilmis mi?)
static void h_QitElev(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    TOKEN_ELEVATION te = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_Elevation, (ULONG_PTR)&te, (ULONG_PTR)sizeof(te), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(Elevation)");
    if (st == 0) std::cout << "    Elevated = " << (te.TokenIsElevated ? "EVET" : "hayir") << "\n";
}

// 13) QIT - TC_ElevationType
static void h_QitElevType(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG et = 0, rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_ElevationType, (ULONG_PTR)&et, (ULONG_PTR)sizeof(et), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(ElevationType)");
    if (st == 0) {
        const char* names[] = {"","Default","Full","Limited"};
        std::cout << "    Type = " << (et<4?names[et]:"Unknown") << "\n";
    }
}

// 14) QIT - TC_IntegrityLevel
static void h_QitIntegrity(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    BYTE buf[0x100] = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_IntegrityLevel, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(IntegrityLevel)");
    if (st == 0) {
        TOKEN_MANDATORY_LABEL* ml = (TOKEN_MANDATORY_LABEL*)buf;
        PSID sid = ml->Label.Sid;
        DWORD rid = *GetSidSubAuthority(sid, (DWORD)(*GetSidSubAuthorityCount(sid) - 1));
        const char* lvl = "unknown";
        if      (rid < 0x1000) lvl = "Untrusted";
        else if (rid < 0x2000) lvl = "Low";
        else if (rid < 0x3000) lvl = "Medium";
        else if (rid < 0x4000) lvl = "High";
        else                   lvl = "System";
        std::cout << "    RID = 0x" << std::hex << rid << std::dec
                  << "  (" << lvl << ")\n";
    }
}

// 15) QIT - TC_Origin
static void h_QitOrigin(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    LUID lid = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_Origin, (ULONG_PTR)&lid, (ULONG_PTR)sizeof(lid), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(Origin)");
    if (st == 0) std::cout << "    Origin LUID = " << std::hex << lid.LowPart << std::dec << "\n";
}

// 16) QIT - TC_Source
static void h_QitSource(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    TOKEN_SOURCE ts = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_Source, (ULONG_PTR)&ts, (ULONG_PTR)sizeof(ts), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(Source)");
    if (st == 0) {
        char n[9] = {}; std::memcpy(n, ts.SourceName, 8);
        std::cout << "    SourceName = " << n << "\n";
    }
}

// 17) QIT - TC_LinkedToken
static void h_QitLinked(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    TOKEN_LINKED_TOKEN lt = {}; ULONG rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_LinkedToken, (ULONG_PTR)&lt, (ULONG_PTR)sizeof(lt), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(LinkedToken)");
    if (st == 0 && lt.LinkedToken) {
        std::cout << "  Linked = 0x" << std::hex << (ULONG_PTR)lt.LinkedToken << std::dec << "\n";
        StoreH(r, 1, lt.LinkedToken);
    }
}

// 18) QIT - IsAppContainer
static void h_QitAppCont(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG v = 0, rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_IsAppContainer, (ULONG_PTR)&v, (ULONG_PTR)sizeof(v), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(IsAppContainer)");
    if (st == 0) std::cout << "    AppContainer = " << (v?"EVET":"hayir") << "\n";
}

// 19) QIT - UIAccess
static void h_QitUIAccess(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG v = 0, rl = 0;
    NTSTATUS st = Inv("NtQueryInformationToken", 5,
        (ULONG_PTR)h, (ULONG_PTR)TC_UIAccess, (ULONG_PTR)&v, (ULONG_PTR)sizeof(v), (ULONG_PTR)&rl);
    PrintStatus(st, "QIT(UIAccess)");
    if (st == 0) std::cout << "    UIAccess = " << (v?"EVET":"hayir") << "\n";
}

// 20) QIT - Generic (classNo)
static void h_QitGeneric(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG cls = (ULONG)ParseVal(r[1]);
    char lbl[32]; std::snprintf(lbl, sizeof(lbl), "QIT(class=%lu)", cls);
    QueryGeneric(h, cls, lbl);
}

// ============================================================
// Set Information Token
// ============================================================
// 21) SIT - SessionId
static void h_SitSession(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG sid = (ULONG)ParseVal(r[1]);
    NTSTATUS st = Inv("NtSetInformationToken", 4,
        (ULONG_PTR)h, (ULONG_PTR)TC_SessionId, (ULONG_PTR)&sid, (ULONG_PTR)sizeof(sid));
    PrintStatus(st, "SIT(SessionId)");
}
// 22) SIT - IntegrityLevel (string ile: untrusted/low/medium/high/system)
static void h_SitIntegrity(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    const char* sidStr = "S-1-16-8192"; // Medium default
    if      (EqNC(r[1],"untrusted")) sidStr = "S-1-16-0";
    else if (EqNC(r[1],"low"))       sidStr = "S-1-16-4096";
    else if (EqNC(r[1],"medium"))    sidStr = "S-1-16-8192";
    else if (EqNC(r[1],"high"))      sidStr = "S-1-16-12288";
    else if (EqNC(r[1],"system"))    sidStr = "S-1-16-16384";
    PSID sid = nullptr;
    if (!ConvertStringSidToSidA(sidStr, &sid)) {
        std::cout << "  [!] SID convert hatasi\n"; return;
    }
    TOKEN_MANDATORY_LABEL ml = {};
    ml.Label.Sid = sid;
    ml.Label.Attributes = 0x60 /*SE_GROUP_INTEGRITY|ENABLED*/;
    DWORD sz = sizeof(ml) + GetLengthSid(sid);
    NTSTATUS st = Inv("NtSetInformationToken", 4,
        (ULONG_PTR)h, (ULONG_PTR)TC_IntegrityLevel, (ULONG_PTR)&ml, (ULONG_PTR)sz);
    PrintStatus(st, "SIT(IntegrityLevel)");
    LocalFree(sid);
}
// 23) SIT - Generic
static void h_SitGeneric(const std::vector<std::string>& r) {
    if (r.size() < 3) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    ULONG cls = (ULONG)ParseVal(r[1]);
    std::vector<BYTE> d;
    {
        std::string s;
        for (char c : r[2]) if (c!=' '&&c!=','&&c!='\t') s.push_back(c);
        for (size_t i=0; i+1<s.size(); i+=2) {
            char b[3]={s[i],s[i+1],0};
            d.push_back((BYTE)std::strtoul(b, nullptr, 16));
        }
    }
    NTSTATUS st = Inv("NtSetInformationToken", 4,
        (ULONG_PTR)h, (ULONG_PTR)cls, (ULONG_PTR)d.data(), (ULONG_PTR)d.size());
    char lbl[32]; std::snprintf(lbl, sizeof(lbl), "SIT(class=%lu)", cls);
    PrintStatus(st, lbl);
}

// ============================================================
// Adjust Privileges / Groups
// ============================================================
// 24) Privilege AC (adli)
static void h_PrivEnable(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] token, PrivName gerek\n"; return; }
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    LUID luid = LookupPrivilege(r[1]);
    if (luid.LowPart == 0 && luid.HighPart == 0) {
        std::cout << "  [!] Privilege bulunamadi: " << r[1] << "\n"; return;
    }
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    NTSTATUS st = Inv("NtAdjustPrivilegesToken", 6,
        (ULONG_PTR)h, (ULONG_PTR)FALSE, (ULONG_PTR)&tp, (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "AdjustPriv(Enable)");
}

// 25) Privilege KAPAT
static void h_PrivDisable(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    LUID luid = LookupPrivilege(r[1]);
    if (luid.LowPart == 0 && luid.HighPart == 0) {
        std::cout << "  [!] Privilege bulunamadi\n"; return;
    }
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = 0;
    NTSTATUS st = Inv("NtAdjustPrivilegesToken", 6,
        (ULONG_PTR)h, (ULONG_PTR)FALSE, (ULONG_PTR)&tp, (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "AdjustPriv(Disable)");
}

// 26) TUM privileges SIL
static void h_PrivDisableAll(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtAdjustPrivilegesToken", 6,
        (ULONG_PTR)h, (ULONG_PTR)TRUE, (ULONG_PTR)nullptr, (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "AdjustPriv(DisableAll)");
}

// 27) NtAdjustGroupsToken - sifir attr ile gruplari devre disi
static void h_AdjustGroupsDisableAll(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtAdjustGroupsToken", 6,
        (ULONG_PTR)h, (ULONG_PTR)TRUE, (ULONG_PTR)nullptr, (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
    PrintStatus(st, "AdjustGroups(DisableAll)");
}

// 28) NtImpersonateAnonymousToken
static void h_ImperAnon(const std::vector<std::string>&) {
    NTSTATUS st = Inv("NtImpersonateAnonymousToken", 1, (ULONG_PTR)GetCurrentThread());
    PrintStatus(st, "NtImpersonateAnonymousToken");
}

// 29) NtSetInformationThread - ThreadImpersonationToken (token'u thread'e ata)
static void h_ImperThread(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveToken(r[0]); if (!h) return;
    HANDLE hT = GetCurrentThread();
    NTSTATUS st = Inv("NtSetInformationThread", 4,
        (ULONG_PTR)hT, (ULONG_PTR)5 /*ImpersonationToken*/, (ULONG_PTR)&h, (ULONG_PTR)sizeof(h));
    PrintStatus(st, "SIT(ThreadImpersonationToken)");
}

// 30) NtRevertToSelf (impersonate'den geri don)
static void h_Revert(const std::vector<std::string>&) {
    HANDLE h = nullptr;
    NTSTATUS st = Inv("NtSetInformationThread", 4,
        (ULONG_PTR)GetCurrentThread(), (ULONG_PTR)5, (ULONG_PTR)&h, (ULONG_PTR)sizeof(h));
    PrintStatus(st, "RevertToSelf");
}

// 31) YUKSEK SEVIYE: Standart red-team paketi (SeDebug + SeTcb + SeImpersonate hepsini ac)
static void h_UnlockStd(const std::vector<std::string>& r) {
    HANDLE hTok = r.empty() ? nullptr : ResolveToken(r[0]);
    bool opened = false;
    if (!hTok) {
        NTSTATUS os = Inv("NtOpenProcessToken", 3,
            (ULONG_PTR)GetCurrentProcess(), (ULONG_PTR)(TOKEN_QUERY|TOKEN_ADJUST_PRIVILEGES),
            (ULONG_PTR)&hTok);
        if (os != 0) { PrintStatus(os, "UnlockStd:Open"); return; }
        opened = true;
    }
    const char* names[] = {
        "SeDebugPrivilege", "SeTcbPrivilege", "SeImpersonatePrivilege",
        "SeAssignPrimaryTokenPrivilege", "SeBackupPrivilege", "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege"
    };
    for (const char* n : names) {
        LUID l = LookupPrivilege(n);
        if (l.LowPart == 0 && l.HighPart == 0) continue;
        TOKEN_PRIVILEGES tp = {}; tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = l; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        NTSTATUS st = Inv("NtAdjustPrivilegesToken", 6,
            (ULONG_PTR)hTok, (ULONG_PTR)FALSE, (ULONG_PTR)&tp, (ULONG_PTR)0, (ULONG_PTR)nullptr, (ULONG_PTR)nullptr);
        std::cout << "  " << n << " -> "
                  << (st == 0 ? "[AC]" : "[FAIL]")
                  << " st=0x" << std::hex << (ULONG)st << std::dec << "\n";
    }
    if (opened) Inv("NtClose", 1, (ULONG_PTR)hTok);
}

// 32) Chain Dump
static void h_ChainDump(const std::vector<std::string>&) { ChainState::Instance().DumpAll(); }

// ============================================================
void Dispatch(Menu*, const std::string& api, const std::vector<std::string>& r) {
    if      (api == "CUSTOM_KX_OPEN")             h_OpenProcToken(r);
    else if (api == "CUSTOM_KX_OPEN_EX")          h_OpenProcTokenEx(r);
    else if (api == "CUSTOM_KX_DUP")              h_Duplicate(r);
    else if (api == "CUSTOM_KX_CLOSE")            h_Close(r);
    else if (api == "CUSTOM_KX_QIT_USER")         h_QitUser(r);
    else if (api == "CUSTOM_KX_QIT_GROUPS")       h_QitGroups(r);
    else if (api == "CUSTOM_KX_QIT_PRIVS")        h_QitPrivs(r);
    else if (api == "CUSTOM_KX_QIT_SESSION")      h_QitSession(r);
    else if (api == "CUSTOM_KX_QIT_TYPE")         h_QitType(r);
    else if (api == "CUSTOM_KX_QIT_IMPER_LVL")    h_QitImperLvl(r);
    else if (api == "CUSTOM_KX_QIT_STATS")        h_QitStats(r);
    else if (api == "CUSTOM_KX_QIT_ELEV")         h_QitElev(r);
    else if (api == "CUSTOM_KX_QIT_ELEV_TYPE")    h_QitElevType(r);
    else if (api == "CUSTOM_KX_QIT_INTEGRITY")    h_QitIntegrity(r);
    else if (api == "CUSTOM_KX_QIT_ORIGIN")       h_QitOrigin(r);
    else if (api == "CUSTOM_KX_QIT_SOURCE")       h_QitSource(r);
    else if (api == "CUSTOM_KX_QIT_LINKED")       h_QitLinked(r);
    else if (api == "CUSTOM_KX_QIT_APPCONT")      h_QitAppCont(r);
    else if (api == "CUSTOM_KX_QIT_UIACCESS")     h_QitUIAccess(r);
    else if (api == "CUSTOM_KX_QIT_GENERIC")      h_QitGeneric(r);
    else if (api == "CUSTOM_KX_SIT_SESSION")      h_SitSession(r);
    else if (api == "CUSTOM_KX_SIT_INTEGRITY")    h_SitIntegrity(r);
    else if (api == "CUSTOM_KX_SIT_GENERIC")      h_SitGeneric(r);
    else if (api == "CUSTOM_KX_PRIV_ENABLE")      h_PrivEnable(r);
    else if (api == "CUSTOM_KX_PRIV_DISABLE")     h_PrivDisable(r);
    else if (api == "CUSTOM_KX_PRIV_DIS_ALL")     h_PrivDisableAll(r);
    else if (api == "CUSTOM_KX_GROUPS_DIS_ALL")   h_AdjustGroupsDisableAll(r);
    else if (api == "CUSTOM_KX_IMPER_ANON")       h_ImperAnon(r);
    else if (api == "CUSTOM_KX_IMPER_THREAD")     h_ImperThread(r);
    else if (api == "CUSTOM_KX_REVERT")           h_Revert(r);
    else if (api == "CUSTOM_KX_UNLOCK_STD")       h_UnlockStd(r);
    else if (api == "CUSTOM_KX_CHAIN_DUMP")       h_ChainDump(r);
    else std::cout << "  [!] Bilinmeyen token handler: " << api << "\n";
}

} // namespace
