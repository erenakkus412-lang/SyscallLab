// ============================================================
// MemoryHandlers.cpp - Sanal Bellek + Section 30 handler
// by Eren Taha Akkus
// ============================================================
#include "MemoryHandlers.hpp"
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

#ifndef SEC_COMMIT
#define SEC_COMMIT 0x08000000
#endif
#ifndef SECTION_ALL_ACCESS
#define SECTION_ALL_ACCESS 0xF001F
#endif
#ifndef MEM_COMMIT
#define MEM_COMMIT 0x1000
#endif
#ifndef MEM_RESERVE
#define MEM_RESERVE 0x2000
#endif
#ifndef MEM_RELEASE
#define MEM_RELEASE 0x8000
#endif
#ifndef MEM_DECOMMIT
#define MEM_DECOMMIT 0x4000
#endif
#ifndef PAGE_READWRITE
#define PAGE_READWRITE 0x04
#endif
#ifndef PAGE_EXECUTE_READWRITE
#define PAGE_EXECUTE_READWRITE 0x40
#endif
#ifndef PAGE_EXECUTE_READ
#define PAGE_EXECUTE_READ 0x20
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif

enum : ULONG {
    MemoryBasicInformation = 0,
    MemoryWorkingSetInformation = 1,
    MemoryMappedFilenameInformation = 2,
    MemoryRegionInformation = 3,
    MemoryWorkingSetExInformation = 4,
    MemoryImageInformation = 6,
};

enum : ULONG {
    SectionBasicInformation = 0,
    SectionImageInformation = 1,
};

namespace SyscallLab::MemoryHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::NtStatusName;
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

static bool EqualNoCase(const std::string& a, const char* b) {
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

static void StoreIf(const std::vector<std::string>& r, size_t i, const char* kind, ULONG_PTR v) {
    std::string n = OutName(r, i);
    if (!n.empty()) {
        if (std::strcmp(kind,"handle")==0) {
            // chain handle
            ChainState::Instance().StoreHandle(n, (HANDLE)v, true);
        } else {
            ChainState::Instance().StoreVar(n, v);
        }
    }
}

// Hex string -> bayt vektoru
static std::vector<BYTE> HexToBytes(const std::string& h) {
    std::vector<BYTE> out;
    std::string s;
    for (char c : h) { if (c!=' '&&c!=','&&c!='\t') s.push_back(c); }
    for (size_t i=0; i+1<s.size(); i+=2) {
        char b[3] = { s[i], s[i+1], 0 };
        out.push_back((BYTE)std::strtoul(b, nullptr, 16));
    }
    return out;
}

// pid cozumleyici (0 = self, decimal = acilacak)
static HANDLE OpenPid(const std::string& s, ACCESS_MASK acc, bool* opened) {
    *opened = false;
    if (s.empty() || s=="0" || EqualNoCase(s,"$self") || EqualNoCase(s,"self") ||
        EqualNoCase(s,"cur") || EqualNoCase(s,"$cur"))
        return GetCurrentProcess();
    return ResolveProcessHandleInput(Gadget(), s, acc, opened);
}

// ============================================================
// 1) NtAllocateVirtualMemory
// ============================================================
static void h_Alloc(const std::vector<std::string>& r) {
    bool op=false;
    HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op);
    if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0", 0);
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x1000", 0x1000);
    ULONG type = (ULONG)ParseVal(r.size()>3?r[3]:"0x3000", MEM_COMMIT|MEM_RESERVE);
    ULONG prot = (ULONG)ParseVal(r.size()>4?r[4]:"0x4", PAGE_READWRITE);
    NTSTATUS st = Inv("NtAllocateVirtualMemory", 6,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)0, (ULONG_PTR)&sz,
        (ULONG_PTR)type, (ULONG_PTR)prot);
    PrintStatus(st, "NtAllocateVirtualMemory");
    if (st==0) {
        std::cout << "  base = 0x" << std::hex << (ULONG_PTR)base
                  << "  size = 0x" << sz << std::dec << "\n";
        StoreIf(r, 5, "var", (ULONG_PTR)base);
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 2) NtAllocateVirtualMemoryEx (Win10+)
static void h_AllocEx(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0", 0);
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x1000", 0x1000);
    ULONG type = (ULONG)ParseVal(r.size()>3?r[3]:"0x3000", MEM_COMMIT|MEM_RESERVE);
    ULONG prot = (ULONG)ParseVal(r.size()>4?r[4]:"0x4", PAGE_READWRITE);
    NTSTATUS st = Inv("NtAllocateVirtualMemoryEx", 7,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)&sz, (ULONG_PTR)type,
        (ULONG_PTR)prot, (ULONG_PTR)0, (ULONG_PTR)0);
    PrintStatus(st, "NtAllocateVirtualMemoryEx");
    if (st==0) {
        std::cout << "  base = 0x" << std::hex << (ULONG_PTR)base
                  << "  size = 0x" << sz << std::dec << "\n";
        StoreIf(r, 5, "var", (ULONG_PTR)base);
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 3) NtFreeVirtualMemory
static void h_Free(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0", 0);
    ULONG type = (ULONG)ParseVal(r.size()>3?r[3]:"0x8000", MEM_RELEASE);
    NTSTATUS st = Inv("NtFreeVirtualMemory", 4,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)&sz, (ULONG_PTR)type);
    PrintStatus(st, "NtFreeVirtualMemory");
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 4) NtProtectVirtualMemory
static void h_Protect(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz  = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x1000", 0x1000);
    ULONG newP = (ULONG)ParseVal(r.size()>3?r[3]:"0x40", PAGE_EXECUTE_READWRITE);
    ULONG oldP = 0;
    NTSTATUS st = Inv("NtProtectVirtualMemory", 5,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)&sz, (ULONG_PTR)newP, (ULONG_PTR)&oldP);
    PrintStatus(st, "NtProtectVirtualMemory");
    if (st==0) std::cout << "  oldProtect = 0x" << std::hex << oldP << std::dec << "\n";
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 5) NtReadVirtualMemory
static void h_Read(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_READ, &op); if (!h) return;
    ULONG_PTR addr = ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x100", 0x100);
    if (sz > 0x10000) sz = 0x10000;
    std::vector<BYTE> buf(sz, 0);
    SIZE_T rd = 0;
    NTSTATUS st = Inv("NtReadVirtualMemory", 5,
        (ULONG_PTR)h, addr, (ULONG_PTR)buf.data(), (ULONG_PTR)sz, (ULONG_PTR)&rd);
    PrintStatus(st, "NtReadVirtualMemory");
    if (st==0) {
        std::cout << "  rd = 0x" << std::hex << rd << std::dec << "\n";
        PrintHexdump(buf.data(), rd, "Read");
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 6) NtWriteVirtualMemory
static void h_Write(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] pid, addr, hex veri gerek\n"; return; }
    bool op=false; HANDLE h = OpenPid(r[0], PROCESS_VM_WRITE|PROCESS_VM_OPERATION, &op); if (!h) return;
    ULONG_PTR addr = ParseVal(r[1]);
    auto bytes = HexToBytes(r[2]);
    if (bytes.empty()) { std::cout << "  [!] hex veri bos\n"; if(op)IndirectSyscall::Invoke(SSN("NtClose"),Gadget(),1,(ULONG_PTR)h); return; }
    SIZE_T wr = 0;
    NTSTATUS st = Inv("NtWriteVirtualMemory", 5,
        (ULONG_PTR)h, addr, (ULONG_PTR)bytes.data(), (ULONG_PTR)bytes.size(), (ULONG_PTR)&wr);
    PrintStatus(st, "NtWriteVirtualMemory");
    if (st==0) std::cout << "  wr = 0x" << std::hex << wr << std::dec << "\n";
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ============================================================
// Query Virtual Memory (6 adet info class)
// ============================================================
static void QueryGeneric(const std::vector<std::string>& r, ULONG cls,
                         const char* label, size_t sz = 0x400) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    ULONG_PTR addr = ParseVal(r.size()>1?r[1]:"0");
    std::vector<BYTE> buf(sz, 0);
    SIZE_T rl = 0;
    NTSTATUS st = Inv("NtQueryVirtualMemory", 6,
        (ULONG_PTR)h, addr, (ULONG_PTR)cls, (ULONG_PTR)buf.data(),
        (ULONG_PTR)buf.size(), (ULONG_PTR)&rl);
    PrintStatus(st, label);
    if (st==0 && rl) PrintHexdump(buf.data(), rl, label);
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 7) MemoryBasicInformation - struct decode
static void h_Query_Basic(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    ULONG_PTR addr = ParseVal(r.size()>1?r[1]:"0");
    MEMORY_BASIC_INFORMATION mbi = {};
    SIZE_T rl = 0;
    NTSTATUS st = Inv("NtQueryVirtualMemory", 6,
        (ULONG_PTR)h, addr, (ULONG_PTR)MemoryBasicInformation,
        (ULONG_PTR)&mbi, (ULONG_PTR)sizeof(mbi), (ULONG_PTR)&rl);
    PrintStatus(st, "QVM(BasicInformation)");
    if (st==0) {
        std::cout << std::hex
            << "    BaseAddress       = 0x" << (ULONG_PTR)mbi.BaseAddress << "\n"
            << "    AllocationBase    = 0x" << (ULONG_PTR)mbi.AllocationBase << "\n"
            << "    AllocationProtect = 0x" << mbi.AllocationProtect << "\n"
            << "    RegionSize        = 0x" << mbi.RegionSize << "\n"
            << "    State             = 0x" << mbi.State
            <<     " (" << std::dec
            <<     (mbi.State==MEM_COMMIT?"COMMIT": mbi.State==MEM_RESERVE?"RESERVE":"FREE")
            <<     ")\n" << std::hex
            << "    Protect           = 0x" << mbi.Protect << "\n"
            << "    Type              = 0x" << mbi.Type << std::dec << "\n";
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 8) MemoryMappedFilename
static void h_Query_Mapped(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    ULONG_PTR addr = ParseVal(r.size()>1?r[1]:"0");
    BYTE buf[0x400] = {};
    SIZE_T rl = 0;
    NTSTATUS st = Inv("NtQueryVirtualMemory", 6,
        (ULONG_PTR)h, addr, (ULONG_PTR)MemoryMappedFilenameInformation,
        (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)&rl);
    PrintStatus(st, "QVM(MappedFilename)");
    if (st==0) {
        UNICODE_STRING* us = (UNICODE_STRING*)buf;
        if (us->Buffer && us->Length) {
            int n = us->Length / 2;
            std::wstring w(us->Buffer, n);
            std::string s(n, 0);
            WideCharToMultiByte(CP_UTF8, 0, w.c_str(), n, &s[0], n, nullptr, nullptr);
            std::cout << "    File = " << s << "\n";
        }
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 9) MemoryRegionInformation
static void h_Query_Region(const std::vector<std::string>& r) {
    QueryGeneric(r, MemoryRegionInformation, "QVM(RegionInformation)", 0x40);
}
// 10) MemoryWorkingSetEx
static void h_Query_WsEx(const std::vector<std::string>& r) {
    QueryGeneric(r, MemoryWorkingSetExInformation, "QVM(WorkingSetEx)", 0x20);
}
// 11) MemoryImage
static void h_Query_Image(const std::vector<std::string>& r) {
    QueryGeneric(r, MemoryImageInformation, "QVM(ImageInformation)", 0x40);
}
// 12) QVM Generic classNo
static void h_Query_Generic(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] pid, addr, classNo gerek\n"; return; }
    ULONG cls = (ULONG)ParseVal(r[2]);
    char lbl[64]; std::snprintf(lbl, sizeof(lbl), "QVM(class=%lu)", cls);
    QueryGeneric({r[0], r[1]}, cls, lbl);
}

// 13) NtLockVirtualMemory
static void h_Lock(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x1000", 0x1000);
    ULONG map = (ULONG)ParseVal(r.size()>3?r[3]:"1", 1);
    NTSTATUS st = Inv("NtLockVirtualMemory", 4,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)&sz, (ULONG_PTR)map);
    PrintStatus(st, "NtLockVirtualMemory");
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 14) NtUnlockVirtualMemory
static void h_Unlock(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x1000", 0x1000);
    ULONG map = (ULONG)ParseVal(r.size()>3?r[3]:"1", 1);
    NTSTATUS st = Inv("NtUnlockVirtualMemory", 4,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)&sz, (ULONG_PTR)map);
    PrintStatus(st, "NtUnlockVirtualMemory");
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 15) NtFlushVirtualMemory
static void h_Flush(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x1000", 0x1000);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtFlushVirtualMemory", 4,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)&sz, (ULONG_PTR)&iosb);
    PrintStatus(st, "NtFlushVirtualMemory");
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// ============================================================
// SECTION (bellek eslemesi)
// ============================================================
// 16) NtCreateSection
static void h_SecCreate(const std::vector<std::string>& r) {
    LARGE_INTEGER sz; sz.QuadPart = (LONGLONG)ParseVal(r.size()>0?r[0]:"0x1000", 0x1000);
    ULONG prot = (ULONG)ParseVal(r.size()>1?r[1]:"0x40", PAGE_EXECUTE_READWRITE);
    ULONG attr = (ULONG)ParseVal(r.size()>2?r[2]:"0x8000000", SEC_COMMIT);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    HANDLE hSec = nullptr;
    NTSTATUS st = Inv("NtCreateSection", 7,
        (ULONG_PTR)&hSec, (ULONG_PTR)SECTION_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)&sz, (ULONG_PTR)prot, (ULONG_PTR)attr, (ULONG_PTR)0);
    PrintStatus(st, "NtCreateSection");
    if (st==0 && hSec) {
        std::cout << "  hSec = 0x" << std::hex << (ULONG_PTR)hSec << std::dec << "\n";
        StoreIf(r, 3, "handle", (ULONG_PTR)hSec);
    }
}

// 17) NtOpenSection
static void h_SecOpen(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] section adi gerek\n"; return; }
    std::wstring w(r[0].begin(), r[0].end());
    std::wstring nt = L"\\BaseNamedObjects\\" + w;
    UNICODE_STRING us;
    us.Buffer = (PWSTR)nt.c_str();
    us.Length = (USHORT)(nt.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, 0x40, nullptr, nullptr);
    HANDLE hSec = nullptr;
    NTSTATUS st = Inv("NtOpenSection", 3,
        (ULONG_PTR)&hSec, (ULONG_PTR)SECTION_ALL_ACCESS, (ULONG_PTR)&oa);
    PrintStatus(st, "NtOpenSection");
    if (st==0 && hSec) {
        std::cout << "  hSec = 0x" << std::hex << (ULONG_PTR)hSec << std::dec << "\n";
        StoreIf(r, 1, "handle", (ULONG_PTR)hSec);
    }
}

// 18) NtMapViewOfSection
static void h_SecMap(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] $in:hSec gerek\n"; return; }
    HANDLE hSec = ChainState::Instance().GetHandle(
        r[0].rfind("$in:",0)==0 ? r[0].substr(4) : r[0]);
    if (!hSec) hSec = (HANDLE)ParseVal(r[0]);
    if (!hSec) { std::cout << "  [!] section handle yok\n"; return; }
    bool op=false; HANDLE hProc = OpenPid(r.size()>1?r[1]:"0", PROCESS_VM_OPERATION, &op);
    if (!hProc) return;
    PVOID base = nullptr;
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0", 0);
    LARGE_INTEGER off; off.QuadPart = (LONGLONG)ParseVal(r.size()>3?r[3]:"0", 0);
    ULONG prot = (ULONG)ParseVal(r.size()>4?r[4]:"0x40", PAGE_EXECUTE_READWRITE);
    NTSTATUS st = Inv("NtMapViewOfSection", 10,
        (ULONG_PTR)hSec, (ULONG_PTR)hProc, (ULONG_PTR)&base, (ULONG_PTR)0,
        (ULONG_PTR)0, (ULONG_PTR)&off, (ULONG_PTR)&sz, (ULONG_PTR)2 /*ViewUnmap*/,
        (ULONG_PTR)0, (ULONG_PTR)prot);
    PrintStatus(st, "NtMapViewOfSection");
    if (st==0) {
        std::cout << "  base = 0x" << std::hex << (ULONG_PTR)base
                  << "  size = 0x" << sz << std::dec << "\n";
        StoreIf(r, 5, "var", (ULONG_PTR)base);
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// 19) NtUnmapViewOfSection
static void h_SecUnmap(const std::vector<std::string>& r) {
    bool op=false; HANDLE hProc = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!hProc) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    NTSTATUS st = Inv("NtUnmapViewOfSection", 2, (ULONG_PTR)hProc, (ULONG_PTR)base);
    PrintStatus(st, "NtUnmapViewOfSection");
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)hProc);
}

// 20) NtExtendSection
static void h_SecExtend(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hSec = ChainState::Instance().GetHandle(
        r[0].rfind("$in:",0)==0 ? r[0].substr(4) : r[0]);
    if (!hSec) hSec = (HANDLE)ParseVal(r[0]);
    LARGE_INTEGER sz; sz.QuadPart = (LONGLONG)ParseVal(r.size()>1?r[1]:"0x2000", 0x2000);
    NTSTATUS st = Inv("NtExtendSection", 2, (ULONG_PTR)hSec, (ULONG_PTR)&sz);
    PrintStatus(st, "NtExtendSection");
    if (st==0) std::cout << "  new size = 0x" << std::hex << sz.QuadPart << std::dec << "\n";
}

// 21) NtQuerySection (Basic)
static void h_SecQuery(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE hSec = ChainState::Instance().GetHandle(
        r[0].rfind("$in:",0)==0 ? r[0].substr(4) : r[0]);
    if (!hSec) hSec = (HANDLE)ParseVal(r[0]);
    struct { PVOID Base; ULONG Attr; LARGE_INTEGER Size; } sbi = {};
    SIZE_T rl=0;
    NTSTATUS st = Inv("NtQuerySection", 5,
        (ULONG_PTR)hSec, (ULONG_PTR)SectionBasicInformation,
        (ULONG_PTR)&sbi, (ULONG_PTR)sizeof(sbi), (ULONG_PTR)&rl);
    PrintStatus(st, "NtQuerySection(Basic)");
    if (st==0) {
        std::cout << std::hex
            << "    Base = 0x" << (ULONG_PTR)sbi.Base << "\n"
            << "    Attr = 0x" << sbi.Attr << "\n"
            << "    Size = 0x" << sbi.Size.QuadPart << std::dec << "\n";
    }
}

// 22) NtAreMappedFilesTheSame
static void h_SecSame(const std::vector<std::string>& r) {
    if (r.size()<2) return;
    PVOID a = (PVOID)ParseVal(r[0]);
    PVOID b = (PVOID)ParseVal(r[1]);
    NTSTATUS st = Inv("NtAreMappedFilesTheSame", 2, (ULONG_PTR)a, (ULONG_PTR)b);
    std::cout << "  " << (st==0?"[+] AYNI DOSYA":"[ ] farkli") << " st=0x"
              << std::hex << (ULONG)st << std::dec << "\n";
}

// ============================================================
// UST DUZEY YARDIMCILAR (araç arka planda herseyi yapar)
// ============================================================
// 23) RWX_ALLOC - tek adimda RWX bellek ayir (self)
static void h_RwxAlloc(const std::vector<std::string>& r) {
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>0?r[0]:"0x1000", 0x1000);
    PVOID base = nullptr;
    HANDLE h = GetCurrentProcess();
    NTSTATUS st = Inv("NtAllocateVirtualMemory", 6,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)0, (ULONG_PTR)&sz,
        (ULONG_PTR)(MEM_COMMIT|MEM_RESERVE), (ULONG_PTR)PAGE_EXECUTE_READWRITE);
    PrintStatus(st, "RWX_ALLOC(self)");
    if (st==0) {
        std::cout << "  [+] RWX base = 0x" << std::hex << (ULONG_PTR)base
                  << "  size = 0x" << sz << std::dec << "\n";
        StoreIf(r, 1, "var", (ULONG_PTR)base);
    }
}

// 24) SHELLCODE_INJECT - uzak surece shellcode yerlestir (alloc+write+protect)
static void h_Inject(const std::vector<std::string>& r) {
    if (r.size()<2) { std::cout << "  [!] pid, hex_shellcode gerek\n"; return; }
    bool op=false;
    HANDLE h = OpenPid(r[0], PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ, &op);
    if (!h) return;
    auto sc = HexToBytes(r[1]);
    if (sc.empty()) { std::cout << "  [!] shellcode bos\n"; if(op)IndirectSyscall::Invoke(SSN("NtClose"),Gadget(),1,(ULONG_PTR)h); return; }
    PVOID base = nullptr;
    SIZE_T sz = sc.size();
    NTSTATUS st = Inv("NtAllocateVirtualMemory", 6,
        (ULONG_PTR)h, (ULONG_PTR)&base, (ULONG_PTR)0, (ULONG_PTR)&sz,
        (ULONG_PTR)(MEM_COMMIT|MEM_RESERVE), (ULONG_PTR)PAGE_READWRITE);
    PrintStatus(st, "Inject: Alloc");
    if (st != 0) { if(op) IndirectSyscall::Invoke(SSN("NtClose"),Gadget(),1,(ULONG_PTR)h); return; }
    SIZE_T wr=0;
    st = Inv("NtWriteVirtualMemory", 5,
        (ULONG_PTR)h, (ULONG_PTR)base, (ULONG_PTR)sc.data(), (ULONG_PTR)sc.size(), (ULONG_PTR)&wr);
    PrintStatus(st, "Inject: Write");
    if (st == 0) {
        ULONG oldP=0; SIZE_T psz = sc.size();
        PVOID pbase = base;
        st = Inv("NtProtectVirtualMemory", 5,
            (ULONG_PTR)h, (ULONG_PTR)&pbase, (ULONG_PTR)&psz, (ULONG_PTR)PAGE_EXECUTE_READ, (ULONG_PTR)&oldP);
        PrintStatus(st, "Inject: Protect(RX)");
        std::cout << "  [+] base = 0x" << std::hex << (ULONG_PTR)base
                  << "  size = 0x" << sc.size() << std::dec << "\n";
        StoreIf(r, 2, "var", (ULONG_PTR)base);
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 25) SCAN_REGIONS - sanal adres uzayini tara, RWX ve ozel region'lari listele
static void h_Scan(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    ULONG_PTR addr = 0;
    int shown = 0, cap = (int)ParseVal(r.size()>1?r[1]:"32", 32);
    while (shown < cap) {
        MEMORY_BASIC_INFORMATION mbi = {};
        SIZE_T rl=0;
        NTSTATUS st = Inv("NtQueryVirtualMemory", 6,
            (ULONG_PTR)h, (ULONG_PTR)addr, (ULONG_PTR)MemoryBasicInformation,
            (ULONG_PTR)&mbi, (ULONG_PTR)sizeof(mbi), (ULONG_PTR)&rl);
        if (st != 0) break;
        if (mbi.State == MEM_COMMIT) {
            const char* tp = (mbi.Type==0x1000000?"IMG": mbi.Type==0x40000?"MAP":"PRV");
            std::cout << "  0x" << std::hex << std::setw(12) << std::setfill('0') << (ULONG_PTR)mbi.BaseAddress
                      << "  sz=0x" << std::setw(8) << mbi.RegionSize
                      << "  prot=0x" << std::setw(3) << mbi.Protect
                      << std::setfill(' ') << std::dec << "  " << tp;
            if (mbi.Protect == PAGE_EXECUTE_READWRITE) std::cout << "  *** RWX ***";
            std::cout << "\n";
            ++shown;
        }
        if (mbi.RegionSize == 0) break;
        addr = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (addr < (ULONG_PTR)mbi.BaseAddress) break;
    }
    std::cout << "  [i] " << shown << " committed region gosterildi\n";
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 26) PATTERN SEARCH - bir pattern ara (uzak surecte, basit)
static void h_Pattern(const std::vector<std::string>& r) {
    if (r.size() < 3) { std::cout << "  [!] pid, startAddr, hex_pattern gerek\n"; return; }
    bool op=false; HANDLE h = OpenPid(r[0], PROCESS_VM_READ|PROCESS_QUERY_INFORMATION, &op); if (!h) return;
    ULONG_PTR start = ParseVal(r[1]);
    auto pat = HexToBytes(r[2]);
    SIZE_T len = (SIZE_T)ParseVal(r.size()>3?r[3]:"0x10000", 0x10000);
    std::vector<BYTE> buf(len, 0);
    SIZE_T rd=0;
    NTSTATUS st = Inv("NtReadVirtualMemory", 5,
        (ULONG_PTR)h, (ULONG_PTR)start, (ULONG_PTR)buf.data(), (ULONG_PTR)len, (ULONG_PTR)&rd);
    PrintStatus(st, "Pattern: Read");
    if (st == 0) {
        int hits = 0;
        for (size_t i=0; i+pat.size()<=rd; ++i) {
            if (std::memcmp(buf.data()+i, pat.data(), pat.size())==0) {
                std::cout << "  [+] hit at 0x" << std::hex << (start+i) << std::dec << "\n";
                if (++hits >= 8) { std::cout << "  (...daha fazlasi var)\n"; break; }
            }
        }
        std::cout << "  [i] toplam " << hits << " eslesme\n";
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 27) HOLLOW - mevcut bellege yaz + RX protect (shellcode inject'in parametresiz surumu)
static void h_Hollow(const std::vector<std::string>& r) {
    if (r.size()<3) { std::cout << "  [!] pid, addr, hex_data gerek\n"; return; }
    bool op=false; HANDLE h = OpenPid(r[0], PROCESS_VM_OPERATION|PROCESS_VM_WRITE, &op); if (!h) return;
    PVOID addr = (PVOID)ParseVal(r[1]);
    auto d = HexToBytes(r[2]);
    if (d.empty()) { std::cout << "  [!] data bos\n"; if(op)IndirectSyscall::Invoke(SSN("NtClose"),Gadget(),1,(ULONG_PTR)h); return; }
    ULONG oldP=0; SIZE_T psz = d.size(); PVOID pbase = addr;
    NTSTATUS st = Inv("NtProtectVirtualMemory", 5,
        (ULONG_PTR)h, (ULONG_PTR)&pbase, (ULONG_PTR)&psz, (ULONG_PTR)PAGE_READWRITE, (ULONG_PTR)&oldP);
    PrintStatus(st, "Hollow: Protect(RW)");
    if (st==0) {
        SIZE_T wr=0;
        st = Inv("NtWriteVirtualMemory", 5,
            (ULONG_PTR)h, (ULONG_PTR)addr, (ULONG_PTR)d.data(), (ULONG_PTR)d.size(), (ULONG_PTR)&wr);
        PrintStatus(st, "Hollow: Write");
        psz = d.size(); pbase = addr; ULONG oldP2=0;
        st = Inv("NtProtectVirtualMemory", 5,
            (ULONG_PTR)h, (ULONG_PTR)&pbase, (ULONG_PTR)&psz, (ULONG_PTR)oldP, (ULONG_PTR)&oldP2);
        PrintStatus(st, "Hollow: Protect(restore)");
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 28) NtGetWriteWatch
static void h_GetWriteWatch(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x10000", 0x10000);
    PVOID addrs[64] = {};
    ULONG_PTR cnt = 64;
    ULONG gr = 0;
    NTSTATUS st = Inv("NtGetWriteWatch", 7,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)base, (ULONG_PTR)sz,
        (ULONG_PTR)addrs, (ULONG_PTR)&cnt, (ULONG_PTR)&gr);
    PrintStatus(st, "NtGetWriteWatch");
    if (st==0) {
        std::cout << "  [+] " << cnt << " yazilan sayfa, granularity=" << gr << "\n";
        for (ULONG_PTR i=0; i<cnt && i<16; ++i)
            std::cout << "    0x" << std::hex << (ULONG_PTR)addrs[i] << std::dec << "\n";
    }
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 29) NtResetWriteWatch
static void h_ResetWriteWatch(const std::vector<std::string>& r) {
    bool op=false; HANDLE h = OpenPid(r.size()>0?r[0]:"0", PROCESS_VM_OPERATION, &op); if (!h) return;
    PVOID base = (PVOID)ParseVal(r.size()>1?r[1]:"0");
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>2?r[2]:"0x10000", 0x10000);
    NTSTATUS st = Inv("NtResetWriteWatch", 3,
        (ULONG_PTR)h, (ULONG_PTR)base, (ULONG_PTR)sz);
    PrintStatus(st, "NtResetWriteWatch");
    if (op) IndirectSyscall::Invoke(SSN("NtClose"), Gadget(), 1, (ULONG_PTR)h);
}

// 30) Chain Dump
static void h_ChainDump(const std::vector<std::string>&) { ChainState::Instance().DumpAll(); }

// ============================================================
void Dispatch(Menu* /*menu*/, const std::string& api,
              const std::vector<std::string>& r) {
    if      (api == "CUSTOM_MX_ALLOC")           h_Alloc(r);
    else if (api == "CUSTOM_MX_ALLOC_EX")        h_AllocEx(r);
    else if (api == "CUSTOM_MX_FREE")            h_Free(r);
    else if (api == "CUSTOM_MX_PROTECT")         h_Protect(r);
    else if (api == "CUSTOM_MX_READ")            h_Read(r);
    else if (api == "CUSTOM_MX_WRITE")           h_Write(r);
    else if (api == "CUSTOM_MX_QUERY_BASIC")     h_Query_Basic(r);
    else if (api == "CUSTOM_MX_QUERY_MAPPED")    h_Query_Mapped(r);
    else if (api == "CUSTOM_MX_QUERY_REGION")    h_Query_Region(r);
    else if (api == "CUSTOM_MX_QUERY_WSEX")      h_Query_WsEx(r);
    else if (api == "CUSTOM_MX_QUERY_IMAGE")     h_Query_Image(r);
    else if (api == "CUSTOM_MX_QUERY_GENERIC")   h_Query_Generic(r);
    else if (api == "CUSTOM_MX_LOCK")            h_Lock(r);
    else if (api == "CUSTOM_MX_UNLOCK")          h_Unlock(r);
    else if (api == "CUSTOM_MX_FLUSH")           h_Flush(r);
    else if (api == "CUSTOM_MX_SEC_CREATE")      h_SecCreate(r);
    else if (api == "CUSTOM_MX_SEC_OPEN")        h_SecOpen(r);
    else if (api == "CUSTOM_MX_SEC_MAP")         h_SecMap(r);
    else if (api == "CUSTOM_MX_SEC_UNMAP")       h_SecUnmap(r);
    else if (api == "CUSTOM_MX_SEC_EXTEND")      h_SecExtend(r);
    else if (api == "CUSTOM_MX_SEC_QUERY")       h_SecQuery(r);
    else if (api == "CUSTOM_MX_SEC_SAME")        h_SecSame(r);
    else if (api == "CUSTOM_MX_RWX_ALLOC")       h_RwxAlloc(r);
    else if (api == "CUSTOM_MX_INJECT")          h_Inject(r);
    else if (api == "CUSTOM_MX_SCAN")            h_Scan(r);
    else if (api == "CUSTOM_MX_PATTERN")         h_Pattern(r);
    else if (api == "CUSTOM_MX_HOLLOW")          h_Hollow(r);
    else if (api == "CUSTOM_MX_GET_WW")          h_GetWriteWatch(r);
    else if (api == "CUSTOM_MX_RESET_WW")        h_ResetWriteWatch(r);
    else if (api == "CUSTOM_MX_CHAIN_DUMP")      h_ChainDump(r);
    else std::cout << "  [!] Bilinmeyen memory handler: " << api << "\n";
}

} // namespace
