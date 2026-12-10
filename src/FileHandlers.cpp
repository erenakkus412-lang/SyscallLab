// ============================================================
// FileHandlers.cpp - Dosya sistemi 28 handler
// by Eren Taha Akkus
// ============================================================
#include "FileHandlers.hpp"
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

#ifndef FILE_SHARE_READ
#define FILE_SHARE_READ 1
#endif
#ifndef FILE_SHARE_WRITE
#define FILE_SHARE_WRITE 2
#endif
#ifndef FILE_SHARE_DELETE
#define FILE_SHARE_DELETE 4
#endif
#ifndef FILE_ATTRIBUTE_NORMAL
#define FILE_ATTRIBUTE_NORMAL 0x80
#endif
#ifndef FILE_OPEN
#define FILE_OPEN 1
#endif
#ifndef FILE_CREATE
#define FILE_CREATE 2
#endif
#ifndef FILE_OPEN_IF
#define FILE_OPEN_IF 3
#endif
#ifndef FILE_OVERWRITE
#define FILE_OVERWRITE 4
#endif
#ifndef FILE_OVERWRITE_IF
#define FILE_OVERWRITE_IF 5
#endif
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x40
#endif
#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE 0x01
#endif
#ifndef DELETE
#define DELETE 0x00010000L
#endif
#ifndef SYNCHRONIZE
#define SYNCHRONIZE 0x00100000L
#endif
#ifndef GENERIC_READ
#define GENERIC_READ  0x80000000L
#endif
#ifndef GENERIC_WRITE
#define GENERIC_WRITE 0x40000000L
#endif
#ifndef GENERIC_ALL
#define GENERIC_ALL   0x10000000L
#endif

// FILE_INFORMATION_CLASS (ihtiyac duyduklarimiz)
enum : ULONG {
    FC_DirectoryInformation = 1,
    FC_FullDirectoryInformation = 2,
    FC_BothDirectoryInformation = 3,
    FC_BasicInformation = 4,
    FC_StandardInformation = 5,
    FC_InternalInformation = 6,
    FC_EaInformation = 7,
    FC_AccessInformation = 8,
    FC_NameInformation = 9,
    FC_RenameInformation = 10,
    FC_DispositionInformation = 13,
    FC_PositionInformation = 14,
    FC_AllInformation = 18,
    FC_EndOfFileInformation = 20,
    FC_AttributeTagInformation = 35,
    FC_DispositionInformationEx = 64,
};
enum : ULONG {
    FC_FsVolumeInformation = 1,
    FC_FsSizeInformation = 3,
    FC_FsAttributeInformation = 5,
};

namespace SyscallLab::FileHandlers {

using ProcessHandlers::ChainState;
using ProcessHandlers::PrintStatus;
using ProcessHandlers::NtStatusName;
using ProcessHandlers::PrintHexdump;

static PVOID Gadget() { return SyscallResolver::Instance().GetSyscallGadget(); }
static DWORD SSN(const char* n) { return SyscallResolver::Instance().Resolve(n); }

template<typename... A>
static NTSTATUS Inv(const char* name, int argc, A... args) {
    DWORD ssn = SSN(name);
    if (!ssn) { std::cout << "  [!] " << name << " cozulemedi\n"; return (NTSTATUS)0xC0000225; }
    return IndirectSyscall::Invoke(ssn, Gadget(), argc, (ULONG_PTR)args...);
}

[[maybe_unused]] static bool EqNC(const std::string& a, const char* b) {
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

static std::wstring Utf8ToWide(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
static std::string WideToUtf8(const std::wstring& w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    if (n) WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

// DOS yolu -> NT yolu   C:\x -> \??\C:\x
static std::wstring ToNtPath(const std::string& dos) {
    std::wstring w = Utf8ToWide(dos);
    if (w.size() >= 4 && w[0]==L'\\' && w[1]==L'?' && w[2]==L'?' && w[3]==L'\\') return w;
    return L"\\??\\" + w;
}

// Yardimci: UNICODE_STRING + OBJECT_ATTRIBUTES hazirlama
struct Oa {
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    std::wstring w;
    void Init(const std::wstring& p, ULONG attr = OBJ_CASE_INSENSITIVE) {
        w = p;
        us.Buffer = (PWSTR)w.c_str();
        us.Length = (USHORT)(w.size() * sizeof(wchar_t));
        us.MaximumLength = us.Length + sizeof(wchar_t);
        InitializeObjectAttributes(&oa, &us, attr, nullptr, nullptr);
    }
};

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

static HANDLE ResolveFileHandleInput(const std::string& s) {
    if (s.rfind("$in:",0)==0) return ChainState::Instance().GetHandle(s.substr(4));
    return (HANDLE)ParseVal(s);
}

// ============================================================
// 1) NtCreateFile (GENERIC) - path, desiredAccess, createDisp
// ============================================================
static void h_Create(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] yol gerek\n"; return; }
    Oa oa; oa.Init(ToNtPath(r[0]));
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"",
        GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE|DELETE);
    if (!acc) acc = GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE|DELETE;
    ULONG disp = (ULONG)ParseVal(r.size()>2?r[2]:"", FILE_OPEN_IF);
    if (!disp) disp = FILE_OPEN_IF;
    ULONG opts = (ULONG)ParseVal(r.size()>3?r[3]:"", FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE);
    if (!opts) opts = FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE;
    HANDLE h = nullptr; IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtCreateFile", 11,
        (ULONG_PTR)&h, (ULONG_PTR)acc, (ULONG_PTR)&oa.oa, (ULONG_PTR)&iosb,
        (ULONG_PTR)0, (ULONG_PTR)FILE_ATTRIBUTE_NORMAL,
        (ULONG_PTR)(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE),
        (ULONG_PTR)disp, (ULONG_PTR)opts, (ULONG_PTR)0, (ULONG_PTR)0);
    PrintStatus(st, "NtCreateFile");
    if (st==0 && h) {
        std::cout << "  hFile = 0x" << std::hex << (ULONG_PTR)h << std::dec
                  << "  info = 0x" << std::hex << iosb.Information << std::dec << "\n";
        StoreH(r, 4, h);
    }
}

// 2) NtOpenFile (sadece ac)
static void h_Open(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] yol gerek\n"; return; }
    Oa oa; oa.Init(ToNtPath(r[0]));
    ACCESS_MASK acc = (ACCESS_MASK)ParseVal(r.size()>1?r[1]:"", GENERIC_READ|SYNCHRONIZE);
    if (!acc) acc = GENERIC_READ|SYNCHRONIZE;
    ULONG opts = (ULONG)ParseVal(r.size()>2?r[2]:"", FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE);
    if (!opts) opts = FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE;
    HANDLE h = nullptr; IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtOpenFile", 6,
        (ULONG_PTR)&h, (ULONG_PTR)acc, (ULONG_PTR)&oa.oa, (ULONG_PTR)&iosb,
        (ULONG_PTR)(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE),
        (ULONG_PTR)opts);
    PrintStatus(st, "NtOpenFile");
    if (st==0 && h) {
        std::cout << "  hFile = 0x" << std::hex << (ULONG_PTR)h << std::dec << "\n";
        StoreH(r, 3, h);
    }
}

// 3) NtReadFile
static void h_Read(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) { std::cout << "  [!] handle yok\n"; return; }
    SIZE_T sz = (SIZE_T)ParseVal(r.size()>1?r[1]:"0x200", 0x200);
    if (sz > 0x10000) sz = 0x10000;
    std::vector<BYTE> buf(sz, 0);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtReadFile", 9,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)&iosb,
        (ULONG_PTR)buf.data(), (ULONG_PTR)sz, (ULONG_PTR)0, (ULONG_PTR)0);
    PrintStatus(st, "NtReadFile");
    if (st==0 || st==0x00000103 /*PENDING*/) {
        std::cout << "  okundu = 0x" << std::hex << iosb.Information << std::dec << "\n";
        PrintHexdump(buf.data(), iosb.Information, "Read");
    }
}

// 4) NtWriteFile
static void h_Write(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] handle, hex veri gerek\n"; return; }
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    auto d = HexToBytes(r[1]);
    if (d.empty()) { std::cout << "  [!] veri bos\n"; return; }
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtWriteFile", 9,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)&iosb,
        (ULONG_PTR)d.data(), (ULONG_PTR)d.size(), (ULONG_PTR)0, (ULONG_PTR)0);
    PrintStatus(st, "NtWriteFile");
    if (st==0) std::cout << "  yazildi = 0x" << std::hex << iosb.Information << std::dec << "\n";
}

// 5) NtClose (dosya icin)
static void h_Close(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    NTSTATUS st = Inv("NtClose", 1, (ULONG_PTR)h);
    PrintStatus(st, "NtClose");
    if (r[0].rfind("$in:",0)==0)
        ChainState::Instance().ReleaseHandle(r[0].substr(4), Gadget());
}

// 6) NtDeleteFile (yoldan direkt)
static void h_DeleteByPath(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtPath(r[0]));
    NTSTATUS st = Inv("NtDeleteFile", 1, (ULONG_PTR)&oa.oa);
    PrintStatus(st, "NtDeleteFile");
}

// 7) FILE_RENAME_INFORMATION ile tasima
static void h_Rename(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] handle, yeniYol gerek\n"; return; }
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    std::wstring w = ToNtPath(r[1]);
    size_t strBytes = w.size() * sizeof(wchar_t);
    size_t total = sizeof(ULONG) + sizeof(HANDLE) + sizeof(ULONG) + strBytes + sizeof(wchar_t);
    std::vector<BYTE> buf(total, 0);
    struct { BOOLEAN RepIfExists; HANDLE Root; ULONG FileNameLen; } hdr =
        { TRUE, nullptr, (ULONG)strBytes };
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    std::memcpy(buf.data() + sizeof(hdr), w.c_str(), strBytes);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtSetInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)buf.data(),
        (ULONG_PTR)buf.size(), (ULONG_PTR)FC_RenameInformation);
    PrintStatus(st, "NtSetInformationFile(Rename)");
}

// 8) Dispose ile silme (handle uzerinden)
static void h_DeleteByHandle(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    IO_STATUS_BLOCK iosb = {};
    BOOLEAN del = TRUE;
    NTSTATUS st = Inv("NtSetInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&del,
        (ULONG_PTR)sizeof(del), (ULONG_PTR)FC_DispositionInformation);
    PrintStatus(st, "NtSetInformationFile(Dispose)");
}

// 9) SetEndOfFile (dosya boyutunu ayarla)
static void h_SetEof(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    LARGE_INTEGER eof; eof.QuadPart = (LONGLONG)ParseVal(r[1]);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtSetInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&eof,
        (ULONG_PTR)sizeof(eof), (ULONG_PTR)FC_EndOfFileInformation);
    PrintStatus(st, "NtSetInformationFile(EOF)");
}

// 10) SetFilePosition
static void h_SetPos(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    LARGE_INTEGER pos; pos.QuadPart = (LONGLONG)ParseVal(r[1]);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtSetInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&pos,
        (ULONG_PTR)sizeof(pos), (ULONG_PTR)FC_PositionInformation);
    PrintStatus(st, "NtSetInformationFile(Position)");
}

// 11) QueryInfoFile Basic
static void h_QueryBasic(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    struct { LARGE_INTEGER Create, Access, Write, Change; ULONG Attr; } fbi = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtQueryInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&fbi, (ULONG_PTR)sizeof(fbi),
        (ULONG_PTR)FC_BasicInformation);
    PrintStatus(st, "QIF(Basic)");
    if (st==0) {
        std::cout << std::hex
            << "    CreateTime = 0x" << fbi.Create.QuadPart << "\n"
            << "    AccessTime = 0x" << fbi.Access.QuadPart << "\n"
            << "    WriteTime  = 0x" << fbi.Write.QuadPart  << "\n"
            << "    ChangeTime = 0x" << fbi.Change.QuadPart << "\n"
            << "    Attributes = 0x" << fbi.Attr << std::dec << "\n";
    }
}

// 12) QueryInfoFile Standard
static void h_QueryStd(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    struct { LARGE_INTEGER Alloc, Eof; ULONG Links; BOOLEAN Delete, Directory; } fsi = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtQueryInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&fsi, (ULONG_PTR)sizeof(fsi),
        (ULONG_PTR)FC_StandardInformation);
    PrintStatus(st, "QIF(Standard)");
    if (st==0) {
        std::cout << std::hex
            << "    Alloc = 0x" << fsi.Alloc.QuadPart << "\n"
            << "    EOF   = 0x" << fsi.Eof.QuadPart   << std::dec << "\n"
            << "    Links = " << fsi.Links << "\n"
            << "    DelPending = " << (int)fsi.Delete << "  Dir = " << (int)fsi.Directory << "\n";
    }
}

// 13) QueryInfoFile Name (handle'in isim yolu)
static void h_QueryName(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    BYTE buf[0x400] = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtQueryInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
        (ULONG_PTR)FC_NameInformation);
    PrintStatus(st, "QIF(Name)");
    if (st==0) {
        ULONG len = *(ULONG*)buf;
        std::wstring w((wchar_t*)(buf + 4), len / 2);
        std::cout << "    Name = " << WideToUtf8(w) << "\n";
    }
}

// 14) Generic QueryInformationFile
static void h_QueryGeneric(const std::vector<std::string>& r) {
    if (r.size() < 2) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    ULONG cls = (ULONG)ParseVal(r[1]);
    BYTE buf[0x400] = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtQueryInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
        (ULONG_PTR)cls);
    char lbl[32]; std::snprintf(lbl, sizeof(lbl), "QIF(class=%lu)", cls);
    PrintStatus(st, lbl);
    if (st==0) PrintHexdump(buf, iosb.Information, lbl);
}

// 15) QueryAttributesFile (yol uzerinden)
static void h_QueryAttr(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtPath(r[0]));
    struct { LARGE_INTEGER Create, Access, Write, Change; ULONG Attr; } fbi = {};
    NTSTATUS st = Inv("NtQueryAttributesFile", 2,
        (ULONG_PTR)&oa.oa, (ULONG_PTR)&fbi);
    PrintStatus(st, "NtQueryAttributesFile");
    if (st==0) std::cout << "    Attr = 0x" << std::hex << fbi.Attr << std::dec << "\n";
}

// 16) QueryFullAttributesFile (yol uzerinden + size)
static void h_QueryFullAttr(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtPath(r[0]));
    struct { LARGE_INTEGER Create, Access, Write, Change, Alloc, Eof; ULONG Attr, Rep; } fna = {};
    NTSTATUS st = Inv("NtQueryFullAttributesFile", 2,
        (ULONG_PTR)&oa.oa, (ULONG_PTR)&fna);
    PrintStatus(st, "NtQueryFullAttributesFile");
    if (st==0) {
        std::cout << std::hex
            << "    EOF   = 0x" << fna.Eof.QuadPart << std::dec << "\n"
            << "    Attr  = 0x" << std::hex << fna.Attr << std::dec << "\n";
    }
}

// 17) NtFlushBuffersFile
static void h_Flush(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtFlushBuffersFile", 2, (ULONG_PTR)h, (ULONG_PTR)&iosb);
    PrintStatus(st, "NtFlushBuffersFile");
}

// 18) NtLockFile
static void h_Lock(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    LARGE_INTEGER off; off.QuadPart = (LONGLONG)ParseVal(r.size()>1?r[1]:"0", 0);
    LARGE_INTEGER len; len.QuadPart = (LONGLONG)ParseVal(r.size()>2?r[2]:"0x100", 0x100);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtLockFile", 10,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)&iosb,
        (ULONG_PTR)&off, (ULONG_PTR)&len, (ULONG_PTR)0, (ULONG_PTR)TRUE, (ULONG_PTR)TRUE);
    PrintStatus(st, "NtLockFile");
}

// 19) NtUnlockFile
static void h_Unlock(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    LARGE_INTEGER off; off.QuadPart = (LONGLONG)ParseVal(r.size()>1?r[1]:"0", 0);
    LARGE_INTEGER len; len.QuadPart = (LONGLONG)ParseVal(r.size()>2?r[2]:"0x100", 0x100);
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtUnlockFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&off, (ULONG_PTR)&len, (ULONG_PTR)0);
    PrintStatus(st, "NtUnlockFile");
}

// 20) NtQueryDirectoryFile (listele)
static void h_Dir(const std::vector<std::string>& r) {
    if (r.empty()) { std::cout << "  [!] dizin yolu gerek\n"; return; }
    Oa oa; oa.Init(ToNtPath(r[0]));
    HANDLE h = nullptr; IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtOpenFile", 6,
        (ULONG_PTR)&h, (ULONG_PTR)(GENERIC_READ|SYNCHRONIZE),
        (ULONG_PTR)&oa.oa, (ULONG_PTR)&iosb,
        (ULONG_PTR)(FILE_SHARE_READ|FILE_SHARE_WRITE),
        (ULONG_PTR)(FILE_SYNCHRONOUS_IO_NONALERT|FILE_DIRECTORY_FILE));
    if (st != 0 || !h) { PrintStatus(st, "Dir: OpenFile"); return; }
    BYTE buf[0x1000];
    int shown = 0, cap = (int)ParseVal(r.size()>1?r[1]:"50", 50);
    while (shown < cap) {
        std::memset(buf, 0, sizeof(buf));
        IO_STATUS_BLOCK ds = {};
        st = Inv("NtQueryDirectoryFile", 11,
            (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0,
            (ULONG_PTR)&ds, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
            (ULONG_PTR)FC_DirectoryInformation, (ULONG_PTR)TRUE,
            (ULONG_PTR)0, (ULONG_PTR)(shown==0?TRUE:FALSE));
        if (st != 0) break;
        struct FDI {
            ULONG Next; ULONG FileIndex;
            LARGE_INTEGER Create, Access, Write, Change;
            LARGE_INTEGER Eof, Alloc;
            ULONG FileAttr; ULONG NameLen;
            wchar_t FileName[1];
        };
        FDI* e = (FDI*)buf;
        while (true) {
            std::wstring w(e->FileName, e->NameLen / 2);
            std::cout << "  " << (e->FileAttr & 0x10 ? "DIR  " : "     ")
                      << std::setw(10) << e->Eof.QuadPart << "  "
                      << WideToUtf8(w) << "\n";
            ++shown;
            if (!e->Next || shown >= cap) break;
            e = (FDI*)((BYTE*)e + e->Next);
        }
    }
    std::cout << "  [i] " << shown << " giris\n";
    Inv("NtClose", 1, (ULONG_PTR)h);
}

// 21) NtFsControlFile (FSCTL generic)
static void h_Fsctl(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] handle, fsctl gerek\n"; return; }
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    ULONG code = (ULONG)ParseVal(r[1]);
    auto inBuf = r.size() > 2 ? HexToBytes(r[2]) : std::vector<BYTE>{};
    BYTE outBuf[0x400] = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtFsControlFile", 10,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)&iosb,
        (ULONG_PTR)code, (ULONG_PTR)inBuf.data(), (ULONG_PTR)inBuf.size(),
        (ULONG_PTR)outBuf, (ULONG_PTR)sizeof(outBuf));
    PrintStatus(st, "NtFsControlFile");
    if (st==0 && iosb.Information) PrintHexdump(outBuf, iosb.Information, "FSCTL");
}

// 22) NtDeviceIoControlFile (IOCTL generic)
static void h_Ioctl(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] handle, ioctl gerek\n"; return; }
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    ULONG code = (ULONG)ParseVal(r[1]);
    auto inBuf = r.size() > 2 ? HexToBytes(r[2]) : std::vector<BYTE>{};
    BYTE outBuf[0x400] = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtDeviceIoControlFile", 10,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)&iosb,
        (ULONG_PTR)code, (ULONG_PTR)inBuf.data(), (ULONG_PTR)inBuf.size(),
        (ULONG_PTR)outBuf, (ULONG_PTR)sizeof(outBuf));
    PrintStatus(st, "NtDeviceIoControlFile");
    if (st==0 && iosb.Information) PrintHexdump(outBuf, iosb.Information, "IOCTL");
}

// 23) QueryVolumeInformation (FileFsAttribute - FS turu)
static void h_FsAttr(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    BYTE buf[0x200] = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtQueryVolumeInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf),
        (ULONG_PTR)FC_FsAttributeInformation);
    PrintStatus(st, "QVIF(FsAttribute)");
    if (st==0) {
        struct { ULONG Flags; ULONG MaxCompLen; ULONG FsNameLen; wchar_t FsName[1]; } *p =
            (decltype(p))buf;
        std::wstring w(p->FsName, p->FsNameLen / 2);
        std::cout << "    FS = " << WideToUtf8(w) << "  flags=0x" << std::hex << p->Flags << std::dec << "\n";
    }
}

// 24) QueryVolumeInformation (FileFsSize - disk kapasitesi)
static void h_FsSize(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    struct { LARGE_INTEGER Total, Avail; ULONG Sectors, Bytes; } fs = {};
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtQueryVolumeInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&fs, (ULONG_PTR)sizeof(fs),
        (ULONG_PTR)FC_FsSizeInformation);
    PrintStatus(st, "QVIF(FsSize)");
    if (st==0) {
        std::cout << "    Total  = " << fs.Total.QuadPart << " x cluster\n";
        std::cout << "    Avail  = " << fs.Avail.QuadPart << " x cluster\n";
        std::cout << "    SecPerClu = " << fs.Sectors << "  BytesPerSec = " << fs.Bytes << "\n";
    }
}

// 25) NtCancelIoFile
static void h_Cancel(const std::vector<std::string>& r) {
    if (r.empty()) return;
    HANDLE h = ResolveFileHandleInput(r[0]); if (!h) return;
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtCancelIoFile", 2, (ULONG_PTR)h, (ULONG_PTR)&iosb);
    PrintStatus(st, "NtCancelIoFile");
}

// 26) NtCreateNamedPipeFile
static void h_NamedPipe(const std::vector<std::string>& r) {
    if (r.empty()) return;
    std::string pipe = r[0];
    std::wstring w = L"\\??\\pipe\\" + Utf8ToWide(pipe);
    Oa oa; oa.Init(w);
    HANDLE h = nullptr; IO_STATUS_BLOCK iosb = {};
    LARGE_INTEGER timeout; timeout.QuadPart = -10000000LL;
    NTSTATUS st = Inv("NtCreateNamedPipeFile", 14,
        (ULONG_PTR)&h, (ULONG_PTR)(GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE),
        (ULONG_PTR)&oa.oa, (ULONG_PTR)&iosb,
        (ULONG_PTR)(FILE_SHARE_READ|FILE_SHARE_WRITE),
        (ULONG_PTR)FILE_CREATE, (ULONG_PTR)FILE_SYNCHRONOUS_IO_NONALERT,
        (ULONG_PTR)1 /*byte-type*/, (ULONG_PTR)1 /*byte-rd*/, (ULONG_PTR)0 /*queue*/,
        (ULONG_PTR)1 /*max-inst*/, (ULONG_PTR)0x1000, (ULONG_PTR)0x1000, (ULONG_PTR)&timeout);
    PrintStatus(st, "NtCreateNamedPipeFile");
    if (st==0 && h) {
        std::cout << "  pipe handle = 0x" << std::hex << (ULONG_PTR)h << std::dec << "\n";
        StoreH(r, 1, h);
    }
}

// ============================================================
// UST DUZEY YARDIMCILAR
// ============================================================
// 27) FILE COPY (yuksek seviye - arka planda open+read+write)
static void h_Copy(const std::vector<std::string>& r) {
    if (r.size() < 2) { std::cout << "  [!] src, dst gerek\n"; return; }
    // Kaynagi ac
    Oa oaS; oaS.Init(ToNtPath(r[0]));
    HANDLE hS = nullptr; IO_STATUS_BLOCK is = {};
    NTSTATUS st = Inv("NtOpenFile", 6, (ULONG_PTR)&hS, (ULONG_PTR)(GENERIC_READ|SYNCHRONIZE),
        (ULONG_PTR)&oaS.oa, (ULONG_PTR)&is, (ULONG_PTR)FILE_SHARE_READ,
        (ULONG_PTR)(FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE));
    if (st != 0) { PrintStatus(st, "Copy:OpenSrc"); return; }
    // Hedefi olustur
    Oa oaD; oaD.Init(ToNtPath(r[1]));
    HANDLE hD = nullptr; IO_STATUS_BLOCK id = {};
    st = Inv("NtCreateFile", 11,
        (ULONG_PTR)&hD, (ULONG_PTR)(GENERIC_WRITE|SYNCHRONIZE),
        (ULONG_PTR)&oaD.oa, (ULONG_PTR)&id,
        (ULONG_PTR)0, (ULONG_PTR)FILE_ATTRIBUTE_NORMAL,
        (ULONG_PTR)0, (ULONG_PTR)FILE_OVERWRITE_IF,
        (ULONG_PTR)(FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE),
        (ULONG_PTR)0, (ULONG_PTR)0);
    if (st != 0) { PrintStatus(st, "Copy:CreateDst"); Inv("NtClose",1,(ULONG_PTR)hS); return; }
    BYTE buf[0x4000];
    ULONGLONG total = 0;
    while (true) {
        IO_STATUS_BLOCK ir = {};
        st = Inv("NtReadFile", 9, (ULONG_PTR)hS, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0,
            (ULONG_PTR)&ir, (ULONG_PTR)buf, (ULONG_PTR)sizeof(buf), (ULONG_PTR)0, (ULONG_PTR)0);
        if (st != 0 || ir.Information == 0) break;
        IO_STATUS_BLOCK iw = {};
        NTSTATUS wst = Inv("NtWriteFile", 9, (ULONG_PTR)hD, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0,
            (ULONG_PTR)&iw, (ULONG_PTR)buf, (ULONG_PTR)ir.Information, (ULONG_PTR)0, (ULONG_PTR)0);
        if (wst != 0) { PrintStatus(wst, "Copy:Write"); break; }
        total += iw.Information;
    }
    std::cout << "  [+] kopyalandi: " << total << " byte\n";
    Inv("NtClose", 1, (ULONG_PTR)hS); Inv("NtClose", 1, (ULONG_PTR)hD);
}

// 28) SECURE DELETE (ustune sifir yaz + sil)
static void h_SecureDelete(const std::vector<std::string>& r) {
    if (r.empty()) return;
    Oa oa; oa.Init(ToNtPath(r[0]));
    HANDLE h = nullptr; IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Inv("NtCreateFile", 11,
        (ULONG_PTR)&h, (ULONG_PTR)(GENERIC_WRITE|SYNCHRONIZE|DELETE),
        (ULONG_PTR)&oa.oa, (ULONG_PTR)&iosb,
        (ULONG_PTR)0, (ULONG_PTR)FILE_ATTRIBUTE_NORMAL,
        (ULONG_PTR)0, (ULONG_PTR)FILE_OPEN,
        (ULONG_PTR)(FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE),
        (ULONG_PTR)0, (ULONG_PTR)0);
    if (st != 0) { PrintStatus(st, "SecDel:Open"); return; }
    // Boyutu al
    struct { LARGE_INTEGER Alloc, Eof; ULONG Links; BOOLEAN Delete, Directory; } fsi = {};
    Inv("NtQueryInformationFile", 5, (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&fsi,
        (ULONG_PTR)sizeof(fsi), (ULONG_PTR)FC_StandardInformation);
    ULONGLONG left = fsi.Eof.QuadPart;
    LARGE_INTEGER pos; pos.QuadPart = 0;
    Inv("NtSetInformationFile", 5, (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&pos,
        (ULONG_PTR)sizeof(pos), (ULONG_PTR)FC_PositionInformation);
    BYTE zeros[0x1000] = {};
    while (left) {
        SIZE_T chunk = left > sizeof(zeros) ? sizeof(zeros) : (SIZE_T)left;
        IO_STATUS_BLOCK iw = {};
        Inv("NtWriteFile", 9, (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)0, (ULONG_PTR)0,
            (ULONG_PTR)&iw, (ULONG_PTR)zeros, (ULONG_PTR)chunk, (ULONG_PTR)0, (ULONG_PTR)0);
        left -= iw.Information;
        if (iw.Information == 0) break;
    }
    BOOLEAN del = TRUE;
    st = Inv("NtSetInformationFile", 5, (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&del,
        (ULONG_PTR)sizeof(del), (ULONG_PTR)FC_DispositionInformation);
    PrintStatus(st, "SecDel:Dispose");
    Inv("NtClose", 1, (ULONG_PTR)h);
}

// ============================================================
void Dispatch(Menu* /*menu*/, const std::string& api,
              const std::vector<std::string>& r) {
    if      (api == "CUSTOM_FX_CREATE")       h_Create(r);
    else if (api == "CUSTOM_FX_OPEN")         h_Open(r);
    else if (api == "CUSTOM_FX_READ")         h_Read(r);
    else if (api == "CUSTOM_FX_WRITE")        h_Write(r);
    else if (api == "CUSTOM_FX_CLOSE")        h_Close(r);
    else if (api == "CUSTOM_FX_DELETE_PATH")  h_DeleteByPath(r);
    else if (api == "CUSTOM_FX_DELETE_H")     h_DeleteByHandle(r);
    else if (api == "CUSTOM_FX_RENAME")       h_Rename(r);
    else if (api == "CUSTOM_FX_SET_EOF")      h_SetEof(r);
    else if (api == "CUSTOM_FX_SET_POS")      h_SetPos(r);
    else if (api == "CUSTOM_FX_Q_BASIC")      h_QueryBasic(r);
    else if (api == "CUSTOM_FX_Q_STD")        h_QueryStd(r);
    else if (api == "CUSTOM_FX_Q_NAME")       h_QueryName(r);
    else if (api == "CUSTOM_FX_Q_GENERIC")    h_QueryGeneric(r);
    else if (api == "CUSTOM_FX_Q_ATTR")       h_QueryAttr(r);
    else if (api == "CUSTOM_FX_Q_FULL_ATTR")  h_QueryFullAttr(r);
    else if (api == "CUSTOM_FX_FLUSH")        h_Flush(r);
    else if (api == "CUSTOM_FX_LOCK")         h_Lock(r);
    else if (api == "CUSTOM_FX_UNLOCK")       h_Unlock(r);
    else if (api == "CUSTOM_FX_DIR")          h_Dir(r);
    else if (api == "CUSTOM_FX_FSCTL")        h_Fsctl(r);
    else if (api == "CUSTOM_FX_IOCTL")        h_Ioctl(r);
    else if (api == "CUSTOM_FX_FS_ATTR")      h_FsAttr(r);
    else if (api == "CUSTOM_FX_FS_SIZE")      h_FsSize(r);
    else if (api == "CUSTOM_FX_CANCEL")       h_Cancel(r);
    else if (api == "CUSTOM_FX_PIPE")         h_NamedPipe(r);
    else if (api == "CUSTOM_FX_COPY")         h_Copy(r);
    else if (api == "CUSTOM_FX_SECURE_DEL")   h_SecureDelete(r);
    else std::cout << "  [!] Bilinmeyen file handler: " << api << "\n";
}

} // namespace
