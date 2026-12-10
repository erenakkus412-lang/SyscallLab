#pragma once
#include "NtTypes.hpp"
#include "NtHelpers.hpp"
#include "SyscallResolver.hpp"
#include "IndirectSyscall.hpp"
#include "StackSpoofer.hpp"
#include "CETEnumSpoofer.hpp"
#include <cstdarg>

namespace SyscallLab::Nt {

// ============================================================
// Ortak çağrı dispatcher
// ============================================================
inline NTSTATUS Call(int mode, const char* name, DWORD argc, ...) {
    DWORD ssn = SyscallResolver::Instance().Resolve(name);
    PVOID g   = SyscallResolver::Instance().GetSyscallGadget();
    if (!ssn || !g) return (NTSTATUS)0xC0000139;
    va_list ap; va_start(ap, argc);
    ULONG_PTR v[11] = {};
    for (DWORD i = 0; i < argc && i < 11; ++i) v[i] = va_arg(ap, ULONG_PTR);
    va_end(ap);
    if (mode == 1)
        return StackSpoofer::Invoke(ssn, g, argc, v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8],v[9],v[10]);
    if (mode == 2)
        return CETEnum::Invoke(ssn, g, argc, v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8],v[9],v[10]);
    return IndirectSyscall::Invoke(ssn, g, argc, v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8],v[9],v[10]);
}

// ============================================================
// 📁 DOSYA (12)
// ============================================================
inline NTSTATUS CreateFile(const wchar_t* path, ACCESS_MASK access, ULONG share,
                           ULONG disp, ULONG opts, HANDLE* out, int mode = 2) {
    ObjArena a; if (!MakeObjectArena(&a, path)) return (NTSTATUS)0xC0000034;
    IO_STATUS_BLOCK iosb = {};
    return Call(mode, "NtCreateFile", 11,
        (ULONG_PTR)out, (ULONG_PTR)access, (ULONG_PTR)&a.Oa, (ULONG_PTR)&iosb,
        0, 0, share, disp, opts, 0, 0);
}

inline NTSTATUS ReadFile(HANDLE h, PVOID buf, ULONG len, LARGE_INTEGER* off,
                         ULONG* read, int mode = 2) {
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Call(mode, "NtReadFile", 9,
        (ULONG_PTR)h, 0, 0, 0, (ULONG_PTR)&iosb,
        (ULONG_PTR)buf, (ULONG_PTR)len, (ULONG_PTR)off, 0);
    if (read) *read = (ULONG)iosb.Information;
    return st;
}

inline NTSTATUS WriteFile(HANDLE h, PVOID buf, ULONG len, LARGE_INTEGER* off,
                          ULONG* written, int mode = 2) {
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Call(mode, "NtWriteFile", 9,
        (ULONG_PTR)h, 0, 0, 0, (ULONG_PTR)&iosb,
        (ULONG_PTR)buf, (ULONG_PTR)len, (ULONG_PTR)off, 0);
    if (written) *written = (ULONG)iosb.Information;
    return st;
}

inline NTSTATUS DeleteFile(const wchar_t* path, int mode = 2) {
    ObjArena a; if (!MakeObjectArena(&a, path)) return (NTSTATUS)0xC0000034;
    return Call(mode, "NtDeleteFile", 1, (ULONG_PTR)&a.Oa);
}

inline NTSTATUS MoveFile(const wchar_t* from, const wchar_t* to, BOOLEAN replace, int mode = 2) {
    HANDLE hFile = nullptr;
    NTSTATUS st = CreateFile(from, DELETE | SYNCHRONIZE, NT_FILE_SHARE_READ|NT_FILE_SHARE_WRITE|NT_FILE_SHARE_DELETE,
                             NT_FILE_OPEN, NT_FILE_SYNCHRONOUS_IO_NONALERT, &hFile, mode);
    if (st) return st;
    // FILE_RENAME_INFORMATION hazırla
    SIZE_T toLen = wcslen(to) * sizeof(wchar_t);
    SIZE_T total = sizeof(FILE_RENAME_INFORMATION) + toLen;
    auto* ri = (PFILE_RENAME_INFORMATION)AllocNtBuffer(total);
    ri->ReplaceIfExists = replace;
    ri->RootDirectory = nullptr;
    ri->FileNameLength = (ULONG)toLen;
    memcpy(ri->FileName, to, toLen);
    IO_STATUS_BLOCK iosb = {};
    st = Call(mode, "NtSetInformationFile", 5,
        (ULONG_PTR)hFile, (ULONG_PTR)&iosb, (ULONG_PTR)ri,
        (ULONG_PTR)total, (ULONG_PTR)NT_FILE_RENAME_INFORMATION);
    FreeNtBuffer(ri);
    Call(mode, "NtClose", 1, (ULONG_PTR)hFile);
    return st;
}

inline NTSTATUS CopyFile(const wchar_t* from, const wchar_t* to, BOOLEAN failIfExists, int mode = 2) {
    HANDLE hIn = nullptr, hOut = nullptr;
    NTSTATUS st = CreateFile(from, GENERIC_READ, NT_FILE_SHARE_READ,
                             NT_FILE_OPEN, NT_FILE_SYNCHRONOUS_IO_NONALERT, &hIn, mode);
    if (st) return st;
    st = CreateFile(to, GENERIC_WRITE, 0,
                    failIfExists ? NT_FILE_CREATE : NT_FILE_OVERWRITE_IF,
                    NT_FILE_SYNCHRONOUS_IO_NONALERT, &hOut, mode);
    if (st) { Call(mode, "NtClose", 1, (ULONG_PTR)hIn); return st; }
    BYTE buf[64 * 1024]; LARGE_INTEGER off = {}; ULONG rd;
    while ((st = ReadFile(hIn, buf, sizeof(buf), &off, &rd, mode)) == 0 && rd) {
        st = WriteFile(hOut, buf, rd, &off, nullptr, mode);
        if (st) break;
    }
    Call(mode, "NtClose", 1, (ULONG_PTR)hIn);
    Call(mode, "NtClose", 1, (ULONG_PTR)hOut);
    return st;
}

inline NTSTATUS CreateDirectory(const wchar_t* path, int mode = 2) {
    ObjArena a; if (!MakeObjectArena(&a, path)) return (NTSTATUS)0xC0000034;
    IO_STATUS_BLOCK iosb = {};
    HANDLE h = nullptr;
    return Call(mode, "NtCreateFile", 11,
        (ULONG_PTR)&h, (ULONG_PTR)FILE_LIST_DIRECTORY, (ULONG_PTR)&a.Oa, (ULONG_PTR)&iosb,
        0, (ULONG_PTR)FILE_ATTRIBUTE_DIRECTORY,
        (ULONG_PTR)(NT_FILE_SHARE_READ|NT_FILE_SHARE_WRITE|NT_FILE_SHARE_DELETE),
        (ULONG_PTR)NT_FILE_CREATE, (ULONG_PTR)(NT_FILE_DIRECTORY_FILE|NT_FILE_SYNCHRONOUS_IO_NONALERT), 0, 0);
}

inline NTSTATUS RemoveDirectory(const wchar_t* path, int mode = 2) {
    HANDLE h = nullptr;
    NTSTATUS st = CreateFile(path, DELETE, NT_FILE_SHARE_READ|NT_FILE_SHARE_WRITE|NT_FILE_SHARE_DELETE,
                             NT_FILE_OPEN, NT_FILE_SYNCHRONOUS_IO_NONALERT|NT_FILE_DIRECTORY_FILE, &h, mode);
    if (st) return st;
    FILE_DISPOSITION_INFORMATION di = { TRUE };
    IO_STATUS_BLOCK iosb = {};
    st = Call(mode, "NtSetInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&di,
        (ULONG_PTR)sizeof(di), (ULONG_PTR)NT_FILE_DISPOSITION_INFORMATION);
    Call(mode, "NtClose", 1, (ULONG_PTR)h);
    return st;
}

inline NTSTATUS GetFileAttributes(const wchar_t* path, ULONG* attrs, int mode = 2) {
    HANDLE h = nullptr;
    NTSTATUS st = CreateFile(path, FILE_READ_ATTRIBUTES, NT_FILE_SHARE_READ|NT_FILE_SHARE_WRITE|NT_FILE_SHARE_DELETE,
                             NT_FILE_OPEN, NT_FILE_SYNCHRONOUS_IO_NONALERT, &h, mode);
    if (st) return st;
    FILE_BASIC_INFORMATION fbi = {};
    IO_STATUS_BLOCK iosb = {};
    st = Call(mode, "NtQueryInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&fbi,
        (ULONG_PTR)sizeof(fbi), (ULONG_PTR)NT_FILE_BASIC_INFORMATION);
    if (!st && attrs) *attrs = fbi.FileAttributes;
    Call(mode, "NtClose", 1, (ULONG_PTR)h);
    return st;
}

inline NTSTATUS SetFileAttributes(const wchar_t* path, ULONG attrs, int mode = 2) {
    HANDLE h = nullptr;
    NTSTATUS st = CreateFile(path, FILE_WRITE_ATTRIBUTES, NT_FILE_SHARE_READ|NT_FILE_SHARE_WRITE|NT_FILE_SHARE_DELETE,
                             NT_FILE_OPEN, NT_FILE_SYNCHRONOUS_IO_NONALERT, &h, mode);
    if (st) return st;
    FILE_BASIC_INFORMATION fbi = {}; fbi.FileAttributes = attrs;
    IO_STATUS_BLOCK iosb = {};
    st = Call(mode, "NtSetInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&fbi,
        (ULONG_PTR)sizeof(fbi), (ULONG_PTR)NT_FILE_BASIC_INFORMATION);
    Call(mode, "NtClose", 1, (ULONG_PTR)h);
    return st;
}

inline NTSTATUS FindFirstFile(const wchar_t* pattern, PVOID* buffer, ULONG bufSize, int mode = 2) {
    HANDLE h = nullptr;
    ObjArena a; if (!MakeObjectArena(&a, pattern)) return (NTSTATUS)0xC0000034;
    IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Call(mode, "NtCreateFile", 11,
        (ULONG_PTR)&h, (ULONG_PTR)FILE_LIST_DIRECTORY, (ULONG_PTR)&a.Oa, (ULONG_PTR)&iosb,
        0, (ULONG_PTR)FILE_ATTRIBUTE_DIRECTORY,
        (ULONG_PTR)(NT_FILE_SHARE_READ|NT_FILE_SHARE_WRITE|NT_FILE_SHARE_DELETE),
        (ULONG_PTR)NT_FILE_OPEN, (ULONG_PTR)(NT_FILE_DIRECTORY_FILE|NT_FILE_SYNCHRONOUS_IO_NONALERT), 0, 0);
    if (st) return st;
    *buffer = AllocNtBuffer(bufSize);
    st = Call(mode, "NtQueryDirectoryFile", 10,
        (ULONG_PTR)h, 0, 0, 0, (ULONG_PTR)&iosb,
        (ULONG_PTR)*buffer, (ULONG_PTR)bufSize, (ULONG_PTR)1, (ULONG_PTR)0, (ULONG_PTR)0);
    Call(mode, "NtClose", 1, (ULONG_PTR)h);
    return st;
}

inline NTSTATUS GetFileSize(HANDLE h, ULONGLONG* size, int mode = 2) {
    FILE_STANDARD_INFORMATION fsi = {}; IO_STATUS_BLOCK iosb = {};
    NTSTATUS st = Call(mode, "NtQueryInformationFile", 5,
        (ULONG_PTR)h, (ULONG_PTR)&iosb, (ULONG_PTR)&fsi,
        (ULONG_PTR)sizeof(fsi), (ULONG_PTR)NT_FILE_STANDARD_INFORMATION);
    if (!st && size) *size = (ULONGLONG)fsi.EndOfFile.QuadPart;
    return st;
}

// ============================================================
// ⚙️ SÜREÇ (10)
// ============================================================
inline NTSTATUS OpenProcess(DWORD pid, ACCESS_MASK access, HANDLE* out, int mode = 2) {
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)pid, nullptr };
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtOpenProcess", 4, (ULONG_PTR)out, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
}

inline NTSTATUS TerminateProcess(HANDLE h, NTSTATUS exitCode, int mode = 2) {
    return Call(mode, "NtTerminateProcess", 2, (ULONG_PTR)h, (ULONG_PTR)exitCode);
}

inline NTSTATUS GetExitCodeProcess(HANDLE h, DWORD* code, int mode = 2) {
    PROCESS_BASIC_INFORMATION pbi = {}; ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)&pbi, (ULONG_PTR)sizeof(pbi), (ULONG_PTR)&ret);
    if (!st && code) *code = (DWORD)(ULONG_PTR)pbi.ExitStatus;
    return st;
}

inline NTSTATUS GetProcessId(HANDLE h, DWORD* pid, int mode = 2) {
    ULONG_PTR id = 0; ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)&id, (ULONG_PTR)sizeof(id), (ULONG_PTR)&ret);
    if (!st && pid) *pid = (DWORD)id;
    return st;
}

inline NTSTATUS GetProcessTimes(HANDLE h, LARGE_INTEGER* c, LARGE_INTEGER* e,
                                LARGE_INTEGER* k, LARGE_INTEGER* u, int mode = 2) {
    struct T { LARGE_INTEGER c,e,k,u; } t = {}; ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)NT_PROCESS_TIMES, (ULONG_PTR)&t, (ULONG_PTR)sizeof(t), (ULONG_PTR)&ret);
    if (!st) { if (c)*c=t.c; if (e)*e=t.e; if (k)*k=t.k; if (u)*u=t.u; }
    return st;
}

inline NTSTATUS GetProcessMemoryInfo(HANDLE h, SIZE_T* ws, SIZE_T* pb, int mode = 2) {
    struct VM { SIZE_T peakVirt, pageFault, peakWs, ws, pageFile, peakPageFile, pageFault2,
                peakPageFile2, privatePages, peakPrivate, virtualSize, peakVirtual; } vm = {}; ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationProcess", 5,
        (ULONG_PTR)h, (ULONG_PTR)NT_PROCESS_VM_COUNTERS, (ULONG_PTR)&vm, (ULONG_PTR)sizeof(vm), (ULONG_PTR)&ret);
    if (!st) { if (ws)*ws=vm.ws; if (pb)*pb=vm.privatePages; }
    return st;
}

inline NTSTATUS SuspendProcess(HANDLE h, int mode = 2) {
    return Call(mode, "NtSuspendProcess", 1, (ULONG_PTR)h);
}
inline NTSTATUS ResumeProcess(HANDLE h, int mode = 2) {
    return Call(mode, "NtResumeProcess", 1, (ULONG_PTR)h);
}
inline NTSTATUS GetCurrentProcessId(DWORD* pid, int mode = 2) {
    return GetProcessId((HANDLE)-1, pid, mode);
}
inline NTSTATUS EnumProcesses(DWORD* pids, ULONG maxPids, ULONG* count, int mode = 2) {
    ULONG size = 0x40000; PVOID buf = AllocNtBuffer(size); ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQuerySystemInformation", 4,
        (ULONG_PTR)5 /*SystemProcessInformation*/, (ULONG_PTR)buf, (ULONG_PTR)size, (ULONG_PTR)&ret);
    if (st) { FreeNtBuffer(buf); return st; }
    ULONG n = 0; BYTE* p = (BYTE*)buf;
    while (true) {
        if (n >= maxPids) break;
        pids[n++] = (DWORD)(ULONG_PTR)((SYSTEM_PROCESS_INFORMATION*)p)->UniqueProcessId;
        ULONG next = ((SYSTEM_PROCESS_INFORMATION*)p)->NextEntryOffset;
        if (!next) break;
        p += next;
    }
    *count = n; FreeNtBuffer(buf); return 0;
}

// ============================================================
// 🧵 THREAD (10)
// ============================================================
inline NTSTATUS CreateThread(PVOID start, PVOID arg, HANDLE proc, HANDLE* out,
                             ULONG flags = 0, int mode = 2) {
    return Call(mode, "NtCreateThreadEx", 11,
        (ULONG_PTR)out, (ULONG_PTR)THREAD_ALL_ACCESS, 0, (ULONG_PTR)proc,
        (ULONG_PTR)start, (ULONG_PTR)arg, (ULONG_PTR)flags,
        0, 0, 0, 0);
}

inline NTSTATUS OpenThread(DWORD tid, ACCESS_MASK access, HANDLE* out, int mode = 2) {
    CLIENT_ID cid = { nullptr, (HANDLE)(ULONG_PTR)tid };
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtOpenThread", 4, (ULONG_PTR)out, (ULONG_PTR)access, (ULONG_PTR)&oa, (ULONG_PTR)&cid);
}

inline NTSTATUS TerminateThread(HANDLE h, NTSTATUS code, int mode = 2) {
    return Call(mode, "NtTerminateThread", 2, (ULONG_PTR)h, (ULONG_PTR)code);
}
inline NTSTATUS SuspendThread(HANDLE h, ULONG* prev, int mode = 2) {
    return Call(mode, "NtSuspendThread", 2, (ULONG_PTR)h, (ULONG_PTR)prev);
}
inline NTSTATUS ResumeThread(HANDLE h, ULONG* prev, int mode = 2) {
    return Call(mode, "NtResumeThread", 2, (ULONG_PTR)h, (ULONG_PTR)prev);
}
inline NTSTATUS GetThreadContext(HANDLE h, CONTEXT* ctx, int mode = 2) {
    return Call(mode, "NtGetContextThread", 2, (ULONG_PTR)h, (ULONG_PTR)ctx);
}
inline NTSTATUS SetThreadContext(HANDLE h, CONTEXT* ctx, int mode = 2) {
    return Call(mode, "NtSetContextThread", 2, (ULONG_PTR)h, (ULONG_PTR)ctx);
}
inline NTSTATUS GetThreadId(HANDLE h, DWORD* tid, int mode = 2) {
    ULONG_PTR id = 0; ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationThread", 5,
        (ULONG_PTR)h, (ULONG_PTR)0, (ULONG_PTR)&id, (ULONG_PTR)sizeof(id), (ULONG_PTR)&ret);
    if (!st && tid) *tid = (DWORD)id;
    return st;
}
inline NTSTATUS GetThreadTimes(HANDLE h, LARGE_INTEGER* c, LARGE_INTEGER* e,
                               LARGE_INTEGER* k, LARGE_INTEGER* u, int mode = 2) {
    struct T { LARGE_INTEGER c,e,k,u; } t = {}; ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationThread", 5,
        (ULONG_PTR)h, (ULONG_PTR)NT_THREAD_TIMES, (ULONG_PTR)&t, (ULONG_PTR)sizeof(t), (ULONG_PTR)&ret);
    if (!st) { if (c)*c=t.c; if (e)*e=t.e; if (k)*k=t.k; if (u)*u=t.u; }
    return st;
}
inline NTSTATUS GetCurrentThreadId(DWORD* tid, int mode = 2) {
    return GetThreadId((HANDLE)-2, tid, mode);
}

// ============================================================
// 🗄️ REGISTRY (12)
// ============================================================
inline NTSTATUS RegOpenKey(HKEY root, const wchar_t* sub, REGSAM access, PHANDLE out, int mode = 2) {
    ObjArena a; if (!MakeObjectArena(&a, sub, true, root)) return (NTSTATUS)0xC0000034;
    return Call(mode, "NtOpenKey", 3, (ULONG_PTR)out, (ULONG_PTR)access, (ULONG_PTR)&a.Oa);
}

inline NTSTATUS RegCreateKey(HKEY root, const wchar_t* sub, REGSAM access, PHANDLE out,
                              ULONG* disp, int mode = 2) {
    ObjArena a; if (!MakeObjectArena(&a, sub, true, root)) return (NTSTATUS)0xC0000034;
    return Call(mode, "NtCreateKey", 7,
        (ULONG_PTR)out, (ULONG_PTR)access, (ULONG_PTR)&a.Oa, 0,
        (ULONG_PTR)0, (ULONG_PTR)disp, 0);
}

inline NTSTATUS RegCloseKey(HANDLE h, int mode = 2) {
    return Call(mode, "NtClose", 1, (ULONG_PTR)h);
}

inline NTSTATUS RegSetValue(HANDLE key, const wchar_t* valueName, ULONG type,
                            PVOID data, ULONG dataSize, int mode = 2) {
    UNICODE_STRING vn; InitUnicodeString(&vn, valueName);
    NTSTATUS st = Call(mode, "NtSetValueKey", 6,
        (ULONG_PTR)key, (ULONG_PTR)&vn, 0, (ULONG_PTR)type, (ULONG_PTR)data, (ULONG_PTR)dataSize);
    FreeUnicodeString(&vn);
    return st;
}

inline NTSTATUS RegQueryValue(HANDLE key, const wchar_t* valueName, PVOID data,
                              ULONG dataSize, ULONG* retLen, int mode = 2) {
    UNICODE_STRING vn; InitUnicodeString(&vn, valueName);
    PVOID info = AllocNtBuffer(dataSize + sizeof(KEY_VALUE_FULL_INFORMATION) + 64);
    NTSTATUS st = Call(mode, "NtQueryValueKey", 6,
        (ULONG_PTR)key, (ULONG_PTR)&vn, (ULONG_PTR)NT_KEY_VALUE_FULL_INFORMATION,
        (ULONG_PTR)info, (ULONG_PTR)(dataSize + sizeof(KEY_VALUE_FULL_INFORMATION) + 64), (ULONG_PTR)retLen);
    if (!st) {
        auto* kvfi = (PKEY_VALUE_FULL_INFORMATION)info;
        if (kvfi->DataLength && data)
            memcpy(data, (BYTE*)info + kvfi->DataOffset, kvfi->DataLength);
    }
    FreeNtBuffer(info); FreeUnicodeString(&vn);
    return st;
}

inline NTSTATUS RegDeleteKey(HKEY root, const wchar_t* sub, int mode = 2) {
    ObjArena a; if (!MakeObjectArena(&a, sub, true, root)) return (NTSTATUS)0xC0000034;
    HANDLE k = nullptr;
    NTSTATUS st = Call(mode, "NtOpenKey", 3, (ULONG_PTR)&k, (ULONG_PTR)DELETE, (ULONG_PTR)&a.Oa);
    if (st) return st;
    st = Call(mode, "NtDeleteKey", 1, (ULONG_PTR)k);
    Call(mode, "NtClose", 1, (ULONG_PTR)k);
    return st;
}

inline NTSTATUS RegDeleteValue(HANDLE key, const wchar_t* valueName, int mode = 2) {
    UNICODE_STRING vn; InitUnicodeString(&vn, valueName);
    NTSTATUS st = Call(mode, "NtDeleteValueKey", 2, (ULONG_PTR)key, (ULONG_PTR)&vn);
    FreeUnicodeString(&vn);
    return st;
}

inline NTSTATUS RegEnumKey(HANDLE key, ULONG index, wchar_t* name, ULONG maxName, int mode = 2) {
    PVOID info = AllocNtBuffer(512); ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtEnumerateKey", 6,
        (ULONG_PTR)key, (ULONG_PTR)index, (ULONG_PTR)NT_KEY_BASIC_INFORMATION,
        (ULONG_PTR)info, (ULONG_PTR)512, (ULONG_PTR)&ret);
    if (!st) {
        auto* kbi = (PKEY_BASIC_INFORMATION)info;
        if (name && maxName) {
            ULONG len = kbi->NameLength / sizeof(wchar_t);
            if (len >= maxName) len = maxName - 1;
            wcsncpy(name, kbi->Name, len); name[len] = 0;
        }
    }
    FreeNtBuffer(info); return st;
}

inline NTSTATUS RegEnumValue(HANDLE key, ULONG index, wchar_t* name, ULONG maxName,
                             ULONG* type, int mode = 2) {
    PVOID info = AllocNtBuffer(1024); ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtEnumerateValueKey", 6,
        (ULONG_PTR)key, (ULONG_PTR)index, (ULONG_PTR)NT_KEY_VALUE_BASIC_INFORMATION,
        (ULONG_PTR)info, (ULONG_PTR)1024, (ULONG_PTR)&ret);
    if (!st) {
        auto* kvbi = (PKEY_VALUE_BASIC_INFORMATION)info;
        if (name && maxName) {
            ULONG len = kvbi->NameLength / sizeof(wchar_t);
            if (len >= maxName) len = maxName - 1;
            wcsncpy(name, kvbi->Name, len); name[len] = 0;
        }
        if (type) *type = kvbi->Type;
    }
    FreeNtBuffer(info); return st;
}

inline NTSTATUS RegFlushKey(HANDLE key, int mode = 2) {
    return Call(mode, "NtFlushKey", 1, (ULONG_PTR)key);
}

inline NTSTATUS RegQueryInfoKey(HANDLE key, ULONG* subkeys, ULONG* values, int mode = 2) {
    PVOID info = AllocNtBuffer(512); ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryKey", 5,
        (ULONG_PTR)key, (ULONG_PTR)NT_KEY_FULL_INFORMATION,
        (ULONG_PTR)info, (ULONG_PTR)512, (ULONG_PTR)&ret);
    if (!st) {
        auto* kfi = (PKEY_FULL_INFORMATION)info;
        if (subkeys) *subkeys = kfi->SubKeys;
        if (values)  *values  = kfi->Values;
    }
    FreeNtBuffer(info); return st;
}

inline NTSTATUS RegSaveKey(HANDLE key, const wchar_t* file, int mode = 2) {
    ObjArena a; if (!MakeObjectArena(&a, file)) return (NTSTATUS)0xC0000034;
    return Call(mode, "NtSaveKey", 2, (ULONG_PTR)key, (ULONG_PTR)&a.Oa);
}

// ============================================================
// 🔒 SENKRONİZASYON (10)
// ============================================================
inline NTSTATUS CreateEvent(BOOLEAN manual, BOOLEAN state, HANDLE* out, int mode = 2) {
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtCreateEvent", 5,
        (ULONG_PTR)out, (ULONG_PTR)EVENT_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)(manual ? 1 : 0), (ULONG_PTR)state);
}
inline NTSTATUS SetEvent(HANDLE h, LONG* prev, int mode = 2) {
    return Call(mode, "NtSetEvent", 2, (ULONG_PTR)h, (ULONG_PTR)prev);
}
inline NTSTATUS ResetEvent(HANDLE h, LONG* prev, int mode = 2) {
    return Call(mode, "NtResetEvent", 2, (ULONG_PTR)h, (ULONG_PTR)prev);
}
inline NTSTATUS CreateMutex(BOOLEAN owner, HANDLE* out, int mode = 2) {
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtCreateMutant", 4,
        (ULONG_PTR)out, (ULONG_PTR)MUTANT_ALL_ACCESS, (ULONG_PTR)&oa, (ULONG_PTR)owner);
}
inline NTSTATUS ReleaseMutex(HANDLE h, LONG* prev, int mode = 2) {
    return Call(mode, "NtReleaseMutant", 2, (ULONG_PTR)h, (ULONG_PTR)prev);
}
inline NTSTATUS CreateSemaphore(LONG initial, LONG max, HANDLE* out, int mode = 2) {
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtCreateSemaphore", 5,
        (ULONG_PTR)out, (ULONG_PTR)SEMAPHORE_ALL_ACCESS, (ULONG_PTR)&oa,
        (ULONG_PTR)initial, (ULONG_PTR)max);
}
inline NTSTATUS ReleaseSemaphore(HANDLE h, LONG count, LONG* prev, int mode = 2) {
    return Call(mode, "NtReleaseSemaphore", 3, (ULONG_PTR)h, (ULONG_PTR)count, (ULONG_PTR)prev);
}
inline NTSTATUS WaitForSingleObject(HANDLE h, BOOLEAN alert, LARGE_INTEGER* timeout, int mode = 2) {
    return Call(mode, "NtWaitForSingleObject", 3,
        (ULONG_PTR)h, (ULONG_PTR)alert, (ULONG_PTR)timeout);
}
inline NTSTATUS WaitForMultipleObjects(ULONG count, HANDLE* handles, BOOLEAN waitAll,
                                       BOOLEAN alert, LARGE_INTEGER* timeout, int mode = 2) {
    return Call(mode, "NtWaitForMultipleObjects", 5,
        (ULONG_PTR)count, (ULONG_PTR)handles, (ULONG_PTR)(waitAll ? 1 : 0),
        (ULONG_PTR)alert, (ULONG_PTR)timeout);
}
inline NTSTATUS CreateTimer(ULONG type, HANDLE* out, int mode = 2) {
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtCreateTimer", 4,
        (ULONG_PTR)out, (ULONG_PTR)TIMER_ALL_ACCESS, (ULONG_PTR)&oa, (ULONG_PTR)type);
}

// ============================================================
// 💾 BELLEK (10)
// ============================================================
inline NTSTATUS VirtualAlloc(HANDLE proc, PVOID* base, SIZE_T size, ULONG type,
                              ULONG protect, int mode = 2) {
    return Call(mode, "NtAllocateVirtualMemory", 6,
        (ULONG_PTR)proc, (ULONG_PTR)base, 0, (ULONG_PTR)&size,
        (ULONG_PTR)type, (ULONG_PTR)protect);
}
inline NTSTATUS VirtualFree(HANDLE proc, PVOID* base, SIZE_T size, ULONG type, int mode = 2) {
    return Call(mode, "NtFreeVirtualMemory", 4,
        (ULONG_PTR)proc, (ULONG_PTR)base, (ULONG_PTR)&size, (ULONG_PTR)type);
}
inline NTSTATUS VirtualProtect(HANDLE proc, PVOID* base, SIZE_T size, ULONG newProt,
                                ULONG* oldProt, int mode = 2) {
    return Call(mode, "NtProtectVirtualMemory", 5,
        (ULONG_PTR)proc, (ULONG_PTR)base, (ULONG_PTR)&size,
        (ULONG_PTR)newProt, (ULONG_PTR)oldProt);
}
inline NTSTATUS ReadProcessMemory(HANDLE proc, PVOID addr, PVOID buf,
                                   SIZE_T size, SIZE_T* read, int mode = 2) {
    return Call(mode, "NtReadVirtualMemory", 5,
        (ULONG_PTR)proc, (ULONG_PTR)addr, (ULONG_PTR)buf, (ULONG_PTR)size, (ULONG_PTR)read);
}
inline NTSTATUS WriteProcessMemory(HANDLE proc, PVOID addr, PVOID buf,
                                    SIZE_T size, SIZE_T* written, int mode = 2) {
    return Call(mode, "NtWriteVirtualMemory", 5,
        (ULONG_PTR)proc, (ULONG_PTR)addr, (ULONG_PTR)buf, (ULONG_PTR)size, (ULONG_PTR)written);
}
inline NTSTATUS VirtualQuery(HANDLE proc, PVOID addr, PVOID info,
                             SIZE_T len, SIZE_T* ret, int mode = 2) {
    return Call(mode, "NtQueryVirtualMemory", 6,
        (ULONG_PTR)proc, (ULONG_PTR)addr, (ULONG_PTR)0,
        (ULONG_PTR)info, (ULONG_PTR)len, (ULONG_PTR)ret);
}
inline NTSTATUS VirtualLock(HANDLE proc, PVOID base, SIZE_T size, int mode = 2) {
    return Call(mode, "NtLockVirtualMemory", 4,
        (ULONG_PTR)proc, (ULONG_PTR)&base, (ULONG_PTR)&size, (ULONG_PTR)0);
}
inline NTSTATUS VirtualUnlock(HANDLE proc, PVOID base, SIZE_T size, int mode = 2) {
    return Call(mode, "NtUnlockVirtualMemory", 4,
        (ULONG_PTR)proc, (ULONG_PTR)&base, (ULONG_PTR)&size, (ULONG_PTR)0);
}
inline NTSTATUS FlushInstructionCache(HANDLE proc, PVOID base, SIZE_T size, int mode = 2) {
    return Call(mode, "NtFlushInstructionCache", 3,
        (ULONG_PTR)proc, (ULONG_PTR)base, (ULONG_PTR)size);
}
inline NTSTATUS GlobalMemoryStatus(PVOID memStatus, int mode = 2) {
    ULONG ret = 0;
    return Call(mode, "NtQuerySystemInformation", 4,
        (ULONG_PTR)0x50 /*SystemMemoryUsageInformation*/,
        (ULONG_PTR)memStatus, (ULONG_PTR)sizeof(MEMORYSTATUSEX), (ULONG_PTR)&ret);
}

// ============================================================
// 🔑 TOKEN (8)
// ============================================================
inline NTSTATUS OpenProcessToken(HANDLE proc, ACCESS_MASK access, HANDLE* out, int mode = 2) {
    return Call(mode, "NtOpenProcessToken", 3, (ULONG_PTR)proc, (ULONG_PTR)access, (ULONG_PTR)out);
}
inline NTSTATUS OpenThreadToken(HANDLE th, ACCESS_MASK access, BOOLEAN asSelf, HANDLE* out, int mode = 2) {
    return Call(mode, "NtOpenThreadToken", 4, (ULONG_PTR)th, (ULONG_PTR)access, (ULONG_PTR)asSelf, (ULONG_PTR)out);
}
inline NTSTATUS DuplicateToken(HANDLE existing, ACCESS_MASK access, ULONG type,
                                ULONG level, HANDLE* out, int mode = 2) {
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtDuplicateToken", 6,
        (ULONG_PTR)existing, (ULONG_PTR)access, (ULONG_PTR)&oa,
        (ULONG_PTR)0, (ULONG_PTR)level, (ULONG_PTR)out);
}
inline NTSTATUS GetTokenInformation(HANDLE tok, ULONG cls, PVOID info,
                                    ULONG len, ULONG* ret, int mode = 2) {
    return Call(mode, "NtQueryInformationToken", 5,
        (ULONG_PTR)tok, (ULONG_PTR)cls, (ULONG_PTR)info, (ULONG_PTR)len, (ULONG_PTR)ret);
}
inline NTSTATUS SetTokenInformation(HANDLE tok, ULONG cls, PVOID info, ULONG len, int mode = 2) {
    return Call(mode, "NtSetInformationToken", 4,
        (ULONG_PTR)tok, (ULONG_PTR)cls, (ULONG_PTR)info, (ULONG_PTR)len);
}
inline NTSTATUS AdjustTokenPrivileges(HANDLE tok, BOOLEAN disableAll,
                                       PVOID newState, ULONG len, PVOID prevState,
                                       ULONG* ret, int mode = 2) {
    return Call(mode, "NtAdjustPrivilegesToken", 6,
        (ULONG_PTR)tok, (ULONG_PTR)disableAll, (ULONG_PTR)newState,
        (ULONG_PTR)len, (ULONG_PTR)prevState, (ULONG_PTR)ret);
}
inline NTSTATUS AccessCheck(PVOID secDesc, HANDLE clientTok, ACCESS_MASK access,
                             PVOID privSet, PVOID mapping, PVOID granted,
                             ULONG grantedLen, ULONG* grantedRet, BOOLEAN* accessStatus,
                             int mode = 2) {
    return Call(mode, "NtAccessCheck", 8,
        (ULONG_PTR)secDesc, (ULONG_PTR)clientTok, (ULONG_PTR)access,
        (ULONG_PTR)privSet, (ULONG_PTR)mapping, (ULONG_PTR)granted,
        (ULONG_PTR)grantedLen, (ULONG_PTR)grantedRet);
}

// ============================================================
// 📄 HANDLE / SECTION (8)
// ============================================================
inline NTSTATUS DuplicateHandle(HANDLE srcProc, HANDLE src, HANDLE dstProc,
                                 HANDLE* dst, ACCESS_MASK access, ULONG attrs,
                                 ULONG opts, int mode = 2) {
    return Call(mode, "NtDuplicateObject", 7,
        (ULONG_PTR)srcProc, (ULONG_PTR)src, (ULONG_PTR)dstProc,
        (ULONG_PTR)dst, (ULONG_PTR)access, (ULONG_PTR)attrs, (ULONG_PTR)opts);
}
inline NTSTATUS CloseHandle(HANDLE h, int mode = 2) {
    return Call(mode, "NtClose", 1, (ULONG_PTR)h);
}
inline NTSTATUS CreateFileMapping(HANDLE file, PVOID* section, ACCESS_MASK access,
                                   LARGE_INTEGER* maxSize, ULONG prot, ULONG attrs,
                                   int mode = 2) {
    OBJECT_ATTRIBUTES oa; InitObjectAttributes(&oa, nullptr, 0);
    return Call(mode, "NtCreateSection", 7,
        (ULONG_PTR)section, (ULONG_PTR)access, (ULONG_PTR)&oa,
        (ULONG_PTR)maxSize, (ULONG_PTR)prot, (ULONG_PTR)attrs, (ULONG_PTR)file);
}
inline NTSTATUS MapViewOfFile(HANDLE section, HANDLE proc, PVOID* base,
                               ULONG_PTR zeroBits, SIZE_T commitSize,
                               LARGE_INTEGER* offset, SIZE_T* viewSize,
                               ULONG inheritDisp, ULONG allocType, ULONG protect,
                               int mode = 2) {
    return Call(mode, "NtMapViewOfSection", 10,
        (ULONG_PTR)section, (ULONG_PTR)proc, (ULONG_PTR)base,
        (ULONG_PTR)zeroBits, (ULONG_PTR)commitSize, (ULONG_PTR)offset,
        (ULONG_PTR)viewSize, (ULONG_PTR)inheritDisp, (ULONG_PTR)allocType, (ULONG_PTR)protect);
}
inline NTSTATUS UnmapViewOfFile(HANDLE proc, PVOID base, int mode = 2) {
    return Call(mode, "NtUnmapViewOfSection", 2, (ULONG_PTR)proc, (ULONG_PTR)base);
}
inline NTSTATUS GetHandleInformation(HANDLE h, PVOID info, ULONG len, ULONG* ret, int mode = 2) {
    return Call(mode, "NtQueryObject", 5,
        (ULONG_PTR)h, (ULONG_PTR)1 /*ObjectBasicInformation*/,
        (ULONG_PTR)info, (ULONG_PTR)len, (ULONG_PTR)ret);
}
inline NTSTATUS SetHandleInformation(HANDLE h, ULONG mask, ULONG flags, int mode = 2) {
    return Call(mode, "NtSetInformationObject", 4,
        (ULONG_PTR)h, (ULONG_PTR)2 /*ObjectHandleFlagInformation*/,
        (ULONG_PTR)&flags, (ULONG_PTR)sizeof(ULONG));
}
inline NTSTATUS CompareObjectHandles(HANDLE a, HANDLE b, int mode = 2) {
    return Call(mode, "NtCompareObjects", 2, (ULONG_PTR)a, (ULONG_PTR)b);
}

// ============================================================
// ℹ️ BİLGİ (10)
// ============================================================
inline NTSTATUS GetSystemTime(LARGE_INTEGER* t, int mode = 2) {
    return Call(mode, "NtQuerySystemTime", 1, (ULONG_PTR)t);
}
inline NTSTATUS QueryPerformanceCounter(LARGE_INTEGER* c, int mode = 2) {
    return Call(mode, "NtQueryPerformanceCounter", 2, (ULONG_PTR)c, (ULONG_PTR)nullptr);
}
inline NTSTATUS GetComputerName(wchar_t* name, DWORD maxLen, int mode = 2) {
    PVOID buf = AllocNtBuffer(0x1000); ULONG ret = 0;
    // SystemComputerNameInformation = 5
    NTSTATUS st = Call(mode, "NtQuerySystemInformation", 4,
        (ULONG_PTR)5, (ULONG_PTR)buf, (ULONG_PTR)0x1000, (ULONG_PTR)&ret);
    if (!st) {
        UNICODE_STRING* u = (UNICODE_STRING*)buf;
        DWORD len = u->Length / sizeof(wchar_t);
        if (len >= maxLen) len = maxLen - 1;
        wcsncpy(name, u->Buffer, len); name[len] = 0;
    }
    FreeNtBuffer(buf); return st;
}
inline NTSTATUS GetVersionEx(PVOID osvi, int mode = 2) {
    ULONG ret = 0;
    // SystemVersionInformation = 0x51
    return Call(mode, "NtQuerySystemInformation", 4,
        (ULONG_PTR)0x51, (ULONG_PTR)osvi, (ULONG_PTR)sizeof(OSVERSIONINFOEXW), (ULONG_PTR)&ret);
}
inline NTSTATUS GetSystemInfo(PVOID info, int mode = 2) {
    ULONG ret = 0;
    // SystemBasicInformation = 0
    return Call(mode, "NtQuerySystemInformation", 4,
        (ULONG_PTR)0, (ULONG_PTR)info, (ULONG_PTR)sizeof(SYSTEM_INFO), (ULONG_PTR)&ret);
}
inline NTSTATUS EnumSystemFirmwareTables(ULONG table, PVOID buf, ULONG len, ULONG* ret, int mode = 2) {
    // SystemFirmwareTableInformation = 0x4C
    return Call(mode, "NtQuerySystemInformation", 4,
        (ULONG_PTR)0x4C, (ULONG_PTR)buf, (ULONG_PTR)len, (ULONG_PTR)ret);
}
inline NTSTATUS GetProcessImageName(HANDLE proc, wchar_t* name, DWORD maxLen, int mode = 2) {
    PVOID buf = AllocNtBuffer(0x1000); ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationProcess", 5,
        (ULONG_PTR)proc, (ULONG_PTR)NT_PROCESS_IMAGE_NAME,
        (ULONG_PTR)buf, (ULONG_PTR)0x1000, (ULONG_PTR)&ret);
    if (!st) {
        UNICODE_STRING* u = (UNICODE_STRING*)buf;
        DWORD len = u->Length / sizeof(wchar_t);
        if (len >= maxLen) len = maxLen - 1;
        wcsncpy(name, u->Buffer, len); name[len] = 0;
    }
    FreeNtBuffer(buf); return st;
}
inline NTSTATUS GetThreadImageName(HANDLE th, wchar_t* name, DWORD maxLen, int mode = 2) {
    PVOID buf = AllocNtBuffer(0x1000); ULONG ret = 0;
    NTSTATUS st = Call(mode, "NtQueryInformationThread", 5,
        (ULONG_PTR)th, (ULONG_PTR)NT_THREAD_IMAGE_NAME,
        (ULONG_PTR)buf, (ULONG_PTR)0x1000, (ULONG_PTR)&ret);
    if (!st) {
        UNICODE_STRING* u = (UNICODE_STRING*)buf;
        DWORD len = u->Length / sizeof(wchar_t);
        if (len >= maxLen) len = maxLen - 1;
        wcsncpy(name, u->Buffer, len); name[len] = 0;
    }
    FreeNtBuffer(buf); return st;
}
inline NTSTATUS GetSystemDirectory(wchar_t* path, DWORD maxLen, int mode = 2) {
    UINT n = GetSystemDirectoryW(path, maxLen);
    return n ? 0 : (NTSTATUS)0xC0000001;
}

} // namespace SyscallLab::Nt