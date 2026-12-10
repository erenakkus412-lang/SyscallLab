#include "NtHelpers.hpp"
#include <cstring>

namespace SyscallLab::Nt {

PVOID AllocNtBuffer(SIZE_T size) {
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
}
VOID FreeNtBuffer(PVOID p) {
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

bool InitUnicodeString(UNICODE_STRING* us, const wchar_t* str) {
    if (!us) return false;
    if (!str) { us->Length = us->MaximumLength = 0; us->Buffer = nullptr; return true; }
    SIZE_T len = wcslen(str);
    if (len > 0x7FFF) return false;
    USHORT bytes = (USHORT)(len * sizeof(wchar_t));
    us->Buffer = (PWSTR)AllocNtBuffer(bytes + sizeof(wchar_t));
    if (!us->Buffer) return false;
    memcpy(us->Buffer, str, bytes + sizeof(wchar_t));
    us->Length = bytes;
    us->MaximumLength = bytes + sizeof(wchar_t);
    return true;
}

void FreeUnicodeString(UNICODE_STRING* us) {
    if (us && us->Buffer) { FreeNtBuffer(us->Buffer); us->Buffer = nullptr; }
}

bool BuildNtPath(UNICODE_STRING* us, const wchar_t* winPath) {
    if (!winPath) return false;
    wchar_t buf[MAX_PATH * 2];
    if (winPath[0] && winPath[1] == L':') {
        // Sürücü harfi: "C:\x" -> "\??\C:\x"
        swprintf_s(buf, L"\\??\\%s", winPath);
    } else {
        // Göreceli: "\x" -> "\??\C:\currentdir\x" — basitleştirilmiş
        wchar_t cwd[MAX_PATH];
        GetCurrentDirectoryW(MAX_PATH, cwd);
        swprintf_s(buf, L"\\??\\%s\\%s", cwd, winPath);
    }
    return InitUnicodeString(us, buf);
}

bool BuildRegPath(UNICODE_STRING* us, HKEY root, const wchar_t* sub) {
    const wchar_t* prefix = nullptr;
    if (root == HKEY_LOCAL_MACHINE)  prefix = L"\\Registry\\Machine";
    else if (root == HKEY_CURRENT_USER) prefix = L"\\Registry\\User";
    else if (root == HKEY_CLASSES_ROOT) prefix = L"\\Registry\\Machine\\Software\\Classes";
    else if (root == HKEY_USERS)     prefix = L"\\Registry\\User";
    else return false;
    
    wchar_t buf[1024];
    if (sub && *sub)
        swprintf_s(buf, L"%s\\%s", prefix, sub);
    else
        wcscpy_s(buf, prefix);
    return InitUnicodeString(us, buf);
}

void InitObjectAttributes(OBJECT_ATTRIBUTES* oa, UNICODE_STRING* name,
                          ULONG attributes, HANDLE root) {
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = name;
    oa->Attributes = attributes;
    oa->RootDirectory = root;
    oa->SecurityDescriptor = nullptr;
    oa->SecurityQualityOfService = nullptr;
}

bool MakeObjectArena(ObjArena* arena, const wchar_t* path, bool isRegistry, HKEY root) {
    bool ok = isRegistry ? BuildRegPath(&arena->Name, root, path)
                          : BuildNtPath(&arena->Name, path);
    if (!ok) return false;
    arena->NameBuffer = arena->Name.Buffer;
    InitObjectAttributes(&arena->Oa, &arena->Name);
    return true;
}

} // namespace SyscallLab::Nt