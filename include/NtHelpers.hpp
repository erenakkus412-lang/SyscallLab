#pragma once
#include <windows.h>
#include "NtTypes.hpp"

namespace SyscallLab::Nt {

// Buffer yönetimi (heap)
PVOID  AllocNtBuffer(SIZE_T size);
VOID   FreeNtBuffer(PVOID p);

// UNICODE_STRING
bool   InitUnicodeString(UNICODE_STRING* us, const wchar_t* str);
void   FreeUnicodeString(UNICODE_STRING* us);

// Path dönüşümleri
bool   BuildNtPath(UNICODE_STRING* us, const wchar_t* winPath);       // "C:\x" -> "\??\C:\x"
bool   BuildRegPath(UNICODE_STRING* us, HKEY root, const wchar_t* sub); // HKLM -> \Registry\Machine

// OBJECT_ATTRIBUTES
void   InitObjectAttributes(OBJECT_ATTRIBUTES* oa, UNICODE_STRING* name,
                             ULONG attributes = OBJ_CASE_INSENSITIVE,
                             HANDLE root = nullptr);

// Wrapper: string -> OBJECT_ATTRIBUTES + buffer (temizlik için FreeArena gerekli)
struct ObjArena {
    UNICODE_STRING    Name;
    OBJECT_ATTRIBUTES Oa;
    PVOID             NameBuffer;
    ~ObjArena() { if (NameBuffer) FreeNtBuffer(NameBuffer); }
};
bool   MakeObjectArena(ObjArena* arena, const wchar_t* path, bool isRegistry = false,
                       HKEY root = nullptr);

} // namespace SyscallLab::Nt