#pragma once
#include <windows.h>
#include <winternl.h>

// winternl.h zaten tanımlıyor: UNICODE_STRING, OBJECT_ATTRIBUTES,
// IO_STATUS_BLOCK, CLIENT_ID, PROCESS_BASIC_INFORMATION, THREAD_BASIC_INFORMATION

// ---------- Dosya yapıları ----------
typedef struct _FILE_BASIC_INFORMATION {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    ULONG FileAttributes;
} FILE_BASIC_INFORMATION, *PFILE_BASIC_INFORMATION;

typedef struct _FILE_STANDARD_INFORMATION {
    LARGE_INTEGER AllocationSize, EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending, Directory;
} FILE_STANDARD_INFORMATION, *PFILE_STANDARD_INFORMATION;

typedef struct _FILE_RENAME_INFORMATION {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} FILE_RENAME_INFORMATION, *PFILE_RENAME_INFORMATION;

typedef struct _FILE_DISPOSITION_INFORMATION {
    BOOLEAN DeleteFile;
} FILE_DISPOSITION_INFORMATION, *PFILE_DISPOSITION_INFORMATION;

typedef struct _FILE_DIRECTORY_INFORMATION {
    ULONG NextEntryOffset, FileIndex;
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER EndOfFile, AllocationSize;
    ULONG FileAttributes, FileNameLength;
    WCHAR FileName[1];
} FILE_DIRECTORY_INFORMATION, *PFILE_DIRECTORY_INFORMATION;

typedef struct _FILE_POSITION_INFORMATION {
    LARGE_INTEGER CurrentByteOffset;
} FILE_POSITION_INFORMATION, *PFILE_POSITION_INFORMATION;

// ---------- Registry yapıları ----------
typedef struct _KEY_BASIC_INFORMATION {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex, NameLength;
    WCHAR Name[1];
} KEY_BASIC_INFORMATION, *PKEY_BASIC_INFORMATION;

typedef struct _KEY_VALUE_BASIC_INFORMATION {
    ULONG TitleIndex, Type, NameLength;
    WCHAR Name[1];
} KEY_VALUE_BASIC_INFORMATION, *PKEY_VALUE_BASIC_INFORMATION;

typedef struct _KEY_VALUE_FULL_INFORMATION {
    ULONG TitleIndex, Type, DataOffset, DataLength, NameLength;
    WCHAR Name[1];
} KEY_VALUE_FULL_INFORMATION, *PKEY_VALUE_FULL_INFORMATION;

typedef struct _KEY_FULL_INFORMATION {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex, ClassOffset, ClassLength, SubKeys, MaxNameLen, MaxClassLen,
          Values, MaxValueNameLen, MaxValueDataLen;
    WCHAR Class[1];
} KEY_FULL_INFORMATION, *PKEY_FULL_INFORMATION;

// ---------- Process oluşturma ----------
#ifndef PS_ATTRIBUTE_LIST_DEFINED
#define PS_ATTRIBUTE_LIST_DEFINED
typedef struct _PS_ATTRIBUTE {
    ULONG_PTR Attribute;
    SIZE_T    Size;
    union { ULONG_PTR Value; PVOID ValuePtr; };
    PSIZE_T   ReturnLength;
} PS_ATTRIBUTE, *PPS_ATTRIBUTE;

typedef struct _PS_ATTRIBUTE_LIST {
    SIZE_T TotalLength;
    PS_ATTRIBUTE Attributes[1];
} PS_ATTRIBUTE_LIST, *PPS_ATTRIBUTE_LIST;
#endif

typedef struct _PS_CREATE_INFO {
    SIZE_T Size;
    enum { PsCreateInitialState, PsCreateFailOnFileOpen, PsCreateFailOnSectionCreate,
           PsCreateFailExeFormat, PsCreateFailMachineMismatch, PsCreateFailExeName,
           PsCreateSuccess, PsCreateMaximumStates } State;
    union {
        struct { ULONG InitFlags; ULONG AdditionalFileAccess; };
        struct { NTSTATUS FailReason; };
        struct { PVOID OutputFlags; HANDLE FileHandle; HANDLE SectionHandle; };
    };
} PS_CREATE_INFO, *PPS_CREATE_INFO;

// ---------- Sabitler ----------
#define NT_FILE_SUPERSEDE   0
#define NT_FILE_OPEN        1
#define NT_FILE_CREATE      2
#define NT_FILE_OPEN_IF     3
#define NT_FILE_OVERWRITE   4
#define NT_FILE_OVERWRITE_IF 5

#define NT_FILE_DIRECTORY_FILE           0x00000001
#define NT_FILE_NON_DIRECTORY_FILE       0x00000040
#define NT_FILE_SYNCHRONOUS_IO_NONALERT  0x00000020
#define NT_FILE_DELETE_ON_CLOSE          0x00001000
#define NT_FILE_OPEN_REPARSE_POINT       0x00200000

#define NT_FILE_BASIC_INFORMATION        4
#define NT_FILE_STANDARD_INFORMATION     5
#define NT_FILE_RENAME_INFORMATION       10
#define NT_FILE_DISPOSITION_INFORMATION  13
#define NT_FILE_POSITION_INFORMATION     14
#define NT_FILE_ATTRIBUTE_TAG_INFO       9

#define NT_PROCESS_TIMES                 14
#define NT_PROCESS_VM_COUNTERS           3
#define NT_PROCESS_IMAGE_NAME            22

#define NT_THREAD_TIMES                  10
#define NT_THREAD_IMAGE_NAME             11
#define NT_THREAD_HIDE_FROM_DEBUGGER     17

#define NT_KEY_BASIC_INFORMATION         0
#define NT_KEY_NODE_INFORMATION          1
#define NT_KEY_FULL_INFORMATION          2
#define NT_KEY_VALUE_BASIC_INFORMATION   0
#define NT_KEY_VALUE_FULL_INFORMATION    1

#define NT_FILE_SHARE_READ   0x01
#define NT_FILE_SHARE_WRITE  0x02
#define NT_FILE_SHARE_DELETE 0x04