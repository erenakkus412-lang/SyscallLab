// ============================================================
// ApiCatalog.cpp — otomatik üretilmiş Nt*/Zw* şablon kataloğu
// Üreten: /home/claude/work/gen_catalog.py (SyscallLab)
// Doldurulan API sayısı: ~420 (ntdll syscall'ları).
// Bu dosyaya el ile EKLEME YAPMA — gen_catalog.py'yi düzenle.
// ============================================================
#include "ApiCatalog.hpp"

// Küçük yardımcı: referans girdileri (Win32 / Rtl) için ortak taslak
// — bunlar SyscallResolver ile çalıştırılamaz, sadece browser'da görünür.
[[maybe_unused]] static inline SyscallLab::ApiSpec RefEntry(const char* name) {
    return { std::string("REF:") + name,
             { {"(info)","Bu bir SYSCALL degil — Rtl*/Win32 API"} }, false };
}

// Auto-generated — do not edit by hand. See work/gen_catalog.py.
// Full Windows Native API template list (~350 Nt*/Zw* calls).

namespace SyscallLab {

void Menu_PopulateFullCatalog(std::vector<ApiSpec>& out) {
    out.insert(out.end(), {
    // ---- Process ----
    { "NtGetNextProcess", {
        {"ProcessHandle","0x..."},
        {"DesiredAccess","0x1000"},
        {"HandleAttributes","0"},
        {"Flags","0"},
        {"&NewProcessHandle","auto"}
    }, true },
    { "NtCreateProcess", {
        {"&ProcessHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"ParentProcess","cur"},
        {"InheritHandles","0"},
        {"SectionHandle","0"},
        {"DebugPort","0"},
        {"ExceptionPort","0"}
    }, true },
    { "NtCreateProcessEx", {
        {"&ProcessHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"ParentProcess","cur"},
        {"Flags","0"},
        {"SectionHandle","0"},
        {"DebugPort","0"},
        {"ExceptionPort","0"},
        {"JobMemberLevel","0"}
    }, true },
    { "NtCreateUserProcess", {
        {"&ProcessHandle","auto"},
        {"&ThreadHandle","auto"},
        {"ProcessAccess","0x1FFFFF"},
        {"ThreadAccess","0x1FFFFF"},
        {"&ProcessObjAttr","0"},
        {"&ThreadObjAttr","0"},
        {"ProcessFlags","0"},
        {"ThreadFlags","0"},
        {"&ProcessParams","auto"},
        {"&CreateInfo","auto"},
        {"&AttributeList","auto"}
    }, true },
    { "NtCreateProcessStateChange", {
        {"&StateChangeHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"ProcessHandle","0x..."},
        {"Reserved","0"}
    }, true },
    { "NtChangeProcessState", {
        {"StateChangeHandle","0x..."},
        {"ProcessHandle","0x..."},
        {"Action","1"},
        {"Reserved","0"},
        {"Reserved1","0"},
        {"Reserved2","0"}
    }, true },
    { "NtQueryProcessState", {
        {"ProcessHandle","0x..."},
        {"&State","auto"}
    }, true },
    { "NtOpenProcess", {
        {"&ProcessHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"&ClientId","cid:<pid>"}
    }, true },
    { "NtOpenProcessToken", {
        {"ProcessHandle","cur"},
        {"DesiredAccess","0x8"},
        {"&TokenHandle","auto"}
    }, true },
    { "NtOpenProcessTokenEx", {
        {"ProcessHandle","cur"},
        {"DesiredAccess","0x8"},
        {"HandleAttributes","0"},
        {"&TokenHandle","auto"}
    }, true },
    { "NtTerminateProcess", {
        {"ProcessHandle","0x..."},
        {"ExitStatus","0"}
    }, true },
    { "NtSuspendProcess", {
        {"ProcessHandle","0x..."}
    }, true },
    { "NtResumeProcess", {
        {"ProcessHandle","0x..."}
    }, true },
    { "NtCompareObjects", {
        {"FirstObjectHandle","0x..."},
        {"SecondObjectHandle","0x..."}
    }, true },
    { "NtQueryInformationProcess", {
        {"ProcessHandle","0x..."},
        {"ProcessInfoClass","0"},
        {"&ProcessInfo","auto"},
        {"ProcessInfoLen","fill:0x30"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetInformationProcess", {
        {"ProcessHandle","0x..."},
        {"ProcessInfoClass","0"},
        {"ProcessInfo","auto"},
        {"ProcessInfoLen","fill:0x30"}
    }, true },
    { "NtCreateJobObject", {
        {"&JobHandle","auto"},
        {"DesiredAccess","0x1F001F"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtOpenJobObject", {
        {"&JobHandle","auto"},
        {"DesiredAccess","0x1F001F"},
        {"&ObjectAttrs","obj:\"\\\\BaseNamedObjects\\\\MyJob\""}
    }, true },
    { "NtAssignProcessToJobObject", {
        {"JobHandle","0x..."},
        {"ProcessHandle","0x..."}
    }, true },
    { "NtTerminateJobObject", {
        {"JobHandle","0x..."},
        {"ExitStatus","0"}
    }, true },
    { "NtQueryInformationJobObject", {
        {"JobHandle","0x..."},
        {"JobInfoClass","0"},
        {"&JobInfo","auto"},
        {"JobInfoLen","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetInformationJobObject", {
        {"JobHandle","0x..."},
        {"JobInfoClass","0"},
        {"JobInfo","auto"},
        {"JobInfoLen","fill:0x100"}
    }, true },
    { "NtIsProcessInJob", {
        {"ProcessHandle","0x..."},
        {"JobHandle","0"}
    }, true },
    { "NtCreateDebugObject", {
        {"&DebugObjectHandle","auto"},
        {"DesiredAccess","0x1F000F"},
        {"&ObjectAttrs","0"},
        {"Flags","0"}
    }, true },
    { "NtRemoveProcessDebug", {
        {"ProcessHandle","0x..."},
        {"DebugObjectHandle","0x..."}
    }, true },
    { "NtWaitForDebugEvent", {
        {"DebugObjectHandle","0x..."},
        {"Alertable","0"},
        {"&Timeout","0"},
        {"&WaitStateChange","auto"}
    }, true },
    { "NtDebugContinue", {
        {"DebugObjectHandle","0x..."},
        {"&ClientId","cid:<pid>"},
        {"ContinueStatus","0x00010002"}
    }, true },
    { "NtDebugActiveProcess", {
        {"ProcessHandle","0x..."},
        {"DebugObjectHandle","0x..."}
    }, true },
    { "NtSetDebugFilterState", {
        {"ComponentId","0"},
        {"Level","0"},
        {"State","1"}
    }, true },
    { "NtQueryDebugFilterState", {
        {"ComponentId","0"},
        {"Level","0"}
    }, true },
    { "NtSetInformationDebugObject", {
        {"DebugObjectHandle","0x..."},
        {"DebugObjectInfoClass","0"},
        {"DebugInfo","auto"},
        {"DebugInfoLen","fill:0x4"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtQueryInformationDebugObject", {
        {"DebugObjectHandle","0x..."},
        {"DebugObjectInfoClass","0"},
        {"&DebugInfo","auto"},
        {"DebugInfoLen","fill:0x4"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtTestAlert", {
    }, true },
    { "NtFlushProcessWriteBuffers", {
    }, true },
    { "NtYieldExecution", {
    }, true },
    { "NtContinue", {
        {"&Context","auto"},
        {"TestAlert","0"}
    }, true },
    { "NtContinueEx", {
        {"&Context","auto"},
        {"ContinueArgument","0"}
    }, true },
    { "NtDuplicateObject", {
        {"SourceProcessHandle","cur"},
        {"SourceHandle","0x..."},
        {"TargetProcessHandle","cur"},
        {"&TargetHandle","auto"},
        {"DesiredAccess","0"},
        {"HandleAttributes","0"},
        {"Options","2"}
    }, true },
    { "NtRaiseHardError", {
        {"ErrorStatus","0xC0000005"},
        {"NumberOfParameters","0"},
        {"UnicodeStringParameterMask","0"},
        {"Parameters","0"},
        {"ValidResponseOptions","0"},
        {"&Response","auto"}
    }, true },
    { "NtRaiseException", {
        {"&ExceptionRecord","auto"},
        {"&Context","auto"},
        {"FirstChance","1"}
    }, true },

    // ---- Thread ----
    { "NtCreateThread", {
        {"&ThreadHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"ProcessHandle","0x..."},
        {"&ClientId","auto"},
        {"&Context","auto"},
        {"&InitialTeb","auto"},
        {"CreateSuspended","0"}
    }, true },
    { "NtCreateThreadEx", {
        {"&ThreadHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"ProcessHandle","0x..."},
        {"StartRoutine","0x<addr>"},
        {"Argument","0"},
        {"CreateFlags","0"},
        {"ZeroBits","0"},
        {"StackSize","0"},
        {"MaxStackSize","0"},
        {"&AttributeList","0"}
    }, true },
    { "NtOpenThread", {
        {"&ThreadHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"&ClientId","ctid:<tid>"}
    }, true },
    { "NtTerminateThread", {
        {"ThreadHandle","0x..."},
        {"ExitStatus","0"}
    }, true },
    { "NtGetNextThread", {
        {"ProcessHandle","0x..."},
        {"ThreadHandle","0"},
        {"DesiredAccess","0x1FFFFF"},
        {"HandleAttributes","0"},
        {"Flags","0"},
        {"&NewThreadHandle","auto"}
    }, true },
    { "NtAlertThread", {
        {"ThreadHandle","0x..."}
    }, true },
    { "NtAlertThreadByThreadId", {
        {"ThreadId","0x<tid>"}
    }, true },
    { "NtWaitForAlertByThreadId", {
        {"Address","0"},
        {"&Timeout","0"}
    }, true },
    { "NtQueueApcThread", {
        {"ThreadHandle","0x..."},
        {"ApcRoutine","0x<addr>"},
        {"ApcArgument1","0"},
        {"ApcArgument2","0"},
        {"ApcArgument3","0"}
    }, true },
    { "NtQueueApcThreadEx", {
        {"ThreadHandle","0x..."},
        {"UserApcReserveHandle","0"},
        {"ApcRoutine","0x<addr>"},
        {"ApcArgument1","0"},
        {"ApcArgument2","0"},
        {"ApcArgument3","0"}
    }, true },
    { "NtQueueApcThreadEx2", {
        {"ThreadHandle","0x..."},
        {"UserApcReserveHandle","0"},
        {"ApcFlags","0"},
        {"ApcRoutine","0x<addr>"},
        {"ApcArgument1","0"},
        {"ApcArgument2","0"},
        {"ApcArgument3","0"}
    }, true },
    { "NtImpersonateThread", {
        {"ServerThreadHandle","0x..."},
        {"ClientThreadHandle","0x..."},
        {"&SecurityQos","auto"}
    }, true },
    { "NtOpenThreadToken", {
        {"ThreadHandle","0x..."},
        {"DesiredAccess","0x8"},
        {"OpenAsSelf","0"},
        {"&TokenHandle","auto"}
    }, true },
    { "NtOpenThreadTokenEx", {
        {"ThreadHandle","0x..."},
        {"DesiredAccess","0x8"},
        {"OpenAsSelf","0"},
        {"HandleAttributes","0"},
        {"&TokenHandle","auto"}
    }, true },
    { "NtSuspendThread", {
        {"ThreadHandle","0x..."},
        {"&PreviousCount","auto"}
    }, true },
    { "NtResumeThread", {
        {"ThreadHandle","0x..."},
        {"&PreviousCount","auto"}
    }, true },
    { "NtAlertResumeThread", {
        {"ThreadHandle","0x..."},
        {"&PreviousCount","auto"}
    }, true },
    { "NtGetContextThread", {
        {"ThreadHandle","0x..."},
        {"&Context","auto"}
    }, true },
    { "NtSetContextThread", {
        {"ThreadHandle","0x..."},
        {"&Context","auto"}
    }, true },
    { "NtGetCurrentProcessorNumber", {
    }, true },
    { "NtGetCurrentProcessorNumberEx", {
        {"&ProcessorNumber","auto"}
    }, true },
    { "NtSetInformationThread", {
        {"ThreadHandle","0x..."},
        {"ThreadInfoClass","0"},
        {"ThreadInfo","auto"},
        {"ThreadInfoLen","fill:0x4"}
    }, true },
    { "NtQueryInformationThread", {
        {"ThreadHandle","0x..."},
        {"ThreadInfoClass","0"},
        {"&ThreadInfo","auto"},
        {"ThreadInfoLen","fill:0x30"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtRegisterThreadTerminatePort", {
        {"PortHandle","0x..."}
    }, true },
    { "NtCancelSynchronousIoFile", {
        {"ThreadHandle","0x..."},
        {"IoRequestToCancel","0"},
        {"&IoStatusBlock","auto"}
    }, true },
    { "NtDelayExecution", {
        {"Alertable","0"},
        {"&Interval","fill:0xE8030000"}
    }, true },
    { "NtSetThreadExecutionState", {
        {"NewFlags","0x80000000"},
        {"&PreviousFlags","auto"}
    }, true },
    { "NtRequestWakeupLatency", {
        {"Latency","1"}
    }, true },
    { "NtCreateWaitCompletionPacket", {
        {"&WaitCompletionPacketHandle","auto"},
        {"DesiredAccess","0x1F0001"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtQueryWaitCompletionPacket", {
        {"WaitCompletionPacketHandle","0x..."},
        {"InfoClass","0"},
        {"&Info","auto"},
        {"InfoLen","fill:0x18"},
        {"&ReturnLength","auto"},
        {"&SignalState","auto"}
    }, true },
    { "NtSetWaitCompletionPacket", {
        {"WaitCompletionPacketHandle","0x..."},
        {"IoCompletionHandle","0x..."},
        {"TargetObjectHandle","0x..."},
        {"KeyContext","0"},
        {"ApcContext","0"},
        {"Status","0"},
        {"Info","0"},
        {"&AlreadySignaled","auto"}
    }, true },

    // ---- Memory ----
    { "NtAllocateVirtualMemory", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","auto"},
        {"ZeroBits","0"},
        {"&RegionSize","fill:0x1000"},
        {"AllocationType","0x3000"},
        {"Protect","0x04"}
    }, true },
    { "NtAllocateVirtualMemoryEx", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","auto"},
        {"&RegionSize","fill:0x1000"},
        {"AllocationType","0x3000"},
        {"PageProtection","0x04"},
        {"ExtendedParameters","0"},
        {"ExtendedParameterCount","0"}
    }, true },
    { "NtFreeVirtualMemory", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","fill:0x..."},
        {"&RegionSize","fill:0x1000"},
        {"FreeType","0x8000"}
    }, true },
    { "NtLockVirtualMemory", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","fill:0x..."},
        {"&RegionSize","fill:0x1000"},
        {"MapType","1"}
    }, true },
    { "NtUnlockVirtualMemory", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","fill:0x..."},
        {"&RegionSize","fill:0x1000"},
        {"MapType","1"}
    }, true },
    { "NtFlushInstructionCache", {
        {"ProcessHandle","cur"},
        {"BaseAddress","0"},
        {"Length","0x1000"}
    }, true },
    { "NtFlushVirtualMemory", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","fill:0x..."},
        {"&RegionSize","fill:0x1000"},
        {"&IoStatus","auto"}
    }, true },
    { "NtSetInformationVirtualMemory", {
        {"ProcessHandle","cur"},
        {"VmInformationClass","1"},
        {"NumberOfEntries","1"},
        {"&VirtualAddresses","auto"},
        {"VmInformation","0"},
        {"VmInformationLength","0"}
    }, true },
    { "NtQueryVirtualMemory", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"MemoryInfoClass","0"},
        {"&MemoryInfo","auto"},
        {"MemoryInfoLen","fill:0x30"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtReadVirtualMemory", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"Buffer","auto"},
        {"BufferSize","8"},
        {"&BytesRead","auto"}
    }, true },
    { "NtWriteVirtualMemory", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"Buffer","fill:0x41414141"},
        {"BufferSize","8"},
        {"&BytesWritten","auto"}
    }, true },
    { "NtProtectVirtualMemory", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","fill:0x..."},
        {"&RegionSize","fill:0x1000"},
        {"NewProtect","0x20"},
        {"&OldProtect","auto"}
    }, true },
    { "NtCreatePagingFile", {
        {"&PageFileName","ntpath:\"C:\\\\pagefile.sys\""},
        {"&MinimumSize","fill:0x400000"},
        {"&MaximumSize","fill:0x800000"},
        {"Priority","0"}
    }, true },
    { "NtAreMappedFilesTheSame", {
        {"File1MappedAsAnImage","fill:0x..."},
        {"File2MappedAsFile","fill:0x..."}
    }, true },
    { "NtAllocateUserPhysicalPages", {
        {"ProcessHandle","cur"},
        {"&NumberOfPages","fill:0x1"},
        {"&PageFrameNumbers","auto"}
    }, true },
    { "NtFreeUserPhysicalPages", {
        {"ProcessHandle","cur"},
        {"&NumberOfPages","fill:0x1"},
        {"&PageFrameNumbers","fill:0x0"}
    }, true },
    { "NtMapUserPhysicalPages", {
        {"VirtualAddress","fill:0x..."},
        {"NumberOfPages","1"},
        {"&PageFrameNumbers","fill:0x0"}
    }, true },
    { "NtMapUserPhysicalPagesScatter", {
        {"&VirtualAddresses","auto"},
        {"NumberOfPages","1"},
        {"&PageFrameNumbers","fill:0x0"}
    }, true },
    { "NtGetWriteWatch", {
        {"ProcessHandle","cur"},
        {"Flags","0"},
        {"BaseAddress","fill:0x..."},
        {"RegionSize","fill:0x1000"},
        {"&UserAddressArray","auto"},
        {"&EntriesInUserAddressArray","fill:0x1"},
        {"&Granularity","auto"}
    }, true },
    { "NtResetWriteWatch", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"RegionSize","fill:0x1000"}
    }, true },
    { "NtQuerySystemInformation", {
        {"SystemInfoClass","5"},
        {"&SystemInfo","auto"},
        {"SystemInfoLen","fill:0x10000"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtManagePartition", {
        {"PartitionHandle","0x..."},
        {"InformationClass","0"},
        {"&Info","auto"},
        {"InfoLen","fill:0x100"}
    }, true },
    { "NtCreateMemoryPartition", {
        {"&PartitionHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"},
        {"PreferredNode","0"}
    }, true },
    { "NtCreateCrossVmEvent", {
        {"&CrossVmEvent","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","0"},
        {"CrossVmEventFlags","0"},
        {"&VMID","auto"},
        {"&ServiceID","auto"}
    }, true },
    { "NtCreateCrossVmMutant", {
        {"&CrossVmMutant","auto"},
        {"DesiredAccess","0x1F0001"},
        {"&ObjectAttrs","0"},
        {"InitialOwner","0"},
        {"&VMID","auto"},
        {"&ServiceID","auto"}
    }, true },
    { "NtOpenPartition", {
        {"&PartitionHandle","auto"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtQueryInformationPartition", {
        {"PartitionHandle","0x..."},
        {"InformationClass","0"},
        {"&Info","auto"},
        {"InfoLen","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetInformationPartition", {
        {"PartitionHandle","0x..."},
        {"InformationClass","0"},
        {"Info","auto"},
        {"InfoLen","fill:0x100"}
    }, true },

    // ---- Section ----
    { "NtCreateSection", {
        {"&SectionHandle","auto"},
        {"DesiredAccess","0xF001F"},
        {"&ObjectAttrs","0"},
        {"&MaximumSize","fill:0x1000"},
        {"SectionPageProtection","0x04"},
        {"AllocationAttributes","0x08000000"},
        {"FileHandle","0"}
    }, true },
    { "NtCreateSectionEx", {
        {"&SectionHandle","auto"},
        {"DesiredAccess","0xF001F"},
        {"&ObjectAttrs","0"},
        {"&MaximumSize","fill:0x1000"},
        {"SectionPageProtection","0x04"},
        {"AllocationAttributes","0x08000000"},
        {"FileHandle","0"},
        {"ExtendedParameters","0"},
        {"ExtendedParameterCount","0"}
    }, true },
    { "NtOpenSection", {
        {"&SectionHandle","auto"},
        {"DesiredAccess","0xF001F"},
        {"&ObjectAttrs","obj:\"\\\\BaseNamedObjects\\\\MySection\""}
    }, true },
    { "NtMapViewOfSection", {
        {"SectionHandle","0x..."},
        {"ProcessHandle","cur"},
        {"&BaseAddress","auto"},
        {"ZeroBits","0"},
        {"CommitSize","0"},
        {"&SectionOffset","0"},
        {"&ViewSize","fill:0x1000"},
        {"InheritDisposition","2"},
        {"AllocationType","0"},
        {"Win32Protect","0x04"}
    }, true },
    { "NtMapViewOfSectionEx", {
        {"SectionHandle","0x..."},
        {"ProcessHandle","cur"},
        {"&BaseAddress","auto"},
        {"&SectionOffset","0"},
        {"&ViewSize","fill:0x1000"},
        {"AllocationType","0"},
        {"PageProtection","0x04"},
        {"ExtendedParameters","0"},
        {"ExtendedParameterCount","0"}
    }, true },
    { "NtUnmapViewOfSection", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."}
    }, true },
    { "NtUnmapViewOfSectionEx", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"Flags","0"}
    }, true },
    { "NtQuerySection", {
        {"SectionHandle","0x..."},
        {"SectionInfoClass","0"},
        {"&SectionInfo","auto"},
        {"SectionInfoLen","fill:0x18"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtExtendSection", {
        {"SectionHandle","0x..."},
        {"&NewSectionSize","fill:0x2000"}
    }, true },
    { "NtSetInformationSection", {
        {"SectionHandle","0x..."},
        {"InfoClass","0"},
        {"Info","auto"},
        {"InfoLen","fill:0x18"}
    }, true },
    { "NtMakeTemporaryObject", {
        {"Handle","0x..."}
    }, true },
    { "NtMakePermanentObject", {
        {"Handle","0x..."}
    }, true },

    // ---- File ----
    { "NtOpenFile", {
        {"&FileHandle","auto"},
        {"DesiredAccess","0x80000000"},
        {"&ObjectAttributes","obj:\"C:\\\\test.txt\""},
        {"&IoStatusBlock","auto"},
        {"ShareAccess","0x3"},
        {"OpenOptions","0x40"}
    }, true },
    { "NtCreateFile", {
        {"&FileHandle","auto"},
        {"DesiredAccess","0x40000000"},
        {"&ObjectAttributes","obj:\"C:\\\\test.txt\""},
        {"&IoStatusBlock","auto"},
        {"AllocationSize","0"},
        {"FileAttributes","0x80"},
        {"ShareAccess","0x3"},
        {"CreateDisposition","0x5"},
        {"CreateOptions","0x40"},
        {"EaBuffer","0"},
        {"EaLength","0"}
    }, true },
    { "NtReadFile", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"Buffer","auto"},
        {"Length","fill:0x100"},
        {"&ByteOffset","0"},
        {"Key","0"}
    }, true },
    { "NtWriteFile", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"Buffer","hex:48656C6C6F0A"},
        {"Length","fill:0x6"},
        {"&ByteOffset","0"},
        {"Key","0"}
    }, true },
    { "NtQueryInformationFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"&FileInformation","auto"},
        {"Length","fill:0x30"},
        {"FileInformationClass","5"}
    }, true },
    { "NtSetInformationFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"FileInformation","hex:0100000000000000"},
        {"Length","fill:0x1"},
        {"FileInformationClass","13"}
    }, true },
    { "NtQueryAttributesFile", {
        {"&ObjectAttributes","obj:\"C:\\\\test.txt\""},
        {"&FileInformation","auto"}
    }, true },
    { "NtSetAttributesFile", {
        {"FileHandle","0x..."},
        {"Attributes","0x80"}
    }, true },
    { "NtQueryFullAttributesFile", {
        {"&ObjectAttributes","obj:\"C:\\\\test.txt\""},
        {"&FileInformation","auto"}
    }, true },
    { "NtQueryDirectoryFile", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"FileInformation","auto"},
        {"Length","fill:0x1000"},
        {"FileInformationClass","1"},
        {"ReturnSingleEntry","0"},
        {"&FileName","0"},
        {"RestartScan","1"}
    }, true },
    { "NtQueryDirectoryFileEx", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"FileInformation","auto"},
        {"Length","fill:0x1000"},
        {"FileInformationClass","1"},
        {"QueryFlags","0"},
        {"&FileName","0"}
    }, true },
    { "NtNotifyChangeDirectoryFile", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"Buffer","auto"},
        {"Length","fill:0x1000"},
        {"CompletionFilter","0x1F"},
        {"WatchTree","0"}
    }, true },
    { "NtNotifyChangeDirectoryFileEx", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"Buffer","auto"},
        {"Length","fill:0x1000"},
        {"CompletionFilter","0x1F"},
        {"WatchTree","0"},
        {"DirectoryNotifyInformationClass","1"}
    }, true },
    { "NtFsControlFile", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"FsControlCode","0x90000"},
        {"InputBuffer","0"},
        {"InputBufferLength","0"},
        {"OutputBuffer","auto"},
        {"OutputBufferLength","fill:0x100"}
    }, true },
    { "NtDeviceIoControlFile", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"IoControlCode","0"},
        {"InputBuffer","0"},
        {"InputBufferLength","0"},
        {"OutputBuffer","auto"},
        {"OutputBufferLength","fill:0x100"}
    }, true },
    { "NtLockFile", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"&ByteOffset","fill:0x0"},
        {"&Length","fill:0x100"},
        {"Key","0"},
        {"FailImmediately","1"},
        {"ExclusiveLock","1"}
    }, true },
    { "NtUnlockFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"&ByteOffset","fill:0x0"},
        {"&Length","fill:0x100"},
        {"Key","0"}
    }, true },
    { "NtFlushBuffersFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"}
    }, true },
    { "NtFlushBuffersFileEx", {
        {"FileHandle","0x..."},
        {"Flags","0"},
        {"Parameters","0"},
        {"ParametersSize","0"},
        {"&IoStatusBlock","auto"}
    }, true },
    { "NtQueryVolumeInformationFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"&FsInformation","auto"},
        {"Length","fill:0x200"},
        {"FsInformationClass","1"}
    }, true },
    { "NtSetVolumeInformationFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"FsInformation","auto"},
        {"Length","fill:0x100"},
        {"FsInformationClass","2"}
    }, true },
    { "NtQueryEaFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"Buffer","auto"},
        {"Length","fill:0x100"},
        {"ReturnSingleEntry","0"},
        {"EaList","0"},
        {"EaListLength","0"},
        {"&EaIndex","0"},
        {"RestartScan","1"}
    }, true },
    { "NtSetEaFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"Buffer","auto"},
        {"Length","fill:0x100"}
    }, true },
    { "NtQueryQuotaInformationFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"Buffer","auto"},
        {"Length","fill:0x100"},
        {"ReturnSingleEntry","0"},
        {"SidList","0"},
        {"SidListLength","0"},
        {"&StartSid","0"},
        {"RestartScan","1"}
    }, true },
    { "NtSetQuotaInformationFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"},
        {"Buffer","auto"},
        {"Length","fill:0x100"}
    }, true },
    { "NtCreateNamedPipeFile", {
        {"&FileHandle","auto"},
        {"DesiredAccess","0xC0100080"},
        {"&ObjectAttributes","obj:\"\\\\??\\\\pipe\\\\MyPipe\""},
        {"&IoStatusBlock","auto"},
        {"ShareAccess","0x3"},
        {"CreateDisposition","0x2"},
        {"CreateOptions","0"},
        {"NamedPipeType","0"},
        {"ReadMode","0"},
        {"CompletionMode","0"},
        {"MaximumInstances","1"},
        {"InboundQuota","0x1000"},
        {"OutboundQuota","0x1000"},
        {"&DefaultTimeout","fill:0xE8030000"}
    }, true },
    { "NtCreateMailslotFile", {
        {"&FileHandle","auto"},
        {"DesiredAccess","0x80000000"},
        {"&ObjectAttributes","obj:\"\\\\??\\\\mailslot\\\\MySlot\""},
        {"&IoStatusBlock","auto"},
        {"CreateOptions","0"},
        {"MailslotQuota","0"},
        {"MaximumMessageSize","0"},
        {"&ReadTimeout","0"}
    }, true },
    { "NtReadFileScatter", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"&SegmentArray","auto"},
        {"Length","fill:0x1000"},
        {"&ByteOffset","0"},
        {"Key","0"}
    }, true },
    { "NtWriteFileGather", {
        {"FileHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"&SegmentArray","auto"},
        {"Length","fill:0x1000"},
        {"&ByteOffset","0"},
        {"Key","0"}
    }, true },
    { "NtCancelIoFile", {
        {"FileHandle","0x..."},
        {"&IoStatusBlock","auto"}
    }, true },
    { "NtCancelIoFileEx", {
        {"FileHandle","0x..."},
        {"IoRequestToCancel","0"},
        {"&IoStatusBlock","auto"}
    }, true },
    { "NtQueryOpenSubKeys", {
        {"&TargetKey","0"},
        {"&HandleCount","auto"}
    }, true },
    { "NtQueryOpenSubKeysEx", {
        {"&TargetKey","0"},
        {"BufferLength","fill:0x200"},
        {"Buffer","auto"},
        {"&RequiredSize","auto"}
    }, true },
    { "NtDeleteFile", {
        {"&ObjectAttributes","obj:\"C:\\\\test.txt\""}
    }, true },

    // ---- Registry ----
    { "NtOpenKey", {
        {"&KeyHandle","auto"},
        {"DesiredAccess","0x20019"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""}
    }, true },
    { "NtOpenKeyEx", {
        {"&KeyHandle","auto"},
        {"DesiredAccess","0x20019"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""},
        {"OpenOptions","0"}
    }, true },
    { "NtCreateKey", {
        {"&KeyHandle","auto"},
        {"DesiredAccess","0x2001F"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""},
        {"TitleIndex","0"},
        {"Class","0"},
        {"&Disposition","auto"},
        {"CreateOptions","0"}
    }, true },
    { "NtCreateKeyTransacted", {
        {"&KeyHandle","auto"},
        {"DesiredAccess","0x2001F"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""},
        {"TitleIndex","0"},
        {"Class","0"},
        {"CreateOptions","0"},
        {"TransactionHandle","0x..."},
        {"&Disposition","auto"}
    }, true },
    { "NtOpenKeyTransacted", {
        {"&KeyHandle","auto"},
        {"DesiredAccess","0x20019"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""},
        {"TransactionHandle","0x..."}
    }, true },
    { "NtOpenKeyTransactedEx", {
        {"&KeyHandle","auto"},
        {"DesiredAccess","0x20019"},
        {"&ObjectAttributes","obj:\"HKLM\\\\Software\\\\Test\""},
        {"OpenOptions","0"},
        {"TransactionHandle","0x..."}
    }, true },
    { "NtQueryKey", {
        {"KeyHandle","0x..."},
        {"KeyInfoClass","0"},
        {"&KeyInfo","auto"},
        {"Length","fill:0x200"},
        {"&ResultLength","auto"}
    }, true },
    { "NtEnumerateKey", {
        {"KeyHandle","0x..."},
        {"Index","0"},
        {"KeyInfoClass","0"},
        {"&KeyInfo","auto"},
        {"Length","fill:0x200"},
        {"&ResultLength","auto"}
    }, true },
    { "NtEnumerateValueKey", {
        {"KeyHandle","0x..."},
        {"Index","0"},
        {"KeyValueInfoClass","1"},
        {"&KeyValueInfo","auto"},
        {"Length","fill:0x200"},
        {"&ResultLength","auto"}
    }, true },
    { "NtQueryValueKey", {
        {"KeyHandle","0x..."},
        {"&ValueName","str:\"MyValue\""},
        {"KeyValueInformationClass","1"},
        {"&KeyValueInformation","auto"},
        {"Length","fill:0x400"},
        {"&ResultLength","auto"}
    }, true },
    { "NtSetValueKey", {
        {"KeyHandle","0x..."},
        {"&ValueName","str:\"MyValue\""},
        {"TitleIndex","0"},
        {"Type","1"},
        {"Data","hex:414243"},
        {"DataSize","fill:0x3"}
    }, true },
    { "NtDeleteKey", {
        {"KeyHandle","0x..."}
    }, true },
    { "NtDeleteValueKey", {
        {"KeyHandle","0x..."},
        {"&ValueName","str:\"MyValue\""}
    }, true },
    { "NtRenameKey", {
        {"KeyHandle","0x..."},
        {"&NewName","str:\"NewName\""}
    }, true },
    { "NtSaveKey", {
        {"KeyHandle","0x..."},
        {"FileHandle","0x..."}
    }, true },
    { "NtSaveKeyEx", {
        {"KeyHandle","0x..."},
        {"FileHandle","0x..."},
        {"Format","1"}
    }, true },
    { "NtRestoreKey", {
        {"KeyHandle","0x..."},
        {"FileHandle","0x..."},
        {"Flags","0"}
    }, true },
    { "NtLoadKey", {
        {"&TargetKey","auto"},
        {"&SourceFile","auto"}
    }, true },
    { "NtLoadKey2", {
        {"&TargetKey","auto"},
        {"&SourceFile","auto"},
        {"Flags","0"}
    }, true },
    { "NtLoadKeyEx", {
        {"&TargetKey","auto"},
        {"&SourceFile","auto"},
        {"Flags","0"},
        {"TrustClassKey","0"},
        {"Event","0"},
        {"DesiredAccess","0"},
        {"&RootHandle","0"},
        {"Reserved","0"}
    }, true },
    { "NtUnloadKey", {
        {"&TargetKey","auto"}
    }, true },
    { "NtUnloadKey2", {
        {"&TargetKey","auto"},
        {"Flags","0"}
    }, true },
    { "NtUnloadKeyEx", {
        {"&TargetKey","auto"},
        {"Event","0"}
    }, true },
    { "NtFlushKey", {
        {"KeyHandle","0x..."}
    }, true },
    { "NtSetInformationKey", {
        {"KeyHandle","0x..."},
        {"KeySetInformationClass","0"},
        {"KeySetInformation","auto"},
        {"KeySetInformationLength","fill:0x8"}
    }, true },
    { "NtNotifyChangeKey", {
        {"KeyHandle","0x..."},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"CompletionFilter","0xF"},
        {"WatchTree","1"},
        {"Buffer","0"},
        {"BufferSize","0"},
        {"Asynchronous","0"}
    }, true },
    { "NtNotifyChangeMultipleKeys", {
        {"MasterKeyHandle","0x..."},
        {"Count","0"},
        {"&SlaveObjects","0"},
        {"Event","0"},
        {"ApcRoutine","0"},
        {"ApcContext","0"},
        {"&IoStatusBlock","auto"},
        {"CompletionFilter","0xF"},
        {"WatchTree","1"},
        {"Buffer","0"},
        {"BufferSize","0"},
        {"Asynchronous","0"}
    }, true },
    { "NtReplaceKey", {
        {"&NewFile","auto"},
        {"TargetHandle","0x..."},
        {"&OldFile","auto"}
    }, true },
    { "NtCompactKeys", {
        {"Count","1"},
        {"&KeyArray","auto"}
    }, true },
    { "NtCompressKey", {
        {"KeyHandle","0x..."}
    }, true },
    { "NtSaveMergedKeys", {
        {"HighPrecedenceKey","0x..."},
        {"LowPrecedenceKey","0x..."},
        {"FileHandle","0x..."}
    }, true },
    { "NtLockRegistryKey", {
        {"KeyHandle","0x..."}
    }, true },
    { "NtRestoreKeyEx", {
        {"KeyHandle","0x..."},
        {"FileHandle","0x..."},
        {"Flags","0"}
    }, true },

    // ---- Token ----
    { "NtDuplicateToken", {
        {"ExistingTokenHandle","0x..."},
        {"DesiredAccess","0x1F01FF"},
        {"&ObjectAttrs","0"},
        {"EffectiveOnly","0"},
        {"TokenType","2"},
        {"&NewTokenHandle","auto"}
    }, true },
    { "NtFilterToken", {
        {"ExistingTokenHandle","0x..."},
        {"Flags","0"},
        {"&SidsToDisable","0"},
        {"&PrivilegesToDelete","0"},
        {"&RestrictedSids","0"},
        {"&NewTokenHandle","auto"}
    }, true },
    { "NtFilterTokenEx", {
        {"ExistingTokenHandle","0x..."},
        {"Flags","0"},
        {"&SidsToDisable","0"},
        {"&PrivilegesToDelete","0"},
        {"&RestrictedSids","0"},
        {"DisableUserClaimsCount","0"},
        {"&UserClaimsToDisable","0"},
        {"DeviceClaimsCount","0"},
        {"&DeviceClaimsToDisable","0"},
        {"&DeviceGroupsToDisable","0"},
        {"&RestrictedUserAttributes","0"},
        {"&RestrictedDeviceAttributes","0"},
        {"&RestrictedDeviceGroups","0"},
        {"&NewTokenHandle","auto"}
    }, true },
    { "NtPrivilegeCheck", {
        {"TokenHandle","0x..."},
        {"&RequiredPrivileges","auto"},
        {"&Result","auto"}
    }, true },
    { "NtPrivilegeObjectAuditAlarm", {
        {"&SubsystemName","str:\"Audit\""},
        {"HandleId","0"},
        {"&ClientToken","0x..."},
        {"DesiredAccess","0"},
        {"&Privileges","auto"},
        {"AccessGranted","1"}
    }, true },
    { "NtPrivilegedServiceAuditAlarm", {
        {"&SubsystemName","str:\"Audit\""},
        {"&ServiceName","str:\"Service\""},
        {"&ClientToken","0x..."},
        {"&Privileges","auto"},
        {"AccessGranted","1"}
    }, true },
    { "NtSetInformationToken", {
        {"TokenHandle","0x..."},
        {"TokenInformationClass","5"},
        {"TokenInformation","auto"},
        {"TokenInformationLength","fill:0x40"}
    }, true },
    { "NtQueryInformationToken", {
        {"TokenHandle","0x..."},
        {"TokenInformationClass","1"},
        {"&TokenInformation","auto"},
        {"TokenInformationLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtAdjustGroupsToken", {
        {"TokenHandle","0x..."},
        {"ResetToDefault","0"},
        {"&NewState","auto"},
        {"BufferLength","fill:0x40"},
        {"&PreviousState","0"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtAdjustTokenClaimsAndDeviceGroups", {
        {"TokenHandle","0x..."},
        {"UserResetToDefault","0"},
        {"DeviceResetToDefault","0"},
        {"DeviceGroupsResetToDefault","0"},
        {"&NewUserState","0"},
        {"&NewDeviceState","0"},
        {"&NewDeviceGroupsState","0"},
        {"UserBufferLength","0"},
        {"&PreviousUserState","0"},
        {"DeviceBufferLength","0"},
        {"&PreviousDeviceState","0"},
        {"DeviceGroupsBufferLength","0"},
        {"&PreviousDeviceGroups","0"},
        {"&UserReturnLength","auto"},
        {"&DeviceReturnLength","auto"},
        {"&DeviceGroupsReturnBufferLength","auto"}
    }, true },
    { "NtAdjustPrivilegesToken", {
        {"TokenHandle","0x..."},
        {"DisableAllPrivileges","0"},
        {"NewState","hex:0100000000000000"},
        {"BufferLength","fill:0x0"},
        {"PreviousState","0"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtImpersonateLoggedOnUser", {
        {"TokenHandle","0x..."}
    }, true },
    { "NtImpersonateAnonymousToken", {
        {"ThreadHandle","0x..."}
    }, true },
    { "NtImpersonateClientOfPort", {
        {"PortHandle","0x..."},
        {"&Message","auto"}
    }, true },
    { "NtCreateToken", {
        {"&TokenHandle","auto"},
        {"DesiredAccess","0x1F01FF"},
        {"&ObjectAttrs","0"},
        {"TokenType","1"},
        {"&AuthenticationId","auto"},
        {"&ExpirationTime","auto"},
        {"&User","auto"},
        {"&Groups","auto"},
        {"&Privileges","auto"},
        {"&Owner","0"},
        {"&PrimaryGroup","auto"},
        {"&DefaultDacl","0"},
        {"&TokenSource","auto"}
    }, true },
    { "NtCreateTokenEx", {
        {"&TokenHandle","auto"},
        {"DesiredAccess","0x1F01FF"},
        {"&ObjectAttrs","0"},
        {"TokenType","1"},
        {"&AuthenticationId","auto"},
        {"&ExpirationTime","auto"},
        {"&User","auto"},
        {"&Groups","auto"},
        {"&Privileges","auto"},
        {"&UserAttributes","0"},
        {"&DeviceAttributes","0"},
        {"&DeviceGroups","0"},
        {"&MandatoryPolicy","auto"},
        {"&Owner","0"},
        {"&PrimaryGroup","auto"},
        {"&DefaultDacl","0"},
        {"&TokenSource","auto"}
    }, true },
    { "NtCompareTokens", {
        {"FirstTokenHandle","0x..."},
        {"SecondTokenHandle","0x..."},
        {"&Equal","auto"}
    }, true },
    { "NtQuerySecurityAttributesToken", {
        {"TokenHandle","0x..."},
        {"&Attributes","0"},
        {"NumberOfAttributes","0"},
        {"&Buffer","auto"},
        {"Length","fill:0x200"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtAccessCheck", {
        {"&SecurityDescriptor","auto"},
        {"ClientToken","0x..."},
        {"DesiredAccess","0x1"},
        {"&GenericMapping","auto"},
        {"&PrivilegeSet","auto"},
        {"&PrivilegeSetLength","auto"},
        {"&GrantedAccess","auto"},
        {"&AccessStatus","auto"}
    }, true },
    { "NtAccessCheckByType", {
        {"&SecurityDescriptor","auto"},
        {"&PrincipalSelfSid","0"},
        {"ClientToken","0x..."},
        {"DesiredAccess","0x1"},
        {"&ObjectTypeList","0"},
        {"ObjectTypeListLength","0"},
        {"&GenericMapping","auto"},
        {"&PrivilegeSet","auto"},
        {"&PrivilegeSetLength","auto"},
        {"&GrantedAccess","auto"},
        {"&AccessStatus","auto"}
    }, true },
    { "NtAccessCheckByTypeResultList", {
        {"&SecurityDescriptor","auto"},
        {"&PrincipalSelfSid","0"},
        {"ClientToken","0x..."},
        {"DesiredAccess","0x1"},
        {"&ObjectTypeList","0"},
        {"ObjectTypeListLength","0"},
        {"&GenericMapping","auto"},
        {"&PrivilegeSet","auto"},
        {"&PrivilegeSetLength","auto"},
        {"&GrantedAccessList","auto"},
        {"&AccessStatusList","auto"}
    }, true },
    { "NtOpenObjectAuditAlarm", {
        {"&SubsystemName","str:\"Audit\""},
        {"HandleId","0"},
        {"&ObjectTypeName","str:\"Obj\""},
        {"&ObjectName","str:\"MyObj\""},
        {"&SecurityDescriptor","0"},
        {"ClientToken","0x..."},
        {"DesiredAccess","0x1"},
        {"GrantedAccess","0x1"},
        {"&Privileges","0"},
        {"ObjectCreation","0"},
        {"AccessGranted","1"},
        {"&GenerateOnClose","auto"}
    }, true },
    { "NtCloseObjectAuditAlarm", {
        {"&SubsystemName","str:\"Audit\""},
        {"HandleId","0"},
        {"GenerateOnClose","1"}
    }, true },
    { "NtDeleteObjectAuditAlarm", {
        {"&SubsystemName","str:\"Audit\""},
        {"HandleId","0"},
        {"GenerateOnClose","1"}
    }, true },

    // ---- Sync ----
    { "NtCreateEvent", {
        {"&EventHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttributes","0"},
        {"EventType","1"},
        {"InitialState","0"}
    }, true },
    { "NtOpenEvent", {
        {"&EventHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttributes","obj:\"\\\\BaseNamedObjects\\\\MyEvent\""}
    }, true },
    { "NtSetEvent", {
        {"EventHandle","0x..."},
        {"&PreviousState","auto"}
    }, true },
    { "NtResetEvent", {
        {"EventHandle","0x..."},
        {"&PreviousState","auto"}
    }, true },
    { "NtPulseEvent", {
        {"EventHandle","0x..."},
        {"&PreviousState","auto"}
    }, true },
    { "NtClearEvent", {
        {"EventHandle","0x..."}
    }, true },
    { "NtCreateEventPair", {
        {"&EventPairHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtOpenEventPair", {
        {"&EventPairHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtSetHighEventPair", {
        {"EventPairHandle","0x..."}
    }, true },
    { "NtSetLowEventPair", {
        {"EventPairHandle","0x..."}
    }, true },
    { "NtSetHighWaitLowEventPair", {
        {"EventPairHandle","0x..."}
    }, true },
    { "NtSetLowWaitHighEventPair", {
        {"EventPairHandle","0x..."}
    }, true },
    { "NtWaitHighEventPair", {
        {"EventPairHandle","0x..."}
    }, true },
    { "NtWaitLowEventPair", {
        {"EventPairHandle","0x..."}
    }, true },
    { "NtCreateMutant", {
        {"&MutantHandle","auto"},
        {"DesiredAccess","0x1F0001"},
        {"&ObjectAttributes","0"},
        {"InitialOwner","0"}
    }, true },
    { "NtOpenMutant", {
        {"&MutantHandle","auto"},
        {"DesiredAccess","0x1F0001"},
        {"&ObjectAttributes","obj:\"\\\\BaseNamedObjects\\\\MyMutex\""}
    }, true },
    { "NtReleaseMutant", {
        {"MutantHandle","0x..."},
        {"&PreviousCount","auto"}
    }, true },
    { "NtQueryMutant", {
        {"MutantHandle","0x..."},
        {"MutantInfoClass","0"},
        {"&MutantInfo","auto"},
        {"MutantInfoLen","fill:0x18"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtCreateSemaphore", {
        {"&SemaphoreHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","0"},
        {"InitialCount","1"},
        {"MaximumCount","1"}
    }, true },
    { "NtOpenSemaphore", {
        {"&SemaphoreHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","obj:\"\\\\BaseNamedObjects\\\\MySem\""}
    }, true },
    { "NtReleaseSemaphore", {
        {"SemaphoreHandle","0x..."},
        {"ReleaseCount","1"},
        {"&PreviousCount","auto"}
    }, true },
    { "NtQuerySemaphore", {
        {"SemaphoreHandle","0x..."},
        {"SemaphoreInfoClass","0"},
        {"&SemaphoreInfo","auto"},
        {"SemaphoreInfoLen","fill:0x20"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtCreateTimer", {
        {"&TimerHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","0"},
        {"TimerType","1"}
    }, true },
    { "NtCreateTimer2", {
        {"&TimerHandle","auto"},
        {"Reserved1","0"},
        {"Reserved2","0"},
        {"Attributes","0"},
        {"DesiredAccess","0x1F0003"}
    }, true },
    { "NtOpenTimer", {
        {"&TimerHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","obj:\"\\\\BaseNamedObjects\\\\MyTimer\""}
    }, true },
    { "NtSetTimer", {
        {"TimerHandle","0x..."},
        {"&DueTime","fill:0x60000000"},
        {"TimerApcRoutine","0"},
        {"TimerContext","0"},
        {"WakeTimer","0"},
        {"Period","0"},
        {"&PreviousState","auto"}
    }, true },
    { "NtSetTimer2", {
        {"TimerHandle","0x..."},
        {"&DueTime","fill:0x60000000"},
        {"&Period","0"},
        {"&Parameters","auto"}
    }, true },
    { "NtSetTimerEx", {
        {"TimerHandle","0x..."},
        {"TimerSetInformationClass","0"},
        {"TimerSetInformation","auto"},
        {"TimerSetInformationLength","fill:0x10"}
    }, true },
    { "NtCancelTimer", {
        {"TimerHandle","0x..."},
        {"&CurrentState","auto"}
    }, true },
    { "NtQueryTimer", {
        {"TimerHandle","0x..."},
        {"TimerInfoClass","0"},
        {"&TimerInfo","auto"},
        {"TimerInfoLen","fill:0x18"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtWaitForSingleObject", {
        {"Handle","0x..."},
        {"Alertable","0"},
        {"&Timeout","fill:0x10270000"}
    }, true },
    { "NtWaitForMultipleObjects", {
        {"Count","1"},
        {"&Handles","auto"},
        {"WaitType","1"},
        {"Alertable","0"},
        {"&Timeout","fill:0x10270000"}
    }, true },
    { "NtWaitForMultipleObjects32", {
        {"Count","1"},
        {"&Handles","auto"},
        {"WaitType","1"},
        {"Alertable","0"},
        {"&Timeout","fill:0x10270000"}
    }, true },
    { "NtSignalAndWaitForSingleObject", {
        {"SignalHandle","0x..."},
        {"WaitHandle","0x..."},
        {"Alertable","0"},
        {"&Timeout","fill:0x10270000"}
    }, true },
    { "NtCreateKeyedEvent", {
        {"&KeyedEventHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","0"},
        {"Flags","0"}
    }, true },
    { "NtOpenKeyedEvent", {
        {"&KeyedEventHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtReleaseKeyedEvent", {
        {"KeyedEventHandle","0x..."},
        {"Key","0"},
        {"Alertable","0"},
        {"&Timeout","0"}
    }, true },
    { "NtWaitForKeyedEvent", {
        {"KeyedEventHandle","0x..."},
        {"Key","0"},
        {"Alertable","0"},
        {"&Timeout","0"}
    }, true },
    { "NtCreateIoCompletion", {
        {"&IoCompletionHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","0"},
        {"Count","0"}
    }, true },
    { "NtOpenIoCompletion", {
        {"&IoCompletionHandle","auto"},
        {"DesiredAccess","0x1F0003"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtSetIoCompletion", {
        {"IoCompletionHandle","0x..."},
        {"CompletionKey","0"},
        {"CompletionContext","0"},
        {"CompletionStatus","0"},
        {"CompletionInformation","0"}
    }, true },
    { "NtSetIoCompletionEx", {
        {"IoCompletionHandle","0x..."},
        {"WaitCompletionPacketHandle","0x..."},
        {"CompletionKey","0"},
        {"CompletionContext","0"},
        {"CompletionStatus","0"},
        {"CompletionInformation","0"}
    }, true },
    { "NtRemoveIoCompletion", {
        {"IoCompletionHandle","0x..."},
        {"&CompletionKey","auto"},
        {"&CompletionContext","auto"},
        {"&IoStatusBlock","auto"},
        {"&Timeout","0"}
    }, true },
    { "NtRemoveIoCompletionEx", {
        {"IoCompletionHandle","0x..."},
        {"&IoCompletionInfo","auto"},
        {"Count","1"},
        {"&NumEntriesRemoved","auto"},
        {"&Timeout","0"},
        {"Alertable","0"}
    }, true },
    { "NtQueryIoCompletion", {
        {"IoCompletionHandle","0x..."},
        {"InfoClass","0"},
        {"&Info","auto"},
        {"InfoLen","fill:0x8"},
        {"&ReturnLength","auto"}
    }, true },

    // ---- Ipc / Alpc ----
    { "NtCreatePort", {
        {"&PortHandle","auto"},
        {"&ObjectAttrs","0"},
        {"MaxConnectInfoLength","0x100"},
        {"MaxDataLength","0x100"},
        {"Reserved","0"}
    }, true },
    { "NtConnectPort", {
        {"&PortHandle","auto"},
        {"&PortName","str:\"\\\\BaseNamedObjects\\\\MyPort\""},
        {"&SecurityQos","auto"},
        {"&ClientView","0"},
        {"&ServerView","0"},
        {"&MaxMessageLen","auto"},
        {"&ConnectionInfo","0"},
        {"&ConnectionInfoLen","0"}
    }, true },
    { "NtSecureConnectPort", {
        {"&PortHandle","auto"},
        {"&PortName","str:\"\\\\BaseNamedObjects\\\\MyPort\""},
        {"&SecurityQos","auto"},
        {"&ClientView","0"},
        {"&RequiredServerSid","0"},
        {"&ServerView","0"},
        {"&MaxMessageLen","auto"},
        {"&ConnectionInfo","0"},
        {"&ConnectionInfoLen","0"}
    }, true },
    { "NtListenPort", {
        {"PortHandle","0x..."},
        {"&ConnectMsg","auto"}
    }, true },
    { "NtAcceptConnectPort", {
        {"&PortHandle","auto"},
        {"PortContext","0"},
        {"&ConnectMsg","auto"},
        {"AcceptConn","1"},
        {"&ServerView","0"},
        {"&ClientView","0"}
    }, true },
    { "NtCompleteConnectPort", {
        {"PortHandle","0x..."}
    }, true },
    { "NtRequestPort", {
        {"PortHandle","0x..."},
        {"&Request","auto"}
    }, true },
    { "NtRequestWaitReplyPort", {
        {"PortHandle","0x..."},
        {"&Request","auto"},
        {"&Reply","auto"}
    }, true },
    { "NtReplyPort", {
        {"PortHandle","0x..."},
        {"&Reply","auto"}
    }, true },
    { "NtReplyWaitReceivePort", {
        {"PortHandle","0x..."},
        {"&PortContext","0"},
        {"&Reply","auto"},
        {"&Receive","auto"}
    }, true },
    { "NtReplyWaitReceivePortEx", {
        {"PortHandle","0x..."},
        {"&PortContext","0"},
        {"&Reply","auto"},
        {"&Receive","auto"},
        {"&Timeout","0"}
    }, true },
    { "NtReplyWaitReplyPort", {
        {"PortHandle","0x..."},
        {"&Reply","auto"}
    }, true },
    { "NtAlpcCreatePort", {
        {"&PortHandle","auto"},
        {"&ObjectAttrs","0"},
        {"&PortAttributes","auto"}
    }, true },
    { "NtAlpcConnectPort", {
        {"&PortHandle","auto"},
        {"&PortName","str:\"\\\\RPC Control\\\\MyPort\""},
        {"&ObjectAttrs","0"},
        {"&PortAttributes","auto"},
        {"Flags","0"},
        {"&RequiredServerSid","0"},
        {"&ConnectionMessage","0"},
        {"&BufferLength","0"},
        {"&OutMessageAttributes","0"},
        {"&InMessageAttributes","0"},
        {"&Timeout","0"}
    }, true },
    { "NtAlpcConnectPortEx", {
        {"&PortHandle","auto"},
        {"&ConnectionPortObjectAttributes","0"},
        {"&ClientPortObjectAttributes","0"},
        {"&PortAttributes","auto"},
        {"Flags","0"},
        {"&ServerSecurityRequirements","0"},
        {"&ConnectionMessage","0"},
        {"&BufferLength","0"},
        {"&OutMessageAttributes","0"},
        {"&InMessageAttributes","0"},
        {"&Timeout","0"}
    }, true },
    { "NtAlpcSendWaitReceivePort", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"&SendMessage","0"},
        {"&SendMessageAttributes","0"},
        {"&ReceiveBuffer","0"},
        {"&BufferLength","0"},
        {"&ReceiveMessageAttributes","0"},
        {"&Timeout","0"}
    }, true },
    { "NtAlpcDisconnectPort", {
        {"PortHandle","0x..."},
        {"Flags","0"}
    }, true },
    { "NtAlpcCreatePortSection", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"SectionHandle","0"},
        {"SectionSize","fill:0x1000"},
        {"&AlpcSectionHandle","auto"},
        {"&ActualSectionSize","auto"}
    }, true },
    { "NtAlpcDeletePortSection", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"SectionHandle","0x..."}
    }, true },
    { "NtAlpcCreateResourceReserve", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"MessageSize","0x100"},
        {"&ResourceId","auto"}
    }, true },
    { "NtAlpcDeleteResourceReserve", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"ResourceId","0"}
    }, true },
    { "NtAlpcCreateSectionView", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"&ViewAttributes","auto"}
    }, true },
    { "NtAlpcDeleteSectionView", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"ViewBase","0"}
    }, true },
    { "NtAlpcCreateSecurityContext", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"&SecurityAttribute","auto"}
    }, true },
    { "NtAlpcDeleteSecurityContext", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"ContextHandle","0"}
    }, true },
    { "NtAlpcRevokeSecurityContext", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"ContextHandle","0"}
    }, true },
    { "NtAlpcQueryInformation", {
        {"PortHandle","0x..."},
        {"PortInformationClass","0"},
        {"&PortInformation","auto"},
        {"Length","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtAlpcQueryInformationMessage", {
        {"PortHandle","0x..."},
        {"&PortMessage","auto"},
        {"MessageInformationClass","0"},
        {"&MessageInformation","auto"},
        {"Length","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtAlpcSetInformation", {
        {"PortHandle","0x..."},
        {"PortInformationClass","0"},
        {"PortInformation","auto"},
        {"Length","fill:0x100"}
    }, true },
    { "NtAlpcImpersonateClientOfPort", {
        {"PortHandle","0x..."},
        {"&PortMessage","auto"},
        {"Flags","0"}
    }, true },
    { "NtAlpcImpersonateClientContainerOfPort", {
        {"PortHandle","0x..."},
        {"&PortMessage","auto"},
        {"Flags","0"}
    }, true },
    { "NtAlpcOpenSenderProcess", {
        {"&ProcessHandle","auto"},
        {"PortHandle","0x..."},
        {"&PortMessage","auto"},
        {"Flags","0"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtAlpcOpenSenderThread", {
        {"&ThreadHandle","auto"},
        {"PortHandle","0x..."},
        {"&PortMessage","auto"},
        {"Flags","0"},
        {"DesiredAccess","0x1FFFFF"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtAlpcCancelMessage", {
        {"PortHandle","0x..."},
        {"Flags","0"},
        {"&MessageContext","auto"}
    }, true },

    // ---- Object Directory ----
    { "NtCreateDirectoryObject", {
        {"&DirectoryHandle","auto"},
        {"DesiredAccess","0xF000F"},
        {"&ObjectAttrs","obj:\"\\\\BaseNamedObjects\\\\MyDir\""}
    }, true },
    { "NtCreateDirectoryObjectEx", {
        {"&DirectoryHandle","auto"},
        {"DesiredAccess","0xF000F"},
        {"&ObjectAttrs","0"},
        {"ShadowDirectoryHandle","0"},
        {"Flags","0"}
    }, true },
    { "NtOpenDirectoryObject", {
        {"&DirectoryHandle","auto"},
        {"DesiredAccess","0xF000F"},
        {"&ObjectAttrs","obj:\"\\\\BaseNamedObjects\""}
    }, true },
    { "NtQueryDirectoryObject", {
        {"DirectoryHandle","0x..."},
        {"&Buffer","auto"},
        {"Length","fill:0x1000"},
        {"ReturnSingleEntry","0"},
        {"RestartScan","1"},
        {"&Context","auto"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtCreatePrivateNamespace", {
        {"&NamespaceHandle","auto"},
        {"DesiredAccess","0xF000F"},
        {"&ObjectAttrs","0"},
        {"&BoundaryDescriptor","auto"}
    }, true },
    { "NtOpenPrivateNamespace", {
        {"&NamespaceHandle","auto"},
        {"DesiredAccess","0xF000F"},
        {"&ObjectAttrs","0"},
        {"&BoundaryDescriptor","auto"}
    }, true },
    { "NtDeletePrivateNamespace", {
        {"NamespaceHandle","0x..."}
    }, true },
    { "NtQueryObject", {
        {"Handle","0x..."},
        {"ObjectInformationClass","0"},
        {"&ObjectInformation","auto"},
        {"ObjectInformationLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetInformationObject", {
        {"Handle","0x..."},
        {"ObjectInformationClass","0"},
        {"ObjectInformation","auto"},
        {"ObjectInformationLength","fill:0x8"}
    }, true },
    { "NtClose", {
        {"Handle","0x..."}
    }, true },
    { "NtQuerySecurityObject", {
        {"Handle","0x..."},
        {"SecurityInformation","0x4"},
        {"&SecurityDescriptor","auto"},
        {"Length","fill:0x200"},
        {"&LengthNeeded","auto"}
    }, true },

    // ---- Symbolic Link ----
    { "NtCreateSymbolicLinkObject", {
        {"&LinkHandle","auto"},
        {"DesiredAccess","0xF0001"},
        {"&ObjectAttrs","0"},
        {"&LinkTarget","str:\"\\\\Target\""}
    }, true },
    { "NtOpenSymbolicLinkObject", {
        {"&LinkHandle","auto"},
        {"DesiredAccess","0xF0001"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtQuerySymbolicLinkObject", {
        {"LinkHandle","0x..."},
        {"&LinkTarget","auto"},
        {"&ReturnedLength","auto"}
    }, true },

    // ---- Debug ----

    // ---- Driver And System ----
    { "NtLoadDriver", {
        {"&DriverServiceName","str:\"\\\\Registry\\\\Machine\\\\System\\\\CurrentControlSet\\\\Services\\\\MyDrv\""}
    }, true },
    { "NtUnloadDriver", {
        {"&DriverServiceName","str:\"\\\\Registry\\\\Machine\\\\System\\\\CurrentControlSet\\\\Services\\\\MyDrv\""}
    }, true },
    { "NtSetSystemInformation", {
        {"SystemInfoClass","0"},
        {"SystemInfo","auto"},
        {"SystemInfoLen","fill:0x100"}
    }, true },
    { "NtQuerySystemInformationEx", {
        {"SystemInfoClass","5"},
        {"InputBuffer","0"},
        {"InputBufferLen","0"},
        {"&SystemInfo","auto"},
        {"SystemInfoLen","fill:0x1000"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetSystemTime", {
        {"&NewTime","fill:0x0"},
        {"&OldTime","auto"}
    }, true },
    { "NtQuerySystemTime", {
        {"&SystemTime","auto"}
    }, true },
    { "NtQuerySystemTimePrecise", {
        {"&SystemTime","auto"}
    }, true },
    { "NtQueryInterruptTime", {
        {"&InterruptTime","auto"}
    }, true },
    { "NtQueryInterruptTimePrecise", {
        {"&InterruptTime","auto"}
    }, true },
    { "NtQueryUnbiasedInterruptTime", {
        {"&UnbiasedInterruptTime","auto"}
    }, true },
    { "NtQuerySystemEnvironmentValue", {
        {"&VariableName","str:\"PATH\""},
        {"&Value","auto"},
        {"ValueLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetSystemEnvironmentValue", {
        {"&VariableName","str:\"MyVar\""},
        {"&Value","str:\"MyValue\""}
    }, true },
    { "NtQuerySystemEnvironmentValueEx", {
        {"&VariableName","str:\"PATH\""},
        {"&VendorGuid","auto"},
        {"&Value","auto"},
        {"&ValueLength","auto"},
        {"&Attributes","auto"}
    }, true },
    { "NtSetSystemEnvironmentValueEx", {
        {"&VariableName","str:\"MyVar\""},
        {"&VendorGuid","auto"},
        {"&Value","auto"},
        {"ValueLength","fill:0x100"},
        {"Attributes","0x7"}
    }, true },
    { "NtQueryTimerResolution", {
        {"&MaximumTime","auto"},
        {"&MinimumTime","auto"},
        {"&CurrentTime","auto"}
    }, true },
    { "NtSetTimerResolution", {
        {"DesiredTime","10000"},
        {"SetResolution","1"},
        {"&ActualTime","auto"}
    }, true },
    { "NtQueryDefaultLocale", {
        {"UserProfile","1"},
        {"&DefaultLocaleId","auto"}
    }, true },
    { "NtSetDefaultLocale", {
        {"UserProfile","1"},
        {"DefaultLocaleId","0x409"}
    }, true },
    { "NtQueryDefaultUILanguage", {
        {"&DefaultUILanguageId","auto"}
    }, true },
    { "NtSetDefaultUILanguage", {
        {"DefaultUILanguageId","0x409"}
    }, true },
    { "NtQueryInstallUILanguage", {
        {"&InstallUILanguageId","auto"}
    }, true },
    { "NtQueryBootOptions", {
        {"&BootOptions","auto"},
        {"&BootOptionsLength","auto"}
    }, true },
    { "NtSetBootOptions", {
        {"&BootOptions","auto"},
        {"FieldsToChange","0"}
    }, true },
    { "NtAddBootEntry", {
        {"&BootEntry","auto"},
        {"&Id","auto"}
    }, true },
    { "NtDeleteBootEntry", {
        {"Id","0"}
    }, true },
    { "NtModifyBootEntry", {
        {"&BootEntry","auto"}
    }, true },
    { "NtEnumerateBootEntries", {
        {"&Buffer","auto"},
        {"&BufferLength","auto"}
    }, true },
    { "NtQueryBootEntryOrder", {
        {"&Ids","auto"},
        {"&Count","auto"}
    }, true },
    { "NtSetBootEntryOrder", {
        {"&Ids","auto"},
        {"Count","1"}
    }, true },
    { "NtSerializeBoot", {
    }, true },
    { "NtDisplayString", {
        {"&String","str:\"Hello\""}
    }, true },
    { "NtAddAtom", {
        {"&AtomName","0"},
        {"Length","0"},
        {"&Atom","auto"}
    }, true },
    { "NtFindAtom", {
        {"&AtomName","0"},
        {"Length","0"},
        {"&Atom","auto"}
    }, true },
    { "NtDeleteAtom", {
        {"Atom","0"}
    }, true },
    { "NtQueryInformationAtom", {
        {"Atom","0"},
        {"AtomInfoClass","0"},
        {"&AtomInformation","auto"},
        {"Length","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetLdtEntries", {
        {"Selector0","0"},
        {"Entry0Low","0"},
        {"Entry0Hi","0"},
        {"Selector1","0"},
        {"Entry1Low","0"},
        {"Entry1Hi","0"}
    }, true },
    { "NtGetPlugPlayEvent", {
        {"EventHandle","0x..."},
        {"Context","0"},
        {"&EventBlock","auto"},
        {"EventBufferSize","fill:0x100"}
    }, true },
    { "NtPlugPlayControl", {
        {"PnPControlClass","0"},
        {"&PnPControlData","auto"},
        {"PnPControlDataLength","fill:0x100"}
    }, true },
    { "NtQueryPortInformationProcess", {
    }, true },
    { "NtQueryDriverEntryOrder", {
        {"&Ids","auto"},
        {"&Count","auto"}
    }, true },
    { "NtSetDriverEntryOrder", {
        {"&Ids","auto"},
        {"Count","1"}
    }, true },
    { "NtCallbackReturn", {
        {"&OutputBuffer","auto"},
        {"OutputLength","0"},
        {"Status","0"}
    }, true },
    { "NtSetDefaultHardErrorPort", {
        {"DefaultHardErrorPort","0x..."}
    }, true },
    { "NtAddDriverEntry", {
        {"&DriverEntry","auto"},
        {"&Id","auto"}
    }, true },
    { "NtDeleteDriverEntry", {
        {"Id","0"}
    }, true },
    { "NtModifyDriverEntry", {
        {"&DriverEntry","auto"}
    }, true },
    { "NtEnumerateDriverEntries", {
        {"&Buffer","auto"},
        {"&BufferLength","auto"}
    }, true },
    { "NtShutdownSystem", {
        {"Action","2"}
    }, true },

    // ---- Power ----
    { "NtPowerInformation", {
        {"InformationLevel","0"},
        {"InputBuffer","0"},
        {"InputBufferLength","0"},
        {"&OutputBuffer","auto"},
        {"OutputBufferLength","fill:0x100"}
    }, true },
    { "NtInitiatePowerAction", {
        {"SystemAction","2"},
        {"MinSystemState","1"},
        {"Flags","0"},
        {"Asynchronous","0"}
    }, true },
    { "NtSetSystemPowerState", {
        {"SystemAction","2"},
        {"MinSystemState","1"},
        {"Flags","0"}
    }, true },
    { "NtIsSystemResumeAutomatic", {
    }, true },
    { "NtRequestDeviceWakeup", {
        {"Device","0x..."}
    }, true },
    { "NtCancelDeviceWakeupRequest", {
        {"Device","0x..."}
    }, true },
    { "NtGetDevicePowerState", {
        {"Device","0x..."},
        {"&State","auto"}
    }, true },
    { "NtCallEnclave", {
        {"Routine","0x<addr>"},
        {"Parameter","0"},
        {"WaitForThread","0"},
        {"&ReturnValue","auto"}
    }, true },

    // ---- Wnf ----
    { "NtQueryWnfStateData", {
        {"&StateName","auto"},
        {"&TypeId","0"},
        {"ExplicitScope","0"},
        {"&ChangeStamp","auto"},
        {"&Buffer","auto"},
        {"&BufferSize","fill:0x100"}
    }, true },
    { "NtUpdateWnfStateData", {
        {"&StateName","auto"},
        {"Buffer","auto"},
        {"Length","0x4"},
        {"&TypeId","0"},
        {"ExplicitScope","0"},
        {"MatchingChangeStamp","0"},
        {"CheckStamp","0"}
    }, true },
    { "NtSubscribeWnfStateChange", {
        {"&StateName","auto"},
        {"ChangeStamp","0"},
        {"EventMask","0"},
        {"&SubscriptionId","auto"}
    }, true },
    { "NtUnsubscribeWnfStateChange", {
        {"&StateName","auto"}
    }, true },
    { "NtCreateWnfStateName", {
        {"&StateName","auto"},
        {"NameLifetime","0"},
        {"DataScope","0"},
        {"PersistData","0"},
        {"&TypeId","auto"},
        {"MaximumStateSize","0x100"},
        {"&SecurityDescriptor","0"}
    }, true },
    { "NtDeleteWnfStateName", {
        {"&StateName","auto"}
    }, true },
    { "NtDeleteWnfStateData", {
        {"&StateName","auto"},
        {"ExplicitScope","0"}
    }, true },
    { "NtEnumerateWnfStateName", {
        {"&StateName","auto"},
        {"&NextStateName","auto"}
    }, true },
    { "NtQueryWnfStateNameInformation", {
        {"&StateName","auto"},
        {"NameInfoClass","0"},
        {"ExplicitScope","0"},
        {"&InfoBuffer","auto"},
        {"InfoBufferSize","fill:0x100"}
    }, true },
    { "NtWaitForWnfStateChange", {
        {"&StateName","auto"},
        {"&ChangeStamp","auto"},
        {"EventMask","0"},
        {"&Timeout","0"}
    }, true },
    { "NtPublishWnfStateData", {
        {"&StateName","auto"},
        {"&TypeId","0"},
        {"Buffer","auto"},
        {"Length","0x4"},
        {"ExplicitScope","0"}
    }, true },
    { "NtQueryWnfSubscription", {
        {"SubscriptionId","0"},
        {"&SubscriptionInfo","auto"},
        {"SubscriptionInfoLen","fill:0x100"}
    }, true },
    { "NtQueryWnfStateName", {
        {"&StateName","auto"},
        {"&StateNameInfo","auto"}
    }, true },

    // ---- Transaction ----
    { "NtCreateTransaction", {
        {"&TransactionHandle","auto"},
        {"DesiredAccess","0x1F001F"},
        {"&ObjectAttrs","0"},
        {"&Uow","0"},
        {"TmHandle","0"},
        {"CreateOptions","0"},
        {"IsolationLevel","0"},
        {"IsolationFlags","0"},
        {"&Timeout","0"},
        {"&Description","0"}
    }, true },
    { "NtOpenTransaction", {
        {"&TransactionHandle","auto"},
        {"DesiredAccess","0x1F001F"},
        {"&ObjectAttrs","0"},
        {"&Uow","0"},
        {"TmHandle","0"}
    }, true },
    { "NtCommitTransaction", {
        {"TransactionHandle","0x..."},
        {"Wait","1"}
    }, true },
    { "NtRollbackTransaction", {
        {"TransactionHandle","0x..."},
        {"Wait","1"}
    }, true },
    { "NtCreateTransactionManager", {
        {"&TmHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"&ObjectAttrs","0"},
        {"&LogFileName","0"},
        {"CreateOptions","0"},
        {"CommitStrength","0"}
    }, true },
    { "NtOpenTransactionManager", {
        {"&TmHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"&ObjectAttrs","0"},
        {"&LogFileName","0"},
        {"&TmIdentity","0"},
        {"OpenOptions","0"}
    }, true },
    { "NtRecoverTransactionManager", {
        {"TmHandle","0x..."}
    }, true },
    { "NtQueryInformationTransaction", {
        {"TransactionHandle","0x..."},
        {"TransactionInfoClass","0"},
        {"&TransactionInfo","auto"},
        {"TransactionInfoLen","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtQueryInformationTransactionManager", {
        {"TmHandle","0x..."},
        {"InfoClass","0"},
        {"&Info","auto"},
        {"InfoLen","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetInformationTransaction", {
        {"TransactionHandle","0x..."},
        {"InfoClass","0"},
        {"Info","auto"},
        {"InfoLen","fill:0x100"}
    }, true },
    { "NtSetInformationTransactionManager", {
        {"TmHandle","0x..."},
        {"InfoClass","0"},
        {"Info","auto"},
        {"InfoLen","fill:0x100"}
    }, true },
    { "NtEnumerateTransactionObject", {
        {"RootObjectHandle","0x..."},
        {"QueryType","0"},
        {"&ObjectCursor","auto"},
        {"CursorLen","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtCreateEnlistment", {
        {"&EnlistmentHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"ResourceManagerHandle","0x..."},
        {"TransactionHandle","0x..."},
        {"&ObjectAttrs","0"},
        {"CreateOptions","0"},
        {"NotificationMask","0"},
        {"EnlistmentKey","0"}
    }, true },
    { "NtOpenEnlistment", {
        {"&EnlistmentHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"ResourceManagerHandle","0x..."},
        {"&EnlistmentGuid","auto"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtCommitEnlistment", {
        {"EnlistmentHandle","0x..."},
        {"&TmVirtualClock","0"}
    }, true },
    { "NtRollbackEnlistment", {
        {"EnlistmentHandle","0x..."},
        {"&TmVirtualClock","0"}
    }, true },
    { "NtPrePrepareEnlistment", {
        {"EnlistmentHandle","0x..."},
        {"&TmVirtualClock","0"}
    }, true },
    { "NtPrepareEnlistment", {
        {"EnlistmentHandle","0x..."},
        {"&TmVirtualClock","0"}
    }, true },
    { "NtGetNotificationResourceManager", {
        {"ResourceManagerHandle","0x..."},
        {"&TransactionNotification","auto"},
        {"NotificationLen","fill:0x100"},
        {"&Timeout","0"},
        {"&ReturnLength","auto"},
        {"Asynchronous","0"},
        {"AsynchronousContext","0"}
    }, true },
    { "NtCreateResourceManager", {
        {"&ResourceManagerHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"TmHandle","0x..."},
        {"&RmGuid","auto"},
        {"&ObjectAttrs","0"},
        {"CreateOptions","0"},
        {"&Description","0"}
    }, true },
    { "NtOpenResourceManager", {
        {"&ResourceManagerHandle","auto"},
        {"DesiredAccess","0x1F0000"},
        {"TmHandle","0x..."},
        {"&RmGuid","auto"},
        {"&ObjectAttrs","0"}
    }, true },
    { "NtQueryInformationResourceManager", {
        {"ResourceManagerHandle","0x..."},
        {"InfoClass","0"},
        {"&Info","auto"},
        {"InfoLen","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtQueryInformationEnlistment", {
        {"EnlistmentHandle","0x..."},
        {"InfoClass","0"},
        {"&Info","auto"},
        {"InfoLen","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtSetInformationEnlistment", {
        {"EnlistmentHandle","0x..."},
        {"InfoClass","0"},
        {"Info","auto"},
        {"InfoLen","fill:0x100"}
    }, true },
    { "NtSetInformationResourceManager", {
        {"ResourceManagerHandle","0x..."},
        {"InfoClass","0"},
        {"Info","auto"},
        {"InfoLen","fill:0x100"}
    }, true },

    // ---- Profile ----
    { "NtCreateProfile", {
        {"&ProfileHandle","auto"},
        {"ProcessHandle","cur"},
        {"ImageBase","0"},
        {"ImageSize","0x1000"},
        {"BucketSize","0"},
        {"&Buffer","auto"},
        {"BufferSize","fill:0x1000"},
        {"ProfileSource","0"},
        {"Affinity","0"}
    }, true },
    { "NtCreateProfileEx", {
        {"&ProfileHandle","auto"},
        {"ProcessHandle","cur"},
        {"ImageBase","0"},
        {"ImageSize","0x1000"},
        {"BucketSize","0"},
        {"&Buffer","auto"},
        {"BufferSize","fill:0x1000"},
        {"ProfileSource","0"},
        {"GroupAffinityCount","0"},
        {"&GroupAffinity","0"}
    }, true },
    { "NtStartProfile", {
        {"ProfileHandle","0x..."}
    }, true },
    { "NtStopProfile", {
        {"ProfileHandle","0x..."}
    }, true },
    { "NtQueryPerformanceCounter", {
        {"&PerformanceCounter","auto"},
        {"&PerformanceFrequency","auto"}
    }, true },

    // ---- License ----
    { "NtQueryLicenseValue", {
        {"&ValueName","str:\"TestLicense\""},
        {"&Type","auto"},
        {"&Data","auto"},
        {"DataSize","fill:0x100"},
        {"&ResultDataSize","auto"}
    }, true },
    { "NtSetLicenseValue", {
        {"&ValueName","str:\"TestLicense\""},
        {"Type","4"},
        {"Data","fill:0x1"},
        {"DataSize","fill:0x4"}
    }, true },
    { "NtQuerySecurityPolicy", {
        {"SecurityEventType","0"},
        {"SecurityEventInformationClass","0"},
        {"&SecurityEventInformation","auto"},
        {"SecurityEventInformationLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },

    // ---- Misc ----
    { "NtGetTickCount", {
    }, true },
    { "NtQueryAuxiliaryCounterFrequency", {
        {"&Frequency","auto"}
    }, true },
    { "NtQueryCycleTime", {
        {"&CycleTime","auto"}
    }, true },
    { "NtQuerySystemTimeOfDayInformation", {
        {"&TimeOfDayInformation","auto"},
        {"TimeOfDayInformationLength","fill:0x30"},
        {"&ReturnLength","auto"}
    }, true },

    // ---- Enclave ----
    { "NtCreateEnclave", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","auto"},
        {"ZeroBits","0"},
        {"Size","0x1000"},
        {"InitialCommitment","0"},
        {"EnclaveType","1"},
        {"&EnclaveInformation","0"},
        {"EnclaveInformationLength","0"},
        {"&EnclaveError","0"}
    }, true },
    { "NtInitializeEnclave", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"&EnclaveInformation","auto"},
        {"EnclaveInformationLength","fill:0x100"},
        {"&EnclaveError","0"}
    }, true },
    { "NtLoadEnclaveData", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"&Buffer","auto"},
        {"BufferSize","fill:0x1000"},
        {"Protect","0x04"},
        {"&PageInformation","0"},
        {"PageInformationLength","0"},
        {"&NumberOfBytesWritten","0"},
        {"&EnclaveError","0"}
    }, true },
    { "NtTerminateEnclave", {
        {"BaseAddress","fill:0x..."},
        {"WaitForThread","1"}
    }, true },
    { "NtIsEnclaveTypeSupported", {
        {"EnclaveType","1"}
    }, true },
    { "NtQueryInformationEnclave", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"EnclaveInformationClass","0"},
        {"&EnclaveInformation","auto"},
        {"EnclaveInformationLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtWow64AllocateVirtualMemory64", {
        {"ProcessHandle","cur"},
        {"&BaseAddress","auto"},
        {"ZeroBits","0"},
        {"&RegionSize","fill:0x1000"},
        {"AllocationType","0x3000"},
        {"Protect","0x04"}
    }, true },
    { "NtWow64ReadVirtualMemory64", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"Buffer","auto"},
        {"BufferSize","0x8"},
        {"&BytesRead","auto"}
    }, true },
    { "NtWow64WriteVirtualMemory64", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"Buffer","fill:0x41414141"},
        {"BufferSize","0x8"},
        {"&BytesWritten","auto"}
    }, true },
    { "NtWow64GetNativeSystemInformation", {
        {"SystemInformationClass","0"},
        {"&SystemInformation","auto"},
        {"SystemInformationLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtWow64QueryInformationProcess64", {
        {"ProcessHandle","0x..."},
        {"ProcessInformationClass","0"},
        {"&ProcessInformation","auto"},
        {"ProcessInformationLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtWow64QueryVirtualMemory64", {
        {"ProcessHandle","cur"},
        {"BaseAddress","fill:0x..."},
        {"MemoryInformationClass","0"},
        {"&MemoryInformation","auto"},
        {"MemoryInformationLength","fill:0x100"},
        {"&ReturnLength","auto"}
    }, true },
    { "NtWow64CallFunction64", {
        {"ProcessHandle","cur"},
        {"Function","0"},
        {"InSize","0"},
        {"&InputBuffer","0"},
        {"OutSize","0x100"},
        {"&OutputBuffer","auto"},
        {"&ReturnSize","auto"}
    }, true },
    { "NtWow64GetThreadContext", {
        {"ThreadHandle","0x..."},
        {"&ThreadContext","auto"}
    }, true },
    { "NtCreateIoRing", {
        {"&IoRingHandle","auto"},
        {"IoRingFlags","0"},
        {"SubmissionQueueSize","0x10"},
        {"CompletionQueueSize","0x10"},
        {"&Parameters","auto"}
    }, true },
    { "NtSubmitIoRing", {
        {"IoRingHandle","0x..."},
        {"Flags","0"},
        {"WaitOperations","0"},
        {"&Timeout","0"}
    }, true },
    { "NtSetIoRingCompletionEvent", {
        {"IoRingHandle","0x..."},
        {"EventHandle","0x..."}
    }, true },
    { "NtQueryIoRingCapabilities", {
        {"CapabilitiesLength","fill:0x20"},
        {"&Capabilities","auto"}
    }, true },
    { "NtCancelIoRing", {
        {"IoRingHandle","0x..."}
    }, true },

    });
}

} // namespace SyscallLab

// Auto-generated — Reference catalog (non-syscall APIs)
// These are shown only in the API Browser; runtime execution is refused.

namespace SyscallLab {

void Menu_PopulateReferenceCatalog(std::vector<ApiSpec>& out) {
    out.insert(out.end(), {
    // ---- Rtl - Heap ----
    { "REF:RtlAllocateHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlFreeHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReAllocateHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlSizeHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCreateHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDestroyHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlLockHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlUnlockHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCompactHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlValidateHeap", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlZeroMemory", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCopyMemory", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlFillMemory", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlMoveMemory", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCompareMemory", { {"(info)","Rtl - Heap — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Rtl - String ----
    { "REF:RtlInitString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInitUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInitAnsiString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlFreeUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlFreeAnsiString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAppendUnicodeStringToString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAppendUnicodeToString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAppendAsciizToString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCompareUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCompareUnicodeStrings", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlEqualUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlEqualString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlUpcaseUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDowncaseUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlUnicodeStringToInteger", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlIntegerToUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAnsiStringToUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlUnicodeStringToAnsiString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDuplicateUnicodeString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGUIDFromString", { {"(info)","Rtl - String — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Rtl - Process/Thread ----
    { "REF:RtlCreateUserProcess", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCreateUserThread", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlExitUserProcess", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlExitUserThread", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInitializeProcessParameters", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCreateProcessParameters", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCreateProcessParametersEx", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDestroyProcessParameters", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlFreeProcessParameters", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlNormalizeProcessParameters", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDeNormalizeProcessParameters", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAcquirePrivilege", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReleasePrivilege", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlImpersonateSelf", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlImpersonateSelfEx", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCreateUserStack", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlFreeUserStack", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCreateEnvironment", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDestroyEnvironment", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlSetEnvironmentVar", { {"(info)","Rtl - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Rtl - Registry ----
    { "REF:RtlpNtOpenKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtCreateKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtEnumerateSubKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtQueryValueKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtSetValueKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtMakeTemporaryKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtQuitSystem", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtAllocateUuids", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtCreateGenericKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtEnumerateKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtDeleteKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtFlushKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtQueryKey", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpNtOpenKeyEx", { {"(info)","Rtl - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Rtl - Exception/Unwind ----
    { "REF:RtlCaptureContext", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRestoreContext", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlUnwind", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlUnwindEx", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlVirtualUnwind", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAddFunctionTable", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDeleteFunctionTable", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInstallFunctionTableCallback", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlLookupFunctionEntry", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAddVectoredExceptionHandler", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRemoveVectoredExceptionHandler", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAddVectoredContinueHandler", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRemoveVectoredContinueHandler", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlPcToFileHeader", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlImageNtHeader", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReportException", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReportCriticalFailure", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRaiseException", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlCaptureStackBackTrace", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAddGrowableFunctionTable", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDeleteGrowableFunctionTable", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGrowFunctionTable", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetFrame", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlSetFrame", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetCallersAddress", { {"(info)","Rtl - Exception/Unwind — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Rtl - System/Version ----
    { "REF:RtlGetVersion", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlVerifyVersionInfo", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetCurrentPeb", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetCurrentTeb", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetCurrentProcessId", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetCurrentThreadId", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetLastWin32Error", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlSetLastWin32Error", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetNtVersionNumbers", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetNativeSystemInformation", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRaiseStatus", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlNtStatusToDosError", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlIsDosDeviceName_U", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDosPathNameToNtPathName_U", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlIsNameLegalDOS8Dot3", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDosPathNameToNtPathName_U_WithStatus", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDosPathNameToRelativeNtPathName_U", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReleaseRelativeName", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetFullPathName_U", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetFullPathName_UEx", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetLongNameFromShortName", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlGetShortNameFromLongName", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlIsValidPathName", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlIsDosDeviceName_Ustr", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDetermineDosPathNameType_U", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlIsUntrustedObject", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlpWin32NTNameToNtPathName_U", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReleasePebLock", { {"(info)","Rtl - System/Version — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Rtl - Sync/Locking ----
    { "REF:RtlAcquireSRWLockExclusive", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReleaseSRWLockExclusive", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlAcquireSRWLockShared", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlReleaseSRWLockShared", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInitializeSRWLock", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlTryAcquireSRWLockExclusive", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlTryAcquireSRWLockShared", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRunOnceExecuteOnce", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRunOnceBeginInitialize", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlRunOnceComplete", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInitializeConditionVariable", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlSleepConditionVariableSRW", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlWakeConditionVariable", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlWakeAllConditionVariable", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInitializeCriticalSection", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlDeleteCriticalSection", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlEnterCriticalSection", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlLeaveCriticalSection", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlTryEnterCriticalSection", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RtlInitializeGenericTable", { {"(info)","Rtl - Sync/Locking — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Kernel32 - File ----
    { "REF:CreateFileA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateFileW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ReadFile", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WriteFile", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DeleteFileA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DeleteFileW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CopyFileA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CopyFileW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:MoveFileA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:MoveFileW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetFileSize", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetFileSizeEx", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetFilePointer", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetFilePointerEx", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateDirectoryA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateDirectoryW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RemoveDirectoryA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RemoveDirectoryW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindFirstFileA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindFirstFileW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindNextFileA", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindNextFileW", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindClose", { {"(info)","Kernel32 - File — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Kernel32 - Process/Thread ----
    { "REF:GetCurrentProcess", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetCurrentProcessId", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetCurrentThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetCurrentThreadId", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:OpenProcess", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:OpenThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:TerminateProcess", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:TerminateThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ExitThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ExitProcess", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetExitCodeProcess", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetExitCodeThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DuplicateHandle", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CloseHandle", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WaitForSingleObject", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WaitForMultipleObjects", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SuspendThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ResumeThread", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetThreadPriority", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetThreadPriority", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetThreadContext", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetThreadContext", { {"(info)","Kernel32 - Process/Thread — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Kernel32 - Sync Objects ----
    { "REF:CreateEventA", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateEventW", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetEvent", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ResetEvent", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:PulseEvent", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateMutexA", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateMutexW", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ReleaseMutex", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateSemaphoreA", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateSemaphoreW", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ReleaseSemaphore", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateWaitableTimerA", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateWaitableTimerW", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetWaitableTimer", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CancelWaitableTimer", { {"(info)","Kernel32 - Sync Objects — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Kernel32 - Memory ----
    { "REF:VirtualAlloc", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:VirtualAllocEx", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:VirtualFree", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:VirtualFreeEx", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:VirtualProtect", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:VirtualProtectEx", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:VirtualQuery", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:VirtualQueryEx", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ReadProcessMemory", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WriteProcessMemory", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetSystemInfo", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetNativeSystemInfo", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GlobalAlloc", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GlobalFree", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:LocalAlloc", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:LocalFree", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HeapAlloc", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HeapFree", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HeapCreate", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HeapDestroy", { {"(info)","Kernel32 - Memory — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Kernel32 - Module/Library ----
    { "REF:LoadLibraryA", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:LoadLibraryW", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:LoadLibraryExA", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:LoadLibraryExW", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FreeLibrary", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetProcAddress", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetModuleHandleA", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetModuleHandleW", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetModuleFileNameA", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetModuleFileNameW", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetModuleInformation", { {"(info)","Kernel32 - Module/Library — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Kernel32 - Toolhelp32 ----
    { "REF:CreateToolhelp32Snapshot", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Process32First", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Process32Next", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Thread32First", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Thread32Next", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Module32First", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Module32Next", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Heap32ListFirst", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Heap32ListNext", { {"(info)","Kernel32 - Toolhelp32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Advapi32 - Registry ----
    { "REF:RegOpenKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegOpenKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegOpenKeyExA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegOpenKeyExW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegCreateKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegCreateKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegCreateKeyExA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegCreateKeyExW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegCloseKey", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegQueryValueA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegQueryValueW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegQueryValueExA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegQueryValueExW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegSetValueA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegSetValueW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegSetValueExA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegSetValueExW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegDeleteKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegDeleteKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegDeleteValueA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegDeleteValueW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegEnumKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegEnumKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegEnumKeyExA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegEnumKeyExW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegEnumValueA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegEnumValueW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegFlushKey", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegLoadKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegLoadKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegUnLoadKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegUnLoadKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegSaveKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegSaveKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegRestoreKeyA", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RegRestoreKeyW", { {"(info)","Advapi32 - Registry — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Advapi32 - Token/Security ----
    { "REF:OpenProcessToken", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:OpenThreadToken", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:AdjustTokenPrivileges", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:AdjustTokenGroups", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DuplicateToken", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DuplicateTokenEx", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetTokenInformation", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetTokenInformation", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ImpersonateLoggedOnUser", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:RevertToSelf", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ImpersonateSelf", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:LogonUserA", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:LogonUserW", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateProcessAsUserA", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateProcessAsUserW", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateProcessWithLogonW", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateProcessWithTokenW", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InitiateSystemShutdownA", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InitiateSystemShutdownW", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:AbortSystemShutdownA", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:AbortSystemShutdownW", { {"(info)","Advapi32 - Token/Security — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- User32 - Window ----
    { "REF:FindWindowA", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindWindowW", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindWindowExA", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:FindWindowExW", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetWindowTextA", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetWindowTextW", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetWindowTextA", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetWindowTextW", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ShowWindow", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:IsWindowVisible", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetForegroundWindow", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetForegroundWindow", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetWindowRect", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetClientRect", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:MoveWindow", { {"(info)","User32 - Window — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- User32 - Hook/Input ----
    { "REF:SetWindowsHookExA", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetWindowsHookExW", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CallNextHookEx", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:UnhookWindowsHookEx", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetAsyncKeyState", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetKeyState", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetKeyboardState", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetKeyboardState", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:keybd_event", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:mouse_event", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SendInput", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetCursorPos", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetCursorPos", { {"(info)","User32 - Hook/Input — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- GDI32 - Drawing ----
    { "REF:GetDC", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ReleaseDC", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetWindowDC", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BitBlt", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:StretchBlt", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateCompatibleDC", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateCompatibleBitmap", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SelectObject", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DeleteObject", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DeleteDC", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:GetPixel", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetPixel", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreateSolidBrush", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CreatePen", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Rectangle", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:Ellipse", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:TextOutA", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:TextOutW", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DrawTextA", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:DrawTextW", { {"(info)","GDI32 - Drawing — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Network - WinSock ----
    { "REF:WSAStartup", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WSACleanup", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:socket", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:connect", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:bind", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:listen", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:accept", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:send", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:recv", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:sendto", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:recvfrom", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:closesocket", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:shutdown", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:gethostbyname", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:getaddrinfo", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:freeaddrinfo", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:inet_addr", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:inet_ntoa", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:htons", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ntohs", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:htonl", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ntohl", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:select", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:ioctlsocket", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:setsockopt", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:getsockopt", { {"(info)","Network - WinSock — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Network - WinHTTP ----
    { "REF:WinHttpOpen", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpCloseHandle", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpConnect", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpOpenRequest", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpSendRequest", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpReceiveResponse", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpReadData", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpWriteData", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpQueryHeaders", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpSetOption", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpQueryOption", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpSetTimeouts", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:WinHttpAddRequestHeaders", { {"(info)","Network - WinHTTP — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Network - WinInet ----
    { "REF:InternetOpenA", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetOpenW", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetCloseHandle", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetConnectA", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetConnectW", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetOpenUrlA", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetOpenUrlW", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetReadFile", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:InternetWriteFile", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HttpOpenRequestA", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HttpOpenRequestW", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HttpSendRequestA", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HttpSendRequestW", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HttpQueryInfoA", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:HttpQueryInfoW", { {"(info)","Network - WinInet — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Crypto - BCrypt (CNG) ----
    { "REF:BCryptOpenAlgorithmProvider", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptCloseAlgorithmProvider", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptGenerateSymmetricKey", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptDestroyKey", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptEncrypt", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptDecrypt", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptGenRandom", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptCreateHash", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptHash", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptHashData", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptDestroyHash", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptImportKey", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptExportKey", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptSignHash", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptVerifySignature", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptDeriveKey", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptDeriveKeyPBKDF2", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptGenerateKeyPair", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptFinalizeKeyPair", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptImportKeyPair", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptExportKeyPair", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptCreateMultiHash", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptProcessMultiOperations", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptEnumAlgorithms", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptEnumProviders", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptGetProperty", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptSetProperty", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptQueryProviderRegistration", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptResolveProviders", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:BCryptKeyDerivation", { {"(info)","Crypto - BCrypt (CNG) — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Crypto - NCrypt ----
    { "REF:NCryptOpenStorageProvider", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptCloseStorageProvider", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptOpenKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptCloseKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptEncrypt", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptDecrypt", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptCreatePersistedKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptDeleteKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptExportKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptImportKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptSignHash", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptVerifySignature", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptCreateClaim", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptVerifyClaim", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptGetProperty", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptSetProperty", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptFinalizeKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptIsKeyStorageEnabled", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptNotifyChangeKey", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptFreeObject", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptFreeBuffer", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:NCryptTranslateHandle", { {"(info)","Crypto - NCrypt — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- Crypto - CryptoAPI (Legacy) ----
    { "REF:CryptAcquireContext", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptReleaseContext", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptGenKey", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptDestroyKey", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptEncrypt", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptDecrypt", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptCreateHash", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptDestroyHash", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptHashData", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptDeriveKey", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptImportKey", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptExportKey", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptGenRandom", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptProtectData", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptUnprotectData", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptStringToBinary", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CryptBinaryToString", { {"(info)","Crypto - CryptoAPI (Legacy) — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- COM / OLE ----
    { "REF:CoInitialize", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoInitializeEx", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoUninitialize", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoCreateInstance", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoCreateInstanceEx", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetObject", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetClassObject", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoRegisterClassObject", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoRevokeClassObject", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoFreeUnusedLibraries", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoTaskMemAlloc", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoTaskMemFree", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoTaskMemRealloc", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoSetProxyBlanket", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoInitializeSecurity", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoQueryProxyBlanket", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoCopyProxy", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetCallContext", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetObjectContext", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetContextToken", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoImpersonateClient", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoRevertToSelf", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetCallerTID", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetCurrentLogicalThreadId", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetCurrentProcess", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetApartmentType", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CoGetApartmentId", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:OleInitialize", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:OleUninitialize", { {"(info)","COM / OLE — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    // ---- SetupAPI / CfgMgr32 ----
    { "REF:SetupDiGetClassDevsA", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiGetClassDevsW", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiEnumDeviceInfo", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiGetDeviceRegistryPropertyA", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiGetDeviceRegistryPropertyW", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiDestroyDeviceInfoList", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiOpenDevRegKey", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiGetDeviceInstanceIdA", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:SetupDiGetDeviceInstanceIdW", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_Device_IDA", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_Device_IDW", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_Device_ID_ListA", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_Device_ID_ListW", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Locate_DevNodeA", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Locate_DevNodeW", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_DevNode_Status", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_DevNode_Registry_PropertyA", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_DevNode_Registry_PropertyW", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_Parent", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },
    { "REF:CM_Get_Child", { {"(info)","SetupAPI / CfgMgr32 — SYSCALL DEGIL (Rtl/Win32)"} }, false },

    });
}

} // namespace SyscallLab