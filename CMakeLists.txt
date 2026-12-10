cmake_minimum_required(VERSION 3.16)

project(SyscallLab
    VERSION 1.0.0
    DESCRIPTION "SyscallLab - Red Team Evasion & Action Framework"
    LANGUAGES CXX
)

# MASM — x64 asm stub'lari icin zorunlu
enable_language(ASM_MASM)

# ============================================================
# Standart ve Platform Kontrolü
# ============================================================
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR
        "SyscallLab sadece x64 (64-bit) derlenir. "
        "Su an ${CMAKE_SIZEOF_VOID_P * 8}-bit derlemeye calisiyorsun.")
endif()

# ============================================================
# RED TEAM İÇİN HAYATİ AYAR: STATİK RUNTIME (/MT)
# ============================================================
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# ============================================================
# Kaynaklar ve Başlıklar
# ============================================================
set(CPP_SOURCES
    src/main.cpp
    src/Menu.cpp
    src/ActionEngine.cpp
    src/SyscallResolver.cpp
    src/IndirectSyscall.cpp
    src/StackSpoofer.cpp
    src/CETStub.cpp
    src/CETGlobals.cpp
    src/CETEnumSpoofer.cpp
    src/ApiCatalog.cpp
    src/ActionEngineExtra.cpp
    src/ProcessHandlers.cpp
    src/MenuProcessFull.cpp
    src/ThreadHandlers.cpp
    src/MenuThreadFull.cpp
    src/InteractivePrompt.cpp
    src/MemoryHandlers.cpp
    src/MenuMemoryFull.cpp
    src/FileHandlers.cpp
    src/MenuFileFull.cpp
    src/RegistryHandlers.cpp
    src/MenuRegistryFull.cpp
    src/TokenHandlers.cpp
    src/MenuTokenFull.cpp
    src/SyncHandlers.cpp
    src/MenuSyncFull.cpp
    src/SystemHandlers.cpp
    src/MenuSystemFull.cpp
    src/DebugHandlers.cpp
    src/MenuDebugFull.cpp
    src/JobHandlers.cpp
    src/MenuJobFull.cpp
    src/DriverHandlers.cpp
    src/MenuDriverFull.cpp
    src/AlpcHandlers.cpp
    src/TransactionHandlers.cpp
    src/EnclaveHandlers.cpp
    src/Wow64Handlers.cpp
    src/PowerHandlers.cpp
    src/Timer2Handlers.cpp
    src/MenuExtrasFull.cpp
)

set(ASM_SOURCES
    SyscallStub.asm
    SpoofStub.asm
    CETStub.asm
)

set(HEADERS
    include/Menu.hpp
    include/ActionEngine.hpp
    include/SyscallResolver.hpp
    include/IndirectSyscall.hpp
    include/StackSpoofer.hpp
    include/CETStub.hpp
    include/CETEnumSpoofer.hpp
    include/HellsGate.hpp
    include/HalosGate.hpp
    include/ApiCatalog.hpp
    include/ProcessHandlers.hpp
    include/ThreadHandlers.hpp
    include/InteractivePrompt.hpp
    include/MemoryHandlers.hpp
    include/FileHandlers.hpp
    include/RegistryHandlers.hpp
    include/TokenHandlers.hpp
    include/SyncHandlers.hpp
    include/SystemHandlers.hpp
    include/DebugHandlers.hpp
    include/JobHandlers.hpp
    include/DriverHandlers.hpp
    include/AlpcHandlers.hpp
    include/TransactionHandlers.hpp
    include/EnclaveHandlers.hpp
    include/Wow64Handlers.hpp
    include/PowerHandlers.hpp
    include/Timer2Handlers.hpp
)

# ============================================================
# 1. ANA UYGULAMA (Interaktif Menu)
# ============================================================
add_executable(SyscallLab
    ${CPP_SOURCES}
    ${ASM_SOURCES}
    ${HEADERS}
)
target_include_directories(SyscallLab PRIVATE include)
target_link_libraries(SyscallLab PRIVATE ntdll advapi32)

# ============================================================
# 2. PAYLOAD UYGULAMASI (Kuyruktan derlenen)
# ============================================================
# payload.cpp dosyası menüden otomatik oluşturulacak.
# Eğer dosya yoksa derleme hatası vermemesi için kontrol ekliyoruz.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/payload.cpp")
    add_executable(SyscallPayload
        src/payload.cpp
        src/SyscallResolver.cpp
        src/IndirectSyscall.cpp
        src/StackSpoofer.cpp
        src/CETStub.cpp
        src/CETGlobals.cpp
        src/CETEnumSpoofer.cpp
        ${ASM_SOURCES}
    )
    target_include_directories(SyscallPayload PRIVATE include)
    target_link_libraries(SyscallPayload PRIVATE ntdll)
    set_target_properties(SyscallPayload PROPERTIES OUTPUT_NAME "SyscallPayload")
endif()

# ============================================================
# ORTAK DERLEME AYARLARI (Hem SyscallLab hem SyscallPayload icin)
# ============================================================
# CMAKE_MSVC_RUNTIME_LIBRARY zaten /MT ayarini yapiyor.
# Asagidaki dongu, bayraklari her iki hedefe de uygular.
foreach(TARGET_NAME SyscallLab SyscallPayload)
    if(TARGET ${TARGET_NAME})
        # Include dizinleri ve kütüphaneler (yukarida tekrar edildi ama garantiye alalim)
        target_include_directories(${TARGET_NAME} PRIVATE include)
        target_link_libraries(${TARGET_NAME} PRIVATE ntdll advapi32)

        target_compile_definitions(${TARGET_NAME} PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:NOMINMAX>
            $<$<COMPILE_LANGUAGE:CXX>:_CRT_SECURE_NO_WARNINGS>
            $<$<COMPILE_LANGUAGE:CXX>:_WIN32_WINNT=0x0A00>
        )

        if(MSVC)
            target_compile_options(${TARGET_NAME} PRIVATE
                $<$<COMPILE_LANGUAGE:CXX>:/W4>
                $<$<COMPILE_LANGUAGE:CXX>:/permissive->
                $<$<COMPILE_LANGUAGE:CXX>:/Zc:__cplusplus>
                $<$<COMPILE_LANGUAGE:CXX>:/Zc:inline>
                $<$<COMPILE_LANGUAGE:CXX>:/EHsc>
                $<$<COMPILE_LANGUAGE:CXX>:/utf-8>
            )
            
            target_link_options(${TARGET_NAME} PRIVATE
                /DYNAMICBASE
                /NXCOMPAT
                /HIGHENTROPYVA
            )
            
            # Konsol uygulamasi olarak ayarla
            set_target_properties(${TARGET_NAME} PROPERTIES LINK_FLAGS "/SUBSYSTEM:CONSOLE")

            # CETCOMPAT — StackSpoofer.asm shadow stack ile uyumsuz.
            # CETEnumSpoofer alternatifi var. Kapatmak isterseniz OFF yapin.
            option(SYSCALLLAB_CETCOMPAT "PE header'a CET flag ekle" ON)
            if(SYSCALLLAB_CETCOMPAT)
                target_link_options(${TARGET_NAME} PRIVATE /CETCOMPAT)
            endif()

            # Build-type optimizasyon
            if(CMAKE_BUILD_TYPE STREQUAL "Release")
                target_compile_options(${TARGET_NAME} PRIVATE
                    $<$<COMPILE_LANGUAGE:CXX>:/O2>
                    $<$<COMPILE_LANGUAGE:CXX>:/Gy>
                    $<$<COMPILE_LANGUAGE:CXX>:/GL>
                    $<$<COMPILE_LANGUAGE:CXX>:/Oi>
                )
                target_link_options(${TARGET_NAME} PRIVATE /LTCG /OPT:REF /OPT:ICF)
            else()
                target_compile_options(${TARGET_NAME} PRIVATE
                    $<$<COMPILE_LANGUAGE:CXX>:/Od>
                    $<$<COMPILE_LANGUAGE:CXX>:/Zi>
                    $<$<COMPILE_LANGUAGE:CXX>:/RTC1>
                )
                target_link_options(${TARGET_NAME} PRIVATE /DEBUG)
            endif()
        endif()
    endif()
endforeach()

# ============================================================
# Ek bilgi ciktisi
# ============================================================
message(STATUS "========================================")
message(STATUS " SyscallLab ${PROJECT_VERSION}")
message(STATUS " Build type : ${CMAKE_BUILD_TYPE}")
message(STATUS " C++ std    : ${CMAKE_CXX_STANDARD}")
message(STATUS " Platform   : x64 (zorunlu)")
message(STATUS " Static MT  : ON (Red Team Ready)")
message(STATUS " CET flag   : ${SYSCALLLAB_CETCOMPAT}")
if(EXISTS "${CMAKE_SOURCE_DIR}/src/payload.cpp")
    message(STATUS " Payload    : AKTIF (src/payload.cpp bulundu)")
else()
    message(STATUS " Payload    : PASIF (menu uzerinden olusturulacak)")
endif()
message(STATUS "========================================")