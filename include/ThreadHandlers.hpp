#pragma once
// ============================================================
// ThreadHandlers.hpp
//   SyscallLab Is Parcacigi (Thread) Kategorisi - TAM Islevli Handler'lar
//
//   Her handler:
//     - Gerekli handle'lari kendi acar/kapar (TID -> NtOpenThread)
//     - Syscall'u indirect yolla calistirir
//     - Sonucu okunabilir sekilde ekrana basar
//     - $out:name formatinda sonucu ChainState'e kaydedebilir
//     - $in:name formatinda onceki adimdan handle/deger alabilir
//
//   Menu:
//     MenuThreadFull(Menu*) — 35+ secenekli tam katmanli menu
//
//   by Eren Taha Akkus
// ============================================================
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winternl.h>
#include <string>
#include <vector>

namespace SyscallLab {
    class Menu;
}

namespace SyscallLab::ThreadHandlers {

    // Dispatcher: apiName "CUSTOM_TX_*"
    void Dispatch(Menu* menu, const std::string& apiName,
                  const std::vector<std::string>& rawInputs);

    // TID / $in / $self cozumleyici
    HANDLE ResolveThreadHandleInput(PVOID gadget, const std::string& s,
                                    ACCESS_MASK access, bool* opened);

} // namespace SyscallLab::ThreadHandlers
