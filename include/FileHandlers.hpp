#pragma once
// FileHandlers.hpp - Dosya sistemi 25+ handler - by Eren Taha Akkus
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
namespace SyscallLab { class Menu; }
namespace SyscallLab::FileHandlers {
    void Dispatch(Menu* menu, const std::string& apiName,
                  const std::vector<std::string>& rawInputs);
}
