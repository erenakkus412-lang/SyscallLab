#pragma once
// SyncHandlers.hpp - 20+ handler - by Eren Taha Akkus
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
namespace SyscallLab::SyncHandlers {
    void Dispatch(Menu*, const std::string&, const std::vector<std::string>&);
}
