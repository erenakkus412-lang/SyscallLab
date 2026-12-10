#pragma once
// ============================================================
// TokenHandlers.hpp - by Eren Taha Akkus
//   Token / Privilege operasyonlari - 35+ handler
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
namespace SyscallLab { class Menu; }
namespace SyscallLab::TokenHandlers {
    void Dispatch(Menu*, const std::string& api, const std::vector<std::string>&);
}
