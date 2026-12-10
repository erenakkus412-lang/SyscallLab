#pragma once
// ============================================================
// ApiCatalog — Genis Nt*/Zw* API sablon kataloğu (~420 API)
// ============================================================
// Menu::BuildKnownTemplates() once kendi "elle yazilmis 52 sablon"u
// ekler, sonra buradaki Menu_PopulateFullCatalog() ile geri kalan
// tum Nt*/Zw* API sablonlarini m_apis vektorune ekler.
//
// Not: Rtl*, Kernel32, Advapi32, User32, GDI32, WinSock, WinHTTP,
// WinInet, BCrypt, NCrypt, CryptoAPI, COM/OLE ve SetupAPI gibi
// NON-SYSCALL API'ler SyscallResolver uzerinden cagrilamaz
// (ntdll disinda yasarlar), bu yuzden sadece REFERANS amaciyla
// Menu_PopulateReferenceCatalog() ile ayri eklenirler ve kuyruktan
// calistirildiklarinda hata dondurur.
// ============================================================
#include "Menu.hpp"
#include <vector>

namespace SyscallLab {

    // Nt*/Zw* sablonlari — gercekten calisabilir.
    void Menu_PopulateFullCatalog(std::vector<ApiSpec>& out);

    // Rtl*, Win32 API referans listesi — sadece "API Browser"da gorulur,
    // kuyruktan calistirilmak istenirse "NOT A SYSCALL" uyarisi verir.
    void Menu_PopulateReferenceCatalog(std::vector<ApiSpec>& out);

} // namespace SyscallLab
