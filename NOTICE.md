<div align="center">

# NOTICE — Hakların ve Yükümlülüklerin Bildirimi
# NOTICE — Statement of Rights & Obligations

**SyscallLab** · Red-Team Research Framework
**© 2026 Eren Taha Akkuş · All rights reserved.**

</div>

---

## 📜 Lisans / License

> **SyscallLab**, GNU Affero Genel Kamu Lisansı v3.0 (AGPLv3) altında yayınlanmıştır.
> **SyscallLab** is licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**.

- Tam lisans metni: [`LICENSE`](./LICENSE)
- Resmi lisans sayfası: <https://www.gnu.org/licenses/agpl-3.0.en.html>
- SPDX kimliği: `AGPL-3.0-or-later`

### AGPLv3 Özet Yükümlülükleri (bağlayıcı olmayan özet — resmi metin `LICENSE` dosyasıdır)

| ✅ Yapabilirsin | ❌ Yapamazsın | ⚠️ Yapmak zorundasın |
|---|---|---|
| Ticari kullan | Garanti talep et | Aynı lisansı koru (copyleft) |
| Değiştir | Lisans kaldır | Değişiklikleri işaretle |
| Dağıt | Kapalı kaynak dağıt | Kaynak kodunu sağla |
| Özel kullan | Patent dava aç | Ağ üzerinden sunuyorsan da kaynağı aç (AGPL'in §13) |
| Patent hakları al | Yazarı sorumlu tut | Telif bildirimini sakla |

> ⚠️ **Dikkat (AGPL §13):** SyscallLab'ı bir ağ servisi olarak (SaaS, web paneli, uzak kontrol arayüzü vb.) sunarsan, **kullanıcılarına kaynak kodunu sağlamak zorundasın**. Bu AGPL'in GPL'den en kritik farkıdır.

---

## 👤 Telif Hakkı Sahibi / Copyright Holder

```
┌──────────────────────────────────────────────────┐
│                                                  │
│            EREN TAHA AKKUŞ (Hevxi)               │
│                                                  │
│  Tüm kaynak kod, mimari, menü sistemi, ASM       │
│  stub'ları, handler'lar, dokümantasyon ve        │
│  marka hakları bu kişiye aittir.                 │
│                                                  │
│  All source code, architecture, menu system,     │
│  ASM stubs, handlers, documentation and brand    │
│  rights are owned by this person.                │
│                                                  │
└──────────────────────────────────────────────────┘
```

| | |
|---|---|
| **Author** | Eren Taha Akkuş |
| **Alias** | Hevxi · [itch.io](https://hevxi.itch.io) |
| **Studio** | ETA |
| **Copyright year** | 2026 |
| **Project origin** | Türkiye |

### Katkı sahipleri / Contributors

Bu depoya dışarıdan herhangi bir katkı yapılmamıştır. Her satır kod, her ASM stub, her CMake konfigürasyonu ve her dokümantasyon dosyası **Eren Taha Akkuş** tarafından yazılmıştır.

No external contributions have been made to this repository. Every line of code, every ASM stub, every CMake configuration, and every documentation file was written by **Eren Taha Akkuş**.

---

## 🛡️ Garanti Reddi / Warranty Disclaimer

> **Türkçe:**
> Bu yazılım, YASAL OLARAK İZİN VERİLEN EN GENİŞ ÖLÇÜDE, HİÇBİR TÜRDE **GARANTİ** VERİLMEKSİZİN "**OLDUĞU GİBİ**" (AS IS) SUNULUR. Bu, satılabilirlik, belirli bir amaca uygunluk, mülkiyet ve ihlal etmeme dahil ancak bunlarla sınırlı olmamak üzere açık veya zımni tüm garantileri içerir.
>
> Yazılımın kalitesi ve performansına ilişkin tüm risk **size** aittir. Yazılımın hatalı çıkması durumunda, gerekli tüm servis, onarım veya düzeltme masraflarını siz üstlenirsiniz.

> **English:**
> This software is provided "**AS IS**", WITHOUT WARRANTY OF ANY KIND, to the fullest extent permitted by applicable law. This includes, but is not limited to, the implied warranties of merchantability, fitness for a particular purpose, title, and non-infringement.
>
> The entire risk as to the quality and performance of the program is with **you**. Should the program prove defective, you assume the cost of all necessary servicing, repair, or correction.

---

## ⚖️ Sorumluluk Reddi / Liability Disclaimer

> **Türkçe:**
> Hiçbir durumda — yürürlükteki yasalar veya yazılı bir anlaşma gerektirmedikçe — telif hakkı sahibi **Eren Taha Akkuş** veya SyscallLab'ı değiştiren/dağıtan diğer herhangi bir taraf, bu yazılımın kullanımından veya kullanılamamasından kaynaklanan hiçbir **doğrudan, dolaylı, arızi, özel, örnek niteliğinde veya sonuçta ortaya çıkan zarardan** (veri kaybı, veri bütünlüğünün bozulması, iş kaybı, kesinti, yasal yaptırım, cezai işlem dahil ancak bunlarla sınırlı olmamak üzere) sorumlu değildir.

> **English:**
> In no event — unless required by applicable law or agreed to in writing — shall the copyright holder **Eren Taha Akkuş** or any party who modifies and/or conveys SyscallLab be liable to you for **any direct, indirect, incidental, special, exemplary, or consequential damages** (including but not limited to loss of data, data being rendered inaccurate, business interruption, legal sanctions, or criminal charges) arising from the use or inability to use this software.

---

## 🚨 Güvenlik Araştırması Uyarısı / Security Research Advisory

### 🎯 Amaç / Intended Purpose

SyscallLab aşağıdaki **yasal ve etik** amaçlar için geliştirilmiştir:

SyscallLab is developed for the following **lawful and ethical** purposes:

- 🎓 **Eğitim / Education** — Windows iç mimarisi, Nt* API'leri, syscall çözümleme, EDR evasion mekanizmalarını öğrenmek
- 🔬 **Araştırma / Research** — EDR/AV davranışını, ntdll hook'larını, CET korumalarını analiz etmek
- 🧪 **Yetkili Pentest / Authorized Pentest** — **yazılı izin aldığın** sistemlerde güvenlik testi
- 🛡️ **Blue-Team** — Bu tür çağrıları tespit eden EDR kuralları yazmak için örnek üretmek
- 🏫 **Akademik çalışma / Academic Work** — Red-team evasion üzerine makale, tez, ders materyali

### ❌ Yasaklı Kullanımlar / Prohibited Uses

Aşağıdaki kullanımlar **kesinlikle yasaktır**:

The following uses are **strictly prohibited**:

- ❌ Yazılı izniniz olmayan sistemlere erişim veya saldırı
- ❌ Zararlı yazılım (malware, ransomware, worm, trojan, backdoor) geliştirme
- ❌ Kurumsal ağlarda yetkisiz kullanım
- ❌ Bireylere veya kurumlara zarar verme amaçlı kullanım
- ❌ Siber suç işlemek için kullanım (TCK 243-245, CFAA, Computer Misuse Act vb.)
- ❌ Ulusal güvenliği tehdit eden faaliyetlerde kullanım
- ❌ Fikri mülkiyet hırsızlığı, veri sızdırma, casusluk

### ⚖️ Hukuki Sorumluluk / Legal Responsibility

> **Türkçe:**
> Bu yazılımı **indiren, derleyen, çalıştıran veya dağıtan** her kişi, kullanımının tüm hukuki sonuçlarından **tek başına sorumludur**. Yazar Eren Taha Akkuş, kullanıcıların eylemleri üzerinde hiçbir kontrole sahip değildir ve bu eylemlerin sonuçlarından sorumlu tutulamaz.
>
> SyscallLab'ı yasa dışı amaçlarla kullandığınız tespit edilirse — Türk Ceza Kanunu'nun **243. maddesi (Bilişim sistemine girme)**, **244. maddesi (Sistemi engelleme, bozma, verileri yok etme)**, **245. maddesi (Banka/kredi kartlarının kötüye kullanılması)**, ABD **18 U.S.C. § 1030 (CFAA)**, İngiltere **Computer Misuse Act 1990**, Almanya **§ 202c StGB** veya benzeri yerel yasalar kapsamında kovuşturmaya tabi olabilirsiniz.

> **English:**
> Every person who **downloads, compiles, runs, or distributes** this software is **solely responsible** for all legal consequences of its use. The author Eren Taha Akkuş has no control over users' actions and cannot be held liable for the consequences of those actions.
>
> If SyscallLab is found to be used for unlawful purposes, you may be subject to prosecution under laws such as the **US Computer Fraud and Abuse Act (CFAA, 18 U.S.C. § 1030)**, the **UK Computer Misuse Act 1990**, the **German StGB § 202c**, the **Turkish Criminal Code articles 243–245**, or equivalent local legislation.

### ✍️ Kullanıcı Beyanı / User Attestation

> SyscallLab'ı indirerek, derleyerek veya çalıştırarak şunları **kabul etmiş sayılırsın**:
> By downloading, compiling, or running SyscallLab, you **acknowledge and agree** that:

1. Bu yazılımı yalnızca **sahibi olduğun** veya **açık yazılı izin aldığın** sistemlerde kullanacaksın.
2. Yürürlükteki yerel, ulusal ve uluslararası yasalara **uyacaksın**.
3. Yasa dışı kullanımın tüm sorumluluğunu **üstleneceksin**.
4. Yazar Eren Taha Akkuş'u hiçbir kullanım sonucundan **sorumlu tutmayacaksın**.
5. Bu yazılımı üçüncü taraflara **aynı NOTICE ve LICENSE** dosyaları ile dağıtacaksın.

---

## 🌍 İhracat Kontrolü / Export Control

Bu yazılım saldırı kabiliyeti olan güvenlik araştırma kodu içerir. Bazı ülkelerin **ihracat kontrol düzenlemelerine** (ör. **Wassenaar Düzenlemesi** altında "intrusion software", ABD **EAR § 740.17 ENC**, AB **2009/428/AT**) tabi olabilir.

This software contains offensive security research code. It may be subject to certain countries' **export control regulations** (e.g., "intrusion software" under the **Wassenaar Arrangement**, US **EAR § 740.17 ENC**, EU **Regulation 2009/428/EC**).

**Yazar, bu yazılımın ihracat/ithalat yasalarına uyumluluğu konusunda hiçbir temsil veya garanti vermez. Kullanıcı kendi yargı alanındaki yasalara uymaktan sorumludur.**

**The author makes no representation or warranty regarding this software's compliance with export/import laws. The user is responsible for compliance with the laws of their jurisdiction.**

---

## 🏷️ Marka ve İsim Kullanımı / Trademarks & Naming

- **"SyscallLab"**, **"Eren Taha Akkuş"**, **"Hevxi"** ve **"ETA"** isimleri telif hakkı sahibine aittir.
- Türetilmiş çalışmalarda (fork, modifikasyon) bu isimleri **tanıtım, destek veya onay** izlenimi verecek şekilde kullanamazsınız.
- Fork'larınızın **farklı bir isme** sahip olması gerekir; yeniden paketlemeniz halinde bu NOTICE dosyasını da güncellemelisiniz.

- The names **"SyscallLab"**, **"Eren Taha Akkuş"**, **"Hevxi"**, and **"ETA"** belong to the copyright holder.
- You may not use these names in derivative works (forks, modifications) in a way that implies **endorsement, support, or affiliation**.
- Your forks must use a **different name**; if you repackage, you must update this NOTICE accordingly.

---

## 🧩 Üçüncü Taraf Teşekkürleri / Third-Party Acknowledgements

Bu proje **hiçbir üçüncü taraf kaynak kod kitaplığı içermez**. Yalnızca aşağıdaki standart/sistem bileşenlerine bağlıdır:

This project **contains no third-party source code libraries**. It depends only on the following standard/system components:

| Bileşen / Component | Rol / Role | Lisans / License |
|---|---|---|
| Windows SDK (`winnt.h`, `winternl.h`, `windows.h`) | API başlıkları | Microsoft EULA (binary linkage) |
| MSVC C++ Standart Kitaplık | STL | Microsoft EULA (binary, `/MT`) |
| MASM (`ml64.exe`) | ASM derleyici | Microsoft Visual Studio EULA |
| `ntdll.dll` (runtime) | Nt* API host | Microsoft Windows (binary link) |
| `advapi32.dll` (runtime) | SID/Privilege yardımcı | Microsoft Windows (binary link) |

### Referans Okumalar / Reference Reading

Bu proje aşağıdaki açık kaynak araştırma materyallerinden **yararlanmıştır** (kod kopyası içermez):

- **Hell's Gate** · am0nsec, smelly__vx · <https://github.com/am0nsec/HellsGate>
- **Halo's Gate** · Sektor7 Institute (research paper)
- Microsoft Press · **Windows Internals 7th Edition** · Pavel Yosifovich et al.
- MITRE ATT&CK **T1055.015** (Listplanting) & **T1620** (Reflective Code Loading) referansları

> ⚠️ Yukarıdakiler **ilham kaynakları**dır; hiçbir kod doğrudan kopyalanmamıştır. Sorumluluk ve telif hakkı tamamen Eren Taha Akkuş'a aittir.
> ⚠️ The above are **inspiration sources**; no code has been directly copied. All responsibility and copyright belong to Eren Taha Akkuş.

---

## 🔒 Sorumlu İfşa / Responsible Disclosure

SyscallLab'da **güvenlik açığı** veya **beklenmeyen davranış** bulursan:

If you find a **security vulnerability** or **unexpected behavior** in SyscallLab:

1. **Kamuya açık yayınlamadan önce** yazarla iletişime geç (itch.io üzerinden Hevxi'ye mesaj)
2. Soruna neden olan **minimal reproduction** paylaş
3. **90 gün** düzeltme süresi tanı
4. Güncelleme yayınlandıktan sonra ifşa edebilirsin

Please do not publicly disclose a vulnerability before giving the author a **90-day** window to patch.

---

## 📝 Değişiklik Yapanlara / To Those Who Modify

AGPLv3 §5 gereği, değişiklik yaparsan **kaynakta görünür bir not** bırakmalısın:

Per AGPLv3 §5, if you modify this project, you **must leave a visible notice** in the source:

```cpp
// MODIFIED by <your name/org> on <YYYY-MM-DD>
// Original work: SyscallLab © 2026 Eren Taha Akkuş (AGPLv3)
// Original: https://github.com/<original-repo>
```

Ve README'de şu satırı ekle:

And add this line to your README:

```markdown
> This project is a derivative of **SyscallLab** by **Eren Taha Akkuş** (AGPLv3).
> See [NOTICE.md](./NOTICE.md) for upstream attribution.
```

---

## 📬 İletişim / Contact

| | |
|---|---|
| **Author** | Eren Taha Akkuş |
| **itch.io** | [hevxi.itch.io](https://hevxi.itch.io) |
| **Studio** | ETA |
| **License queries** | Open an issue on the official repository |
| **Security disclosure** | Direct message on itch.io (Hevxi) — 90-day responsible disclosure |

---

<div align="center">

### ⚠️ **SON UYARI / FINAL WARNING** ⚠️

SyscallLab güçlü bir araştırma aracıdır. **Büyük güç, büyük sorumluluk getirir.**
SyscallLab is a powerful research tool. **With great power comes great responsibility.**

**Kendi sınırlarını bil, yasalara uy, insanların zararına kullanma.**
**Know your boundaries, obey the law, don't use it to harm people.**

---

**© 2026 Eren Taha Akkuş · Lisans: AGPLv3 · Tüm hakları saklıdır.**
**© 2026 Eren Taha Akkuş · Licensed: AGPLv3 · All rights reserved.**

```
         _____  _   _ _____
         | ____|| |_| |_   _|
         |  _|  |  _  | | |
         | |___ | | | | | |
         |_____||_| |_| |_|
            ETA  •  2026
```

</div>
