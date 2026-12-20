// vmp/analysis/koruma.hpp — G5+G6+G7: koruma sınıflandırması + menü görünümü.
//
// Kaynak şema (DOĞRULANMIŞ — universalObfusPublicSrc d93ef6fa…):
//   runtime/common.h:36-55    → 5+1 koruma mesajı (ANSI + L"UTF-16")
//   core/files.cc:634-650     → 14 SDK işaretleyicisi + ioLockToKey
//   core/files.h:308-313      → CompilationType (ctVirtualization/Mutation/Ultra)
//   core/intel.cc:18436-18453 → Ultra = Mutate(ctx,true) + CompileToVM(ctx)
//   VMProtect/function_dialog.cc:85-92 → UI menüsü (SSS-Tier §6.2 görünüm)
//
// Kanıt modeli (SSS-Tier §D): bir mesajın/işaretin kaynakta bulunması ≠
// hedefte bulunması ≠ runtime'da tetiklenmesi. Her bulgu statü etiketi taşır:
//   kaynak-profili / statik-bulundu / sifreli-katman / runtime-kanit / yok
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

// ── G5: koruma mesajları (common.h MESSAGE_* sabitleri) ─────────────────────
struct MesajBulgu {
    std::string kimlik;        // "MESSAGE_DEBUGGER_FOUND"
    std::string metin;         // kaynak metni
    std::string statu;         // kaynak-profili | statik-bulundu | sifreli-katman | runtime-kanit | yok
    std::vector<uint32_t> konumlar;  // statik bulgu dosya ofsetleri
    bool utf16 = false;        // bulgu kodlaması
    std::string kanit;         // kanıt açıklaması
};

// ── G6: SDK işaretleyicileri (files.cc GetSDKInfo tablosu) ──────────────────
struct SdkIsaret {
    std::string ad;            // "VMProtectBeginVirtualization"
    std::string sinif;         // begin | begin_ct | end | query | string
    std::string ct;            // virtualization | mutation | ultra | "" (ctNone)
    bool lock_to_key = false;  // ioLockToKey (function_dialog.cc:92)
    std::string statu;         // kaynak-profili | statik-bulundu | yok
    std::vector<uint32_t> konumlar;
    std::string kanit;
};

// ── G7: koruma türleri (CompilationType) ────────────────────────────────────
struct KorumaTuru {
    std::string ad;            // "ctUltra"
    std::string semantik;      // "Mutate(ctx,true) ardından CompileToVM(ctx)"
    std::string kaynak;        // "core/intel.cc:18436-18453"
};

// ── Menü görünümü (SSS-Tier §6.2 — koruyucu menüsü → analiz satırları) ──────
struct MenuSatiri {
    std::string sekme;         // File | Detection | Additional | Messages | Functions | Virtual Machine
    std::string anahtar;       // "Import Protection"
    std::string deger;         // "Evet (kanıt: …)" / "Hayır" / "Bilinmiyor"
    std::string kanit;
    // Faz-4.5 (denetim B5): 5 kanonik durum — Confirmed | Static candidate |
    // Historical fixture evidence | Unknown | Not detected. Sezgisel
    // bulgular 'Static candidate' kalır; KESİNLİK iddiası yalnız yapısal
    // kanıtla (ChatGPT+Gemini mutabakatı — 'candidate' kesin gibi sunulmaz).
    std::string statu;
};

struct KorumaRapor {
    std::vector<MesajBulgu> mesajlar;
    std::vector<SdkIsaret> sdk_isaretleri;
    std::vector<KorumaTuru> koruma_turleri;
    std::vector<MenuSatiri> menu;
    int mesaj_statik = 0;      // plaintext bulunan mesaj sayısı
    int sdk_statik = 0;
    std::vector<std::string> ozet_satirlari;
};

/// Koruma analizi: mesaj sınıflandırıcı + SDK işaretleyici tarayıcı +
/// CompilationType bilgisi + menü görünümü. Salt-okunur.
/// kb: knowledge/ (kaynak_harita.yaml zorunlu — kaynak profili tek noktadan).
KorumaRapor koruma_analizi(const PE32& pe, const KB& kb);

}  // namespace vmp
