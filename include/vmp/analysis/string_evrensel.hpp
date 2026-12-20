// vmp/analysis/string_evrensel.hpp — Tier-SSS: evrensel string motoru.
//
// 1) Otomatik CYCLE keşfi: periyot P ∈ {4,8,16,32} null-faz analiziyle
//    CYCLE[0..P-1] anahtarını ÇIKARIR (sabit SING ölçümü varsayılan olmaktan
//    çıkar). Model: şifreli[VA] = S(düzmetin) ⊕ CYCLE[VA % P]; S(0)=0 →
//    null konumlarındaki baytlar doğrudan CYCLE faz değerleridir.
// 2) STRING_DIRECTORY şema tarayıcı (temiz-oda:
//    universalObfusPublicSrc/runtime/string_manager.cc — NumberOfEntries
//    ve {Id, OffsetToData, Size} alanları 32-bit XOR anahtarlı, Id sıralı).
// 3) Yüksek-entropi blok çözüm hattı: BijectiveChain denemeleri —
//    anlamlı yapı çıkarsa katman kuyruğuna, çıkmazsa dürüst 'unresolved'.
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct CycleKesif {
    bool bulundu = false;
    unsigned periyot = 0;                  // 4/8/16/32
    std::vector<uint8_t> anahtar;          // CYCLE[0..P-1]
    int faz_kanit = 0;                     // null konumu kanıt sayısı
    double guven = 0.0;                    // tutarlılık oranı (0..1)
    std::map<unsigned, int> faz_sayac;     // faz → kanıt sayısı
    std::string notlar;
};

/// Otomatik CYCLE keşfi: null-konumu faz analizi.
/// girdi: taranacak bölge içeriği · bolge_va: bölgenin başlangıç VA'sı
/// (faz = VA % P). [01][xx 00] başlıklı havuzlardan null konumları
/// çıkarılır; her P için faz-tutarlılığı skorlanır.
CycleKesif cycle_kesfet(const Bytes& bolge, uint32_t bolge_va);

/// Keşfedilen CYCLE ile VA'daki stringi çöz (bilinmeyen → '~').
std::string cycle_coz_va(const Bytes& dll, uint32_t kaynak_va,
                         const CycleKesif& kesif, uint32_t va,
                         size_t uzunluk);

struct StringDizinGirdi {
    uint32_t id = 0;
    uint32_t veri_ofset = 0;
    uint32_t boyut = 0;
};

struct StringDizinSonuc {
    bool bulundu = false;
    uint32_t bolge_ofset = 0;   // dizinin bölge-içi ofseti
    uint32_t anahtar = 0;       // 32-bit XOR anahtarı
    uint32_t girdi_sayisi = 0;
    std::vector<StringDizinGirdi> girdiler;
    std::string notlar;
};

/// STRING_DIRECTORY şema taraması (bölge içinde).
StringDizinSonuc string_dizin_tara(const Bytes& bolge,
                                   uint32_t bolge_va,
                                   uint32_t maks_girdi = 1024);

/// Dizin girdilerinin çözülmüş içeriklerini çıkar (ham bölge verisi).
std::vector<std::pair<uint32_t, std::string>> string_dizin_icerik(
    const Bytes& bolge, const StringDizinSonuc& dizin);

}  // namespace vmp
