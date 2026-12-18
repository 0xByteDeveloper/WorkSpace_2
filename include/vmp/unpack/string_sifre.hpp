// vmp/unpack/string_sifre.hpp — .data program-içi string şifresi (V488 modeli).
// MODEL: şifreli[VA] = S(düzmetin) ⊕ CYCLE[VA % 8]; S(0)=0 (null-dolgu).
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct StringCozumRapor {
    std::string model = "şifreli[VA] = S(düzmetin) ⊕ CYCLE[VA % 8]";
    int tablo_sayisi = 0;
    int segment_sayisi = 0;
    long toplam_karakter = 0;
    long bilinen_karakter = 0;
    double bilinen_oran = 0.0;
    std::vector<std::string> ornek_satirlar;  // "va: metin"
};

/// S-kutusu (kanıtlı 9 + dürüst aday listesi).
extern const std::map<uint8_t, char> S_KANITLI;
extern const std::map<uint8_t, char> S_ADAY;

/// .data bölüm parametreleri (SING ölçümü; PE'den otomatik bulunur).
struct DataBolge {
    uint32_t va = 0x1017a000;
    uint32_t ham = 0xaade00;
    uint32_t boyut = 0x5e7a00;
};

/// .data bölgesini PE'den bul (adı '.data' olan bölüm; yoksa ölçülmüş varsayılan).
DataBolge data_bolge_bul(const PE32& pe);

/// VA'daki şifreli stringi çöz (kanıtlı S; bilinmeyen → '·').
std::string coz_va(const Bytes& dll, uint32_t va, size_t uzunluk,
                   bool aday_ekle = false);

/// VA aralığını null'larda böl → (başlangıç-VA, uzunluk) listesi.
std::vector<std::pair<uint32_t, size_t>> segmentlere_bol(const Bytes& dll,
                                                          uint32_t va_bas,
                                                          uint32_t va_son,
                                                          size_t min_uzunluk = 3);

/// [01][xx 00] başlıklı string tablolarını bul.
std::vector<std::map<std::string, uint64_t>> tablolari_bul(const Bytes& dll,
                                                            const DataBolge& bolge);

/// Tüm tablo havuzlarını çöz → rapor.
StringCozumRapor tumunu_coz(const Bytes& dll, const DataBolge& bolge,
                            bool aday_ekle = false);

}  // namespace vmp
