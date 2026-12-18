// vmp/unpack/import.hpp — Aşama 4: import/IAT raporu (asama_import.py çevirisi).
// Mod A: akışlarda düzmetin DLL taraması · Mod B: Y17 known-plaintext.
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct Y17Bulgu {
    size_t konum = 0;
    uint32_t key = 0;
    std::string metin;
    std::string kaynak;   // "ham_dosya" / "akis_0x..."
    uint8_t key1_brute = 0;
    bool bruteforce_kullandi = false;
};

struct ImportRapor {
    std::string mod;  // "A — akış-içi düzmetin" / "B — Y17 known-plaintext" / "bulgu yok"
    std::map<std::string, std::vector<std::string>> duzmetin_dll;  // "0x1000" → isimler
    std::vector<Y17Bulgu> y17;
    std::string iat_duzen;
    std::string iat_bolum;
    int iat_gecerli_rva_dword = 0;
    std::string kanit;
};

/// Y17 şifre formülü: enc[i] = pt[i] ^ uint8(rotl32(key,i) + i).
/// 4-dilim saldırı (bilinen metin >= 25 bayt).
std::vector<Y17Bulgu> y17_saldiri_4dilim(const Bytes& buf, const Bytes& pt,
                                         size_t sinir = 2);
/// 3-dilim + key[1] brute-force + zincir-filtre (>= 17 bayt).
std::vector<Y17Bulgu> y17_saldiri_3dilim(const Bytes& buf, const Bytes& pt,
                                         size_t sinir = 2);
/// Tek NUL-sonlu kaydı key ile çöz; (düzmetin, adım) ya da nullopt.
std::optional<std::pair<Bytes, size_t>> y17_kayit_coz(const Bytes& buf,
                                                      size_t konum, uint32_t key);
/// Zincir filtresi (V334): konumdan >= en_az_kayit ardışık geçerli kayıt.
int y17_zincir_say(const Bytes& buf, size_t konum, uint32_t key,
                   int en_az_kayit = 3, int en_az_uzunluk = 6);

ImportRapor import_asamasi(const PE32& pe,
                           const std::map<uint32_t, Bytes>& akislar,
                           const KB& kb);

}  // namespace vmp
