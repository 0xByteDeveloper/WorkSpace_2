// vmp/unpack/lzma.hpp — Aşama 2: PACKER_INFO keşfi + LZMA FORMAT_RAW decode
// (asama_lzma.py çevirisi; reçete Y22 + V468-0b — Src=RVA uzayı).
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct LzmaAkisDetay {
    uint32_t girdi = 0;      // PACKER_INFO girdi indeksi
    uint32_t src_rva = 0;
    uint32_t src_ham = 0;
    uint32_t dst_rva = 0;    // hedef bölüm VA'sı
    size_t uzunluk = 0;
};

struct LzmaDetay {
    std::vector<std::string> props_ham;  // hex konumlar
    uint32_t tablo_ham = 0;
    std::string src_yorumu;              // "rva" ya da "ham"
    size_t akis_sayisi = 0;
    std::vector<LzmaAkisDetay> akislar;
    std::string kanit;
    // Tier-S: VMP 3.9+ şifreli PACKER_INFO (ROL7 sarmal anahtar)
    bool v39_sifreli = false;           // find_v39 yoluyla bulundu
    uint32_t v39_anahtar = 0;           // key = stored_dst0 ^ seed
    uint32_t v39_seed_dst = 0;          // anahtarın üretildiği dest VA
};

/// props → PACKER_INFO → akış decode. Hata → HataRaporu (katı mod).
/// Dönüş: { dst_rva → çözülmüş içerik }.
/// Tier-S: çoklu props adayları (KB + stok 5d 00 00 00 01/04 + dosya içi
/// geçerli 5D dict çiftleri) + klasik tablo bulunamazsa find_v39 şifreli
/// PACKER_INFO keşfi (dst[k] = stored[k] ^ rol32(key, 7k)).
std::map<uint32_t, Bytes> lzma_asamasi(const PE32& pe, const KB& kb,
                                       LzmaDetay& detay);

/// Tek ham LZMA1 akışını decode et (props: lc3 lp0 pb2, dict 1<<24).
/// VMP akışları başlıksız + end-marker'lıdır (FORMAT_RAW).
std::optional<Bytes> lzma_raw_coz(const uint8_t* p, size_t n,
                                  uint32_t dict_size = 1u << 24,
                                  uint32_t lc = 3, uint32_t lp = 0,
                                  uint32_t pb = 2,
                                  size_t maks_uzunluk = 512u << 20);

/// LZMA1 5-bayt props ayrıştır: props[0]=(pb*5+lp)*9+lc · props[1..4]=dict LE.
/// Geçersizse false.
bool lzma_props_ayristir(const uint8_t* props, uint32_t& dict_size,
                         uint32_t& lc, uint32_t& lp, uint32_t& pb);

/// LZMA1 akış-sondası (Tier-S find_v39 doğrulaması): en fazla `maks` bayt
/// üret; hiç üretilemezse/decode hatası → false. (Referans probe_lzma.)
bool lzma_sonda(const uint8_t* p, size_t n, uint32_t dict_size, uint32_t lc,
                uint32_t lp, uint32_t pb, size_t maks = 512);

}  // namespace vmp
