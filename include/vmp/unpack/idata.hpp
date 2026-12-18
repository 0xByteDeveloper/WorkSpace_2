// vmp/unpack/idata.hpp — Aşama İDATA (V479): FULLUNPACK çalıştırılabilirliği.
// .idata yeniden-inşası (Y467-Y470, Y473) + TLS (Y471) + DD düzeltmeleri (Y472).
#pragma once
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/okv.hpp"

namespace vmp {

struct IdataRapor {
    std::string durum = "yok";  // "yok" / "tamam" / "hata"
    std::string neden;
    // K kuyruk düzeltmesi (Y467)
    int K_boyut_once = 0;
    int K_boyut_sonra = 0;
    int duzeltme_sayisi = 0;
    // yuva keşfi (Y468)
    std::string kesif_modu;
    int yuva_sayisi = 0;
    int dizi_sayisi = 0;
    std::string capraz_teyit;
    int bosluk_yuva = 0;
    // atama
    std::string referanssiz_isim;  // "266/272"
    std::string bosluk_tamamlama;
    // yapı (Y473)
    std::string desc_rva;
    std::string son_rva;
    std::string kullanilan_bayt;
    std::string alan_bayt;
    // TLS/DD
    std::string tls_not;
    std::string debug_not;
    std::string loadconfig_not;
    std::string dd_not;
    std::string kanit = "V479 · Y467-Y473 · H4-2c";
};

/// İDATA aşaması — fu_veri: FULLUNPACK v1/v2 baytları.
/// Çıktı _fu3: yeniden-inşa edilmiş FULLUNPACK_v3 (std::optional boşsa üretilemedi).
IdataRapor idata_asamasi(const PE32& pak_pe, const Bytes& pak_veri,
                         const std::map<uint32_t, Bytes>& akislar, const KB& kb,
                         const Bytes& fu_veri, const PE32& fu_pe,
                         std::optional<Bytes>& fu3_cikti);

}  // namespace vmp
