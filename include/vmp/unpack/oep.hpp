// vmp/unpack/oep.hpp — Aşama 5: OEP aday üretimi + 32/32 doğrulama (B6).
// (asama_oep.py çevirisi; Y18/Y60/Y63 + V468-0c Ö9 + V471-0c Ö31/Ö41)
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct BilinenDosya {
    std::string ad;
    uint32_t oep_rva = 0;
    std::optional<uint32_t> crt_rva;
    Bytes dogrulama_32bayt;
};

struct OepRapor {
    std::string profil;          // "MOB" / "SING" / ""
    std::string giris_turu;      // dllmain / exe-crt
    std::vector<uint32_t> adaylar;
    std::optional<uint32_t> aile_bilinen_oep;
    bool bilinen_adayda = false;
    bool dogrulama_32_birebir = false;
    bool dogrulama_32_yapildi = false;
    std::string olculen_32_hex;
    std::string durum;
    std::optional<BilinenDosya> bilinen_dosya;
    std::string ep_yazimi =
        "yalnız --oep-duzurt bayrağıyla, doğrulanmış adayla; "
        "varsayılan altın düzen EP dokunmaz (V468-0d Ö7)";
    std::string kanit;
};

/// OEP raporu: adaylar + bilinen değer karşılaştırması + 32/32.
/// girdi_sha: paketli GİRDİ dosyanın sha256'i (sha-anahtarlı doğrulama).
OepRapor oep_asamasi(const PE32& pe, const std::map<uint32_t, Bytes>& akislar,
                     const KB& kb, const std::string& girdi_sha = "");

/// --oep-duzurt: AddressOfEntryPoint yaz (ayrı kopyaya).
Bytes ep_duzelt(Bytes veri, uint32_t oep_rva);

}  // namespace vmp
