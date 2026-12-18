// vmp/analysis/surum.hpp — V471 sürüm matrisi (asama_surum.py çevirisi).
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct ParmakIzi {
    int dll_bayragi = 0;
    int akis_sayisi = 0;
    int rsz0_bolum_sayisi = 0;
    std::string ad_ailesi = "yok";
    int kalici_iat_bolumu = 0;
    std::string kalici_iat_bolum_adi;
    int idata_bolumu = 0;
    int reloc_bolumu = 0;
    int rsrc_bolumu = 0;
    int vm_akisli_bolum_sayisi = 0;
    std::string ep_bolumu_ham_rsz;
};

/// Yapısal parmak izi (özgün dosyadan ölçülür).
ParmakIzi parmak_izi(const PE32& pe, const std::map<uint32_t, Bytes>& akislar,
                     const KB& kb);

/// Parmak izini KB profilleriyle eşleştir; birebir alan eşleşmesi gerekir.
std::optional<std::string> profil_siniflandir(const ParmakIzi& oz, const KB& kb);

/// Bilinen tüm örnekler üzerinde sürüm matrisi (V471 Aşama D).
struct MatrisSatir {
    std::string ornek;
    std::string yol;
    std::string beklenen_profil;
    std::string beklenen_tespit;
    std::string sha256_esit = "?";
    std::string tespit;
    std::string guven;
    bool tespit_beklenen_ile_uyumlu = false;
    std::optional<std::string> profil;
    bool profil_uyumu = false;
    std::string durum;  // "tamam" / "UYUMSUZLUK" / "dosya yok — atlandı" ...
    std::string detay;
};
struct MatrisSonuc {
    std::vector<MatrisSatir> satirlar;
    int ornek_sayisi = 0;
    int tamam = 0;
    std::vector<std::string> uyumsuz;
    std::string kanit = "V471 · knowledge/imzalar_v2.yaml";
};
MatrisSonuc matris_olustur(const std::string& kok, const KB& kb);

}  // namespace vmp
