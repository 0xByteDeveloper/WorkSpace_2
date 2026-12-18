// vmp/analysis/tespit.hpp — Aşama 1: yapısal teşhis (asama_tespit.py çevirisi).
// İmzalar S1-S5 · davranış birebir TEK_PROJE ile eşit olmalı (devamlılık şartı).
#pragma once
#include <string>
#include <vector>

#include "vmp/core/hexutil.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct TespitRapor {
    std::string teshis;             // "PACKED — VMProtect 3.9.4 AİLESİ" vb.
    std::string guven;              // "4/5"
    bool S1_rsz0_deseni = false;
    bool S2_lzma_props = false;
    bool S3_ep_vm_akisinda = false;
    bool S4_ad_ailesi = false;
    bool S5_32bit_dll = false;
    // parmak izi
    std::string ep_rva_hex;
    std::string ep_bolumu;
    std::vector<std::string> lzma_props_konum;  // ilk 3
    std::vector<std::string> rsz0_bolumler;
    std::string vm_akis_bolumu;   // "ad rsz=0x..." ya da boş
    std::vector<std::string> ad_ailesi_eslesme;
    std::string iat_ipucu;        // SING .UzA1 düzeni notu
    std::string kanit = "imzalar S1-S5: V466-1 ölçümü + V467 7/7 test";

    bool packed_mi() const { return ile_baslar(teshis, "PACKED"); }
};

/// PE32 → teşhis raporu (yumuşak mod: asla hata fırlatmaz).
TespitRapor tespit_asamasi(const PE32& pe, const KB& kb);

}  // namespace vmp
