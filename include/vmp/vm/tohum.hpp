// vmp/vm/tohum.hpp — Aşama 6: DEVİRT TOHUM RAPORU (asama_tohum.py çevirisi).
// Yöntem: Y158 (süpürme + hizalı yürüyüş) + Y161 (kararlanabilir jcc) +
// Y167 (aile-devri parametrizasyonu) — x86mini üzerinde.
#pragma once
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/vm/x86mini.hpp"

namespace vmp {

struct Kalibrasyon {
    int yuruyus_siniri = 600;
    int evrim_yas_siniri = 6;
    int tramplen_esik = 50;
    std::string surum = "V469-0 (capstone kalibrasyonu) + x86mini paritesi";
};

struct TohumSite {
    std::string sinif;         // "push-ebp-ret" / "jmp-ebp" / "uzak-zincir"
    std::optional<uint32_t> dispatch_sonu;
    std::optional<uint32_t> terminal;
};

struct TohumRapor {
    std::string durum;
    std::string vm_bolumu;
    std::string bolum_secimi;  // "aile-profili" / "otomatik"
    std::string profil;
    struct BolumOzet {
        std::string bolum;
        int aday = 0;
        int site = 0;
    };
    std::vector<BolumOzet> bolum_raporlari;
    int site_sayisi = 0;
    std::map<std::string, int> sinif_dagilimi;
    std::map<uint32_t, int> tramplenler;  // terminal → yakınsama
    std::map<std::string, bool> bilinen_tramplen_dogrulama;
    int l1_aday_sayisi = 0;
    int l2_aday_sayisi = 0;
    std::vector<std::string> l1_ornek;
    std::vector<std::string> l2_ornek;
    std::string vip_kanunu = "VIP = RETADDR+1 (Y34-Y35; V452-V454)";
    // saatler-katmanı girdi listesi
    std::vector<uint32_t> siteler;
    std::vector<uint32_t> dispatch_sonlari;
    std::string kb_karsilastirma_notu;
    double sapma_yuzde = 0.0;
    bool bant_ici = false;
    std::string kanit = "BL_06, V469";
};

/// Tohum raporu — saatler katmanına girdi listesi + KB referansı.
TohumRapor tohum_asamasi(const PE32& pe, const KB& kb,
                         const Kalibrasyon& kal = Kalibrasyon());

}  // namespace vmp
