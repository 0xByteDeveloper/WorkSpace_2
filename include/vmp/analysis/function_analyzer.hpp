// vmp/analysis/function_analyzer.hpp — fonksiyon envanteri + CFG +
// Native/Mutation/Virtualization/Ultra sınıflandırması + junk eleme (Faz-3).
//
// Kanıt modeli: sınıflandırma ÖLÇÜLMÜŞ özelliklerden gelir —
//   Virtualization  = fonksiyondan VM bölümüne doğrudan e8/ff çağrı (envanter)
//   Mutation (aday) = junk-gösterge oranı eşik üstü, VM girişi yok
//   Ultra (aday)    = Virtualization + Mutation göstergeleri BİRLİKTE
//   Native          = ikisi de yok
// 'aday' etiketi dürüstlüktür: fonksiyon-içi Ultra/Mutation ayrımı SDK
// işaretleri ya da referans doğrulaması ister (kaynak: intel.cc:18436-53).
#pragma once
#include <map>
#include <set>
#include <string>
#include <vector>

#include "vmp/core/disasm.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/lzma.hpp"
#include "vmp/vm/referanssiz.hpp"

namespace vmp {

struct TemelBlok {
    uint32_t bas_va = 0;
    uint32_t son_va = 0;      // blok sonundaki dallanma talimatı VA'sı
    int talimat_sayisi = 0;
    std::vector<uint32_t> cikislar;  // dallanma hedefleri (düşme dahil)
    bool dallanma_sonu = false;      // blok koşullu/koşulsuz dallanmayla biter
    bool ret_sonu = false;
};

struct FonksiyonAnalizi {
    uint32_t bas_va = 0;
    uint32_t son_va = 0;
    int talimat_sayisi = 0;
    std::vector<TemelBlok> bloklar;
    // özellikler (ölçülmüş)
    int vm_giris_sayisi = 0;       // VM bölümüne çağrı/atlamalar
    int junk_talimat = 0;          // ölü/eş-anlamlı talimatlar
    int push_pop_cifti = 0;
    int xchg_zinciri = 0;
    int sabit_dallanma = 0;        // sabit koşullu dal (opaque adayı)
    double junk_oran = 0.0;
    // ── Faz-4.5 (denetim B5): sınır doğruluğu + çağrı grafiği ─────────────
    bool pdata_sinir = false;      // .pdata RUNTIME_FUNCTION'dan kesin sınır
    bool belirsiz_sinir = false;   // ret/dolgu doğrulaması yapılamadı
    std::vector<uint32_t> cagrilar;  // iç çağrı hedefleri (call-graph kenarı)
    // sınıflandırma
    std::string sinif = "native";  // native|mutation-aday|virtualization|ultra-aday
    std::string gerekce;
    bool zydis_kullanildi = false;
};

struct FunctionAnalyzerRapor {
    std::string kaynak;            // "decoded-özgün .text @RVA"
    uint32_t text_va = 0;
    size_t text_boyut = 0;
    int fonksiyon_sayisi = 0;
    std::vector<FonksiyonAnalizi> fonksiyonlar;
    std::map<std::string, int> sinif_dagilimi;
    int toplam_talimat = 0;
    int toplam_junk = 0;
    // ── Faz-4.5: toplam ölçümler ──────────────────────────────────────────
    int toplam_sabit_dallanma = 0;
    int belirsiz_sinir_sayisi = 0;
    int pdata_sinir_sayisi = 0;
    int cagri_kenari = 0;
    std::vector<std::string> ozet_satirlari;
    bool zydis_hazir = false;
    std::string sinir;             // dürüstlük notu (sınır keşfi yöntemi)
};

/// Fonksiyon envanteri + CFG + sınıflandırma.
/// akislar: lzma aşaması çıktısı (decoded .text buradan okunur).
/// envanter_girisleri: referanssız envanterin e8→VM giriş kümesi
/// (virtualization kanıtı için; boşsa VM kanıtı üretilmez).
FunctionAnalyzerRapor fonksiyon_analizi(
    const PE32& pe, const KB& kb, const std::map<uint32_t, Bytes>& akislar,
    const std::vector<VmGirisRef>* envanter_girisleri = nullptr,
    size_t maks_fonksiyon = 4096);

/// Mutation sadeleştirici (temel): ölü/eş-anlamlı talimatları raporlar.
/// Kaldırma YAPMAZ — yalnızca ölçer ve raporlar (salt-okunur analiz).
/// Desenler: push r;pop r çiftleri · mov r,r · xchg r,r · lea r,[r] · nop.
struct JunkRapor {
    int push_pop_cifti = 0;
    int mov_kendisi = 0;
    int xchg_kendisi = 0;
    int lea_nosplat = 0;
    int nop = 0;
    int toplam() const {
        return push_pop_cifti * 2 + mov_kendisi + xchg_kendisi + lea_nosplat +
               nop;
    }
};
JunkRapor junk_olc(const std::vector<disasm::Talimat>& talimatlar);

}  // namespace vmp
