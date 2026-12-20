// vmp/analysis/function_analyzer.cpp — Faz-3: fonksiyon envanteri + CFG +
// sınıflandırma + junk ölçümü. Zydis tabanlı; kanıt-izli.
#include "vmp/analysis/function_analyzer.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/core/hexutil.hpp"

namespace vmp {

namespace {

bool mov_kendine_mi(const disasm::Talimat& t) {
    const std::string& m = t.metin;
    if (m.size() < 8 || m.compare(0, 4, "mov ") != 0) return false;
    size_t virgul = m.find(", ");
    if (virgul == std::string::npos) return false;
    std::string sol = m.substr(4, virgul - 4);
    std::string sag = m.substr(virgul + 2);
    return sol == sag && !sol.empty();
}

bool xchg_kendine_mi(const disasm::Talimat& t) {
    const std::string& m = t.metin;
    if (m.size() < 8 || m.compare(0, 5, "xchg ") != 0) return false;
    size_t virgul = m.find(", ");
    if (virgul == std::string::npos) return false;
    std::string sol = m.substr(5, virgul - 5);
    std::string sag = m.substr(virgul + 2);
    return sol == sag && !sol.empty();
}

bool lea_sade_mi(const disasm::Talimat& t) {
    const std::string& m = t.metin;
    if (m.compare(0, 4, "lea ") != 0) return false;
    size_t kapat = m.find("]");
    if (kapat == std::string::npos) return false;
    size_t ac = m.find("[");
    if (ac == std::string::npos || ac >= kapat) return false;
    std::string ic = m.substr(ac + 1, kapat - ac - 1);
    return ic.find('+') == std::string::npos &&
           ic.find('-') == std::string::npos &&
           ic.find('*') == std::string::npos && !ic.empty();
}

bool nop_mi(const disasm::Talimat& t) {
    return t.metin == "nop" || t.metin.compare(0, 4, "nop ") == 0 ||
           (t.boyut == 1 && t.metin == "xchg ax, ax");
}

int push_pop_ciftleri(const std::vector<disasm::Talimat>& tal) {
    int adet = 0;
    for (size_t i = 0; i + 1 < tal.size(); ++i) {
        if (!tal[i].gecerli || !tal[i + 1].gecerli) continue;
        const std::string& a = tal[i].metin;
        const std::string& b = tal[i + 1].metin;
        if (a.compare(0, 5, "push ") == 0 && b.compare(0, 4, "pop ") == 0) {
            if (a.size() > 5 && a.substr(5) == b.substr(4)) ++adet;
        }
    }
    return adet;
}

}  // namespace

JunkRapor junk_olc(const std::vector<disasm::Talimat>& talimatlar) {
    JunkRapor j;
    j.push_pop_cifti = push_pop_ciftleri(talimatlar);
    for (const auto& t : talimatlar) {
        if (!t.gecerli) continue;
        if (nop_mi(t)) ++j.nop;
        else if (mov_kendine_mi(t)) ++j.mov_kendisi;
        else if (xchg_kendine_mi(t)) ++j.xchg_kendisi;
        else if (lea_sade_mi(t)) ++j.lea_nosplat;
    }
    return j;
}

FunctionAnalyzerRapor fonksiyon_analizi(
    const PE32& pe, const KB& kb, const std::map<uint32_t, Bytes>& akislar,
    const std::vector<VmGirisRef>* envanter_girisleri, size_t maks_fonksiyon) {
    (void)kb;
    FunctionAnalyzerRapor r;
    r.zydis_hazir = disasm::hazir();
    const Bolum* mt = pe.metin_bolumu();
    if (!mt) {
        r.ozet_satirlari.push_back("hata: .text bölümü yok");
        return r;
    }
    Bytes text;
    auto it = akislar.find(mt->va);
    if (it != akislar.end()) {
        text = it->second;
        r.kaynak = "decoded-özgün .text @" + hex0x(mt->va);
    } else if (mt->rsz > 0) {
        text = pe.bolum_icerigi(*mt);
        r.kaynak = "raw .text (paketlenmemiş profil) @" + hex0x(mt->va);
    } else {
        r.ozet_satirlari.push_back("hata: .text içeriği yok");
        return r;
    }
    r.text_va = mt->va;
    r.text_boyut = text.size();

    if (!r.zydis_hazir) {
        r.ozet_satirlari.push_back(
            "sınır: zydis derlemeye dahil değil — fonksiyon analizi "
            "çalışamaz (dürüst boş rapor)");
        return r;
    }

    // ── VM bölgesi (virtualization kanıtı için) ────────────────────────────
    std::optional<std::pair<uint32_t, uint32_t>> vm_alan;
    {
        const Bolum* vm = vm_bolumu_bul(pe, akislar.empty() ? nullptr : &akislar);
        if (vm) vm_alan = {vm->va, vm->va + vm->vsz};
    }

    // ── 1) fonksiyon başlangıçları ─────────────────────────────────────────
    // a) doğrudan e8 hedefleri (decoded text içinde)
    std::set<uint32_t> baslangiclar;
    // Faz-4.5 (denetim B3): mimariye göre coz/coz64.
    auto tal_hepsi = pe.x64 ? disasm::coz64(text, mt->va, 0)
                            : disasm::coz(text, mt->va, 0);
    for (const auto& t : tal_hepsi) {
        if (!t.gecerli) continue;
        if (t.cagri_mi && t.hedef_biliniyor &&
            t.hedef >= mt->va && t.hedef < mt->va + text.size())
            baslangiclar.insert(uint32_t(t.hedef));
    }
    // b) standart prologlar: 55 8b ec (push ebp; mov ebp,esp)
    for (size_t i = 0; i + 3 <= text.size(); ++i) {
        if (text[i] == 0x55 && text[i + 1] == 0x8b && text[i + 2] == 0xec)
            baslangiclar.insert(mt->va + uint32_t(i));
    }
    // c) giriş noktası (metin içindeyse)
    if (pe.ep_rva >= mt->va && pe.ep_rva < mt->va + text.size())
        baslangiclar.insert(pe.ep_rva);
    if (baslangiclar.empty()) {
        r.ozet_satirlari.push_back("fonksiyon başlangıcı bulunamadı");
        return r;
    }
    r.sinir =
        "başlangıç keşfi: e8 hedefleri + prolog deseni (55 8b ec) + EP — "
        "hedef doğrulamasız 'aday' sınır; sınır keşfi referans/SDK işareti "
        "isterse daraltılır";

    // ── 2) fonksiyon bölgeleri ve analiz ───────────────────────────────────
    std::vector<uint32_t> sirali(baslangiclar.begin(), baslangiclar.end());
    if (sirali.size() > maks_fonksiyon) sirali.resize(maks_fonksiyon);
    int vm_cagirili_fonksiyon = 0;
    for (size_t f = 0; f < sirali.size(); ++f) {
        FonksiyonAnalizi fa;
        fa.bas_va = sirali[f];
        fa.son_va = (f + 1 < sirali.size()) ? sirali[f + 1]
                                            : mt->va + uint32_t(text.size());
        // talimatları topla (fonksiyon bölgesi içindekiler)
        std::vector<disasm::Talimat> ftal;
        for (const auto& t : tal_hepsi)
            if (t.gecerli && t.va >= fa.bas_va && t.va < fa.son_va)
                ftal.push_back(t);
        fa.talimat_sayisi = int(ftal.size());
        r.toplam_talimat += fa.talimat_sayisi;

        // özellik: VM çağrıları (envanter e8 kümesi VEYA doğrudan VM hedefi)
        std::set<uint32_t> e8_set;
        if (envanter_girisleri)
            for (const auto& g : *envanter_girisleri) e8_set.insert(g.e8_rva);
        for (const auto& t : ftal) {
            if (!t.cagri_mi && !t.dallanma_mi) continue;
            if (!t.hedef_biliniyor) continue;
            if (vm_alan && t.hedef >= vm_alan->first &&
                t.hedef < vm_alan->second)
                ++fa.vm_giris_sayisi;
        }
        if (!e8_set.empty()) {
            // envanterin e8'leri bu fonksiyon bölgesine düşüyor mu?
            for (uint32_t e8 : e8_set)
                if (e8 >= fa.bas_va && e8 < fa.son_va) ++fa.vm_giris_sayisi;
        }

        // junk ölçümü
        JunkRapor j = junk_olc(ftal);
        fa.junk_talimat = j.toplam();
        fa.push_pop_cifti = j.push_pop_cifti;
        fa.xchg_zinciri = j.xchg_kendisi;
        fa.junk_oran = ftal.empty()
                           ? 0.0
                           : double(int(double(fa.junk_talimat) /
                                            ftal.size() * 1000)) / 1000.0;
        r.toplam_junk += fa.junk_talimat;

        // temel bloklar (dallanmalarda böl)
        {
            TemelBlok blok;
            blok.bas_va = fa.bas_va;
            auto blok_kapat = [&](uint32_t son, bool dallanma, bool ret) {
                blok.son_va = son;
                blok.dallanma_sonu = dallanma;
                blok.ret_sonu = ret;
                fa.bloklar.push_back(blok);
            };
            for (const auto& t : ftal) {
                ++blok.talimat_sayisi;
                bool ret = t.ret_mi;
                bool dallanma = t.dallanma_mi && !ret;
                if (t.dallanma_mi && t.hedef_biliniyor &&
                    t.hedef >= fa.bas_va && t.hedef < fa.son_va)
                    blok.cikislar.push_back(uint32_t(t.hedef));
                if (ret || dallanma) {
                    blok_kapat(uint32_t(t.va), dallanma, ret);
                    blok = TemelBlok();
                    blok.bas_va = uint32_t(t.va + t.boyut);
                }
            }
            if (blok.talimat_sayisi > 0 || blok.bas_va < fa.son_va)
                blok_kapat(fa.son_va, false, false);
        }

        // sınıflandırma (ölçülmüş kanıt + dürüst 'aday' etiketi)
        bool virtualization = fa.vm_giris_sayisi > 0;
        bool mutation_aday = fa.junk_oran >= 0.10 && ftal.size() >= 12;
        if (virtualization && mutation_aday) {
            fa.sinif = "ultra-aday";
            fa.gerekce =
                std::to_string(fa.vm_giris_sayisi) + " VM çağrısı + junk oranı " +
                std::to_string(int(fa.junk_oran * 100)) + "% — her iki kanıt "
                "birlikte (Ultra = Mutate+CompileToVM, intel.cc:18443)";
        } else if (virtualization) {
            fa.sinif = "virtualization";
            fa.gerekce = std::to_string(fa.vm_giris_sayisi) +
                         " doğrudan VM-bölge çağrısı (envanter)";
        } else if (mutation_aday) {
            fa.sinif = "mutation-aday";
            fa.gerekce =
                "junk oranı " + std::to_string(int(fa.junk_oran * 100)) +
                "% (eşik 10%) · VM girişi 0 — Mutation kanıtı junk "
                "göstergeisidir; kesin ayrım SDK işareti/referans ister";
        } else {
            fa.sinif = "native";
            fa.gerekce = "VM çağrısı 0 · junk oranı " +
                         std::to_string(int(fa.junk_oran * 100)) + "%";
        }
        if (virtualization) ++vm_cagirili_fonksiyon;
        ++r.sinif_dagilimi[fa.sinif];
        r.fonksiyonlar.push_back(std::move(fa));
    }
    r.fonksiyon_sayisi = int(r.fonksiyonlar.size());

    r.ozet_satirlari.push_back(
        "kaynak: " + r.kaynak + " (" + std::to_string(text.size()) + " bayt)");
    r.ozet_satirlari.push_back(
        "fonksiyon: " + std::to_string(r.fonksiyon_sayisi) +
        " · talimat: " + std::to_string(r.toplam_talimat) + " · junk: " +
        std::to_string(r.toplam_junk));
    for (const auto& [sinif, adet] : r.sinif_dagilimi)
        r.ozet_satirlari.push_back("  " + sinif + ": " + std::to_string(adet));
    r.ozet_satirlari.push_back(
        "sınır: " + r.sinir);
    return r;
}

}  // namespace vmp
