// vmp/vm/tohum.cpp — asama_tohum.py çevirisi (yürüyüş + tramplen kataloğu).
#include "vmp/core/hexutil.hpp"
#include "vmp/vm/tohum.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace vmp {

namespace {

using namespace vmp::x86mini;

// kararlanabilir jcc koşul indeksleri (x86mini tur 5, b alanı)
bool jcc_yukari(int b) { return b == 0x3 || b == 0x5 || b == 0x7 || b == 0xD || b == 0xF; }
bool jcc_asagi(int b) { return b == 0x2 || b == 0x5 || b == 0x6 || b == 0xC || b == 0xE; }

/// Dizi-tabanlı çözüm önbelleği (CozucuOnbellek).
class CozucuOnbellek {
   public:
    CozucuOnbellek(const uint8_t* veri, size_t boyut, uint32_t taban_rva)
        : veri_(veri), boyut_(boyut), taban_(taban_rva) {
        hazir_.assign(boyut, 0);
        cozum_.resize(boyut);
    }

    Cozum coz(uint32_t rva) {
        int64_t off = int64_t(rva) - int64_t(taban_);
        if (off < 0 || off >= int64_t(boyut_)) {
            Cozum z;
            z.boyut = 1;
            z.hata = true;
            return z;
        }
        size_t o = size_t(off);
        if (!hazir_[o]) {
            cozum_[o] = coz_hizli(veri_, boyut_, o, rva);
            hazir_[o] = 1;
        }
        return cozum_[o];
    }

    const uint8_t* veri_;
    size_t boyut_;
    uint32_t taban_;
    std::vector<uint8_t> hazir_;
    std::vector<Cozum> cozum_;
};

struct YuruyusSonuc {
    std::string sinif;
    uint32_t sahip = 0;
    std::optional<uint32_t> disp_son;
    uint32_t terminal = 0;
};

std::optional<YuruyusSonuc> yuruyus(uint32_t aday_rva, int aday_R,
                                    const std::string& aday_tip,
                                    CozucuOnbellek& onbellek,
                                    const uint8_t* veri, size_t veri_uz,
                                    uint32_t taban_rva, uint32_t son_rva,
                                    const Kalibrasyon& kal) {
    using namespace vmp::x86mini;
    uint32_t rva = aday_rva;
    uint32_t sahip = aday_rva;
    int sahip_R = aday_R;
    std::string sahip_tip = aday_tip;
    bool karisim_ok = false;
    std::optional<int> evrim_R;
    int evrim_yas = 99;
    std::optional<uint32_t> disp_son;
    uint32_t esp_turet = 0;
    std::optional<std::pair<Op, Op>> son_cmp;
    std::unordered_set<uint32_t> gorulen;

    for (int adim = 0; adim < kal.yuruyus_siniri; ++adim) {
        if (rva < taban_rva || rva >= son_rva || gorulen.count(rva))
            return std::nullopt;
        gorulen.insert(rva);
        Cozum z = onbellek.coz(rva);
        int boyut = z.boyut > 0 ? z.boyut : 1;

        // esp-türetilmiş takibi
        if (z.tur == 12) {  // lea a, [b]
            if (z.a.reg_mi()) {
                if (!z.b.sayi_mi && z.b.metin.find("esp") != std::string::npos)
                    esp_turet |= (1u << z.a.sayi);
                else
                    esp_turet &= ~(1u << z.a.sayi);
            }
        } else if (z.tur == 13) {  // mov a, b
            if (z.a.reg_mi() && z.b.reg_mi()) {
                if (esp_turet & (1u << z.b.sayi))
                    esp_turet |= (1u << z.a.sayi);
                else
                    esp_turet &= ~(1u << z.a.sayi);
            }
        }

        // yükleme → sahip devri (son yükleme kazanır)
        if (z.tur == 1 || (z.tur == 14 && z.b.reg_mi() && z.b.sayi == 0)) {
            sahip = rva;
            sahip_R = (z.tur == 1 && z.a.reg_mi()) ? z.a.sayi : 0;
            sahip_tip = (z.tur == 14) ? "lods" : "mov";
            karisim_ok = false;
        } else if (z.tur == 2) {  // xor
            if (z.a.reg_mi() && z.a.sayi == EBX && z.b.reg_mi() && z.b.sayi != EBX) {
                evrim_R = z.b.sayi;  // evrim: xor ebx, R
                evrim_yas = 0;
            } else {
                if (z.b.reg_mi() && z.b.sayi == EBX && z.a.reg_mi() &&
                    z.a.sayi != EBX && z.a.sayi == sahip_R)
                    karisim_ok = true;  // karışım: xor R, ebx
                evrim_R.reset();
                evrim_yas = 99;
            }
        }

        // add ebp, R (yalnız İLK dispatch sonu)
        if (z.tur == 3 && !disp_son && z.a.reg_mi() && evrim_R &&
            z.a.sayi == *evrim_R) {
            disp_son = rva;
            if (sahip_tip == "lods" &&
                (!evrim_R || *evrim_R != 0 || !karisim_ok))
                return std::nullopt;  // lods-boru akış filtresi
        } else if (evrim_R) {
            ++evrim_yas;
            if (evrim_yas > kal.evrim_yas_siniri) evrim_R.reset();
        }

        // cmp izleme
        if (z.tur == 11) son_cmp = {z.a, z.b};

        // terminaller / akış
        if (z.tur == 10) {  // jmp ebp
            YuruyusSonuc s;
            s.sinif = "jmp-ebp";
            s.sahip = sahip;
            s.disp_son = disp_son;
            s.terminal = rva;
            return s;
        }
        if (z.tur == 16) return std::nullopt;  // jmp reg — izlenemez
        if (z.tur == 9 && z.a.reg_mi() && z.a.sayi == EBP) {  // push ebp
            size_t off = rva - taban_rva;
            if (off + 1 < veri_uz && veri[off + 1] == 0xC3) {
                YuruyusSonuc s;
                s.sinif = "push-ebp-ret";
                s.sahip = sahip;
                s.disp_son = disp_son;
                s.terminal = rva;
                return s;
            }
            return std::nullopt;  // çıplak push ebp = yürüyüş iptali
        }
        if (z.tur == 6 || z.tur == 7 || z.tur == 8) {  // ret ailesi — junk geç
            rva += uint32_t(boyut);
            continue;
        }
        if (z.tur == 4) {  // jmp imm — takip
            if (!z.a.reg_mi()) return std::nullopt;
            rva = uint32_t(z.a.sayi);
            continue;
        }
        if (z.tur == 5) {  // jcc
            if (disp_son && son_cmp) {
                const Op& x = son_cmp->first;
                const Op& y = son_cmp->second;
                const char* akis_tarafi = nullptr;
                if (x.reg_mi() && (x.sayi == ESI || x.sayi == EDI))
                    akis_tarafi = "sol";
                else if (y.reg_mi() && (y.sayi == ESI || y.sayi == EDI))
                    akis_tarafi = "sag";
                const char* esp_tarafi = nullptr;
                if (y.reg_mi() && y.sayi == ESP) esp_tarafi = "sag";
                else if (x.reg_mi() && x.sayi == ESP) esp_tarafi = "sol";
                if (!akis_tarafi) {
                    if (x.reg_mi() && (esp_turet & (1u << x.sayi)))
                        esp_tarafi = "sol";
                    else if (y.reg_mi() && (esp_turet & (1u << y.sayi)))
                        esp_tarafi = "sag";
                }
                bool karar = false;
                bool karar_var = false;
                if (akis_tarafi && esp_tarafi) {
                    int kosul = z.b.reg_mi() ? z.b.sayi : -1;
                    if (std::string(akis_tarafi) == "sol" &&
                        std::string(esp_tarafi) == "sag" && kosul >= 0) {
                        karar = jcc_yukari(kosul);
                        karar_var = true;
                    } else if (std::string(akis_tarafi) == "sag" &&
                               std::string(esp_tarafi) == "sol" && kosul >= 0) {
                        karar = jcc_asagi(kosul);
                        karar_var = true;
                    }
                }
                if (karar_var && karar && z.a.reg_mi()) {
                    rva = uint32_t(z.a.sayi);
                    continue;
                }
            }
            rva += uint32_t(boyut);
            continue;
        }
        rva += uint32_t(boyut);
    }
    return std::nullopt;
}

}  // namespace

TohumRapor tohum_asamasi(const PE32& pe, const KB& kb,
                         const Kalibrasyon& kal) {
    TohumRapor rapor;

    // profil tespiti
    std::optional<std::string> profil;
    for (const auto& b : pe.bolumler) {
        if (ile_baslar(b.ad, ".retard")) profil = "MOB";
        else if (ile_baslar(b.ad, ".UzA")) profil = "SING";
    }
    rapor.profil = profil.value_or("");

    std::optional<std::string> profil_bolum_adi;
    const Dugum* tohum_kb = kb.dosya("tohum");
    if (profil && tohum_kb) {
        if (const Dugum* rs = tohum_kb->al("referans_sayilar")) {
            if (const Dugum* p = rs->al(*profil)) {
                if (const Dugum* bol = p->al("bolum"))
                    profil_bolum_adi = bol->metin;
            }
        }
    }

    std::map<uint32_t, TohumSite> tum_siteler;
    const Bolum* vm_bolum = nullptr;
    std::string secim_modu = "otomatik";

    for (const auto& bolum : pe.bolumler) {
        if (bolum.rsz == 0) continue;
        auto ham = pe.rva_ham(bolum.va);
        if (!ham) continue;
        const uint8_t* veri = pe.veri.data() + *ham;
        size_t veri_uz = std::min<size_t>(bolum.rsz, pe.veri.size() - *ham);
        uint32_t taban = bolum.va, son = bolum.va + uint32_t(veri_uz);

        CozucuOnbellek onbellek(veri, veri_uz, taban);

        // süpürme: [esi/edi] kaynak-konumlu yükleme adayları
        struct Aday { uint32_t rva; int R; const char* tip; };
        std::vector<Aday> adaylar;
        {
            size_t off = 0;
            while (off < veri_uz) {
                Cozum z = onbellek.coz(taban + uint32_t(off));
                int boyut = z.boyut > 0 ? z.boyut : 1;
                if (z.tur == 1 || (z.tur == 14 && z.b.reg_mi() && z.b.sayi == 0)) {
                    adaylar.push_back({taban + uint32_t(off),
                                       (z.tur == 1 && z.a.reg_mi()) ? z.a.sayi : 0,
                                       z.tur == 14 ? "lods" : "mov"});
                }
                off += size_t(boyut);
            }
        }

        std::map<uint32_t, TohumSite> siteler;
        for (const auto& aday : adaylar) {
            auto r = yuruyus(aday.rva, aday.R, aday.tip, onbellek, veri,
                             veri_uz, taban, son, kal);
            if (!r) continue;
            if (siteler.count(r->sahip) == 0) siteler[r->sahip] = {
                r->sinif, r->disp_son, r->terminal};
        }
        if (!siteler.empty()) {
            TohumRapor::BolumOzet oz;
            oz.bolum = bolum.ad;
            oz.aday = int(adaylar.size());
            oz.site = int(siteler.size());
            rapor.bolum_raporlari.push_back(oz);

            if (profil_bolum_adi && bolum.ad == *profil_bolum_adi) {
                tum_siteler = siteler;
                vm_bolum = &bolum;
                secim_modu = "aile-profili";
            } else if (!vm_bolum || (secim_modu != "aile-profili" &&
                                     siteler.size() > tum_siteler.size())) {
                tum_siteler = siteler;
                vm_bolum = &bolum;
            }
        }
    }

    if (!vm_bolum) {
        rapor.durum = "VM bölümü bulunamadı — site envanteri boş";
        return rapor;
    }

    // tramplen kataloğu
    std::unordered_map<uint32_t, int> yakinsama;
    for (const auto& [sahip, site] : tum_siteler)
        if (site.sinif == "push-ebp-ret" && site.terminal)
            ++yakinsama[*site.terminal];
    std::map<uint32_t, int> tramplenler;
    for (const auto& [t, n] : yakinsama)
        if (n >= kal.tramplen_esik) tramplenler[t] = n;

    std::map<uint32_t, TohumSite> sinifli;
    for (auto& [sahip, site] : tum_siteler) {
        if (site.sinif == "push-ebp-ret" && site.terminal &&
            tramplenler.count(*site.terminal))
            site.sinif = "uzak-zincir";
        sinifli[sahip] = site;
    }
    for (const auto& [sahip, site] : sinifli)
        ++rapor.sinif_dagilimi[site.sinif];
    rapor.tramplenler = tramplenler;

    // L1/L2 giriş stub'ları
    {
        auto ham = pe.rva_ham(vm_bolum->va);
        if (ham) {
            const uint8_t* veri = pe.veri.data() + *ham;
            size_t veri_uz = std::min<size_t>(vm_bolum->rsz, pe.veri.size() - *ham);
            const uint8_t l1_d[2] = {0x57, 0xC3}, l2_d[2] = {0x56, 0xC3};
            int64_t k = ara(veri, veri_uz, l1_d, 2, 0);
            while (k >= 0) {
                ++rapor.l1_aday_sayisi;
                if (rapor.l1_ornek.size() < 5)
                    rapor.l1_ornek.push_back(hex0x(vm_bolum->va + k));
                k = ara(veri, veri_uz, l1_d, 2, k + 1);
            }
            k = ara(veri, veri_uz, l2_d, 2, 0);
            while (k >= 0) {
                ++rapor.l2_aday_sayisi;
                if (rapor.l2_ornek.size() < 5)
                    rapor.l2_ornek.push_back(hex0x(vm_bolum->va + k));
                k = ara(veri, veri_uz, l2_d, 2, k + 1);
            }
        }
    }

    // bilinen tramplen üyeliği
    if (tohum_kb && profil) {
        if (const Dugum* bt = tohum_kb->al("bilinen_tramplenler")) {
            if (const Dugum* liste = bt->al(*profil)) {
                for (const auto& kayit : liste->liste) {
                    // "0x70aab2 · push-ebp-ret · 329 · Y161/V390" biçimi
                    size_t bolge = kayit.metin.find(' ');
                    if (bolge != std::string::npos) {
                        uint32_t rva = uint32_t(hex_int(kayit.metin.substr(0, bolge)));
                        rapor.bilinen_tramplen_dogrulama[hex0x(rva)] =
                            tramplenler.count(rva) > 0;
                    }
                }
            }
        }
    }

    // KB referans karşılaştırması
    if (tohum_kb && profil) {
        if (const Dugum* rs = tohum_kb->al("referans_sayilar")) {
            if (const Dugum* p = rs->al(*profil)) {
                int hedef = int(p->sayi_veya("site_sayisi", 0));
                if (hedef > 0) {
                    double sapma = 100.0 * (double(int(sinifli.size())) - hedef) / hedef;
                    char buf[64];
                    snprintf(buf, sizeof(buf), "%.1f", sapma);
                    rapor.sapma_yuzde = sapma;
                    int bant = int(p->sayi_veya("kabul_banti_yuzde", 5));
                    rapor.bant_ici = std::fabs(sapma) <= bant;
                    rapor.kb_karsilastirma_notu =
                        std::string("referans ") + std::to_string(hedef) +
                        " · ölçülen " + std::to_string(sinifli.size()) +
                        " · sapma %" + buf +
                        (rapor.bant_ici ? " (bant içi)" : " (bant dışı)");
                }
            }
        }
    }

    rapor.durum = vm_bolum->ad + " üzerinde " + std::to_string(sinifli.size()) +
                  " dispatch site";
    rapor.vm_bolumu = vm_bolum->ad;
    rapor.bolum_secimi = secim_modu;
    rapor.site_sayisi = int(sinifli.size());
    for (const auto& [sahip, site] : sinifli) {
        rapor.siteler.push_back(sahip);
        if (site.dispatch_sonu)
            rapor.dispatch_sonlari.push_back(*site.dispatch_sonu);
    }
    std::sort(rapor.siteler.begin(), rapor.siteler.end());
    std::sort(rapor.dispatch_sonlari.begin(), rapor.dispatch_sonlari.end());
    return rapor;
}

}  // namespace vmp
