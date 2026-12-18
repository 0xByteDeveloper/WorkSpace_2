// vmp/analysis/surum.cpp — asama_surum.py çevirisi.
#include "vmp/analysis/surum.hpp"

#include <algorithm>
#include <cstring>
#include <set>

#include "vmp/core/hexutil.hpp"
#include "vmp/analysis/tespit.hpp"
#include "vmp/unpack/lzma.hpp"

namespace vmp {

namespace {

const std::set<std::string> STANDART_ADLAR = {
    ".text", ".rdata", ".data", ".idata", ".tls", ".00cfg", ".rsrc",
    ".reloc", ".bss", ".edata", ".didat", ".debug", ".CRT"};

std::string ad_ailesi_bul(const PE32& pe, const KB& kb) {
    const Dugum* imzalar = kb.dosya("imzalar");
    if (!imzalar) return "yok";
    if (const Dugum* liste = imzalar->al("ad_aileleri")) {
        for (const auto& b : pe.bolumler)
            for (const auto& aile : liste->liste)
                if (ile_baslar(b.ad, aile.metin)) return aile.metin;
    }
    return "yok";
}

/// Standart-ad-dışı küçük ham bölüm, dword'ları geçerli RVA (SING .UzA1).
std::pair<int, std::string> kalici_iat_bul(const PE32& pe) {
    for (const auto& b : pe.bolumler) {
        if (STANDART_ADLAR.count(b.ad) || !(b.rsz > 0 && b.rsz <= 0x1000))
            continue;
        int n = int(b.rsz / 4);
        if (n < 8) continue;
        int gecerli = 0;
        for (int i = 0; i < n; ++i) {
            uint32_t d;
            memcpy(&d, pe.veri.data() + b.ham + size_t(i) * 4, 4);
            for (const auto& x : pe.bolumler) {
                uint32_t aralik = std::max(x.vsz, x.rsz);
                if (d >= x.va && d < x.va + aralik) {
                    ++gecerli;
                    break;
                }
            }
        }
        if (gecerli >= 10) return {1, b.ad};
    }
    return {0, ""};
}

}  // namespace

ParmakIzi parmak_izi(const PE32& pe, const std::map<uint32_t, Bytes>& akislar,
                     const KB& kb) {
    ParmakIzi oz;
    auto [kalici_iat, kalici_iat_ad] = kalici_iat_bul(pe);
    oz.dll_bayragi = pe.dll ? 1 : 0;
    oz.akis_sayisi = int(akislar.size());
    oz.rsz0_bolum_sayisi = int(pe.rsz0_bolumler().size());
    oz.ad_ailesi = ad_ailesi_bul(pe, kb);
    oz.kalici_iat_bolumu = kalici_iat;
    oz.kalici_iat_bolum_adi = kalici_iat_ad;
    oz.idata_bolumu = pe.bolum(".idata") ? 1 : 0;
    oz.reloc_bolumu = pe.bolum(".reloc") ? 1 : 0;
    oz.rsrc_bolumu = pe.bolum(".rsrc") ? 1 : 0;
    for (const auto& [dst, _] : akislar)
        for (const auto& b : pe.bolumler)
            if (b.va == dst && b.vsz >= 0x100000 &&
                !STANDART_ADLAR.count(b.ad))
                ++oz.vm_akisli_bolum_sayisi;
    if (const Bolum* ep = pe.ep_bolumu())
        oz.ep_bolumu_ham_rsz = hex0x(ep->rsz);
    return oz;
}

std::optional<std::string> profil_siniflandir(const ParmakIzi& oz,
                                              const KB& kb) {
    const Dugum* v2 = kb.dosya("imzalar_v2");
    if (!v2) return std::nullopt;
    const Dugum* profiller = v2->al("profiller");
    if (!profiller) return std::nullopt;
    for (const auto& ad : profiller->siralama) {
        const Dugum* profil = profiller->al(ad);
        if (!profil || profil->tur != Dugum::Tur::Sozluk) continue;
        bool uyum = true;
        for (const auto& alan : profil->siralama) {
            if (alan == "aciklama" || alan == "kanit") continue;
            const Dugum* deger = profil->al(alan);
            if (!deger) continue;
            // alan karşılaştırması
            if (alan == "dll_bayragi" || alan == "akis_sayisi" ||
                alan == "rsz0_bolum_sayisi" || alan == "kalici_iat_bolumu" ||
                alan == "idata_bolumu" || alan == "reloc_bolumu" ||
                alan == "rsrc_bolumu" || alan == "vm_akisli_bolum_sayisi") {
                int64_t beklenen = deger->tamsayi ? deger->sayi : -1;
                int64_t gercek = -1;
                if (alan == "dll_bayragi") gercek = oz.dll_bayragi;
                else if (alan == "akis_sayisi") gercek = oz.akis_sayisi;
                else if (alan == "rsz0_bolum_sayisi") gercek = oz.rsz0_bolum_sayisi;
                else if (alan == "kalici_iat_bolumu") gercek = oz.kalici_iat_bolumu;
                else if (alan == "idata_bolumu") gercek = oz.idata_bolumu;
                else if (alan == "reloc_bolumu") gercek = oz.reloc_bolumu;
                else if (alan == "rsrc_bolumu") gercek = oz.rsrc_bolumu;
                else if (alan == "vm_akisli_bolum_sayisi") gercek = oz.vm_akisli_bolum_sayisi;
                if (gercek != beklenen) {
                    uyum = false;
                    break;
                }
            } else if (alan == "ad_ailesi") {
                if (deger->metin != oz.ad_ailesi) {
                    uyum = false;
                    break;
                }
            }
        }
        if (uyum) return ad;
    }
    return std::nullopt;
}

MatrisSonuc matris_olustur(const std::string& kok, const KB& kb) {
    MatrisSonuc m;
    const Dugum* v2 = kb.dosya("imzalar_v2");
    if (!v2) throw KBHata("knowledge/imzalar_v2.yaml yok");
    const Dugum* ornekler = &v2->mecbur("ornekler");

    for (const auto& ad : ornekler->siralama) {
        const Dugum* blg = ornekler->al(ad);
        if (!blg) continue;
        MatrisSatir satir;
        satir.ornek = ad;
        satir.yol = blg->metin_veya("yol");
        satir.beklenen_profil = blg->metin_veya("profil");
        satir.beklenen_tespit = blg->metin_veya("tespit");
        // yol çözümü: repoda olduğu gibi → tests/fixtures/<yol> → fixtures/<ad>
        std::string tam_yol = kok + "/" + satir.yol;
        auto veri = dosya_oku(tam_yol);
        if (!veri) {
            tam_yol = kok + "/tests/fixtures/" + satir.yol;
            veri = dosya_oku(tam_yol);
        }
        if (!veri) {
            // yalnız dosya adı
            size_t bolum_isareti = satir.yol.find_last_of('/');
            std::string ad_dosya = bolum_isareti == std::string::npos
                                       ? satir.yol
                                       : satir.yol.substr(bolum_isareti + 1);
            tam_yol = kok + "/tests/fixtures/" + ad_dosya;
            veri = dosya_oku(tam_yol);
        }
        if (!veri) {
            satir.durum = "dosya yok — atlandı";
            m.satirlar.push_back(std::move(satir));
            continue;
        }
        std::string sha = sha256_hex(*veri);
        satir.sha256_esit = (sha == blg->metin_veya("sha256")) ? "evet" : "HAYIR";
        try {
            PE32 pe(*veri);
            TespitRapor t = tespit_asamasi(pe, kb);
            satir.tespit = t.teshis;
            satir.guven = t.guven;
            satir.tespit_beklenen_ile_uyumlu =
                (t.packed_mi() && ile_baslar(satir.beklenen_tespit, "PACKED")) ||
                (!t.packed_mi() && !ile_baslar(satir.beklenen_tespit, "PACKED"));
            if (t.packed_mi()) {
                try {
                    LzmaDetay detay;
                    auto akislar = lzma_asamasi(pe, kb, detay);
                    ParmakIzi oz = parmak_izi(pe, akislar, kb);
                    satir.profil = profil_siniflandir(oz, kb);
                    satir.profil_uyumu = satir.profil.has_value() &&
                                         *satir.profil == satir.beklenen_profil;
                } catch (const HataRaporu& e) {
                    satir.detay = std::string("lzma hatası: ") + e.what();
                }
            } else {
                // özgün (paketlenmemiş) çift referansı: kabul = teşhis PACKED-değil + sha
                satir.detay = "tamam (PACKED değil — lzma/parmak izi atlandı)";
                if (satir.tespit_beklenen_ile_uyumlu && satir.sha256_esit == "evet")
                    satir.durum = "tamam";
            }
        } catch (const PEHata& e) {
            satir.durum = std::string("PE ayrıştırma hatası: ") + e.what();
            m.satirlar.push_back(std::move(satir));
            continue;
        }
        if (satir.durum.empty()) {  // packed yolu (özgün-dosya yolu yukarıda yazdı)
            satir.durum =
                (satir.profil_uyumu && satir.tespit_beklenen_ile_uyumlu &&
                 satir.sha256_esit == "evet")
                    ? "tamam"
                    : "UYUMSUZLUK";
        }
        m.satirlar.push_back(std::move(satir));
    }
    m.ornek_sayisi = int(m.satirlar.size());
    for (const auto& s : m.satirlar) {
        if (s.durum == "tamam") ++m.tamam;
        else if (s.durum == "UYUMSUZLUK") m.uyumsuz.push_back(s.ornek);
    }
    return m;
}

}  // namespace vmp
