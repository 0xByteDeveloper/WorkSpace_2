// vmp/diagnostics/boru.cpp — cli.boru_hatti çevirisi.
#include "vmp/core/hexutil.hpp"
#include "vmp/diagnostics/boru.hpp"

#include "vmp/analysis/butunluk.hpp"
#include "vmp/analysis/string_evrensel.hpp"
#include "vmp/unpack/pe_rebuilder.hpp"
#include "vmp/vm/xfers.hpp"
#include "vmp/analysis/layer_engine.hpp"

#include <cstring>
#include <sys/stat.h>

#include "vmp/analysis/surum.hpp"
#include "vmp/analysis/tespit.hpp"
#include "vmp/unpack/bolum.hpp"
#include "vmp/unpack/idata.hpp"
#include "vmp/unpack/import.hpp"
#include "vmp/unpack/lzma.hpp"
#include "vmp/unpack/okv.hpp"
#include "vmp/unpack/oep.hpp"
#include "vmp/unpack/string_sifre.hpp"
#include "vmp/vm/devirt.hpp"
#include "vmp/vm/tohum.hpp"

namespace vmp {

Asamalar Asamalar::yalniz(const std::string& ad) {
    Asamalar a;
    // DÜZELTME (P1-b denetimi): katman/butunluk aşamaları yalniz() içinde
    // sıfırlanmıyordu — '--stage strings' gizlice katman motorunu da
    // çalıştırıyordu. TÜM aşamalar sıfırlanır, sonra istenen açılır.
    a.tespit = a.lzma = a.surum = a.bolum = a.import = a.oep = a.tohum =
        a.okv = a.idata = a.strings = a.katman = a.butunluk = a.iat = false;
    if (ad == "tespit") a.tespit = true;
    else if (ad == "lzma") a.lzma = true;
    else if (ad == "surum") { a.surum = a.tespit = a.lzma = true; }
    else if (ad == "bolum") { a.bolum = a.tespit = a.lzma = true; }
    else if (ad == "import") { a.import = a.tespit = a.lzma = a.bolum = true; }
    else if (ad == "oep") { a.oep = a.tespit = a.lzma = a.bolum = true; }
    else if (ad == "tohum") { a.tohum = a.tespit = a.lzma = a.bolum = true; }
    else if (ad == "okv") { a.okv = a.tespit = a.lzma = a.bolum = true; }
    else if (ad == "idata") {
        a.idata = a.tespit = a.lzma = a.bolum = a.okv = true;
    }
    else if (ad == "strings") { a.strings = a.tespit = true; }
    else if (ad == "butunluk") { a.butunluk = a.tespit = a.lzma = true; }
    else if (ad == "iat") {
        a.iat = a.tespit = a.lzma = a.bolum = a.okv = true;
    }
    else a.tespit = true;
    return a;
}

std::string Asamalar::etiketler() const {
    std::string s;
    auto ekle = [&](const char* ad, bool v) {
        if (v) {
            if (!s.empty()) s += ",";
            s += ad;
        }
    };
    ekle("tespit", tespit);
    ekle("lzma", lzma);
    ekle("surum", surum);
    ekle("bolum", bolum);
    ekle("import", import);
    ekle("oep", oep);
    ekle("tohum", tohum);
    ekle("okv", okv);
    ekle("idata", idata);
    ekle("strings", strings);
    ekle("katman", katman);
    ekle("butunluk", butunluk);
    ekle("iat", iat);
    return s;
}

static void dizin_yarat(const std::string& yol) {
    std::string guncel;
    for (size_t i = 0; i < yol.size(); ++i) {
        guncel += yol[i];
        if (yol[i] == '/' || i + 1 == yol.size()) {
            mkdir(guncel.c_str(), 0755);
        }
    }
}

BoruSonuc boru_hatti(const std::string& girdi_yolu, const Asamalar& asamalar,
                     const KB& kb, const std::string& cikti_koku,
                     bool oep_duzurt_istegi, const std::string& referans_yolu) {
    BoruSonuc s;
    auto veri_opt = dosya_oku(girdi_yolu);
    if (!veri_opt) {
        s.hata = true;
        s.hata_asama = "girdi";
        s.hata_neden = "dosya okunamadı: " + girdi_yolu;
        return s;
    }
    Bytes veri = *veri_opt;
    s.girdi_sha256 = sha256_hex(veri);
    s.girdi_boyut = veri.size();
    std::string kum = cikti_koku + "/" + s.girdi_sha256;
    dizin_yarat(kum);

    try {
        PE32 pe(veri);
        const PE32* pak_pe = &pe;
        std::map<uint32_t, Bytes> akislar;

        if (asamalar.tespit) {
            TespitRapor t = tespit_asamasi(pe, kb);
            s.ozet_satirlari.push_back("[TEŞHİS] " + t.teshis +
                                       "  (güven " + t.guven + ")");
            std::string imzalar = std::string("S1=") +
                                  (t.S1_rsz0_deseni ? "✓" : "✗") + " S2=" +
                                  (t.S2_lzma_props ? "✓" : "✗") + " S3=" +
                                  (t.S3_ep_vm_akisinda ? "✓" : "✗") + " S4=" +
                                  (t.S4_ad_ailesi ? "✓" : "✗") + " S5=" +
                                  (t.S5_32bit_dll ? "✓" : "✗");
            s.ozet_satirlari.push_back("  imzalar: " + imzalar);
            if (!t.packed_mi()) {
                // Faz-0 düzeltmesi: 'Pack=No' ile derlenmiş (Virtualization/
                // Mutation/Ultra/anti-analiz içeren ama sıkıştırılmamış) VMP
                // hedefleri kapıda REDDEDİLMEZ — paketsiz analiz modunda devam.
                // LZMA/bölüm/OEP/import açma aşamaları anlamsızdır (akış yok);
                // tohum/strings/koruma analizleri tam çalışır.
                s.paketsiz_mod = true;
                s.ozet_satirlari.push_back(
                    "  NOT: girdi PACKED değil — paketsiz analiz modu "
                    "(LZMA/bölüm/OEP/import açma atlanır; tohum/strings "
                    "analizleri devam eder)");
            }
        }
        if (asamalar.lzma && !s.paketsiz_mod) {
            LzmaDetay detay;
            akislar = lzma_asamasi(pe, kb, detay);
            s.lzma_akis_sayisi = int(akislar.size());
            s.ozet_satirlari.push_back(
                "[LZMA] " + std::to_string(akislar.size()) + " akış · tablo " +
                hex0x(detay.tablo_ham) + " (" + detay.src_yorumu + ")");
            for (const auto& a : detay.akislar)
                s.ozet_satirlari.push_back(
                    "  akış: src_rva " + hex0x(a.src_rva) + " → dst " +
                    hex0x(a.dst_rva) + " · " + std::to_string(a.uzunluk) +
                    " bayt");
        }
        if (asamalar.surum && !akislar.empty()) {
            ParmakIzi oz = parmak_izi(pe, akislar, kb);
            auto profil = profil_siniflandir(oz, kb);
            s.ozet_satirlari.push_back(
                "[SÜRÜM] profil: " + (profil ? *profil : "yeni profil adayı") +
                " · akış " + std::to_string(oz.akis_sayisi) + " · rsz0 " +
                std::to_string(oz.rsz0_bolum_sayisi) + " · aile " +
                oz.ad_ailesi);
        }
        std::optional<Bytes> mat_veri;
        std::optional<PE32> mat_pe;
        if (asamalar.bolum && !akislar.empty()) {
            auto [yeni, malzelesenler] = bolum_asamasi(pe, akislar);
            s.malzesen_bolum = int(malzelesenler.size());
            std::string sha = sha256_hex(yeni);
            // altın karşılaştırması (KB'de varsa)
            const Dugum* altin = kb.dosya("altin");
            if (altin) {
                if (const Dugum* ikililer = altin->al("ikililer")) {
                    for (const auto& ad : ikililer->siralama) {
                        const Dugum* blg = ikililer->al(ad);
                        if (ile_biter(ad, "_packed") &&
                            blg->metin_veya("sha256") == s.girdi_sha256) {
                            std::string altin_ad = ad.substr(0, ad.size() - 7) + "_altin";
                            if (const Dugum* altin_blg = ikililer->al(altin_ad)) {
                                bool esit = sha == altin_blg->metin_veya("sha256");
                                s.altin_esit = esit;
                                s.altin_durum =
                                    esit ? "sha256 BİREBİR ✓ (bayt-özdeş altın)"
                                         : "altın ile FARKLI";
                            }
                            break;
                        }
                    }
                }
            }
            mat_veri = std::move(yeni);
            mat_pe.emplace(*mat_veri);
            s.ciktilar["unpacked.exe"] = *mat_veri;
            s.ozet_satirlari.push_back(
                "[BÖLÜM] " + std::to_string(malzelesenler.size()) +
                " bölüm malzeleşti · unpacked.exe " +
                std::to_string(mat_veri->size()) + " bayt" +
                (s.altin_durum.empty() ? "" : " · ALTIN: " + s.altin_durum));
            pe = *mat_pe;  // sonraki aşamalar malzemeleşmiş PE'de
        }
        if (asamalar.import && !akislar.empty()) {
            ImportRapor i = import_asamasi(pe, akislar, kb);
            s.ozet_satirlari.push_back("[IMPORT] mod: " + i.mod);
            for (const auto& [dst, adlar] : i.duzmetin_dll) {
                std::string birlesik;
                for (const auto& ad : adlar)
                    birlesik += (birlesik.empty() ? "" : ", ") + ad;
                s.ozet_satirlari.push_back("  akış " + dst + ": " + birlesik);
            }
            for (const auto& b : i.y17)
                s.ozet_satirlari.push_back("  Y17: konum " +
                                           std::to_string(b.konum) + " key " +
                                           hex0x(b.key) + " (" + b.metin + ")");
            s.ozet_satirlari.push_back("  IAT: " + i.iat_duzen);
        }
        if (asamalar.oep && !akislar.empty()) {
            OepRapor o = oep_asamasi(pe, akislar, kb, s.girdi_sha256);
            s.ozet_satirlari.push_back("[OEP] " + o.durum);
            if (oep_duzurt_istegi && o.bilinen_adayda && o.aile_bilinen_oep) {
                Bytes duzeltilmis = ep_duzelt(pe.veri, *o.aile_bilinen_oep);
                s.ciktilar["unpacked_oep.exe"] = std::move(duzeltilmis);
                s.ozet_satirlari.push_back(
                    "  EP yazıldı: " + hex0x(*o.aile_bilinen_oep) +
                    " → unpacked_oep.exe");
            }
        }
        if (asamalar.tohum) {
            TohumRapor t = tohum_asamasi(pe, kb);
            s.tohum_site = t.site_sayisi;
            s.ozet_satirlari.push_back("[TOHUM] " + t.durum +
                                       (t.kb_karsilastirma_notu.empty()
                                            ? ""
                                            : " · " + t.kb_karsilastirma_notu));
            if (!t.siteler.empty()) {
                // saatler-katmanı tam girdi listesi kum havuzuna yazılır
                std::string liste = "{\n  \"site_sayisi\": " +
                                    std::to_string(t.site_sayisi) +
                                    ",\n  \"siteler\": [";
                for (size_t i = 0; i < t.siteler.size(); ++i) {
                    if (i) liste += ",";
                    liste += "\"" + hex0x(t.siteler[i]) + "\"";
                }
                liste += "],\n  \"dispatch_sonlari\": [";
                for (size_t i = 0; i < t.dispatch_sonlari.size(); ++i) {
                    if (i) liste += ",";
                    liste += "\"" + hex0x(t.dispatch_sonlari[i]) + "\"";
                }
                liste += "]\n}\n";
                s.ciktilar["tohum_siteleri.json"] =
                    Bytes(liste.begin(), liste.end());
            }
        }
        if (asamalar.okv) {
            OkvRapor o = okv_asamasi(*pak_pe, pak_pe->veri, akislar, kb,
                                     mat_pe ? &*mat_pe : nullptr,
                                     mat_veri ? &*mat_veri : nullptr,
                                     s.girdi_sha256);
            s.okv_import = o.import_girdi_sayisi;
            s.ozet_satirlari.push_back(
                "[OKV] " + o.durum +
                (o.durum == "tamam"
                     ? " · K " + std::to_string(o.k_boyut) + " bayt · " +
                           std::to_string(o.import_girdi_sayisi) +
                           " import girdisi"
                     : (o.neden.empty() ? "" : " · " + o.neden)));
            // FULLUNPACK (yeniden üret: baytları fonksiyon dışına almak için)
            if (mat_veri && mat_pe && o.durum == "tamam") {
                uint32_t secilen = 0;
                std::string secim_modu;
                Bytes fu = fullunpack_uret(*mat_veri, *mat_pe, akislar, kb,
                                           s.girdi_sha256, secilen, secim_modu);
                Bytes fu2 = fu;  // v2 (referans geri-yazımlı) — İDATA tercihi
                if (secilen) {
                    s.fullunpack_uretildi = true;
                    s.ciktilar["FULLUNPACK.exe"] = fu;
                    s.ozet_satirlari.push_back(
                        "  FULLUNPACK.exe üretildi · OEP " + hex0x(secilen) +
                        " (" + secim_modu + ")");
                    // FULLUNPACK v2 (V476): koçan geri-yazımı — yalnız --referans
                    // verilirse (K6/Y458: referans yalnız ölçüm/geri-yazım için)
                    if (!referans_yolu.empty()) {
                        auto ref_veri = dosya_oku(referans_yolu);
                        if (ref_veri) {
                            try {
                                PE32 orj_pe(*ref_veri);
                                const Bolum* mt_o = orj_pe.metin_bolumu();
                                const Bolum* mt_p = pak_pe->metin_bolumu();
                                if (mt_o && mt_p) {
                                    Bytes text_o(
                                        ref_veri->begin() + mt_o->ham,
                                        ref_veri->begin() +
                                            std::min<size_t>(mt_o->ham + mt_o->rsz,
                                                             ref_veri->size()));
                                    // Rakip-AI denetimi (P1): text_p_ptr bazı
                                    // akışlarda HİÇ atanmadan kocan_geri_yaz'a
                                    // aktarılabiliyordu (GCC -Wmaybe-uninitialized).
                                    // Artık her iki yol da başarısızsa dürüst
                                    // atlama mesajı üretilir.
                                    const Bytes* text_p_ptr = nullptr;
                                    Bytes text_p_tampon;
                                    auto it = akislar.find(mt_p->va);
                                    if (it != akislar.end()) {
                                        text_p_ptr = &it->second;
                                    } else if (size_t(mt_p->ham) + mt_p->rsz <=
                                               pak_pe->veri.size()) {
                                        text_p_tampon.assign(
                                            pak_pe->veri.begin() + mt_p->ham,
                                            pak_pe->veri.begin() + mt_p->ham + mt_p->rsz);
                                        text_p_ptr = &text_p_tampon;
                                    }
                                    if (!text_p_ptr) {
                                        s.ozet_satirlari.push_back(
                                            "  [v2] paketli .text akışı bulunamadı "
                                            "(LZMA akışı da ham bölge de "
                                            "okunamadı) — koçan geri-yazımı "
                                            "atlandı");
                                    }
                                    PE32 fu_pe2(fu);
                                    const Bolum* mt_fu2 = fu_pe2.metin_bolumu();
                                    if (text_p_ptr &&
                                        (!mt_fu2 ||
                                         size_t(mt_fu2->ham) + mt_fu2->rsz > fu.size())) {
                                        s.ozet_satirlari.push_back(
                                            "  [v2] FULLUNPACK .text bulunamadı");
                                    } else if (text_p_ptr) {
                                    Bytes text_fu(
                                        fu.begin() + mt_fu2->ham,
                                        fu.begin() + size_t(mt_fu2->ham) + mt_fu2->rsz);
                                    auto v2 = kocan_geri_yaz(
                                        text_fu, text_o, *text_p_ptr, orj_pe,
                                        *pak_pe, fu_pe2);
                                    if (v2.desteklenmeyen_mimari) {
                                        // x64: geri-yazım yapılmadı — dürüst not
                                        s.ozet_satirlari.push_back(
                                            "  [v2] " + v2.mimari_not);
                                    }
                                    Bytes fu2_yeni = fu;
                                    if (!v2.desteklenmeyen_mimari &&
                                        v2.restore.size() <=
                                        std::min<size_t>(mt_fu2->rsz,
                                                         fu2_yeni.size() - mt_fu2->ham)) {
                                        memcpy(fu2_yeni.data() + mt_fu2->ham,
                                               v2.restore.data(), v2.restore.size());
                                        fu2 = std::move(fu2_yeni);
                                        s.fullunpack_v2_uretildi = true;
                                        s.v2_text_fark_once = v2.fark_once;
                                        s.v2_text_fark_sonra = v2.fark_sonra;
                                        s.ciktilar["FULLUNPACK_v2.exe"] = fu2;
                                        s.ozet_satirlari.push_back(
                                            "  FULLUNPACK_v2.exe üretildi · .text fark " +
                                            std::to_string(v2.fark_once) + " → " +
                                            std::to_string(v2.fark_sonra) +
                                            " bayt (V476 koçan geri-yazımı)");
                                    }
                                    }
                                }
                            } catch (const PEHata& e) {
                                s.ozet_satirlari.push_back(
                                    std::string("  [v2] referans PE hatası: ") +
                                    e.what());
                            }
                        }
                    }
                    // referanssız import tablosu da yazılır
                    std::string imp_json = "{\n";
                    for (const auto& [T, ad] : o.referanssiz_import)
                        imp_json += "  \"" + hex0x(T) + "\": \"" + ad + "\",\n";
                    imp_json += "  \"_girdi\": " +
                                std::to_string(o.import_girdi_sayisi) + "\n}\n";
                    s.ciktilar["referanssiz_import.json"] =
                        Bytes(imp_json.begin(), imp_json.end());
                }
                // İDATA aşaması (v2 referans-geri-yazımlıysa onun üstünde — V479)
                if (asamalar.idata) {
                    const Bytes& idata_kaynak = s.fullunpack_v2_uretildi ? fu2 : fu;
                    PE32 fu_pe(idata_kaynak);
                    std::optional<Bytes> fu3;
                    IdataRapor idt = idata_asamasi(*pak_pe, pak_pe->veri,
                                                   akislar, kb, idata_kaynak,
                                                   fu_pe, fu3);
                    s.ozet_satirlari.push_back(
                        "[İDATA] " + idt.durum +
                        (idt.durum == "tamam"
                             ? " · yuva " + std::to_string(idt.yuva_sayisi) +
                                   " · isim " + idt.referanssiz_isim +
                                   // pencere-düzeyi dürüst kırılım: yuva
                                   // sayısı metin-taraması ÜST SINIRIDIR;
                                   // çapraz-teyit = IAT-yürüyüşüyle
                                   // doğrulananlar (186/164 kampanya farkının
                                   // açıklaması: tarama penceresi daha geniş)
                                   " · çapraz-teyit " + idt.capraz_teyit +
                                   " (" + idt.kesif_modu + ")"
                             : (idt.neden.empty() ? "" : " · " + idt.neden)));
                    if (fu3) {
                        s.fullunpack_v3_uretildi = true;
                        s.ciktilar["FULLUNPACK_v3.exe"] = *fu3;
                        s.ozet_satirlari.push_back(
                            "  FULLUNPACK_v3.exe üretildi · " + idt.dd_not);
                    }
                }
            }
            // ── P1-c: referanssız .iat üretim zinciri (ÜRETİM çağrı yeri) ──
            // find_xfers (CFG) → StubEmulator (sınıflandırma) → OKV isim
            // çözümü (T=stub RVA → dll!api) → iat_insaa_ve_yama (.iat bölümü
            // + FF15/FF25/8B yaması). Bu zincir önce YALNIZ testlerdeydi
            // (rakip-AI bulgusu) — artık unpack boru hattında. Dürüstlük:
            // yalnız ÇÖZÜLEN koçanlar yamanır; sınıflanamayan/isimlenemeyen
            // koçanlar oldugu gibi BIRAKILIR ve sayıları raporlanır.
            if (asamalar.iat) {
                // kaynak: İDATA çıktısı (v3) varsa o, yoksa FULLUNPACK (v1)
                const Bytes* iat_kaynak = nullptr;
                auto it3 = s.ciktilar.find("FULLUNPACK_v3.exe");
                auto itf = s.ciktilar.find("FULLUNPACK.exe");
                if (it3 != s.ciktilar.end())
                    iat_kaynak = &it3->second;
                else if (itf != s.ciktilar.end())
                    iat_kaynak = &itf->second;
                if (!iat_kaynak) {
                    s.ozet_satirlari.push_back(
                        "[İAT-ZİNCİRİ] FULLUNPACK çıktısı yok — zincir "
                        "atlandı (OKV/bölüm aşamaları üretmedi)");
                } else try {
                    PE32 iat_pe(*iat_kaynak);
                    std::vector<std::pair<uint32_t, uint32_t>> vm_araliklari;
                    for (const auto& b : pak_pe->bolumler) {
                        const bool vm_adayi =
                            (b.rsz == 0 && b.vsz >= 0x100000) ||
                            b.rsz >= 0x100000;
                        if (vm_adayi)
                            vm_araliklari.push_back(
                                {b.va, b.va + std::max(b.vsz, b.rsz)});
                    }
                    const Bolum* mt2 = mat_pe->metin_bolumu();
                    Bytes text;
                    if (mt2) {
                        text = mat_pe->bolum_icerigi(*mt2);
                        if (text.empty()) {
                            auto it = akislar.find(mt2->va);
                            if (it != akislar.end()) text = it->second;
                        }
                    }
                    if (!text.empty() && !vm_araliklari.empty()) {
                        XfersRapor xr =
                            find_xfers(*mat_pe, text, mt2->va, vm_araliklari);
                        s.iat_aktarim = int(xr.aktarimlar.size());
                        // bellek haritası: malzeme bölümleri + çözülen akışlar
                        std::map<uint32_t, Bytes> harita;
                        for (const auto& b : mat_pe->bolumler) {
                            Bytes icerik = mat_pe->bolum_icerigi(b);
                            if (!icerik.empty())
                                harita[b.va] = std::move(icerik);
                        }
                        for (const auto& [dst, icerik] : akislar)
                            if (harita.find(dst) == harita.end() &&
                                !icerik.empty())
                                harita[dst] = icerik;
                        // StubEmulator bütçesi + ÖNCELİK: önce OKV isim
                        // haritasında T'si çözülen stublar koşulur (zincir
                        // amacı isim çözümü), sonra kalan aktarımlardan
                        // ilk 16 (sınıflandırma istatistiği için). Sınırsız
                        // koşu 18MB hedeflerde saatler sürer — dürüst not.
                        constexpr size_t STUB_BUTCE = 48;
                        std::vector<XferKaydi> sinirli;
                        int t_eslesen = 0;
                        for (const auto& x : xr.aktarimlar) {
                            if (o.referanssiz_import.count(x.stub)) {
                                sinirli.push_back(x);
                                ++t_eslesen;
                                if (sinirli.size() >= STUB_BUTCE) break;
                            }
                        }
                        for (const auto& x : xr.aktarimlar) {
                            if (sinirli.size() >= STUB_BUTCE) break;
                            if (o.referanssiz_import.count(x.stub)) continue;
                            sinirli.push_back(x);
                        }
                        s.ozet_satirlari.push_back(
                            "  aktarımlardan " + std::to_string(t_eslesen) +
                            " tanesi OKV T-haritasıyla eşleşti (isim "
                            "çözümü önceliği)");
                        StubEmulatorRapor sr = stublari_siniflandir(
                            *mat_pe, harita, sinirli, pak_pe->x64);
                        s.iat_siniflanan = sr.siniflandirilan;
                        // OKV isim eşlemesi: T (stub RVA) → dll!api
                        std::vector<CozulmusKocan> cozulen;
                        for (const auto& st : sr.sonuclar) {
                            if (st.sinif == StubSinif::Bilinmiyor) continue;
                            auto it = o.referanssiz_import.find(st.stub_rva);
                            if (it == o.referanssiz_import.end()) continue;
                            auto unlu = it->second.find('!');
                            if (unlu == std::string::npos) continue;
                            CozulmusKocan kc;
                            kc.xfer_rva = st.xfer_rva;
                            kc.resume_rva = st.resume_rva;
                            kc.uzunluk = st.uzunluk;  // [Faz-A.5] kanıtlı pencere
                            kc.jmp_mi = (st.sinif == StubSinif::KVmJmp);
                            kc.mov_mu = (st.sinif == StubSinif::KVmMov);
                            kc.dll = it->second.substr(0, unlu);
                            kc.api = it->second.substr(unlu + 1);
                            cozulen.push_back(std::move(kc));
                        }
                        s.iat_isim_cozulen = int(cozulen.size());
                        s.ozet_satirlari.push_back(
                            "[İAT-ZİNCİRİ] aktarım " +
                            std::to_string(s.iat_aktarim) +
                            " (ilk " + std::to_string(sinirli.size()) +
                            " koşuldu) · sınıflanan " +
                            std::to_string(s.iat_siniflanan) +
                            " · isim çözülen " +
                            std::to_string(s.iat_isim_cozulen));
                        if (!cozulen.empty()) {
                            IatInsaaSonuc ins =
                                iat_insaa_ve_yama(iat_pe, cozulen);
                            if (!ins.hata) {
                                s.fullunpack_v4_uretildi = true;
                                s.iat_yamalanan = ins.yamanan_kocan;
                                s.ciktilar["FULLUNPACK_v4.exe"] = ins.cikti;
                                s.ozet_satirlari.push_back(
                                    "  FULLUNPACK_v4.exe üretildi · .iat @" +
                                    hex0x(ins.iat_bolum_rva) + " · " +
                                    std::to_string(ins.slot_sayisi) +
                                    " yuva · " +
                                    std::to_string(ins.yamanan_kocan) +
                                    " koçan yamalandı");
                            } else {
                                s.ozet_satirlari.push_back(
                                    "  .iat inşası başarısız: " +
                                    ins.hata_mesaji);
                            }
                        } else {
                            s.ozet_satirlari.push_back(
                                "  isim çözülemeyen koçanlar BIRAKILDI "
                                "(dürüst) — OKV isim haritası: " +
                                std::to_string(o.referanssiz_import.size()) +
                                " girdi");
                        }
                    } else {
                        s.ozet_satirlari.push_back(
                            "[İAT-ZİNCİRİ] .text ya da VM bölgesi yok — "
                            "zincir atlandı (dürüst not)");
                    }
                } catch (const HataRaporu& e) {
                    s.ozet_satirlari.push_back(
                        std::string("[İAT-ZİNCİRİ] hata (") + e.asama +
                        ": " + e.neden + ") — zincir durdu");
                }
            }
        } else if (asamalar.strings) {
            // strings aşaması UNPACKED girdide de anlamlıdır
        }
        if (asamalar.strings) {
            DataBolge bolge = data_bolge_bul(pe);
            StringCozumRapor r = tumunu_coz(pe.veri, bolge);
            s.ozet_satirlari.push_back(
                "[STRINGS] " + std::to_string(r.tablo_sayisi) + " tablo · " +
                std::to_string(r.segment_sayisi) + " segment · bilinen %" +
                std::to_string(int(r.bilinen_oran * 10) / 10.0) +
                " (V488 modeli) · " + r.bolge_notu);
            // P1-b: evrensel string motoru — V488'in yanı sıra otomatik
            // CYCLE keşfi + STRING_DIRECTORY şeması (bu modüller önce
            // yalnız testlerdeydi; artık üretim aşamasında)
            int cycle_bulunan = 0, dizin_bulunan = 0, dizin_girdi = 0;
            std::vector<std::string> evrensel_satirlar;
            auto tara = [&](const Bytes& veri, uint32_t va,
                            const std::string& etiket) {
                constexpr size_t TARAMA_BUTCE = 1u << 20;
                if (veri.empty()) return;
                const Bytes* taranan = &veri;
                Bytes kirpilmis;
                if (veri.size() > TARAMA_BUTCE) {
                    kirpilmis.assign(veri.begin(),
                                     veri.begin() + TARAMA_BUTCE);
                    taranan = &kirpilmis;
                }
                CycleKesif ck = cycle_kesfet(*taranan, va);
                if (ck.bulundu) {
                    ++cycle_bulunan;
                    char g[8];
                    snprintf(g, sizeof(g), "%.0f", ck.guven * 100);
                    evrensel_satirlar.push_back(
                        "  CYCLE " + etiket + ": P=" +
                        std::to_string(ck.periyot) + " · " +
                        std::to_string(ck.faz_kanit) + " null kanıtı · "
                        "tutarlılık %" + g);
                }
                StringDizinSonuc dz = string_dizin_tara(*taranan, va);
                if (dz.bulundu) {
                    ++dizin_bulunan;
                    dizin_girdi += dz.girdi_sayisi;
                    auto icerikler = string_dizin_icerik(*taranan, dz);
                    std::string ornek;
                    int gosterilen = 0;
                    for (const auto& [id, metin] : icerikler) {
                        if (gosterilen >= 3) break;
                        std::string temiz;
                        for (char c : metin)
                            if (c >= 32 && c < 127) temiz += c;
                        if (temiz.empty()) continue;
                        ornek += (ornek.empty() ? "" : " | ") + temiz.substr(
                                     0, temiz.size() > 40 ? 40 : temiz.size());
                        ++gosterilen;
                    }
                    evrensel_satirlar.push_back(
                        "  STRING_DIRECTORY " + etiket + ": " +
                        std::to_string(dz.girdi_sayisi) + " girdi · K=" +
                        hex0x(dz.anahtar) +
                        (ornek.empty() ? "" : " · örnek: " + ornek));
                }
            };
            // veri bölgesi (V488 bölgesi) + çözülen akışlar
            if (bolge.bulundu && bolge.boyut > 0 &&
                size_t(bolge.ham) + bolge.boyut <= pe.veri.size())
                tara(Bytes(pe.veri.begin() + bolge.ham,
                           pe.veri.begin() + bolge.ham + bolge.boyut),
                     bolge.va, "veri-bölgesi");
            for (const auto& [dst, icerik] : akislar)
                tara(icerik, dst, "akış@" + hex0x(dst));
            s.ozet_satirlari.push_back(
                "[STRINGS-EVRENSEL] CYCLE " + std::to_string(cycle_bulunan) +
                " bölge · STRING_DIRECTORY " + std::to_string(dizin_bulunan) +
                " bölge / " + std::to_string(dizin_girdi) + " girdi");
            for (const auto& satir : evrensel_satirlar)
                s.ozet_satirlari.push_back(satir);
        }
        // ── P0: bütünlük envanteri + File-corrupted üç-durum ────────────────
        // CrcLayout/NativeCrc/integrity artık ÜRETİM hattında: her CRC
        // kaydı bağımsız yeniden-hesaplama ile doğrulanır; uyuşmazlık
        // dürüstçe raporlanır (asla gizlenmez).
        if (asamalar.butunluk) {
            ButunlukRapor bt = butunluk_envanteri(*pak_pe, akislar);
            s.butunluk_calisti = true;
            s.crc_eslesen_kayit = 0;
            s.crc_uyusmayan_kayit = 0;
            for (const auto& t : bt.tablolar) {
                s.crc_eslesen_kayit += t.eslesen();
                s.crc_uyusmayan_kayit += t.uyusmayan();
            }
            s.ozet_satirlari.push_back(
                "[BÜTÜNLÜK] " +
                (bt.tablo_bulundu
                     ? std::to_string(bt.tablolar.size()) + " CRC tablosu · " +
                           std::to_string(s.crc_eslesen_kayit) + " kayıt " +
                           "eşleşti" +
                           (s.crc_uyusmayan_kayit
                                ? " · " +
                                      std::to_string(s.crc_uyusmayan_kayit) +
                                      " UYUŞMAZ (bozuk)"
                                : "")
                     : ("tablo bulunamadı — " + bt.kesif_hata)) +
                " · native CRC " + std::to_string(bt.native_dongu_kanitli) +
                " döngü-kanıtlı · image-CRC " +
                std::to_string(bt.image_crc_buluntu) + " kayıt");
            for (const auto& satir : bt.ozet_satirlari)
                s.ozet_satirlari.push_back("  " + satir);
            std::string bt_json = bt.json();
            s.ciktilar["butunluk.json"] =
                Bytes(bt_json.begin(), bt_json.end());
            // File-corrupted üç-durum (statik + CRC; emülasyon --verify'de)
            FileCorruptedUcDurum fc = file_corrupted_ucdurum(*pak_pe, bt);
            s.file_corrupted_statik = fc.statik.bulundu;
            s.file_corrupted_crc_uyusmazlik = fc.crc_kayit_uyusmazligi;
            s.ozet_satirlari.push_back(
                "[FILE CORRUPTED ÜÇ-DURUM]");
            for (const auto& satir : fc.rapor_satirlari)
                s.ozet_satirlari.push_back("  " + satir);
            std::string fc_json = fc.json();
            s.ciktilar["file_corrupted.json"] =
                Bytes(fc_json.begin(), fc_json.end());
        }
        // ── Faz-4.5 (denetim B4): LayerEngine iş kuyruğu — katman grafiği ──
        if (asamalar.katman) {
            LayerEngineRapor le = layer_engine_calistir(pe, kb);
            s.ozet_satirlari.push_back(
                "[KATMAN] " + le.teshis + " · " +
                std::to_string(le.dugumler.size()) + " düğüm · derinlik " +
                std::to_string(le.maks_ulasilan_derinlik) + " · kuyruk " +
                std::to_string(le.islenen_oge) + " öge (dedup " +
                std::to_string(le.sha_dedup) + ")");
            for (const auto& satir : le.ozet_satirlari)
                s.ozet_satirlari.push_back("  " + satir);
            // Faz-4.5: json() TEK çağrılır — ifadede iki kez çağırmak İKİ
            // ayrı geçici üretir; begin()/end() farklı tamponlardan gelip
            // vektör aralık kurucusunda dev boyut (length_error) üretirdi.
            std::string katman_json = le.json();
            s.ciktilar["katman_grafigi.json"] =
                Bytes(katman_json.begin(), katman_json.end());
        }
    } catch (const HataRaporu& e) {
        s.hata = true;
        s.hata_asama = e.asama;
        s.hata_neden = e.neden;
        s.ozet_satirlari.push_back("[HATA-" + e.asama + "] " + e.neden);
        s.ozet_satirlari.push_back("  aranan: " + e.aranan);
    } catch (const PEHata& e) {
        s.hata = true;
        s.hata_asama = "pe";
        s.hata_neden = e.what();
    }

    // kum havuzuna yaz + rapor
    for (const auto& [ad, baytlar] : s.ciktilar)
        dosya_yaz(kum + "/" + ad, baytlar);
    {
        std::string rapor;
        rapor += "vmp-suite — UNPACK RAPORU\n";
        rapor += "============================================================\n";
        rapor += "girdi : " + girdi_yolu + "\n";
        rapor += "sha256: " + s.girdi_sha256 + "\n";
        rapor += "boyut : " + std::to_string(s.girdi_boyut) + " bayt\n\n";
        for (const auto& satir : s.ozet_satirlari) rapor += satir + "\n";
        if (s.hata) {
            rapor += "\n[HATA-" + s.hata_asama + "] " + s.hata_neden + "\n";
        }
        s.ciktilar["rapor.txt"] = Bytes(rapor.begin(), rapor.end());
        dosya_yaz(kum + "/rapor.txt", s.ciktilar["rapor.txt"]);
    }
    return s;
}

}  // namespace vmp
