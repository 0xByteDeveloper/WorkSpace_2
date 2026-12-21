// vmp/app/main.cpp — vmp_tool CLI: unpack | matris | kozcrc | delta-k | info | selftest
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/stat.h>

#include "vmp/analysis/surum.hpp"
#include "vmp/analysis/analiz_envanter.hpp"
#include "vmp/analysis/anti_analiz.hpp"
#include "vmp/analysis/butunluk.hpp"
#include "vmp/analysis/function_analyzer.hpp"
#include "vmp/analysis/koruma.hpp"
#include "vmp/analysis/layer_engine.hpp"
#include "vmp/analysis/tespit.hpp"
#include "vmp/analysis/vmp_profiler.hpp"
#include "vmp/pe/startup_layout.hpp"
#include "vmp/vm/vm_lifter.hpp"
#include "vmp/vm/xfers.hpp"
#include "vmp/diagnostics/verification.hpp"
#include "vmp/unpack/crc_layout.hpp"
#include "vmp/analysis/mutation_cleaner.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/diagnostics/boru.hpp"
#include "vmp/emulator/livestep.hpp"
#include "vmp/unpack/integrity.hpp"
#include "vmp/unpack/loader_meta.hpp"
#include "vmp/unpack/pe_rebuilder.hpp"
#include "vmp/vm/referanssiz.hpp"
#include "vmp/vm/tohum.hpp"
#include "vmp/vm/x86mini.hpp"

static const char* SURUM = "vmp-suite 1.1.0 (WorkSpace_2 — Faz-A denetim kapanışı)";

static void yardim() {
    printf("%s — VMProtect 3.5.1/3.9.4 aile çözümleme + unpack\n\n",
           SURUM);
    printf("kullanım:\n");
    printf("  vmp_tool unpack <dosya> [--stage all|tespit|lzma|surum|bolum|import|oep|tohum|okv|idata|strings|butunluk|iat]\n");
    printf("            [--oep-duzurt] [--referans orijinal] [--strip-vmp] [--cikti-dizin out]\n");
    printf("  vmp_tool matris [--kok <repo-kökü>]     sürüm matrisi (V471, 5 örnek)\n");
    printf("  vmp_tool kozcrc <dosya> [--tablo <hex>] [--seed <hex>] [--duzelt <çıkış>]\n");
    printf("                                          disk-CRC doğrula/yeniden-kodla (V525)\n");
    printf("  vmp_tool delta-k                        Δk bütünlük tablosu (V493)\n");
    printf("  vmp_tool info <dosya>                   PE + teşhis + bütünlük özeti\n");
    printf("  vmp_tool loader-meta <dosya>             G1: loader şema tabloları (kaynak profili)\n");
    printf("  vmp_tool koruma <dosya>                  G5-G7: mesaj/SDK/koruma-türü + menü görünümü\n");
    printf("  vmp_tool anti-analiz <dosya>             G3-G4: katmanlı anti-VM/anti-debug (decoded LZMA)\n");
    printf("  vmp_tool analyze <dosya> [--cikti-dizin out]  Faz-1: katman grafiği + koruma + anti-analiz\n");
    printf("                                            (JSON: <cikti>/<sha256>/katman_grafigi.json)\n");
    printf("  vmp_tool selftest                       yerleşik test paketi\n");
    printf("  vmp_tool livestep-durum                 unicorn motoru durumu\n");
}

static int komut_unpack(int argc, char** argv) {
    std::string dosya, stage = "all", cikti = "out", referans;
    bool oep_duzurt = false;
    bool strip_vmp_istegi = false;  // P1-c: --strip-vmp (üretim çağrı yeri)
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--stage" && i + 1 < argc) stage = argv[++i];
        else if (a == "--cikti-dizin" && i + 1 < argc) cikti = argv[++i];
        else if (a == "--oep-duzurt") oep_duzurt = true;
        else if (a == "--strip-vmp") strip_vmp_istegi = true;
        else if (a == "--referans" && i + 1 < argc) referans = argv[++i];
        else if (dosya.empty()) dosya = a;
    }
    if (dosya.empty()) {
        fprintf(stderr, "hata: dosya verilmedi\n");
        return 2;
    }
    try {
        vmp::KB kb = vmp::KB::yukle("knowledge");
        kb.dogrula();
        vmp::Asamalar asamalar =
            (stage == "all") ? vmp::Asamalar::hepsi()
                             : vmp::Asamalar::yalniz(stage);
        vmp::BoruSonuc s =
            vmp::boru_hatti(dosya, asamalar, kb, cikti, oep_duzurt, referans);
        printf("kum havuzu : %s/%s\n", cikti.c_str(), s.girdi_sha256.c_str());
        for (const auto& satir : s.ozet_satirlari) printf("  %s\n", satir.c_str());
        // P1-c: --strip-vmp — en iyi FULLUNPACK çıktısından VM/paketçi
        // bölümlerini at (strip_vmp üretim çağrı yeri; önce yalnız testlerdeydi)
        if (strip_vmp_istegi) {
            const char* adaylar[] = {"FULLUNPACK_v4.exe", "FULLUNPACK_v3.exe",
                                     "FULLUNPACK_v2.exe", "FULLUNPACK.exe"};
            const vmp::Bytes* kaynak = nullptr;
            std::string kaynak_ad;
            for (const char* ad : adaylar) {
                auto it = s.ciktilar.find(ad);
                if (it != s.ciktilar.end()) {
                    kaynak = &it->second;
                    kaynak_ad = ad;
                    break;
                }
            }
            if (!kaynak) {
                printf("  [STRIP-VMP] FULLUNPACK çıktısı yok — bölme/OEP "
                       "aşamaları üretemedi (paketlenmemiş girdi?)\n");
            } else {
                try {
                    vmp::PE32 sp_pe(*kaynak);
                    // atılacak bölüm adları: ÖZGÜN paketli dosyanın rsz=0
                    // büyük bölümleri (malzemelenmiş kopyada rsz dolu olduğundan
                    // sezgisel eşik yalnız başına yetmez) + VM aile adları
                    std::vector<std::string> vm_adlari;
                    {
                        // ÖZGÜN .text/.data/.rsrc gibi STANDART bölümler
                        // rsz=0 olsa bile atılmaz (VMP bunları çözüm-hedefi
                        // yapar — malzemelenmiş içerik GERÇEK veridir).
                        // Yalnız paketçi/VM aile bölümleri atılır.
                        static const char* STANDART[] = {
                            ".text", ".data", ".rdata", ".rsrc", ".reloc",
                            ".idata", ".edata", ".tls", ".bss", ".CRT",
                            ".didat", ".debug"};
                        auto orj = vmp::dosya_oku(dosya);
                        if (orj) {
                            try {
                                vmp::PE32 orj_pe(*orj);
                                for (const auto& b : orj_pe.bolumler) {
                                    if (b.rsz != 0 || b.vsz < 0x100000)
                                        continue;
                                    bool standart = false;
                                    for (const char* st : STANDART)
                                        if (b.ad == st) standart = true;
                                    if (!standart) vm_adlari.push_back(b.ad);
                                }
                            } catch (const vmp::PEHata&) {
                            }
                        }
                    }
                    vmp::StripVmpSonuc sv =
                        vmp::strip_vmp(sp_pe, sp_pe.ep_rva, vm_adlari);
                    if (!sv.hata) {
                        std::string yol = cikti + "/" + s.girdi_sha256 +
                                          "/STRIPPED.exe";
                        vmp::dosya_yaz(yol, sv.cikti);
                        printf("  [STRIP-VMP] %s → STRIPPED.exe · atılan: ",
                               kaynak_ad.c_str());
                        for (size_t i = 0; i < sv.atilan_bolumler.size(); ++i)
                            printf("%s%s",
                                   sv.atilan_bolumler[i].c_str(),
                                   i + 1 < sv.atilan_bolumler.size() ? "," : "");
                        printf(" · OEP %s · %zu bayt\n",
                               vmp::hex0x(sv.yeni_oep).c_str(),
                               sv.cikti.size());
                    } else {
                        printf("  [STRIP-VMP] hata: %s\n",
                               sv.hata_mesaji.c_str());
                    }
                } catch (const vmp::PEHata& e) {
                    printf("  [STRIP-VMP] PE hatası: %s\n", e.what());
                }
            }
        }
        return s.hata ? 1 : 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 3;
    }
}

static int komut_matris(int argc, char** argv) {
    std::string kok = ".";
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--kok" && i + 1 < argc) kok = argv[++i];
    }
    try {
        vmp::KB kb = vmp::KB::yukle("knowledge");
        kb.dogrula();
        vmp::MatrisSonuc m = vmp::matris_olustur(kok, kb);
        printf("örnek: %d · tamam: %d · uyumsuz: %zu\n", m.ornek_sayisi,
               m.tamam, m.uyumsuz.size());
        for (const auto& s : m.satirlar) {
            printf("  %-18s %-8s %-44s %s\n", s.ornek.c_str(),
                   (s.profil ? s.profil->c_str() : "-"),
                   (!s.tespit.empty() ? s.tespit : s.durum).substr(0, 44).c_str(),
                   s.durum.c_str());
        }
        return m.uyumsuz.empty() ? 0 : 1;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 3;
    }
}

static int komut_kozcrc(int argc, char** argv) {
    std::string dosya, cikis, tablo_str, seed_str;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--tablo" && i + 1 < argc) tablo_str = argv[++i];
        else if (a == "--seed" && i + 1 < argc) seed_str = argv[++i];
        else if (a == "--duzelt" && i + 1 < argc) cikis = argv[++i];
        else if (dosya.empty()) dosya = a;
    }
    if (dosya.empty()) {
        fprintf(stderr, "hata: dosya verilmedi\n");
        return 2;
    }
    auto veri = vmp::dosya_oku(dosya);
    if (!veri) {
        fprintf(stderr, "hata: dosya okunamadı\n");
        return 2;
    }
    uint32_t tablo = tablo_str.empty() ? 0 : uint32_t(vmp::hex_int(tablo_str));
    uint32_t seed = seed_str.empty() ? 0 : uint32_t(vmp::hex_int(seed_str));
    auto rapor = vmp::kozcrc_dogrula(*veri, tablo, seed);
    printf("KozCRC — CrcLayout.h (ROL7 sarmal-anahtar) statik port\n");
    if (!rapor.tablo_bulundu) {
        printf("  tablo bulunamadı: %s\n", rapor.notlar.c_str());
        return 1;
    }
    printf("  tablo @%s · seed %s · %d/%d kayıt eşleşti\n",
           vmp::hex0x(rapor.tablo_ofset).c_str(),
           vmp::hex0x(rapor.seed).c_str(), rapor.eslesen, rapor.toplam);
    for (size_t i = 0; i < rapor.kayitlar.size(); ++i) {
        const auto& k = rapor.kayitlar[i];
        printf("    kayıt#%zu [%s, +%s) saklı=%s beklenen=%s %s\n", i,
               vmp::hex0x(k.ofset).c_str(), vmp::hex0x(k.boyut).c_str(),
               vmp::hex0x(k.sakli).c_str(), vmp::hex0x(k.beklenen).c_str(),
               rapor.eslesme[i] ? "✓" : "BOZUK (yamalı içerik)");
    }
    if (!cikis.empty()) {
        if (!rapor.tablo_bulundu) {
            fprintf(stderr, "hata: tablo yok — düzeltme yapılamaz\n");
            return 1;
        }
        auto [yeni, yeni_rapor] =
            vmp::kozcrc_yeniden_kodla(*veri, rapor.tablo_ofset, rapor.seed);
        if (vmp::dosya_yaz(cikis, yeni)) {
            printf("  yeniden-kodlandı → %s (%s)\n", cikis.c_str(),
                   yeni_rapor.notlar.c_str());
            printf("  sha256: %s\n", vmp::sha256_hex(yeni).c_str());
            return 0;
        }
        fprintf(stderr, "hata: çıkış yazılamadı\n");
        return 1;
    }
    return rapor.eslesen == rapor.toplam ? 0 : 1;
}

static int komut_delta_k() {
    printf("Δk bütünlük imza düzeltmesi (V484/V414/V493 kanıt koşuları)\n");
    for (const auto& d : vmp::delta_k_tablosu()) {
        printf("  %-32s EBX %s → %s · Δk=%s\n", d.ornek.c_str(),
               vmp::hex0x(d.ebx_ilk).c_str(),
               vmp::hex0x(d.ebx_tasarim).c_str(),
               vmp::hex0x(d.delta_k()).c_str());
        printf("    kanıt: %s\n", d.kanit.c_str());
    }
    printf("  kullanım: verdict penceresinde EBX ^= Δk (REGPATCH — emulator/livestep)\n");
    return 0;
}

static int komut_info(const std::string& dosya) {
    auto veri = vmp::dosya_oku(dosya);
    if (!veri) {
        fprintf(stderr, "hata: dosya okunamadı\n");
        return 2;
    }
    printf("dosya  : %s\n", dosya.c_str());
    printf("boyut  : %zu bayt\n", veri->size());
    printf("sha256 : %s\n", vmp::sha256_hex(*veri).c_str());
    try {
        vmp::PE32 pe(*veri);
        printf("PE     : PE32 · %s · EP %s · ImageBase %s · %zu bölüm\n",
               pe.dll ? "DLL" : "EXE", vmp::hex0x(pe.ep_rva).c_str(),
               vmp::hex0x(pe.goruntu_tabani).c_str(), pe.bolumler.size());
        for (const auto& b : pe.bolumler)
            printf("  %-10s va=%-10s vsz=%-10s rsz=%-10s ham=%s\n",
                   b.ad.c_str(), vmp::hex0x(b.va).c_str(),
                   vmp::hex0x(b.vsz).c_str(), vmp::hex0x(b.rsz).c_str(),
                   vmp::hex0x(b.ham).c_str());
        try {
            vmp::KB kb = vmp::KB::yukle("knowledge");
            vmp::TespitRapor t = vmp::tespit_asamasi(pe, kb);
            printf("teşhis : %s (güven %s)\n", t.teshis.c_str(),
                   t.guven.c_str());
        } catch (const vmp::KBHata&) {
            printf("teşhis : knowledge/ yok — atlandı\n");
        }
    } catch (const vmp::PEHata& e) {
        printf("PE     : ayrıştırılamadı (%s)\n", e.what());
    }
    auto koz = vmp::kozcrc_dogrula(*veri);
    if (koz.tablo_bulundu)
        printf("kozCRC : tablo @%s · %d/%d kayıt\n",
               vmp::hex0x(koz.tablo_ofset).c_str(), koz.eslesen, koz.toplam);
    return 0;
}

static int komut_loader_meta(const std::string& dosya) {
    auto veri = vmp::dosya_oku(dosya);
    if (!veri) {
        fprintf(stderr, "hata: dosya okunamadı\n");
        return 2;
    }
    printf("loader-meta — VMP 3.5.1 şema ayrıştırıcı (runtime/loader.h:6-113)\n");
    printf("kaynak profil: universalObfusPublicSrc d93ef6fa… (sed-doğrulanmış)\n");
    try {
        vmp::PE32 pe(*veri);
        auto r = vmp::loader_meta_ayristir(pe);
        for (const auto& t : r.tablolar) {
            printf("%s: ", t.tur.c_str());
            if (t.bulundu) {
                printf("BULUNDU · %d kayıt · tablo %s\n", t.kayit_sayisi,
                       vmp::hex0x(t.tablo_ham).c_str());
                printf("  doğrulama: %s\n", t.dogrulama.c_str());
            } else {
                printf("bulunamadı\n");
            }
            for (const auto& n : t.notlar) printf("  not: %s\n", n.c_str());
        }
        if (!r.sections.empty()) {
            printf("SECTION_INFO kayıtları:\n");
            for (const auto& s : r.sections)
                printf("  addr=%s size=%s type=%s\n",
                       vmp::hex0x(s.address).c_str(),
                       vmp::hex0x(s.size).c_str(),
                       vmp::hex0x(s.type).c_str());
        }
        if (!r.dlls.empty()) {
            printf("DLL/IMPORT zincirleri:\n");
            for (const auto& d : r.dlls) {
                printf("  %s (%s): %zu import\n", d.ad.c_str(),
                       vmp::hex0x(d.name_rva).c_str(), d.imports.size());
                for (size_t i = 0; i < d.imports.size() && i < 4; ++i) {
                    const auto& im = d.imports[i];
                    printf("    name=%s addr=%s key=%s\n",
                           vmp::hex0x(im.name).c_str(),
                           vmp::hex0x(im.address).c_str(),
                           vmp::hex0x(uint32_t(im.key)).c_str());
                }
                if (d.imports.size() > 4)
                    printf("    … %zu daha\n", d.imports.size() - 4);
            }
        }
        int bulunan = 0;
        for (const auto& t : r.tablolar)
            if (t.bulundu) ++bulunan;
        printf("özet: %d/%zu tablo\n", bulunan, r.tablolar.size());
        return 0;
    } catch (const vmp::PEHata& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 1;
    }
}


static int komut_koruma(const std::string& dosya) {
    auto veri = vmp::dosya_oku(dosya);
    if (!veri) {
        fprintf(stderr, "hata: dosya okunamadı\n");
        return 2;
    }
    try {
        vmp::PE32 pe(*veri);
        vmp::KB kb = vmp::KB::yukle("knowledge");
        auto r = vmp::koruma_analizi(pe, kb);
        printf("koruma analizi — mesaj/SDK/CompilationType + menü görünümü\n");
        printf("kaynak profil: knowledge/kaynak_harita.yaml (d93ef6fa…)\n\n");
        printf("[Mesajlar — runtime/common.h:36-55]\n");
        for (const auto& m : r.mesajlar) {
            printf("  %-34s %-16s", m.kimlik.c_str(), m.statu.c_str());
            if (!m.konumlar.empty())
                printf(" @%s (%s)", vmp::hex0x(m.konumlar[0]).c_str(),
                       m.utf16 ? "UTF-16LE" : "ANSI");
            printf("\n");
        }
        printf("\n[SDK işaretleyicileri — core/files.cc:634-650]\n");
        for (const auto& s : r.sdk_isaretleri) {
            printf("  %-40s %-8s ct=%-14s lock=%d %s\n", s.ad.c_str(),
                   s.sinif.c_str(), s.ct.empty() ? "-" : s.ct.c_str(),
                   int(s.lock_to_key), s.statu.c_str());
        }
        printf("\n[CompilationType — core/files.h:308-313 + intel.cc:18436]\n");
        for (const auto& t : r.koruma_turleri)
            printf("  %-16s %s (%s)\n", t.ad.c_str(), t.semantik.c_str(),
                   t.kaynak.c_str());
        printf("\n[Menü görünümü — SSS-Tier §6.2]\n");
        for (const auto& m : r.menu) {
            printf("  [%-15s] %-36s = %s\n", m.sekme.c_str(),
                   m.anahtar.c_str(), m.deger.c_str());
            printf("      kanıt: %s · durum: %s\n", m.kanit.c_str(),
                   m.statu.c_str());
        }
        printf("\n");
        for (const auto& s : r.ozet_satirlari) printf("%s\n", s.c_str());
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 1;
    }
}


static int komut_anti_analiz(const std::string& dosya) {
    auto veri = vmp::dosya_oku(dosya);
    if (!veri) {
        fprintf(stderr, "hata: dosya okunamadı\n");
        return 2;
    }
    try {
        vmp::PE32 pe(*veri);
        vmp::KB kb = vmp::KB::yukle("knowledge");
        auto r = vmp::anti_analiz(pe, kb);
        printf("anti-analiz — katmanlı anti-VM/anti-debug (kaynak: core.cc:264-914)\n");
        printf("teşhis: %s · LZMA akışı: %d\n\n", r.teshis.c_str(), r.lzma_akis);
        for (const auto& b : r.bulgular) {
            printf("  [%s] %s\n", b.kategori.c_str(), b.yontem_ailesi.c_str());
            printf("      katman=%s dst=%s adet=%d güven=%s\n", b.katman.c_str(),
                   vmp::hex0x(b.dst_rva).c_str(), b.adet, b.guven.c_str());
            if (!b.kaynak.empty()) printf("      kaynak: %s\n", b.kaynak.c_str());
            if (!b.kampanya.empty()) printf("      kampanya: %s\n", b.kampanya.c_str());
            if (!b.konumlar.empty()) {
                printf("      konumlar:");
                for (uint32_t k : b.konumlar) printf(" %s", vmp::hex0x(k).c_str());
                printf("\n");
            }
            if (!b.notlar.empty()) printf("      not: %s\n", b.notlar.c_str());
        }
        printf("\n");
        for (const auto& s : r.ozet_satirlari) printf("%s\n", s.c_str());
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 1;
    }
}

// ── Faz-1: analyze — katman grafiği + koruma + anti-analiz birleşik rapor ──
static int komut_analyze(int argc, char** argv) {
    std::string dosya, cikti = "out";
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--cikti-dizin" && i + 1 < argc) cikti = argv[++i];
        else if (dosya.empty()) dosya = a;
    }
    if (dosya.empty()) {
        fprintf(stderr, "hata: dosya verilmedi\n");
        return 2;
    }
    try {
        vmp::KB kb = vmp::KB::yukle("knowledge");
        kb.dogrula();
        auto veri_opt = vmp::dosya_oku(dosya);
        if (!veri_opt) {
            fprintf(stderr, "hata: dosya okunamadı: %s\n", dosya.c_str());
            return 1;
        }
        vmp::PE32 pe(*veri_opt);
        std::string sha = vmp::sha256_hex(*veri_opt);
        printf("analyze — katman grafiği + koruma + anti-analiz\n");
        printf("girdi: %s (%zu bayt)\n", dosya.c_str(), veri_opt->size());
        printf("sha256: %s\n\n", sha.c_str());

        // 1) katman grafiği
        vmp::LayerEngineRapor le = vmp::layer_engine_calistir(pe, kb);
        printf("[KATMAN GRAFİĞİ]\n");
        for (const auto& satir : le.ozet_satirlari) printf("%s\n", satir.c_str());
        printf("\n");
        printf("[KATMAN OLAYLARI]\n");
        for (const auto& o : le.olaylar) printf("  %s\n", o.c_str());

        // 2) koruma (kanıt temelli menü)
        vmp::KorumaRapor kr = vmp::koruma_analizi(pe, kb);
        printf("\n[KORUMA MENÜSÜ — kanıt zincirli]\n");
        for (const auto& m : kr.menu) {
            printf("  [%-14s] %-36s = %s\n", m.sekme.c_str(),
                   m.anahtar.c_str(), m.deger.c_str());
            printf("      kanıt: %s · durum: %s\n", m.kanit.c_str(),
                   m.statu.c_str());
        }

        // 3) anti-analiz (talimat-doğrulamalı)
        vmp::AntiAnalizRapor aa = vmp::anti_analiz(pe, kb);
        printf("\n[ANTİ-ANALİZ BULGULARI]\n");
        for (const auto& b : aa.bulgular) {
            printf("  [%s] %s\n", b.kategori.c_str(), b.yontem_ailesi.c_str());
            printf("      katman=%s dst=%s adet=%d güven=%s\n",
                   b.katman.c_str(), vmp::hex0x(b.dst_rva).c_str(), b.adet,
                   b.guven.c_str());
        }
        for (const auto& satir : aa.ozet_satirlari) printf("%s\n", satir.c_str());

        // 3b) Tier-A: VMP sürüm profili (KozDbg motor desenleri + KozVM
        //     CPUID-slice/firmware) + startup/TLS doğrulaması
        vmp::VmpProfilerRapor vp = vmp::vmp_profili_cikar(pe);
        printf("\n[VMP SÜRÜM PROFİLİ — desen-kanıt zincirli]\n");
        printf("  motor: %s\n", vmp::vmp_motor_metni(vp.motor));
        printf("  sürüm-aralığı: %s\n", vp.surum_araligi.c_str());
        printf("  syscall: %d site (%d kümeli · %d devamlılık-kanıtlı · "
               "%d devamsız)\n",
               vp.syscall_sayisi, vp.kume_site_sayisi,
               vp.daginik_devamlilik ? vp.syscall_sayisi - vp.devamsiz_site : 0,
               vp.devamsiz_site);
        printf("  yan-kalıplar: range-decoder=%s · WOW64-gate=%s · "
               "TF-tuzağı=%s · TitanHide=%s · DbgUiRemoteBreakin=%s\n",
               vp.range_decoder_sayfasi ? "VAR" : "yok",
               vp.wow64_kapi ? "VAR" : "yok", vp.tf_tuzagi ? "VAR" : "yok",
               vp.titanhide ? "VAR" : "yok",
               vp.dbgui_remote_breakin ? "VAR" : "yok");
        printf("  CPUID: %d site · %d slice-doğrulanmış\n",
               vp.cpuid_site_sayisi, vp.dogrulanmis_cpuid_handler);
        if (vp.firmware_tarayici) {
            std::string vendorler;
            for (const auto& v2 : vp.vendor_zincirleri)
                vendorler += (vendorler.empty() ? "" : ", ") + v2;
            printf("  firmware tarayıcı: @+%s (prolog %s; %s)\n",
                   vmp::hex0x(vp.firmware_rva).c_str(),
                   vp.firmware_prolog.c_str(), vendorler.c_str());
        }
        for (const auto& k : vp.kanitlar) printf("  kanıt: %s\n", k.c_str());

        vmp::StartupYerlesim sy = vmp::startup_yerlesimi_dogrula(pe);
        printf("\n[STARTUP/TLS DOĞRULAMASI]\n");
        printf("  EP: %s · TLS: %s · callback: %zu\n",
               vmp::hex0x(sy.ep_rva).c_str(), sy.tls_var ? "VAR" : "yok",
               sy.callbackler.size());
        if (sy.hata.empty())
            printf("  durum: KABUL (katı yerleşim doğrulandı)\n");
        else
            printf("  durum: RED — %s\n", sy.hata.c_str());

        // 3c) P0-a: bütünlük envanteri (CrcLayout + NativeCrc + image-CRC)
        //     — modüller artık ÜRETİM analyze akışında
        std::map<uint32_t, vmp::Bytes> akislar_anlz;
        {
            vmp::LzmaDetay detay_a;
            try {
                akislar_anlz = vmp::lzma_asamasi(pe, kb, detay_a);
            } catch (const vmp::HataRaporu&) {
                akislar_anlz.clear();  // paketlenmemiş profil — dürüst boş
            }
        }
        vmp::ButunlukRapor bt = vmp::butunluk_envanteri(pe, akislar_anlz);
        printf("\n[BÜTÜNLÜK/CRC ENVANTERİ — kanıt zincirli]\n");
        for (const auto& satir : bt.ozet_satirlari)
            printf("  %s\n", satir.c_str());
        for (const auto& d : bt.native_detaylar)
            printf("  native: %s\n", d.c_str());
        for (const auto& d : bt.image_crc_detaylar)
            printf("  image-CRC: %s\n", d.c_str());

        // 3d) P0-b: "File corrupted" üç-durum (statik / CRC / emülasyon)
        vmp::FileCorruptedUcDurum fc = vmp::file_corrupted_ucdurum(pe, bt);
        printf("\n[FILE CORRUPTED ÜÇ-DURUM]\n");
        for (const auto& satir : fc.rapor_satirlari)
            printf("  %s\n", satir.c_str());


        // 3e) P1-a: 13 anti-debug kontrolü + 5 anti-VM bacağı TAM
        //     envanteri (her kontrol durum-etiketli)
        vmp::AnalizEnvanter env_anv = vmp::analiz_envanteri_cikar(
            pe, akislar_anlz, &aa, &vp, &bt);
        printf("\n[ANTİ-ANALİZ ENVANTERİ — 13 kontrol + 5 bacak]\n");
        for (const auto& k : env_anv.kontrol_13) {
            printf("  [%-16s] %-52s adet=%d\n",
                   vmp::env_durum_metni(k.durum), k.ad.c_str(), k.adet);
            if (k.durum == vmp::EnvDurum::BULUNDU)
                printf("      kanıt: %s\n", k.kanit.c_str());
        }
        for (const auto& b : env_anv.bacak_5) {
            printf("  [%-16s] %-52s adet=%d\n",
                   vmp::env_durum_metni(b.durum), b.ad.c_str(), b.adet);
            if (b.durum == vmp::EnvDurum::BULUNDU)
                printf("      kanıt: %s\n", b.kanit.c_str());
        }
        for (const auto& satir : env_anv.ozet_satirlari)
            printf("  %s\n", satir.c_str());
        // 4) kum havuzuna yaz: katman_grafigi.json + analiz_raporu.txt
        {
            std::string kum = cikti + "/" + sha;
            // dizinleri oluştur (boru.cpp dizin_yarat eşdeğeri)
            {
                std::string guncel;
                for (size_t i = 0; i < kum.size(); ++i) {
                    guncel += kum[i];
                    if (kum[i] == '/' || i + 1 == kum.size())
                        mkdir(guncel.c_str(), 0755);
                }
            }
            std::string le_json = le.json();  // Faz-4.5: tek cagri (cift
            // gecici begin/end farkli tamponlardan gelip length_error)
            vmp::Bytes j = vmp::Bytes(le_json.begin(), le_json.end());
            vmp::dosya_yaz(kum + "/katman_grafigi.json", j);
            std::string rapor = "vmp-suite ANALIZ RAPORU\n=====================\n"
                                "girdi: " + dosya + "\nsha256: " + sha +
                                "\n\n== KATMAN GRAFİĞİ ==\n";
            for (const auto& s2 : le.ozet_satirlari) rapor += s2 + "\n";
            rapor += "\n== KATMAN OLAYLARI ==\n";
            for (const auto& o : le.olaylar) rapor += o + "\n";
            rapor += "\n== KORUMA MENÜSÜ ==\n";
            for (const auto& m : kr.menu)
                rapor += "[" + m.sekme + "] " + m.anahtar + " = " + m.deger +
                         " · [" + m.statu + "]" +
                         "\n    kanıt: " + m.kanit + "\n";
            rapor += "\n== ANTİ-ANALİZ ==\n";
            for (const auto& b : aa.bulgular)
                rapor += "[" + b.kategori + "] " + b.yontem_ailesi + " · katman=" +
                         b.katman + " adet=" + std::to_string(b.adet) +
                         " güven=" + b.guven + "\n    not: " + b.notlar + "\n";
            for (const auto& s2 : aa.ozet_satirlari) rapor += s2 + "\n";
            rapor += "\n== BÜTÜNLÜK/CRC ==\n";
            for (const auto& s2 : bt.ozet_satirlari) rapor += s2 + "\n";
            for (const auto& d : bt.native_detaylar)
                rapor += "native: " + d + "\n";
            for (const auto& d : bt.image_crc_detaylar)
                rapor += "image-CRC: " + d + "\n";
            rapor += "\n== FILE CORRUPTED ÜÇ-DURUM ==\n";
            for (const auto& s2 : fc.rapor_satirlari) rapor += s2 + "\n";
            rapor += "\n== ANTİ-ANALİZ ENVANTERİ (13+5) ==\n";
            for (const auto& k : env_anv.kontrol_13)
                rapor += "[" + std::string(vmp::env_durum_metni(k.durum)) +
                         "] " + k.ad + " (adet " + std::to_string(k.adet) +
                         ")" + (k.kanit.empty() ? "" : " · " + k.kanit) +
                         "\n";
            for (const auto& b : env_anv.bacak_5)
                rapor += "[" + std::string(vmp::env_durum_metni(b.durum)) +
                         "] " + b.ad + " (adet " + std::to_string(b.adet) +
                         ")" + (b.kanit.empty() ? "" : " · " + b.kanit) +
                         "\n";            vmp::Bytes r2 = vmp::Bytes(rapor.begin(), rapor.end());
            vmp::dosya_yaz(kum + "/analiz_raporu.txt", r2);
            printf("\nçıkış: %s/katman_grafigi.json + analiz_raporu.txt\n",
                   kum.c_str());
        }
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 1;
    }
}

// ── Faz-2: referanssız devirt — envanter + anatomi + emülatör (V474/V475) ──
static int komut_referanssiz(int argc, char** argv) {
    std::string dosya;
    int ornek = 40;
    // --ornek ayrıştırılır ama alt motor şu an sabit bütçe kullanıyor
    // (ayrıştırma geriye dönük uyumluluk için korunur — dürüst not)
    (void)ornek;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--ornek" && i + 1 < argc) ornek = atoi(argv[++i]);
        else if (dosya.empty()) dosya = a;
    }
    if (dosya.empty()) {
        fprintf(stderr, "hata: dosya verilmedi\n");
        return 2;
    }
    try {
        vmp::KB kb = vmp::KB::yukle("knowledge");
        kb.dogrula();
        auto veri = vmp::dosya_oku(dosya);
        if (!veri) {
            fprintf(stderr, "hata: dosya okunamadı\n");
            return 1;
        }
        vmp::PE32 pe(*veri);
        vmp::LzmaDetay detay;
        auto akislar = vmp::lzma_asamasi(pe, kb, detay);
        printf("referanssız devirt — envanter + anatomi + isim + emülatör\n");
        printf("girdi: %s · akış %zu\n\n", dosya.c_str(), akislar.size());
        auto r = vmp::referanssiz_devirt(pe, akislar);
        printf("[ENVANTER]\n");
        printf("  aday giriş: %d · benzersiz hedef: %d\n",
               r.envanter_ozet.aday_giris, r.envanter_ozet.benzersiz_hedef);
        printf("  koçan-tarzı push+e8: %d · düz e8: %d\n",
               r.envanter_ozet.kocan_tarzi_push_e8, r.envanter_ozet.duz_e8);
        printf("  VM bölümü: %s\n", r.envanter_ozet.vm_bolumu.c_str());
        printf("  not: %s\n", r.envanter_ozet.notlar.c_str());
        if (r.anatomi_var) {
            printf("\n[STUB ANATOMİSİ]\n");
            for (const auto& [ad, n] : r.anatomi.prolog_dagilimi)
                printf("  prolog %s: %d\n", ad.c_str(), n);
            printf("  VIP=RETADDR girişi: %d · ASCII ad: %d\n",
                   r.anatomi.vip_retaddr_giris, r.anatomi.ascii_ad_sayisi);
            printf("  decoy-yamalı giriş: %d\n", r.anatomi.decoy_yamali_giris);
            printf("  derin imm: %d ölçüldü · %d benzersiz (oran %.3f)\n",
                   r.anatomi.derin_imm_olculen, r.anatomi.derin_imm_benzersiz,
                   r.anatomi.derin_imm_benzersiz_orani);
            for (size_t i = 0; i < r.anatomi.ornekler.size() && i < 6; ++i) {
                const auto& o = r.anatomi.ornekler[i];
                printf("    vm=%s sev1=%s sev2=%s yama=%d imm=%s reg=%d\n",
                       vmp::hex0x(o.vm_rva).c_str(), vmp::hex0x(o.sev1).c_str(),
                       vmp::hex0x(o.sev2).c_str(), int(o.decoy_yama),
                       vmp::hex0x(o.derin_imm).c_str(), o.imm_reg);
            }
            printf("  ders: %s\n", r.anatomi.ders.c_str());
        }
        printf("\n[DİNAMİK İSİM KAYITLARI]\n");
        printf("  hint/name kaydı: %d · benzersiz DLL: %zu\n",
               r.dinamik_isimler.hint_name_kayit_sayisi,
               r.dinamik_isimler.dll_adlari_benzersiz.size());
        for (size_t i = 0; i < r.dinamik_isimler.dll_adlari_benzersiz.size() &&
                            i < 10;
             ++i)
            printf("    DLL: %s\n",
                   r.dinamik_isimler.dll_adlari_benzersiz[i].c_str());
        if (r.emulator_var) {
            printf("\n[EMÜLATÖR AŞAMASI — H4 adım-1]\n");
            printf("  koşulan stub: %d · deterministik terminal: %d (oran "
                   "%.3f)\n",
                   r.emulator.kosulan_stub, r.emulator.deterministik_terminal,
                   r.emulator.deterministik_oran);
            printf("  ortalama çatal: %.1f\n", r.emulator.ortalama_catal);
            for (const auto& [durum, n] : r.emulator.durum_dagilimi)
                printf("    durum %s: %d\n", durum.c_str(), n);
            for (size_t i = 0; i < r.emulator.terminal_ornekleri.size() &&
                                i < 8;
                 ++i) {
                const auto& t = r.emulator.terminal_ornekleri[i];
                printf("    e8=%s %s vip=%s slot=%s belirsiz=%d yol=%d "
                       "çatal=%d\n",
                       vmp::hex0x(t.e8_rva).c_str(), t.durum.c_str(),
                       t.vip_aday ? vmp::hex0x(*t.vip_aday).c_str() : "-",
                       t.vip_slot ? vmp::hex0x(*t.vip_slot).c_str() : "-",
                       t.vip_belirsiz, t.yol, t.catal);
            }
        }
        printf("\n%s\n", r.kalan_halka.c_str());
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 1;
    }
}

// ── Faz-3: fonksiyon analizi — envanter + CFG + sınıflandırma ──────────────
// ── Tier-GOD-SSS: lift — VM instance keşfi + semantik IR lifting ─────────
static int komut_lift(int argc, char** argv) {
    std::string dosya;
    int maks_op = 256;
    // --max-ops ayrıştırılır ama lifter şu an sabit bütçe kullanıyor
    // (ayrıştırma geriye dönük uyumluluk için korunur — dürüst not)
    (void)maks_op;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--max-ops" && i + 1 < argc) maks_op = atoi(argv[++i]);
        else if (dosya.empty()) dosya = a;
    }
    if (dosya.empty()) {
        fprintf(stderr, "kullanım: lift <dosya> [--max-ops N]\n");
        return 2;
    }
    try {
        auto veri_opt = vmp::dosya_oku(dosya);
        if (!veri_opt) {
            fprintf(stderr, "hata: dosya okunamadı\n");
            return 1;
        }
        vmp::PE32 pe(*veri_opt);
        // bellek haritası: bölümler RVA-keyed + (paketliyse) LZMA decode
        // akışları — vmenter'lar decode .text içinde yaşar
        std::map<uint32_t, vmp::Bytes> harita;
        std::vector<std::pair<uint32_t, uint32_t>> vm_araliklari;
        for (const auto& b : pe.bolumler) {
            vmp::Bytes icerik = pe.bolum_icerigi(b);
            if (!icerik.empty()) harita[b.va] = std::move(icerik);
            if ((b.vsz >= 0x100000 && b.rsz == 0) ||
                b.ad.rfind(".vmp", 0) == 0)
                vm_araliklari.push_back({b.va, b.va + std::max(b.vsz, b.rsz)});
        }
        try {
            vmp::KB kb = vmp::KB::yukle("knowledge");
            vmp::LzmaDetay detay;
            auto akislar = vmp::lzma_asamasi(pe, kb, detay);
            for (const auto& [dst, icerik] : akislar)
                harita[dst] = icerik;  // decode katmanını da tara
            printf("decode akışı: %zu katman haritaya eklendi\n",
                   akislar.size());
        } catch (const std::exception&) {
            printf("decode akışı: yok (paketlenmemiş ya da çözülemedi)\n");
        }
        vmp::VmLifterRapor r =
            vmp::vm_lifter_calistir(pe, harita, vm_araliklari);
        printf("lift — VM instance keşfi + semantik IR\n");
        printf("girdi: %s\n", dosya.c_str());
        printf("vmenter adayı: %d (%d VIP-kanıtlı)\n", r.vmenter_aday,
               r.kanitli_vmenter);
        for (const auto& f2 : r.fonksiyonlar)
            printf("  VM @%s: %d çözülen · %d bilinmeyen handler · %s\n",
                   vmp::hex0x(f2.baglam.giris_rva).c_str(),
                   f2.cozulen_handler, f2.bilinmeyen_handler,
                   f2.tam_cozumlu ? "TAM" : "kısmi (dürüst)");
        printf("\n%s\n", r.vasm.c_str());
        // dosya çıktıları
        std::string taban = dosya + ".lift";
        vmp::dosya_yaz(taban + ".vasm",
                       vmp::Bytes(r.vasm.begin(), r.vasm.end()));
        vmp::dosya_yaz(taban + "_native.c",
                       vmp::Bytes(r.pseudo_c.begin(), r.pseudo_c.end()));
        vmp::dosya_yaz(taban + "_vip_trace.txt",
                       vmp::Bytes(r.vip_trace.begin(), r.vip_trace.end()));
        vmp::dosya_yaz(taban + "_cfg.json",
                       vmp::Bytes(r.cfg_json.begin(), r.cfg_json.end()));
        printf("çıktı: %s.vasm + _native.c + _vip_trace.txt + _cfg.json\n",
               taban.c_str());
        printf("etiket: MOCKED_EMULATION · kanıt zincirli\n");
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 1;
    }
}

// ── Tier-GOD-SSS: verify — kapalı döngü doğrulama ─────────────────────────
static int komut_verify(int argc, char** argv) {
    std::string dosya;
    uint32_t butce = 2'000'000;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--butce" && i + 1 < argc) butce = uint32_t(atoll(argv[++i]));
        else if (dosya.empty()) dosya = a;
    }
    if (dosya.empty()) {
        fprintf(stderr, "kullanım: verify <dosya> [--butce N]\n");
        return 2;
    }
    auto veri_opt = vmp::dosya_oku(dosya);
    if (!veri_opt) {
        fprintf(stderr, "hata: dosya okunamadı\n");
        return 1;
    }
    vmp::VerificationRapor r = vmp::verify_pe(*veri_opt, butce);
    printf("verify — kapalı döngü doğrulama\n");
    printf("girdi: %s\n", dosya.c_str());
    printf("KARAR: %s\n", r.karar.c_str());
    printf("yapısal: %s · bölüm %d · import API %d · TLS %s\n",
           r.yapisal.gecerli ? "geçti" : "hata", r.yapisal.bolum_sayisi,
           r.yapisal.iat_api_sayisi,
           r.yapisal.tls_dogrulandi ? "doğrulandı" : "reddedildi");
    for (const auto& h : r.yapisal.hatalar)
        printf("  yapısal hata: %s\n", h.c_str());
    if (r.calisma.kosulabildi) {
        printf("çalışma: %llu talimat · %d API türü · IAT yuvası %d\n",
               (unsigned long long)r.calisma.talimat_sayisi,
               r.calisma.api_cagri_turu, r.calisma.iat_slot_sayisi);
        for (const auto& [ad, adet] : r.calisma.api_cagrilari)
            printf("  API %s ×%d\n", ad.c_str(), adet);
        printf("duruş: %s\n", r.calisma.durma_nedeni.c_str());
    } else {
        printf("çalışma: %s\n", r.calisma.notlar.c_str());
    }
    // P0-b: "File corrupted" üç-durum bölümü (statik/CRC/emülasyon ayrı)
    printf("\n[FILE CORRUPTED ÜÇ-DURUM]\n");
    for (const auto& satir : r.file_corrupted.rapor_satirlari)
        printf("  %s\n", satir.c_str());
    printf("etiket: %s\n", r.etiket.c_str());
    return r.basarili ? 0 : 1;
}

static int komut_fonksiyon(int argc, char** argv) {
    std::string dosya;
    for (int i = 2; i < argc; ++i)
        if (dosya.empty()) dosya = argv[i];
    if (dosya.empty()) {
        fprintf(stderr, "hata: dosya verilmedi\n");
        return 2;
    }
    try {
        vmp::KB kb = vmp::KB::yukle("knowledge");
        kb.dogrula();
        auto veri = vmp::dosya_oku(dosya);
        if (!veri) return 1;
        vmp::PE32 pe(*veri);
        vmp::LzmaDetay detay;
        std::map<uint32_t, vmp::Bytes> akislar;
        try {
            akislar = vmp::lzma_asamasi(pe, kb, detay);
        } catch (const vmp::HataRaporu&) {
            // paketlenmemiş profil — raw .text kullanılır
        }
        auto [girisler, ozet] = vmp::referanssiz_envanter(pe, akislar);
        auto r = vmp::fonksiyon_analizi(pe, kb, akislar, &girisler);
        printf("fonksiyon analizi — CFG + sınıflandırma (Faz-3)\n");
        printf("girdi: %s\n\n", dosya.c_str());
        for (const auto& satir : r.ozet_satirlari) printf("%s\n", satir.c_str());
        printf("\n[İLK 24 FONKSİYON]\n");
        for (size_t i = 0; i < r.fonksiyonlar.size() && i < 24; ++i) {
            const auto& f = r.fonksiyonlar[i];
            printf("  %s-%s · %d talimat · %d blok · sınıf=%s\n",
                   vmp::hex0x(f.bas_va).c_str(), vmp::hex0x(f.son_va).c_str(),
                   f.talimat_sayisi, int(f.bloklar.size()), f.sinif.c_str());
            printf("    %s\n", f.gerekce.c_str());
        }
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "hata: %s\n", e.what());
        return 1;
    }
}

int main(int argc, char** argv) {
    if (argc < 2) {
        yardim();
        return 0;
    }
    std::string komut = argv[1];
    if (komut == "unpack") return komut_unpack(argc, argv);
    if (komut == "analyze") return komut_analyze(argc, argv);
    if (komut == "referanssiz-devirt") return komut_referanssiz(argc, argv);
    if (komut == "fonksiyon") return komut_fonksiyon(argc, argv);
    if (komut == "lift") return komut_lift(argc, argv);
    if (komut == "verify") return komut_verify(argc, argv);
    if (komut == "matris") return komut_matris(argc, argv);
    if (komut == "kozcrc") return komut_kozcrc(argc, argv);
    if (komut == "delta-k") return komut_delta_k();
    if (komut == "anti-analiz") {
        if (argc < 3) {
            fprintf(stderr, "hata: dosya verilmedi\n");
            return 2;
        }
        return komut_anti_analiz(argv[2]);
    }
    if (komut == "koruma") {
        if (argc < 3) {
            fprintf(stderr, "hata: dosya verilmedi\n");
            return 2;
        }
        return komut_koruma(argv[2]);
    }
    if (komut == "loader-meta") {
        if (argc < 3) {
            fprintf(stderr, "hata: dosya verilmedi\n");
            return 2;
        }
        return komut_loader_meta(argv[2]);
    }
    if (komut == "info") {
        if (argc < 3) {
            fprintf(stderr, "hata: dosya verilmedi\n");
            return 2;
        }
        return komut_info(argv[2]);
    }
    if (komut == "livestep-durum") {
        printf("unicorn motoru: %s\n",
               vmp::livestep_kullanilabilir()
                   ? "BAĞLI (Unicorn 2.x) — livestep koşuları hazır"
                   : "STUB (VMP_HAVE_UNICORN=0) — cmake -DUNICORN_HINT=<prefix>");
        return 0;
    }
    if (komut == "selftest") {
        // test paketi tests/ içinde — vmp_tests çalıştırılır
        printf("test paketi ayrı hedeftir: ctest ya da ./vmp_tests <repo-kökü>\n");
        return 0;
    }
    if (komut == "--yardim" || komut == "-h" || komut == "help") {
        yardim();
        return 0;
    }
    fprintf(stderr, "bilinmeyen komut: %s\n", komut.c_str());
    yardim();
    return 2;
}
