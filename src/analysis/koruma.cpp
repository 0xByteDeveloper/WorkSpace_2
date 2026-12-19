// vmp/analysis/koruma.cpp — G5+G6+G7: koruma sınıflandırması + menü görünümü.
// Kaynak profil: knowledge/kaynak_harita.yaml (tek noktadan — sed-doğrulanmış).
// Kanıt disiplini: statik plaintext tarama + şifreli-katman notu + kampanya
// runtime kanıtları açıkça ayrıştırılır; uydurma "bulundu" üretilmez.
#include "vmp/analysis/koruma.hpp"

#include <cstring>

#include "vmp/analysis/tespit.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/loader_meta.hpp"

namespace vmp {

namespace {

// Bytes içinde deseni ara → tüm konumlar (ham ofset).
std::vector<uint32_t> tum_konumlar(const Bytes& v, const Bytes& desen,
                                   size_t mak = 8) {
    std::vector<uint32_t> k;
    int64_t o = ara(v, desen, 0);
    while (o >= 0 && k.size() < mak) {
        k.push_back(uint32_t(o));
        o = ara(v, desen, o + 1);
    }
    return k;
}

/// Tanımlayıcı sınırlı ara: eşleşme TAM ad olmalı (sonrası [A-Za-z0-9_]
/// olmamalı) — "VMProtectBegin", "VMProtectBeginUltra" içinde yanlış
/// eşleşmemeli (SDK adları tanımlayıcı ailesi).
std::vector<uint32_t> tanimlayici_ara(const Bytes& v, const Bytes& desen,
                                      size_t mak = 8) {
    std::vector<uint32_t> k;
    auto tanim_mi = [](uint8_t c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_';
    };
    int64_t o = ara(v, desen, 0);
    while (o >= 0 && k.size() < mak) {
        size_t son = size_t(o) + desen.size();
        bool tam;
        if (desen.size() >= 2 && desen[1] == 0) {
            // UTF-16LE deseni: sonraki karakter [c2, 0] biçiminde mi?
            tam = true;
            if (son + 1 < v.size())
                tam = !(v[son + 1] == 0 && tanim_mi(v[son]));
        } else {
            // ANSI: sonraki bayt tanımlayıcı devamı olmamalı
            tam = son >= v.size() || !tanim_mi(v[son]);
        }
        if (tam) k.push_back(uint32_t(o));
        o = ara(v, desen, o + 1);
    }
    return k;
}

Bytes utf16le(const std::string& s) {
    Bytes b;
    b.reserve(s.size() * 2);
    for (char c : s) {
        b.push_back(uint8_t(c));
        b.push_back(0);
    }
    return b;
}

std::string kirp(const std::string& s, size_t n = 48) {
    return s.size() <= n ? s : s.substr(0, n) + "…";
}

}  // namespace

KorumaRapor koruma_analizi(const PE32& pe, const KB& kb) {
    KorumaRapor r;
    const Bytes& veri = pe.veri;
    const Dugum* harita = kb.dosya("kaynak_harita");
    if (!harita) throw KBHata("knowledge/kaynak_harita.yaml yok (G5-G7 profili)");

    // ── G5: mesaj sınıflandırıcı (common.h:36-55 — 5+1 sınıf) ───────────────
    const Dugum* mesaj_kb = harita->al("mesajlar");
    if (!mesaj_kb) throw KBHata("kaynak_harita.mesajlar yok");
    // kampanya runtime kanıtları (anti_debug/anti_vm yaml'larından)
    static const char* RUNTIME_KANIT[][2] = {
        {"MESSAGE_DEBUGGER_FOUND", "V527 (vlm_v527.json) — VLM doğrulamalı ekran"},
        {"MESSAGE_VIRTUAL_MACHINE_FOUND",
         "V525 (vlm_v524_t20.json) — VMware ortamında tetiklendi"},
        {"MESSAGE_FILE_CORRUPTED",
         "V493 k4/s4: Δk REGPATCH öncesi MOB'da tetiklendi; REGPATCH sonrası HİÇ"},
    };
    for (const auto& anahtar : std::vector<std::string>{
             "mesaj_debugger", "mesaj_vm", "mesaj_dosya_bozuk",
             "mesaj_seri_no", "mesaj_hwid", "mesaj_kayit_disi"}) {
        const Dugum* node = mesaj_kb->al(anahtar);
        if (!node) continue;
        MesajBulgu b;
        b.kimlik = node->mecbur("kimlik").metin;
        b.metin = node->mecbur("metin").metin;
        // miniyaml kaçış işlemez: literal "\n" → gerçek satır sonu
        for (size_t pos = b.metin.find("\\n"); pos != std::string::npos;
             pos = b.metin.find("\\n", pos))
            b.metin.replace(pos, 2, "\n");
        b.statu = "kaynak-profili";
        b.kanit = "runtime/common.h:36-55 (kaynak profili — sabit metin)";
        // statik plaintext: Windows tarafı L"" (UTF-16LE), GNU tarafı ANSI
        Bytes ansi(b.metin.begin(), b.metin.end());
        // mesaj \n içerir — dosyada tek parça ya da ilk satır olarak ara
        std::string ilk_satir = b.metin.substr(0, b.metin.find('\n'));
        auto k16 = tum_konumlar(veri, utf16le(ilk_satir));
        auto k8 = tum_konumlar(veri, Bytes(ilk_satir.begin(), ilk_satir.end()));
        if (!k16.empty()) {
            b.statu = "statik-bulundu";
            b.konumlar = k16;
            b.utf16 = true;
            b.kanit = "plaintext UTF-16LE (L\"\" makrosu — common.h VMP_STR)";
        } else if (!k8.empty()) {
            b.statu = "statik-bulundu";
            b.konumlar = k8;
            b.kanit = "plaintext ANSI (VMP_GNU derlemesi)";
        } else {
            // şifreli-katman bilgisi: runtime string manager (kaynak)
            b.kanit += " · binary'de plaintext YOK → string_manager ile "
                       "şifreli (string_manager.cc:32-105) — çözüm V488/"
                       "V490 modelinde (string_sifre aşaması)";
        }
        for (auto& rk : RUNTIME_KANIT)
            if (rk[0] == b.kimlik && b.statu != "statik-bulundu") {
                b.statu = (b.statu == "kaynak-profili") ? "runtime-kanit"
                                                        : b.statu;
                b.kanit += " · kampanya: " + std::string(rk[1]);
            }
        if (b.statu == "statik-bulundu") ++r.mesaj_statik;
        r.mesajlar.push_back(std::move(b));
    }

    // ── G6: SDK işaretleyici tarayıcı (files.cc:634-650 tablosu) ────────────
    const Dugum* sdk_kb = harita->al("sdk_isaretleri");
    if (!sdk_kb) throw KBHata("kaynak_harita.sdk_isaretleri yok");
    auto sdk_tara = [&](const std::string& sinif, const Dugum* liste,
                        const std::string& ct, bool lock) {
        if (!liste) return;
        for (const auto& ad : liste->liste) {
            SdkIsaret s;
            s.ad = ad.metin;
            s.sinif = sinif;
            s.ct = ct;
            s.lock_to_key = lock;
            s.statu = "kaynak-profili";
            s.kanit = "core/files.cc:634-650 (GetSDKInfo tablosu)";
            auto k8 = tanimlayici_ara(veri, Bytes(s.ad.begin(), s.ad.end()));
            auto k16 = tanimlayici_ara(veri, utf16le(s.ad));
            if (!k16.empty()) {
                s.statu = "statik-bulundu";
                s.konumlar = k16;
                s.kanit += " · UTF-16LE bulgu";
            } else if (!k8.empty()) {
                s.statu = "statik-bulundu";
                s.konumlar = k8;
                s.kanit += " · ANSI bulgu";
            } else {
                s.kanit += " · hedefte yok (koruyucu işaretleri derlemede "
                           "tüketir — intel.cc:19579 GetSDKInfo çağrısı)";
            }
            if (s.statu == "statik-bulundu") ++r.sdk_statik;
            r.sdk_isaretleri.push_back(std::move(s));
        }
    };
    sdk_tara("begin", sdk_kb->al("baslatma"), "", false);
    // ct eşlemesi: ad sonundaki türden çıkar (kaynak tablo sırası birebir)
    for (auto& s : r.sdk_isaretleri) {
        if (s.ad.find("VirtualizationLockByKey") != std::string::npos) {
            s.ct = "virtualization";
            s.lock_to_key = true;
            s.sinif = "begin_ct";
        } else if (s.ad.find("UltraLockByKey") != std::string::npos) {
            s.ct = "ultra";
            s.lock_to_key = true;
            s.sinif = "begin_ct";
        } else if (s.ad.find("Virtualization") != std::string::npos &&
                   s.sinif == "begin") {
            s.ct = "virtualization";
            s.sinif = "begin_ct";
        } else if (s.ad.find("Mutation") != std::string::npos) {
            s.ct = "mutation";
            s.sinif = "begin_ct";
        } else if (s.ad.find("Ultra") != std::string::npos) {
            s.ct = "ultra";
            s.sinif = "begin_ct";
        }
    }
    sdk_tara("end", sdk_kb->al("bitirme"), "", false);
    sdk_tara("query", sdk_kb->al("sorgu"), "", false);
    sdk_tara("string", sdk_kb->al("string"), "", false);

    // ── G7: koruma türleri (files.h:308-313 + intel.cc:18436-18453) ─────────
    const Dugum* tur_kb = harita->al("koruma_turleri");
    if (tur_kb) {
        r.koruma_turleri = {
            {"ctVirtualization", "CompileToVM(ctx) — fonksiyon VM bytecode'una derlenir",
             "core/intel.cc:18440-18442"},
            {"ctMutation", "CompileToNative(ctx) — native komut akışı dönüşümü",
             "core/intel.cc:18438-18439"},
            {"ctUltra", "Mutate(ctx,true) ardından CompileToVM(ctx) — BİLEŞİK",
             "core/intel.cc:18443-18445"},
            {"ctNone", "0xFF — işaretsiz (VMProtectBegin)", "core/files.h:313"},
        };
    }

    // ── Menü görünümü (SSS-Tier §6.2 — evet/hayır yerine kanıt satırları) ───
    TespitRapor t = tespit_asamasi(pe, kb);
    LoaderMetaRapor lm = loader_meta_ayristir(pe);
    auto packer_bulundu = [&]() {
        for (const auto& x : lm.tablolar)
            if (x.tur == "PACKER_INFO" && x.bulundu) return true;
        return false;
    };
    auto menu_ekle = [&](const std::string& sekme, const std::string& anahtar,
                         const std::string& deger, const std::string& kanit) {
        r.menu.push_back({sekme, anahtar, deger, kanit});
    };
    // File sekmesi
    menu_ekle("File", "Pack the Output File",
              packer_bulundu() ? "Evet" : "Bilinmiyor",
              packer_bulundu()
                  ? "PACKER_INFO tablosu + LZMA akışları (loader-meta, G1)"
                  : "PACKER_INFO çapası bulunamadı");
    menu_ekle("File", "Memory Protection", "Bilinmiyor",
              "kaynak: cpMemoryProtection biti (core.h:13) — binary kanıtı "
              "için SECTION_INFO/runtime gözlem gerekir");
    menu_ekle("File", "Import Protection",
              t.iat_ipucu.empty() ? "Bilinmiyor" : "Evet (ipucu)",
              t.iat_ipucu.empty()
                  ? "IAT düzeni ipucu yok"
                  : t.iat_ipucu + " (SING .UzA1 düzeni — V466)");
    menu_ekle("File", "Resource Protection", "Bilinmiyor",
              "kaynak: cpResourceProtection biti (core.h:14) — kaynak "
              "pefile.cc:5292 resource_section_info yazar");
    // Detection sekmesi
    bool dbg_kaynak = false, vm_kaynak = false;
    for (const auto& m : r.mesajlar) {
        if (m.kimlik == "MESSAGE_DEBUGGER_FOUND" &&
            m.statu != "yok") dbg_kaynak = true;
        if (m.kimlik == "MESSAGE_VIRTUAL_MACHINE_FOUND" &&
            m.statu != "yok") vm_kaynak = true;
    }
    menu_ekle("Detection", "Debugger",
              dbg_kaynak ? "Kullanıcı+Çekirdek (profil)" : "Bilinmiyor",
              "kaynak: ExportedIsDebuggerPresent(check_kernel_mode) — "
              "core.cc:402-914; 13 kontrol haritası (anti_debug.yaml)");
    menu_ekle("Detection", "Virtualization Tools",
              vm_kaynak ? "Evet (profil)" : "Bilinmiyor",
              "kaynak: ExportedIsVirtualMachinePresent — core.cc:264-400; "
              "5 bacak envanteri (anti_vm.yaml, kalkan tarafı çözülmüş)");
    // Additional sekmesi
    menu_ekle("Additional", "Segments", std::to_string(pe.bolumler.size()) + " bölüm",
              t.rsz0_bolumler.empty()
                  ? "rsz=0 bölüm yok"
                  : "rsz=0 (malzemeye bekleyen): " +
                        std::to_string(t.rsz0_bolumler.size()) + " bölüm");
    menu_ekle("Additional", "Strip Debug Information", "Bilinmiyor",
              "kaynak: cpStripDebugInfo biti (core.h:18) — debug directory "
              "yapısı incelenmeli");
    menu_ekle("Additional", "Strip Relocations", "Bilinmiyor",
              "kaynak: cpStripFixups biti (core.h:10) — FIXUP_INFO/loader.cc:"
              "840-865 şeması hazır (G1)");
    // Messages sekmesi: her sınıfın özeti
    for (const auto& m : r.mesajlar)
        menu_ekle("Messages", m.kimlik, m.statu, kirp(m.kanit));
    // Functions sekmesi
    menu_ekle("Functions", "Protected Functions",
              r.sdk_statik ? std::to_string(r.sdk_statik) + " işaret"
                           : "işaret yok",
              r.sdk_statik
                  ? "SDK marker statik bulgu (G6)"
                  : "SDK işaretleyicileri derlemede tüketilir (intel.cc:"
                    "19579) — bölge tespiti tohum/CFG aşamasında (V469)");
    menu_ekle("Functions", "Compilation Types",
              "Virtualization / Mutation / Ultra",
              "Ultra = Mutate+CompileToVM (intel.cc:18443 — bileşik, "
              "ayrı sınıflandırma zorunlu)");
    // 3.8+ VM sekmesi (gözlenen profil — doğrulanmamış)
    menu_ekle("Virtual Machine", "Version / Instances / Complexity",
              "Default|Compact · 1-10 · 0-100%",
              "vmp-3.8-plus-observed profili — kullanıcı gözlemi, fixture "
              "kanıtı YOK (kaynak_harita.profil_38_gozeleme)");

    // ── özet ────────────────────────────────────────────────────────────────
    r.ozet_satirlari.push_back(
        "mesajlar: " + std::to_string(r.mesaj_statik) + "/" +
        std::to_string(r.mesajlar.size()) +
        " statik-plaintext (gerisi şifreli-katman/kaynak-profili)");
    r.ozet_satirlari.push_back(
        "sdk işaretleri: " + std::to_string(r.sdk_statik) + "/" +
        std::to_string(r.sdk_isaretleri.size()) + " statik");
    r.ozet_satirlari.push_back("koruma türleri: " +
                               std::to_string(r.koruma_turleri.size()) +
                               " (Virtualization/Mutation/Ultra/None)");
    r.ozet_satirlari.push_back("menü görünümü: " +
                               std::to_string(r.menu.size()) + " satır");
    return r;
}

}  // namespace vmp
