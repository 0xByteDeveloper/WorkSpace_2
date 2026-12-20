// vmp/analysis/koruma.cpp — G5+G6+G7: koruma sınıflandırması + menü görünümü.
// Kaynak profil: knowledge/kaynak_harita.yaml (tek noktadan — sed-doğrulanmış).
// Kanıt disiplini: statik plaintext tarama + şifreli-katman notu + kampanya
// runtime kanıtları açıkça ayrıştırılır; uydurma "bulundu" üretilmez.
#include "vmp/analysis/koruma.hpp"

#include "vmp/analysis/function_analyzer.hpp"

#include <cstring>
#include <set>

#include "vmp/analysis/anti_analiz.hpp"
#include "vmp/analysis/tespit.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/loader_meta.hpp"
#include "vmp/vm/tohum.hpp"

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

    // Kampanya runtime kanıtları ÖRNEK-kapsamlıdır (Faz-0 sıfır-sahte-çıktı):
    // yalnız analiz edilen dosya KB'de kayıtlı kampanya ikililerinden biriyse
    // (sha256 eşleşmesi) bağlanır — MOB/SING kampanyasındaki tetik kanıtı
    // rastgele bir temiz EXE'ye "runtime-kanıt" olarak YAZILAMAZ.
    const bool kampanya_ornegi = [&]() {
        const Dugum* altin = kb.dosya("altin");
        if (!altin) return false;
        const Dugum* ikililer = altin->al("ikililer");
        if (!ikililer) return false;
        std::string ornek_sha = sha256_hex(veri);
        for (const auto& ad : ikililer->siralama) {
            const Dugum* blg = ikililer->al(ad);
            if (blg && blg->metin_veya("sha256") == ornek_sha) return true;
        }
        return false;
    }();

    // ── G5: mesaj sınıflandırıcı (common.h:36-55 — 5+1 sınıf) ───────────────
    const Dugum* mesaj_kb = harita->al("mesajlar");
    if (!mesaj_kb) throw KBHata("kaynak_harita.mesajlar yok");
    // kampanya runtime kanıtları (anti_debug/anti_vm yaml'larından) —
    // yalnız kampanya örneklerinde geçerli (yukarıdaki sha256 kapsamı)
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
        if (kampanya_ornegi)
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

    // ── Menü görünümü (SSS-Tier §6.2 — SIFIR-SAHE-ÇIKTI ilkesi, Faz-0) ─────
    // Her satır gerçek kanıt zincirinden hesaplanır; kanıt yoksa "Kanıt yok"
    // yazılır. Eski kod 'statu != yok' kontrolüyle Debugger/VM satırlarını
    // her dosyada pozitif basıyordu — temiz EXE'de bile. Artık:
    //   kanıt = statik mesaj bulgusu ∪ anti-analiz talimat bulguları ∪
    //           loader-meta tabloları ∪ PE başlık/DataDirectory bayrakları.
    TespitRapor t = tespit_asamasi(pe, kb);
    LoaderMetaRapor lm = loader_meta_ayristir(pe);
    AntiAnalizRapor aa = anti_analiz(pe, kb);
    TohumRapor th = tohum_asamasi(pe, kb);  // VM dispatch-site kanıtı
    auto packer_bulundu = [&]() {
        for (const auto& x : lm.tablolar)
            if (x.tur == "PACKER_INFO" && x.bulundu) return true;
        return false;
    };
    auto tablo_bul = [&](const char* tur) {
        const TabloBulgu* tb = nullptr;
        for (const auto& x : lm.tablolar)
            if (x.tur == tur && x.bulundu) tb = &x;
        return tb;
    };
    // DataDirectory okuyucu — Faz-4.5 (denetim B2): MERKEZİ pe.veri_dizini().
    // Eski kod elle opt+96 hesaplıyordu → PE32+ (opt+112) hedeflerde yanlış
    // dizin okunuyordu. directory[i] → {rva, boyut}
    auto dd_oku = [&](int dizin_no) -> std::pair<uint32_t, uint32_t> {
        const VeriDiziniGirdisi* g = pe.veri_dizini(dizin_no);
        if (!g) return {0, 0};
        return {g->rva, g->boyut};
    };
    // anti-analiz sayımları (talimat-düzeyi kanıt)
    int dbg_bulgu_adet = 0, vm_bulgu_adet = 0;
    bool dbg_talimat_kanit = false, vm_talimat_kanit = false;
    for (const auto& b : aa.bulgular) {
        if (b.kategori == "anti-debug") {
            dbg_bulgu_adet += b.adet;
            if (b.guven != "low" || b.katman.find("özgün") != std::string::npos)
                dbg_talimat_kanit = true;
        } else if (b.kategori == "anti-vm") {
            vm_bulgu_adet += b.adet;
            vm_talimat_kanit = true;
        }
    }
    // mesaj kanıtları
    const MesajBulgu *m_dbg = nullptr, *m_vm = nullptr;
    for (const auto& m : r.mesajlar) {
        if (m.kimlik == "MESSAGE_DEBUGGER_FOUND") m_dbg = &m;
        if (m.kimlik == "MESSAGE_VIRTUAL_MACHINE_FOUND") m_vm = &m;
    }
    // Faz-4.5 (denetim B5): her menü satırı 5 kanonik durumdan birini
    // taşır — Confirmed | Static candidate | Historical fixture evidence |
    // Unknown | Not detected. 'Evet/Hayır' değeri ile durum AYNI DEĞİLDİR:
    // değer bulgunun ne olduğudur, durum kanıtın GÜCÜDÜR.
    auto menu_ekle = [&](const std::string& sekme, const std::string& anahtar,
                         const std::string& deger, const std::string& kanit,
                         const std::string& statu) {
        r.menu.push_back({sekme, anahtar, deger, kanit, statu});
    };

    // ── File sekmesi ─────────────────────────────────────────────────────────
    menu_ekle("File", "Pack the Output File",
              packer_bulundu() ? "Evet" : "Hayır",
              packer_bulundu()
                  ? "PACKER_INFO tablosu + LZMA akışları (loader-meta, G1)"
                  : "PACKER_INFO çapası bulunamadı · teşhis: " + t.teshis,
              packer_bulundu() ? "Confirmed" : "Not detected");
    {
        // Memory Protection: SECTION_INFO (loader.cc:2182) / CRC_INFO kanıtı.
        // G2 bulgusu: MP kapalıysa SECTION_INFO yazılmaz; tablo yokluğu
        // MP-kapalı ile UYUMLU ama tek başına kanıt değil.
        const TabloBulgu* si = tablo_bul("SECTION_INFO");
        std::string deger, kanit;
        if (si) {
            deger = "Evet";
            kanit = std::to_string(si->kayit_sayisi) +
                    " SECTION_INFO kaydı (loader-meta, G1) — cpMemoryProtection";
        } else if (lm.crc_seed_biliniyor && !lm.crc_kayitlari.empty()) {
            deger = "Evet";
            kanit = std::to_string(lm.crc_kayitlari.size()) +
                    " CRC_INFO kaydı çözüldü — bellek-CRC katmanı";
        } else {
            deger = "Kanıt yok";
            kanit = "SECTION_INFO/CRC_INFO tablosu bulunamadı · G2: MP kapalı "
                    "profilde tablo yazılmaz (uyumlu) — kesin karar için "
                    "MP-açık fixture gerekir";
        }
        menu_ekle("File", "Memory Protection", deger, kanit,
                  si || (lm.crc_seed_biliniyor && !lm.crc_kayitlari.empty())
                      ? "Confirmed"
                      : "Unknown");
    }
    menu_ekle("File", "Import Protection",
              t.iat_ipucu.empty() && !aa.import_dizini_yok
                  ? "Kanıt yok"
                  : "Evet",
              t.iat_ipucu.empty()
                  ? (aa.import_dizini_yok
                         ? "import dizini RVA=0 (DataDirectory[1]) — "
                           "cpImportProtection etkisi"
                         : "IAT düzeni ipucu yok · import dizini mevcut")
                  : t.iat_ipucu + " (SING .UzA1 düzeni — V466)",
              (!t.iat_ipucu.empty() || aa.import_dizini_yok)
                  ? "Confirmed"    // DataDirectory/IAT düzeni yapısal kanıt
                  : "Unknown");
    {
        // Resource Protection: .rsrc bölümünün diskte malzemesi var mı?
        const Bolum* rsrc = pe.bolum(".rsrc");
        std::string deger, kanit;
        if (!rsrc) {
            deger = "Kaynak bölüm yok";
            kanit = "PE'de .rsrc bölümü bulunamadı";
        } else if (rsrc->rsz == 0 && rsrc->vsz > 0) {
            deger = "Evet";
            kanit = ".rsrc rsz=0/vsz=" + hex0x(rsrc->vsz) +
                    " — kaynak verisi malzemeye bekliyor (cpResourceProtection)";
        } else {
            deger = "Hayır";
            kanit = ".rsrc ham verisi diskte mevcut (rsz=" +
                    hex0x(rsrc->rsz) + ")";
        }
        menu_ekle("File", "Resource Protection", deger, kanit,
                  !rsrc ? "Not detected"
                        : (rsrc->rsz == 0 && rsrc->vsz > 0 ? "Confirmed"
                                                           : "Confirmed"));
    }

    // ── Detection sekmesi ────────────────────────────────────────────────────
    {
        // Debugger: mesaj-kanıtı ∪ talimat-kanıtı ∪ runtime-kanıtı.
        // Kaynak profili ('VMP bu kontrolü YAPABİLİR') binary kanıtı DEĞİLDİR.
        std::string deger, kanit;
        bool statik_mesaj = m_dbg && m_dbg->statu == "statik-bulundu";
        bool runtime = m_dbg && m_dbg->statu == "runtime-kanit";
        if (runtime) {
            deger = "Evet (runtime)";
            kanit = "kampanya runtime kanıtı bağlı (V527)";
        } else if (statik_mesaj) {
            deger = "Evet";
            kanit = "MESSAGE_DEBUGGER_FOUND plaintext bulundu + " +
                    std::to_string(dbg_bulgu_adet) +
                    " anti-debug talimat bulgusu (anti-analiz)";
        } else if (dbg_talimat_kanit) {
            deger = "Evet";
            kanit = std::to_string(dbg_bulgu_adet) +
                    " anti-debug talimat bulgusu (DR/RDTSC/INT2D — anti-analiz)";
        } else {
            deger = "Kanıt yok";
            kanit = "binary'de anti-debug kanıtı bulunamadı (mesaj şifreli "
                    "katmanda olabilir — runtime gözlem gerekir)";
        }
        // runtime-kanit = kampanya kanıtı (SHA-256 örnek-kapsamlı) →
        // 'Historical fixture evidence'; talimat kanıtı → 'Static candidate'.
        menu_ekle("Detection", "Debugger", deger, kanit,
                  runtime ? "Historical fixture evidence"
                          : (statik_mesaj || dbg_talimat_kanit
                                 ? "Static candidate"
                                 : "Not detected"));
    }
    {
        std::string deger, kanit;
        bool statik_mesaj = m_vm && m_vm->statu == "statik-bulundu";
        bool runtime = m_vm && m_vm->statu == "runtime-kanit";
        bool vmxh = false;
        for (const auto& b : aa.bulgular)
            if (b.yontem_ailesi.find("VMXh") != std::string::npos) vmxh = true;
        if (runtime) {
            deger = "Evet (runtime)";
            kanit = "kampanya runtime kanıtı bağlı (V525)";
        } else if (statik_mesaj || vmxh) {
            deger = "Evet";
            kanit = std::string(statik_mesaj
                                    ? "MESSAGE_VIRTUAL_MACHINE_FOUND plaintext; "
                                    : "") +
                    (vmxh ? "VMware backdoor VMXh sabiti; " : "") +
                    std::to_string(vm_bulgu_adet) + " anti-VM talimat bulgusu";
        } else if (vm_talimat_kanit) {
            deger = "Evet";
            kanit = std::to_string(vm_bulgu_adet) +
                    " anti-VM talimat bulgusu (CPUID/vendor — anti-analiz)";
        } else {
            deger = "Kanıt yok";
            kanit = "binary'de anti-VM kanıtı bulunamadı";
        }
        menu_ekle("Detection", "Virtualization Tools", deger, kanit,
                  statik_mesaj || vm_talimat_kanit ? "Static candidate"
                                                   : "Not detected");
    }

    // ── Additional sekmesi ───────────────────────────────────────────────────
    menu_ekle("Additional", "Segments", std::to_string(pe.bolumler.size()) + " bölüm",
              t.rsz0_bolumler.empty()
                  ? "rsz=0 bölüm yok"
                  : "rsz=0 (malzemeye bekleyen): " +
                        std::to_string(t.rsz0_bolumler.size()) + " bölüm",
              "Confirmed");
    {
        // Strip Debug Information: DataDirectory[6] (Debug) gerçek bayrağı.
        auto [dd_rva, dd_boy] = dd_oku(6);
        menu_ekle("Additional", "Strip Debug Information",
                  (dd_rva == 0 && dd_boy == 0) ? "Dizin yok" : "Hayır",
                  (dd_rva == 0 && dd_boy == 0)
                      ? "DataDirectory[6]=0 — debug dizini strip edilmiş ya "
                        "da hiç üretilmemiş"
                      : "debug dizini mevcut: rva=" + hex0x(dd_rva) + " boy=" +
                            hex0x(dd_boy),
                  "Confirmed");
    }
    {
        // Strip Relocations: IMAGE_FILE_RELOCS_STRIPPED (0x0001) + DataDirectory[5].
        const TabloBulgu* fx = tablo_bul("FIXUP_INFO");
        bool bayrak = (pe.karakteristik & 0x0001) != 0;  // RELOCS_STRIPPED
        auto [dd_rva, dd_boy] = dd_oku(5);
        std::string deger, kanit;
        if (bayrak) {
            deger = "Evet";
            kanit = "IMAGE_FILE_RELOCS_STRIPPED bayrağı set (FileHeader)";
        } else if (dd_rva == 0 && dd_boy == 0) {
            deger = "Dizin yok";
            kanit = "DataDirectory[5]=0 — reloc dizini strip edilmiş ya da "
                    "hiç üretilmemiş (RELOCS_STRIPPED bayrağı set değil)";
        } else {
            deger = "Hayır";
            kanit = "reloc dizini mevcut: rva=" + hex0x(dd_rva) + " boy=" +
                    hex0x(dd_boy) +
                    (fx ? " · FIXUP_INFO tablosu da bulundu (loader-meta)"
                        : "");
        }
        menu_ekle("Additional", "Strip Relocations", deger, kanit,
                  "Confirmed");
    }

    // ── Messages sekmesi: her sınıfın özeti ──────────────────────────────────
    for (const auto& m : r.mesajlar) {
        // statik-bulundu → Static candidate · runtime-kanit → Historical
        // fixture evidence (SHA-256 bağlı) · kaynak-profili → Unknown
        std::string durum =
            m.statu == "statik-bulundu"
                ? "Static candidate"
                : (m.statu == "runtime-kanit" ? "Historical fixture evidence"
                                              : "Unknown");
        menu_ekle("Messages", m.kimlik, m.statu, kirp(m.kanit), durum);
    }

    // ── Functions sekmesi ────────────────────────────────────────────────────
    menu_ekle("Functions", "Protected Functions",
              r.sdk_statik ? std::to_string(r.sdk_statik) + " işaret"
                           : "işaret yok",
              r.sdk_statik
                  ? "SDK marker statik bulgu (G6)"
                  : "SDK işaretleyicileri derlemede tüketilir (intel.cc:"
                    "19579) — bölge tespiti tohum/CFG aşamasında (V469)",
              r.sdk_statik ? "Static candidate" : "Not detected");

    // Faz-4.5 (denetim B5): FunctionAnalyzer ARTIK menüye bağlı — eski kod
    // fonksiyon analizini hiç çağırmıyordu (mutation/ultra aday sayıları
    // menüde görünmüyordu). Sınıflandırma SEZGİSEL → 'Static candidate'
    // (kesin koruma türü gibi sunulmaz — ChatGPT uyarısı).
    // Tier-0: fonk/fonk_kosuldu HARİÇE taşındı — Compilation Types satırı
    // da (aşağıda) aynı ölçümü 'mutation'/'ultra' kanıtı olarak kullanır.
    FunctionAnalyzerRapor fonk;
    bool fonk_kosuldu = false;
    {
        std::map<uint32_t, Bytes> akislar;
        if (t.packed_mi()) {
            try {
                LzmaDetay dtmp;
                akislar = lzma_asamasi(pe, kb, dtmp);
            } catch (const HataRaporu&) {
                akislar.clear();
            }
        }
        try {
            fonk = fonksiyon_analizi(pe, kb, akislar);
            fonk_kosuldu = fonk.fonksiyon_sayisi > 0;
        } catch (...) {
            fonk_kosuldu = false;
        }
    }
    {
        std::string deger, kanit;
        if (fonk_kosuldu) {
            std::string dagilim;
            for (const auto& [sinif, adet] : fonk.sinif_dagilimi)
                dagilim += (dagilim.empty() ? "" : " · ") + sinif + " " +
                           std::to_string(adet);
            deger = std::to_string(fonk.fonksiyon_sayisi) + " fonksiyon";
            kanit = "Zydis CFG envanteri: " + dagilim + " · belirsiz sınır " +
                    std::to_string(fonk.belirsiz_sinir_sayisi) + " · çağrı "
                    "kenarı " + std::to_string(fonk.cagri_kenari) +
                    " · sınıflandırma SEZGİSEL (junk oranı + VM çağrısı)";
        } else {
            deger = "analiz koşmadı";
            kanit = "paketli hedefte LZMA çözülemedi ya da .text içeriği yok";
        }
        menu_ekle("Functions", "Function Inventory", deger, kanit,
                  fonk_kosuldu ? "Static candidate" : "Unknown");
    }
    {
        // Compilation Types: ölçülmüş kanıt (ct-etiketli SDK işaretleri ∪
        // tohum dispatch siteleri). Eski kod model açıklamasını sabit basıyordu.
        // Tier-0 (denetim): FunctionAnalyzer 'mutation-aday'/'ultra-aday'
        // bulguları ARTIK bu satıra da 'Static candidate' kanıtı olarak
        // akıyor — Function Inventory ile aynı ölçüm, tek kaynak.
        std::set<std::string> ct_kanit;
        for (const auto& s : r.sdk_isaretleri)
            if (s.statu == "statik-bulundu" && !s.ct.empty())
                ct_kanit.insert(s.ct);
        if (th.site_sayisi > 0) ct_kanit.insert("virtualization");
        std::string fonk_notu;
        if (fonk_kosuldu) {
            auto m_it = fonk.sinif_dagilimi.find("mutation-aday");
            auto u_it = fonk.sinif_dagilimi.find("ultra-aday");
            if (m_it != fonk.sinif_dagilimi.end() && m_it->second > 0) {
                ct_kanit.insert("mutation");
                fonk_notu += " · FunctionAnalyzer mutation-aday " +
                             std::to_string(m_it->second);
            }
            if (u_it != fonk.sinif_dagilimi.end() && u_it->second > 0) {
                ct_kanit.insert("ultra (mutation)");
                fonk_notu += " · FunctionAnalyzer ultra-aday " +
                             std::to_string(u_it->second);
            }
        }
        std::string deger, kanit;
        if (!ct_kanit.empty()) {
            std::string liste;
            for (const auto& c : ct_kanit)
                liste += (liste.empty() ? "" : ", ") + c;
            deger = liste;
            kanit = std::to_string(th.site_sayisi) +
                    " VM dispatch sitesi (tohum) + statik SDK ct işaretleri" +
                    fonk_notu;
        } else {
            deger = "Kanıt yok";
            kanit = "ct-etiketli SDK işareti ve VM dispatch sitesi bulunamadı "
                    "(model: Virtualization/Mutation/Ultra — intel.cc:18436-53)";
        }
        menu_ekle("Functions", "Compilation Types", deger, kanit,
                  ct_kanit.empty() ? "Not detected" : "Static candidate");
    }

    // ── 3.8+ VM sekmesi (gözlenen profil — doğrulanmamış) ────────────────────
    menu_ekle("Virtual Machine", "Version / Instances / Complexity",
              th.site_sayisi > 0
                  ? std::to_string(th.site_sayisi) + " dispatch sitesi (ölçüm)"
                  : "Kanıt yok",
              "ölçüm: tohum dispatch-site sayımı · 3.8+ parametreleri "
                  "(Default|Compact · 1-10 · 0-100%) kullanıcı gözlemi — fixture "
                  "kanıtı YOK (kaynak_harita.profil_38_gozeleme, unverified)",
              th.site_sayisi > 0 ? "Confirmed" : "Not detected");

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
