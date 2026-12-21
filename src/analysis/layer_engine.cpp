// vmp/analysis/layer_engine.cpp — Evrensel Katman Grafı Motoru (Faz-1).
//
// Döngüsel keşif: PE → bölümler → LZMA akışları çözülünce her çözülen akış
// yeniden kuyruğa girer ve kendi alt-katmanlarını üretir (native-code,
// vm-bytecode, loader-metadata, string-pool, encrypted-data hipotezleri).
// Her adım kanıt zincirli; çözülemeyen katman 'açık' olarak kalır.
#include "vmp/analysis/layer_engine.hpp"

#include <deque>
#include <set>

#include "vmp/analysis/anti_analiz.hpp"
#include "vmp/analysis/function_analyzer.hpp"
#include "vmp/analysis/string_evrensel.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/unpack/lzma.hpp"
#include "vmp/unpack/string_sifre.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/analysis/tespit.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/loader_meta.hpp"
#include "vmp/unpack/lzma.hpp"
#include "vmp/unpack/string_sifre.hpp"

namespace vmp {

const char* katman_turu_metni(KatmanTuru t) {
    switch (t) {
        case KatmanTuru::PE_FILE: return "PE_FILE";
        case KatmanTuru::SECTION: return "SECTION";
        case KatmanTuru::COMPRESSED_LZMA: return "COMPRESSED_LZMA";
        case KatmanTuru::ENCRYPTED_DATA: return "ENCRYPTED_DATA";
        case KatmanTuru::LOADER_METADATA: return "LOADER_METADATA";
        case KatmanTuru::STRING_POOL: return "STRING_POOL";
        case KatmanTuru::NATIVE_CODE: return "NATIVE_CODE";
        case KatmanTuru::MUTATED_CODE: return "MUTATED_CODE";
        case KatmanTuru::VM_BYTECODE: return "VM_BYTECODE";
        case KatmanTuru::VM_STUB: return "VM_STUB";
        case KatmanTuru::DATA_BLOB: return "DATA_BLOB";
    }
    return "BILINMEYEN";
}

namespace {

std::string json_kacis(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (uint8_t(c) < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04x", c);
                    out += b;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

/// Katman içeriği sınıflandırma hipotezleri (bulgu üretmez — hipotez üretir).
void icerik_hipotezleri(const Bytes& icerik, double ent,
                        std::vector<KatmanHipotez>& out, bool x64_kip) {
    if (icerik.empty()) return;
    // 1) kod-benzeri: talimat yoğunluğu (Zydis ile; yoksa hipotez üretme)
    if (disasm::hazir() && icerik.size() >= 64) {
        size_t maks = std::min<size_t>(icerik.size(), 8192);
        // Faz-4.5 (denetim B3): mimariye göre coz/coz64.
        auto tal = x64_kip ? disasm::coz64(icerik.data(), maks, 0, 4096)
                           : disasm::coz(icerik.data(), maks, 0, 4096);
        size_t gecerli = 0;
        for (const auto& t : tal)
            if (t.gecerli) ++gecerli;
        double oran = tal.empty() ? 0.0 : double(gecerli) / double(tal.size());
        // Faz-4.5 (yanlış-pozitif düzeltmesi): x86 opcode uzayı yoğun
        // olduğundan RASTGELE baytlar da doğrusal süpürmede %55+ 'geçerli'
        // çözülür. Kod-benzerlik hipotezi yalnız ORAN + DÜŞÜK ENTROPİ
        // birlikteysen üretilir (gerçek kod entropisi ~5.0-6.5; ≥7.0
        // rastgele/şifreli göstergesidir — ikisi çelişir).
        if (oran >= 0.55 && ent < 7.0) {
            KatmanHipotez h;
            h.aile = "native-code";
            h.aciklama = "doğrusal süpürmede %" +
                         std::to_string(int(oran * 100)) +
                         " talimat çözüldü (ilk " + std::to_string(maks) +
                         " bayt)";
            h.guven = std::min(0.6, oran / 2.0);
            h.dogrulama = "Zydis süpürme oranı";
            out.push_back(h);
        }
    }
    // 2) yüksek entropi → şifreli/sıkıştırılmış aday
    if (ent > 7.2) {
        KatmanHipotez h;
        h.aile = "encrypted-or-compressed";
        h.aciklama = "Shannon entropisi " +
                     std::to_string(int(ent * 100) / 100.0) + " (>7.2)";
        h.guven = 0.5;
        h.dogrulama = "entropi ölçümü (içerik about değil — açıklama değil)";
        out.push_back(h);
    }
}

}  // namespace

LayerEngineRapor layer_engine_calistir(const PE32& pe, const KB& kb,
                                       int maks_derinlik) {
    LayerEngineRapor r;
    uint64_t sonraki_id = 1;

    // ── teşhis (giriş kapısı DEĞİL — bilgi) ────────────────────────────────
    TespitRapor t = tespit_asamasi(pe, kb);
    r.teshis = t.teshis;
    r.teshis_guveni = t.guven;
    r.packed = t.packed_mi();
    r.olaylar.push_back("tespit: " + t.teshis + " (güven " + t.guven + ")");

    // ── kök düğüm ──────────────────────────────────────────────────────────
    KatmanDugum kok;
    kok.id = sonraki_id++;
    kok.tur = KatmanTuru::PE_FILE;
    kok.ad = "girdi";
    kok.boyut = uint32_t(pe.veri.size());
    kok.sha256 = sha256_hex(pe.veri);
    kok.notlar = pe.x64 ? "PE32+ (x64)" : "PE32 (x86)";
    r.dugumler.push_back(kok);

    // ── Faz-4.5 (denetim B4): GERÇEK İŞ KUYRUĞU ──────────────────────────
    // Eski yapı TEK GEÇİŞLİYDİ: LZMA çözülen akış grafiğe düğüm olarak
    // ekleniyor AMA yeniden analiz edilmiyordu; string havuzu yalnız ham
    // .data'da aranıyor (rsz=0 .data görünmezdi). Yeni mimari: her katman
    // (bölüm içeriği, LZMA çözülen akış, iç içe çözülen akış) KUYRUKTAN
    // geçer; çözülen her yeni katman yeniden kuyruğa girer (bounded:
    // maks_derinlik + düğüm sınırı + sha256 dedup = döngü koruması).
    struct IsOgesi {
        Bytes icerik;             // analiz edilecek katman içeriği
        uint32_t kaynak_rva = 0;
        uint32_t ham_ofset = 0;
        uint64_t parent_id = 0;
        int derinlik = 1;
        std::string etiket;       // bölüm adı / "lzma#n" / "ic-lzma#n@off"
        bool lzma_cozuldu = false;
        bool bolum_mu = false;
        const Bolum* bolum_ptr = nullptr;  // bolum_mu iken (ad-araması YOK)
        std::string bolum_adi;    // açıklama metni
    };
    std::deque<IsOgesi> kuyruk;
    std::set<std::string> sha_gorulen;      // döngü/tekrar koruması
    const size_t MAKS_DUGUM = 512;          // bounded graf
    const Bolum* mt = pe.metin_bolumu();

    auto kuyruga_sok = [&](IsOgesi&& o) {
        if (r.dugumler.size() + kuyruk.size() < MAKS_DUGUM)
            kuyruk.push_back(std::move(o));
    };

    // seviye-1: bölüm içerikleri
    for (const auto& b : pe.bolumler) {
        IsOgesi o;
        o.icerik = pe.bolum_icerigi(b);
        o.kaynak_rva = b.va;
        o.ham_ofset = b.ham;
        o.parent_id = kok.id;
        o.derinlik = 1;
        o.etiket = b.ad;
        o.bolum_mu = true;
        o.bolum_ptr = &b;
        o.bolum_adi = b.ad;
        kuyruk.push_back(std::move(o));
    }
    // seviye-1 (packed): LZMA çözülen akışlar — çözülen içerik kuyruğa
    std::map<uint32_t, Bytes> lzma_akislar;
    if (r.packed) {
        try {
            LzmaDetay detay;
            lzma_akislar = lzma_asamasi(pe, kb, detay);
            r.lzma_cozulen = int(lzma_akislar.size());
            for (const auto& akis : detay.akislar) {
                auto it = lzma_akislar.find(akis.dst_rva);
                if (it == lzma_akislar.end()) continue;
                IsOgesi o;
                o.icerik = it->second;
                o.kaynak_rva = akis.dst_rva;
                o.ham_ofset = akis.src_rva;
                o.parent_id = kok.id;
                o.derinlik = 1;
                o.etiket = "lzma-akis#" + std::to_string(akis.girdi);
                o.lzma_cozuldu = true;
                o.bolum_adi = "lzma:" + hex0x(akis.src_rva) + "→" +
                              hex0x(akis.dst_rva);
                kuyruga_sok(std::move(o));
                r.olaylar.push_back(
                    "lzma çözüldü: dst=" + hex0x(akis.dst_rva) + " (" +
                    std::to_string(it->second.size()) +
                    " bayt) → KUYRUĞA girdi (yeniden analiz)");
            }
        } catch (const HataRaporu& e) {
            r.olaylar.push_back(std::string("lzma: çözülemedi (") + e.asama +
                                ": " + e.neden + ") — katman AÇIK kaldı");
        }
    } else {
        r.olaylar.push_back(
            "girdi PACKED değil — LZMA katmanı aranmadı (paketlenmemiş "
            "profil: doğrudan bölüm analizi)");
    }

    // ── kuyruk işleme döngüsü (bounded worklist) ──────────────────────────
    const Bytes lzma_props = bayt_dizisi("5d 00 00 00 01");  // KB lzma.yaml
    while (!kuyruk.empty()) {
        IsOgesi o = std::move(kuyruk.front());
        kuyruk.pop_front();
        ++r.islenen_oge;
        if (r.dugumler.size() >= MAKS_DUGUM) {
            r.olaylar.push_back("düğüm sınırı (" + std::to_string(MAKS_DUGUM) +
                                ") — kuyruk erken sonlandı (bounded)");
            break;
        }

        KatmanDugum d;
        d.id = sonraki_id++;
        d.parent_id = o.parent_id;
        d.rva = o.kaynak_rva;
        d.ham_ofset = o.ham_ofset;
        d.ad = o.etiket;
        d.boyut = o.bolum_mu ? 0 : uint32_t(o.icerik.size());
        d.cozulmus_icerik_var = o.lzma_cozuldu;

        bool guclu_kanit = false;  // yüksek entropi 'şifreli' bastırması

        if (o.bolum_mu) {
            // bölüm sınıf hipotezleri (yapısal kanıt — eski mantık;
            // Faz-4.5: doğrudan işaretçi — ad-araması kırılganlığı yok)
            const Bolum* b = o.bolum_ptr;
            d.tur = KatmanTuru::SECTION;
            if (b) {
                d.boyut = std::max(b->vsz, b->rsz);
                if (b->ad == ".text" && b->rsz > 0) {
                    d.hipotezler.push_back({"native-code", "'.text' bölümü",
                                            0.8, "bölüm adı + ham veri"});
                    d.tur = KatmanTuru::NATIVE_CODE;
                    guclu_kanit = true;
                } else if (b->rsz == 0 && b->vsz > 0) {
                    d.hipotezler.push_back(
                        {"vm-bytecode-adayı",
                         "rsz=0/vsz=" + hex0x(b->vsz) +
                             " — malzemeye bekliyor (LZMA akışı hedefi)",
                         0.7, "bölüm başlığı (S1 imza ailesi)"});
                    d.tur = KatmanTuru::VM_BYTECODE;
                } else if (b->rsz >= 0x100000) {
                    d.hipotezler.push_back(
                        {"vm-akışı",
                         "rsz=" + hex0x(b->rsz) +
                             " büyük ham veri (VM-akış ailesi)",
                         0.6, "boyut eşiği + akis_katmani modeli"});
                    d.tur = KatmanTuru::VM_BYTECODE;
                } else if (b->ad == ".data" || b->ad == ".rdata") {
                    d.tur = KatmanTuru::DATA_BLOB;
                    d.hipotezler.push_back(
                        {"string-pool-adayı",
                         b->ad + " — [01][xx 00] tablo şeması taranacak",
                         0.3, "V488 modeli (tablolari_bul)"});
                }
            }
            r.olaylar.push_back("bölüm: " + o.bolum_adi + " rva=" +
                                hex0x(o.kaynak_rva));
        }

        if (!o.icerik.empty()) {
            // sha256 dedup — döngü/tekrar koruması (bounded worklist şartı)
            std::string sha = sha256_hex(o.icerik);
            if (sha_gorulen.count(sha)) {
                ++r.sha_dedup;
                r.olaylar.push_back("sha-dedup: " + o.etiket +
                                    " — içerik zaten işlendi (döngü/tekrar "
                                    "koruması)");
                continue;
            }
            sha_gorulen.insert(sha);
            d.sha256 = sha;
            d.entropi = disasm::entropi(
                o.icerik.data(), std::min<size_t>(o.icerik.size(), 1 << 20));
            icerik_hipotezleri(o.icerik, d.entropi, d.hipotezler, pe.x64);
            if (o.lzma_cozuldu) {
                // katman TÜRÜ: sıkıştırılmış LZMA kaynağı (cozulmus_icerik_
                // var=true ile içeriğin çözüldüğü belirtilir; içerik sınıfı
                // hipotez zincirinde — native-code / vm-bytecode-adayı).
                d.tur = KatmanTuru::COMPRESSED_LZMA;
                d.hipotezler.push_back(
                    {"lzma-raw",
                     "FORMAT_RAW çözüldü · " + o.bolum_adi + " · " +
                         std::to_string(o.icerik.size()) + " bayt",
                     0.95, "lzma_asamasi (props çapası + PACKER_INFO)"});
                // hedef bölüm sınıfı İÇERİK hipotezine yazılır — katman
                // türü COMPRESSED_LZMA kalır (DAG semantiği: katman =
                // sıkıştırılmış kaynak; içerik sınıfı = hipotez zinciri).
                for (const auto& b : pe.bolumler) {
                    if (o.kaynak_rva >= b.va &&
                        o.kaynak_rva < b.va + std::max(b.vsz, b.rsz)) {
                        if (b.ad.find("retard") != std::string::npos ||
                            b.ad.find("Okv") != std::string::npos ||
                            b.ad.find("UzA") != std::string::npos) {
                            d.notlar = "hedef bölüm VM-akış ailesi (" + b.ad +
                                       ") → VM_BYTECODE içerik";
                        } else {
                            d.notlar = "hedef bölüm özgün kod (" + b.ad +
                                       ") → NATIVE_CODE içerik";
                            guclu_kanit = true;
                        }
                        break;
                    }
                }
            }
            // kod-benzeri hipotez varsa güçlü kanıt say
            for (const auto& h : d.hipotezler)
                if (h.aile == "native-code") guclu_kanit = true;

            // ── Faz-4.5: çözülen katmanda YENİDEN analiz (kuyruğun özü) ──
            if (o.icerik.size() >= 64) {
                // a) anti-analiz kanıtı (talimat-doğrulamalı — PE'siz tarama)
                {
                    auto bulgular = katman_tara_dis(
                        o.icerik, o.kaynak_rva,
                        o.etiket + " (katman)", pe.x64);
                    int kanitli = 0;
                    for (const auto& b2 : bulgular)
                        if (b2.guven != "low") kanitli += b2.adet;
                    if (kanitli > 0) {
                        r.ic_antianaliz_bulgu += kanitli;
                        d.hipotezler.push_back(
                            {"anti-analiz-kanıt",
                             std::to_string(kanitli) +
                                 " talimat-doğrulamalı bulgu (" +
                                 std::to_string(bulgular.size()) + " aile)",
                             0.7, "Zydis talimat taraması (katman)"});
                    }
                }
                // b) string havuzu taramasi — rsz=0 .data görünmezligi KAPANIR
                {
                    DataBolge bolge;
                    bolge.va = o.kaynak_rva;
                    bolge.ham = 0;
                    bolge.boyut = uint32_t(o.icerik.size());
                    bolge.bulundu = true;
                    auto tablolar = tablolari_bul(o.icerik, bolge);
                    if (!tablolar.empty()) {
                        r.ic_string_tablosu += int(tablolar.size());
                        KatmanDugum sp;
                        sp.id = sonraki_id++;
                        sp.parent_id = d.id;
                        sp.tur = KatmanTuru::STRING_POOL;
                        sp.ad = "string-havuzu@" + o.etiket;
                        sp.rva = o.kaynak_rva;
                        sp.hipotezler.push_back(
                            {"string-pool",
                             std::to_string(tablolar.size()) +
                                 " tablo · katman içi [01][xx 00] şeması",
                             0.6,
                             "V488 tablo şeması — KUYRUK içi tarama "
                             "(eski kod yalnız ham .data tarıyordu)"});
                        sp.notlar =
                            "çözüm: string_sifre (CYCLE ⊕ S-kutusu modeli)";
                        r.dugumler.push_back(std::move(sp));
                        r.olaylar.push_back(
                            "string-havuzu: " + std::to_string(tablolar.size()) +
                            " tablo — " + o.etiket + " KATMANINDA bulundu");
                    }
                }
                // b2) P1-b: EVRENSEL STRING MOTORU — katmanda otomatik CYCLE
                // keşfi (null-faz) + STRING_DIRECTORY şema kanıtı. Bu modüller
                // önce YALNIZ testlerde çağrılıyordu (rakip-AI bulgusu) —
                // artık üretim iş kuyruğunda. Bütçe: ilk 1MB/katman.
                {
                    constexpr size_t TARAMA_BUTCE = 1u << 20;
                    const Bytes& taranan =
                        o.icerik.size() > TARAMA_BUTCE
                            ? Bytes(o.icerik.begin(),
                                    o.icerik.begin() + TARAMA_BUTCE)
                            : o.icerik;
                    CycleKesif ck = cycle_kesfet(taranan, o.kaynak_rva);
                    if (ck.bulundu) {
                        ++r.ic_cycle_cozulen;
                        char guven_s[8];
                        snprintf(guven_s, sizeof(guven_s), "%.0f",
                                 ck.guven * 100);
                        d.hipotezler.push_back(
                            {"string-cycle",
                             "CYCLE P=" + std::to_string(ck.periyot) +
                                 " otomatik keşfedildi · " +
                                 std::to_string(ck.faz_kanit) +
                                 " null kanıtı · tutarlılık %" + guven_s,
                             0.85,
                             "null-faz analizi (talimat değil — istatistiksel "
                             "kanıt; anahtar çözülmüş dizgilerle "
                             "doğrulanmalı)"});
                        r.olaylar.push_back(
                            "CYCLE keşfi: " + o.etiket + " P=" +
                            std::to_string(ck.periyot) + " · " +
                            std::to_string(ck.faz_kanit) + " kanıt");
                    }
                    StringDizinSonuc dz =
                        string_dizin_tara(taranan, o.kaynak_rva);
                    if (dz.bulundu) {
                        ++r.ic_string_dizin;
                        auto icerikler = string_dizin_icerik(taranan, dz);
                        KatmanDugum sd;
                        sd.id = sonraki_id++;
                        sd.parent_id = d.id;
                        sd.tur = KatmanTuru::STRING_POOL;
                        sd.ad = "string-dizini@" + o.etiket;
                        sd.rva = o.kaynak_rva + dz.bolge_ofset;
                        sd.hipotezler.push_back(
                            {"string-directory",
                             std::to_string(dz.girdi_sayisi) +
                                 " girdi · K=" + hex0x(dz.anahtar) +
                                 " · kiremit kanıtı (bindirme-yasak)",
                             0.9,
                             "şema doğrulaması: Id sıralı + ofset/boyut bölge "
                             "içi + bitişik veri (sahte XOR elendi)"});
                        sd.notlar = "çözülen girdi: " +
                                    std::to_string(icerikler.size());
                        r.dugumler.push_back(std::move(sd));
                        r.olaylar.push_back(
                            "STRING_DIRECTORY: " + o.etiket + " @" +
                            hex0x(dz.bolge_ofset) + " · " +
                            std::to_string(dz.girdi_sayisi) + " girdi · K=" +
                            hex0x(dz.anahtar) + " → " +
                            std::to_string(icerikler.size()) + " dizgi");
                    }
                }
                // c) iç içe LZMA (derinlik sınırlı): props deseni + decode
                if (o.derinlik < maks_derinlik && o.icerik.size() >= 4096) {
                    int deneme = 0;
                    int64_t konum = ara(o.icerik, lzma_props, 0);
                    while (konum >= 0 && deneme < 4 &&
                           r.dugumler.size() + kuyruk.size() < MAKS_DUGUM) {
                        ++deneme;
                        // props 5 bayt: akış hemen ardından başlar
                        auto cozum = lzma_raw_coz(
                            o.icerik.data() + konum + 5,
                            o.icerik.size() - size_t(konum) - 5,
                            1u << 24, 3, 0, 2,
                            std::min<size_t>(o.icerik.size() * 4, 32u << 20));
                        if (cozum && cozum->size() >= 4096) {
                            ++r.ic_lzma_cozulen;
                            IsOgesi ic;
                            ic.icerik = *cozum;
                            ic.kaynak_rva =
                                o.kaynak_rva + uint32_t(konum) + 5;
                            ic.ham_ofset = o.ham_ofset + uint32_t(konum) + 5;
                            ic.parent_id = d.id;
                            ic.derinlik = o.derinlik + 1;
                            ic.etiket = "ic-lzma@+" + hex0x(uint32_t(konum));
                            ic.lzma_cozuldu = true;
                            ic.bolum_adi = o.bolum_adi + " (iç)";
                            kuyruk.push_back(std::move(ic));
                            r.olaylar.push_back(
                                "iç içe LZMA çözüldü: " + o.etiket + "+~" +
                                hex0x(uint32_t(konum)) + " → " +
                                std::to_string(cozum->size()) +
                                " bayt → kuyruğa (derinlik " +
                                std::to_string(o.derinlik + 1) + ")");
                            break;  // katman başına 1 iç akış (bounded)
                        }
                        konum = ara(o.icerik, lzma_props, konum + 1);
                    }
                }
                // d) FunctionAnalyzer — özgün .text hedefli çözülmüş akışta
                if (o.lzma_cozuldu && mt && o.kaynak_rva == mt->va) {
                    try {
                        auto fr = fonksiyon_analizi(
                            pe, kb,
                            std::map<uint32_t, Bytes>{{o.kaynak_rva, o.icerik}},
                            nullptr, 512);
                        int virt_aday = 0;
                        for (const auto& [sinif, adet] : fr.sinif_dagilimi)
                            if (sinif.find("virtualization") !=
                                    std::string::npos ||
                                sinif.find("ultra") != std::string::npos)
                                virt_aday += adet;
                        KatmanHipotez fh;
                        fh.aile = "function-analyzer";
                        fh.aciklama = std::to_string(fr.fonksiyon_sayisi) +
                                      " fonksiyon · " +
                                      std::to_string(virt_aday) +
                                      " virtualization/ultra-aday";
                        fh.guven = 0.7;
                        fh.dogrulama = "Zydis CFG sınıflandırma (katman)";
                        d.hipotezler.push_back(std::move(fh));
                    } catch (...) {
                        // envanter aile dışı içerikte sessizce boş kalabilir
                    }
                }
            }
        }

        // ── Faz-4.5: çözülemeyen yüksek entropi → DÜRÜST etiket ──────────
        // Kesin çözüm kanıtı yoksa 'şifreli bytecode' iddiası ÜRETİLMEZ;
        // hipotez düzeyinde kalır (audit: "varsayma, unresolved bırak").
        // NOT: COMPRESSED_LZMA katmanları çözülmüştür (RESOLVED) —
        // yüksek entropili İÇERİK hipotez düzeyinde kalır, tür ezilmez.
        if (d.entropi > 7.2 && !guclu_kanit &&
            d.tur != KatmanTuru::SECTION &&
            d.tur != KatmanTuru::COMPRESSED_LZMA) {
            d.tur = KatmanTuru::ENCRYPTED_DATA;
            d.hipotezler.push_back(
                {"encrypted-or-compressed",
                 "entropi " + std::to_string(int(d.entropi * 100) / 100.0) +
                     " · çözüm denendi, yapısal kanıt bulunamadı",
                 0.3,
                 "encrypted-or-compressed (unresolved) — kesin çözüm DEĞİL"});
        }

        r.dugumler.push_back(std::move(d));
    }

    // ── loader-metadata düğümleri (şema keşfi) ────────────────────────────
    {
        LoaderMetaRapor lm = loader_meta_ayristir(pe);
        for (const auto& tb : lm.tablolar) {
            if (!tb.bulundu) continue;
            KatmanDugum d;
            d.id = sonraki_id++;
            d.parent_id = kok.id;
            d.tur = KatmanTuru::LOADER_METADATA;
            d.ad = tb.tur;
            d.ham_ofset = tb.tablo_ham;
            d.boyut = uint32_t(tb.kayit_sayisi) * 8;
            d.hipotezler.push_back({"loader-meta",
                                     std::to_string(tb.kayit_sayisi) +
                                         " kayıt · " + tb.dogrulama,
                                     0.8, tb.kanit});
            r.dugumler.push_back(std::move(d));
            r.olaylar.push_back("loader-meta: " + tb.tur + " bulundu (" +
                                std::to_string(tb.kayit_sayisi) + " kayıt)");
        }
    }

    // ── derinlik hesabı (DAG en uzun yol) ──────────────────────────────────
    {
        std::map<uint64_t, int> derinlik;
        derinlik[kok.id] = 0;
        int maks = 0;
        // düğümler ebeveyn-önce sıralı eklendi — tek geçiş yeterli
        for (const auto& d : r.dugumler) {
            if (d.parent_id == 0 || d.parent_id == d.id) continue;
            auto it = derinlik.find(d.parent_id);
            if (it == derinlik.end()) continue;
            int dp = it->second + 1;
            derinlik[d.id] = dp;
            maks = std::max(maks, dp);
        }
        r.maks_ulasilan_derinlik = maks;
        if (maks > maks_derinlik)
            r.olaylar.push_back("UYARI: derinlik sınırı (" +
                                std::to_string(maks_derinlik) +
                                ") aşıldı — graf sınırlı tutuldu");
    }

    // ── sayımlar + özet ────────────────────────────────────────────────────
    for (const auto& d : r.dugumler) ++r.tur_sayimlari[katman_turu_metni(d.tur)];
    r.ozet_satirlari.push_back("teşhis: " + r.teshis + " (güven " +
                               r.teshis_guveni + ")");
    r.ozet_satirlari.push_back(
        "katman düğümü: " + std::to_string(r.dugumler.size()) +
        " · maks derinlik: " + std::to_string(r.maks_ulasilan_derinlik));
    r.ozet_satirlari.push_back("LZMA çözülen akış: " +
                               std::to_string(r.lzma_cozulen));
    r.ozet_satirlari.push_back(
        "kuyruk: işlenen " + std::to_string(r.islenen_oge) + " öge · " +
        "sha-dedup " + std::to_string(r.sha_dedup) + " · iç-LZMA " +
        std::to_string(r.ic_lzma_cozulen) + " · iç-string-tablosu " +
        std::to_string(r.ic_string_tablosu) + " · katman anti-analiz bulgu " +
        std::to_string(r.ic_antianaliz_bulgu));
    r.ozet_satirlari.push_back(
        "evrensel string: CYCLE " + std::to_string(r.ic_cycle_cozulen) +
        " katmanda keşfedildi · STRING_DIRECTORY " +
        std::to_string(r.ic_string_dizin) + " katmanda kanıtlandı");
    for (const auto& [tur, adet] : r.tur_sayimlari)
        r.ozet_satirlari.push_back("  " + tur + ": " + std::to_string(adet));
    return r;
}

std::string LayerEngineRapor::json() const {
    std::string j = "{\n  \"teshis\": \"" + json_kacis(teshis) +
                    "\",\n  \"guven\": \"" + json_kacis(teshis_guveni) +
                    "\",\n  \"packed\": " + (packed ? "true" : "false") +
                    ",\n  \"lzma_cozulen\": " + std::to_string(lzma_cozulen) +
                    ",\n  \"maks_derinlik\": " +
                    std::to_string(maks_ulasilan_derinlik) +
                    ",\n  \"dugumler\": [\n";
    for (size_t i = 0; i < dugumler.size(); ++i) {
        const auto& d = dugumler[i];
        j += "    {\"id\": " + std::to_string(d.id) +
             ", \"parent\": " + std::to_string(d.parent_id) +
             ", \"tur\": \"" + katman_turu_metni(d.tur) + "\"" +
             ", \"ad\": \"" + json_kacis(d.ad) + "\"" +
             ", \"rva\": " + std::to_string(d.rva) +
             ", \"ham\": " + std::to_string(d.ham_ofset) +
             ", \"boyut\": " + std::to_string(d.boyut) +
             ", \"sha256\": \"" + d.sha256 + "\"" +
             ", \"cozulmus\": " + (d.cozulmus_icerik_var ? "true" : "false") +
             ", \"entropi\": " + std::to_string(int(d.entropi * 100) / 100.0) +
             ", \"hipotezler\": [";
        for (size_t k = 0; k < d.hipotezler.size(); ++k) {
            const auto& h = d.hipotezler[k];
            j += "{\"aile\": \"" + json_kacis(h.aile) + "\", \"guven\": " +
                 std::to_string(int(h.guven * 100) / 100.0) +
                 ", \"dogrulama\": \"" + json_kacis(h.dogrulama) + "\"}";
            if (k + 1 < d.hipotezler.size()) j += ", ";
        }
        j += "], \"notlar\": \"" + json_kacis(d.notlar) + "\"}";
        if (i + 1 < dugumler.size()) j += ",";
        j += "\n";
    }
    j += "  ],\n  \"olaylar\": [\n";
    for (size_t i = 0; i < olaylar.size(); ++i) {
        j += "    \"" + json_kacis(olaylar[i]) + "\"";
        if (i + 1 < olaylar.size()) j += ",";
        j += "\n";
    }
    j += "  ]\n}\n";
    return j;
}

}  // namespace vmp
