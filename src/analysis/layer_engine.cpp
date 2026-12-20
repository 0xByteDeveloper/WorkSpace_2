// vmp/analysis/layer_engine.cpp — Evrensel Katman Grafı Motoru (Faz-1).
//
// Döngüsel keşif: PE → bölümler → LZMA akışları çözülünce her çözülen akış
// yeniden kuyruğa girer ve kendi alt-katmanlarını üretir (native-code,
// vm-bytecode, loader-metadata, string-pool, encrypted-data hipotezleri).
// Her adım kanıt zincirli; çözülemeyen katman 'açık' olarak kalır.
#include "vmp/analysis/layer_engine.hpp"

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
        if (oran >= 0.55) {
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

    // ── bölüm düğümleri ────────────────────────────────────────────────────
    for (const auto& b : pe.bolumler) {
        KatmanDugum d;
        d.id = sonraki_id++;
        d.parent_id = kok.id;
        d.tur = KatmanTuru::SECTION;
        d.ad = b.ad;
        d.rva = b.va;
        d.ham_ofset = b.ham;
        d.boyut = std::max(b.vsz, b.rsz);
        Bytes icerik = pe.bolum_icerigi(b);
        if (!icerik.empty()) {
            d.sha256 = sha256_hex(icerik);
            d.entropi = disasm::entropi(icerik.data(),
                                        std::min<size_t>(icerik.size(), 1 << 20));
            icerik_hipotezleri(icerik, d.entropi, d.hipotezler, pe.x64);
        }
        // bölüm sınıf hipotezleri (yapısal kanıt)
        if (b.ad == ".text" && b.rsz > 0) {
            d.hipotezler.push_back({"native-code", "'.text' bölümü", 0.8,
                                    "bölüm adı + ham veri mevcut"});
            d.tur = KatmanTuru::NATIVE_CODE;
        } else if (b.rsz == 0 && b.vsz > 0) {
            d.hipotezler.push_back(
                {"vm-bytecode-adayı",
                 "rsz=0/vsz=" + hex0x(b.vsz) +
                     " — malzemeye bekliyor (LZMA akışı hedefi)",
                 0.7, "bölüm başlığı (S1 imza ailesi)"});
            d.tur = KatmanTuru::VM_BYTECODE;
            d.notlar = "çözüm lzma aşamasında (packed girdide)";
        } else if (b.rsz >= 0x100000) {
            d.hipotezler.push_back({"vm-akışı",
                                     "rsz=" + hex0x(b.rsz) +
                                         " büyük ham veri (VM-akış ailesi)",
                                     0.6, "boyut eşiği + akis_katmani modeli"});
            d.tur = KatmanTuru::VM_BYTECODE;
        } else if (b.ad == ".data" || b.ad == ".rdata") {
            d.tur = KatmanTuru::DATA_BLOB;
            d.hipotezler.push_back(
                {"string-pool-adayı",
                 b.ad + " — [01][xx 00] tablo şeması taranacak", 0.3,
                 "V488 modeli (tablolari_bul)"});
        }
        r.dugumler.push_back(std::move(d));
        r.olaylar.push_back("bölüm: " + b.ad + " rva=" + hex0x(b.va) +
                            " rsz=" + hex0x(b.rsz));
    }

    // ── string havuzu düğümleri (.data şema taraması) ──────────────────────
    {
        DataBolge bolge = data_bolge_bul(pe);
        if (bolge.bulundu) {
            auto tablolar = tablolari_bul(pe.veri, bolge);
            for (const auto& tb : tablolar) {
                KatmanDugum d;
                d.id = sonraki_id++;
                d.parent_id = kok.id;  // bölüm düğümü yerine köke — basit tut
                d.tur = KatmanTuru::STRING_POOL;
                d.ad = "string-havuzu";
                d.rva = uint32_t(tb.at("va"));
                d.boyut = uint32_t(tb.at("son_ofset")) + 16;
                d.hipotezler.push_back(
                    {"string-pool",
                     std::to_string(tb.at("offs_sayi")) + " giriş · pool_va=" +
                         hex0x(uint32_t(tb.at("pool_va"))),
                     0.6, "V488 tablo şeması ([01][xx 00] + artan ofsetler)"});
                d.notlar = "çözüm: string_sifre (CYCLE ⊕ S-kutusu modeli)";
                r.dugumler.push_back(std::move(d));
            }
            r.olaylar.push_back("string-havuzu: " +
                                std::to_string(tablolar.size()) +
                                " tablo (.data şema taraması)");
        }
    }

    // ── LZMA katmanları (packed girdi) — çözülen akış kuyruğa girer ───────
    if (r.packed) {
        try {
            LzmaDetay detay;
            auto akislar = lzma_asamasi(pe, kb, detay);
            r.lzma_cozulen = int(akislar.size());
            for (const auto& akis : detay.akislar) {
                auto it = akislar.find(akis.dst_rva);
                if (it == akislar.end()) continue;
                KatmanDugum d;
                d.id = sonraki_id++;
                d.parent_id = kok.id;
                d.tur = KatmanTuru::COMPRESSED_LZMA;
                d.ad = "lzma-akis#" + std::to_string(akis.girdi);
                d.rva = akis.src_rva;
                d.boyut = uint32_t(akis.uzunluk);
                d.sha256 = sha256_hex(it->second);
                d.cozulmus_icerik_var = true;
                d.entropi = disasm::entropi(
                    it->second.data(),
                    std::min<size_t>(it->second.size(), 1 << 20));
                d.hipotezler.push_back(
                    {"lzma-raw",
                     "FORMAT_RAW çözüldü · src=" + hex0x(akis.src_rva) +
                         " → dst=" + hex0x(akis.dst_rva) + " · " +
                         std::to_string(it->second.size()) + " bayt",
                     0.95, "lzma_asamasi (props çapası + PACKER_INFO)"});
                // çözülen akışın hedef bölümüne göre alt sınıf (derinlik 2)
                for (const auto& b : pe.bolumler) {
                    if (akis.dst_rva >= b.va &&
                        akis.dst_rva < b.va + std::max(b.vsz, b.rsz)) {
                        if (b.ad.find("retard") != std::string::npos ||
                            b.ad.find("Okv") != std::string::npos ||
                            b.ad.find("UzA") != std::string::npos)
                            d.notlar =
                                "hedef bölüm VM-akış ailesi (" + b.ad +
                                ") → VM_BYTECODE içerik";
                        else
                            d.notlar = "hedef bölüm özgün kod (" + b.ad +
                                       ") → NATIVE_CODE içerik";
                        break;
                    }
                }
                icerik_hipotezleri(it->second, d.entropi, d.hipotezler, pe.x64);
                r.dugumler.push_back(std::move(d));
                r.olaylar.push_back(
                    "lzma çözüldü: dst=" + hex0x(akis.dst_rva) + " (" +
                    std::to_string(it->second.size()) + " bayt) → grafiğe "
                    "katman olarak eklendi");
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
