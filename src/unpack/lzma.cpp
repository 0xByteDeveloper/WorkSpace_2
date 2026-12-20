// vmp/unpack/lzma.cpp — liblzma FORMAT_RAW (LZMA1) tabanlı çeviri.
#include "vmp/unpack/lzma.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/core/hexutil.hpp"

#include <lzma.h>

namespace vmp {

namespace {

/// ROL32 yardımcısı (find_v39 şifre çözme anahtarı evrimi).
uint32_t tier_s_rol32(uint32_t v, unsigned n) {
    n &= 31u;
    if (!n) return v;
    return (v << n) | (v >> (32u - n));
}

}  // namespace

bool lzma_props_ayristir(const uint8_t* props, uint32_t& dict_size,
                         uint32_t& lc, uint32_t& lp, uint32_t& pb) {
    if (!props) return false;
    const uint32_t b0 = props[0];
    // props[0] = (pb*5 + lp)*9 + lc — geçerli aralık: lc<=8, lp<=4, pb<=4
    // (lzma_sdk kuralları; pratikte VMP: lc3 lp0 pb2 → 0x5D)
    if (b0 > (4 * 5 + 4) * 9 + 8) return false;
    lc = b0 % 9;
    uint32_t kalan = b0 / 9;
    lp = kalan % 5;
    pb = kalan / 5;
    if (lc > 8 || lp > 4 || pb > 4) return false;
    memcpy(&dict_size, props + 1, 4);
    // LZMA SDK: dict < LZMA_DIC_MIN (4096) → 4096 sayılır; 0 da reddedilir
    if (dict_size == 0) return false;
    if (dict_size < 4096) dict_size = 4096;
    return true;
}

bool lzma_sonda(const uint8_t* p, size_t n, uint32_t dict_size, uint32_t lc,
                uint32_t lp, uint32_t pb, size_t maks) {
    if (n == 0) return false;
    lzma_options_lzma opt;
    memset(&opt, 0, sizeof(opt));
    opt.dict_size = dict_size;
    opt.lc = lc;
    opt.lp = lp;
    opt.pb = pb;
    lzma_filter filtre[2];
    filtre[0].id = LZMA_FILTER_LZMA1;
    filtre[0].options = &opt;
    filtre[1].id = LZMA_VLI_UNKNOWN;
    filtre[1].options = nullptr;
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_raw_decoder(&strm, filtre) != LZMA_OK) {
        lzma_end(&strm);
        return false;
    }
    strm.next_in = p;
    strm.avail_in = n;
    uint8_t tampon[64 * 1024];
    size_t uretilen_toplam = 0;
    bool tamam = false, hata = false;
    while (!tamam && !hata) {
        strm.next_out = tampon;
        strm.avail_out = sizeof(tampon);
        lzma_ret ret = lzma_code(&strm, LZMA_RUN);
        size_t uretilen = sizeof(tampon) - strm.avail_out;
        uretilen_toplam += uretilen;
        if (uretilen_toplam >= maks) {
            tamam = true;  // sonda sınırına ulaşıldı — akış canlı
            break;
        }
        if (ret == LZMA_STREAM_END)
            tamam = true;
        else if (ret != LZMA_OK)
            hata = true;
        else if (uretilen == 0 && strm.avail_in == 0)
            hata = true;  // girdi bitti, çıktı yok → ölü akış
    }
    lzma_end(&strm);
    return !hata && uretilen_toplam > 0;
}

std::optional<Bytes> lzma_raw_coz(const uint8_t* p, size_t n, uint32_t dict_size,
                                  uint32_t lc, uint32_t lp, uint32_t pb,
                                  size_t maks_uzunluk) {
    if (n == 0) return std::nullopt;
    lzma_options_lzma opt;
    memset(&opt, 0, sizeof(opt));
    opt.dict_size = dict_size;
    opt.lc = lc;
    opt.lp = lp;
    opt.pb = pb;
    lzma_filter filtre[2];
    filtre[0].id = LZMA_FILTER_LZMA1;
    filtre[0].options = &opt;
    filtre[1].id = LZMA_VLI_UNKNOWN;
    filtre[1].options = nullptr;

    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_raw_decoder(&strm, filtre) != LZMA_OK) {
        lzma_end(&strm);
        return std::nullopt;
    }
    Bytes out;
    out.reserve(std::min<size_t>(n * 4, size_t(64) << 20));
    // Python decompress(max_length=...) karşılığı: akış tükendiğinde
    // (end-marker) dur; bozuk akışta üst sınır maks_uzunluk.
    strm.next_in = p;
    strm.avail_in = n;
    uint8_t tampon[64 * 1024];
    bool tamam = false;
    while (!tamam) {
        strm.next_out = tampon;
        strm.avail_out = sizeof(tampon);
        lzma_ret ret = lzma_code(&strm, LZMA_RUN);
        size_t uretilen = sizeof(tampon) - strm.avail_out;
        if (uretilen) {
            if (out.size() + uretilen > maks_uzunluk) {
                lzma_end(&strm);
                return std::nullopt;  // üst sınır (V335 bellek güvenliği)
            }
            out.insert(out.end(), tampon, tampon + uretilen);
        }
        if (ret == LZMA_STREAM_END) {
            tamam = true;
        } else if (ret != LZMA_OK) {
            lzma_end(&strm);
            return std::nullopt;
        } else if (uretilen == 0 && strm.avail_in == 0) {
            // girdi bitti ama akış bitmedi — bozuk/kısa akış
            lzma_end(&strm);
            return std::nullopt;
        }
    }
    lzma_end(&strm);
    if (out.empty()) return std::nullopt;  // sessiz-sıfır tuzağı (V335)
    return out;
}

std::map<uint32_t, Bytes> lzma_asamasi(const PE32& pe, const KB& kb,
                                       LzmaDetay& detay) {
    const Bytes& veri = pe.veri;
    const Dugum* lzma_kb = kb.dosya("lzma");
    if (!lzma_kb) throw KBHata("knowledge/lzma.yaml yok");
    const Dugum& format = lzma_kb->mecbur("format");
    const Dugum& filtre_kb = lzma_kb->mecbur("filtreler");
    Bytes props = bayt_dizisi(format.mecbur("props_bayt").metin);
    uint32_t dict_size = uint32_t(filtre_kb.mecbur("dict_size").sayi);
    uint32_t lc = uint32_t(filtre_kb.mecbur("lc").sayi);
    uint32_t lp = uint32_t(filtre_kb.mecbur("lp").sayi);
    uint32_t pb = uint32_t(filtre_kb.mecbur("pb").sayi);

    // --- Tier-S: çoklu props kaydı (KB önce, stok 64MB, dosya-içi 5D) ------
    struct PropsKaydi {
        Bytes baytlar;
        uint32_t dict, lc, lp, pb;
        std::string etiket;
    };
    std::vector<PropsKaydi> props_kayitlari;
    {
        props_kayitlari.push_back({props, dict_size, lc, lp, pb, "kb"});
        // stok 3.9+ (64MB dict) — props baytlarından gerçek parametreler
        const uint8_t STOK_64MB[5] = {0x5D, 0x00, 0x00, 0x00, 0x04};
        uint32_t d, l1, l2, p;
        if (lzma_props_ayristir(STOK_64MB, d, l1, l2, p))
            props_kayitlari.push_back(
                {Bytes(STOK_64MB, STOK_64MB + 5), d, l1, l2, p, "stok-64mb"});
        // dosya içi 5D önekli geçerli adaylar (dedup ile)
        for (size_t i = 0; i + 5 <= veri.size(); ++i) {
            if (veri[i] != 0x5D) continue;
            uint32_t d2, c2, l3, p2;
            if (!lzma_props_ayristir(veri.data() + i, d2, c2, l3, p2)) continue;
            // yalnız 'makul' dict boyutları (>=64KB) — yanlış pozitifleri ele
            if (d2 < 0x10000) continue;
            Bytes b(veri.begin() + i, veri.begin() + i + 5);
            bool var = false;
            for (const auto& pk : props_kayitlari)
                if (pk.baytlar == b) var = true;
            if (!var)
                props_kayitlari.push_back({std::move(b), d2, c2, l3, p2,
                                           "dosya-ici@" + hex0x(i)});
            if (props_kayitlari.size() >= 16) break;  // bütçe
        }
    }

    // --- props konumları (tüm kayıtlar) ------------------------------------
    std::vector<int64_t> props_konumlar;
    {
        for (const auto& pk : props_kayitlari) {
            int64_t k = ara(veri, pk.baytlar, 0);
            while (k >= 0) {
                props_konumlar.push_back(k);
                k = ara(veri, pk.baytlar, k + 1);
            }
        }
    }
    for (auto k : props_konumlar) detay.props_ham.push_back(hex0x(uint64_t(k)));

    // --- PACKER_INFO tablo adayları (RVA yorumu önce, ham yedek) ------------
    struct Aday {
        int oncelik;        // 0 = rva, 1 = ham
        int64_t tablo_ham;
        std::string yorum;
        int64_t props_ham;
        int props_indeks;   // hangi props kaydının konumu
    };
    std::vector<Aday> tablo_adaylari;
    for (size_t pi = 0; pi < props_kayitlari.size(); ++pi) {
        const auto& pk = props_kayitlari[pi];
        int64_t p = ara(veri, pk.baytlar, 0);
        while (p >= 0) {
            uint32_t src_adaylar[2] = {0, 0};
            int var_aday = 0;
            auto p_rva = pe.ham_rva(uint32_t(p));
            if (p_rva) src_adaylar[var_aday++] = *p_rva;
            src_adaylar[var_aday++] = uint32_t(p);
            for (int i = 0; i < var_aday; ++i) {
                uint8_t desen[8];
                memcpy(desen, &src_adaylar[i], 4);
                uint32_t bes = 5;
                memcpy(desen + 4, &bes, 4);
                int64_t k = ara(veri, Bytes(desen, desen + 8), 0);
                while (k >= 0) {
                    tablo_adaylari.push_back(
                        {i, k, i == 0 ? "rva" : "ham", p, int(pi)});
                    k = ara(veri, Bytes(desen, desen + 8), k + 1);
                }
            }
            p = ara(veri, pk.baytlar, p + 1);
        }
    }
    std::stable_sort(tablo_adaylari.begin(), tablo_adaylari.end(),
                     [](const Aday& a, const Aday& b) {
                         return a.oncelik < b.oncelik;
                     });

    // --- tablo oku + decode (ilk geçerli aday kazanır) ----------------------
    for (const auto& aday : tablo_adaylari) {
        std::vector<std::pair<uint32_t, uint32_t>> girdiler;
        for (int i = 0; i < 64; ++i) {
            size_t konum = size_t(aday.tablo_ham) + size_t(i) * 8;
            if (konum + 8 > veri.size()) break;
            uint32_t src, dst;
            memcpy(&src, veri.data() + konum, 4);
            memcpy(&dst, veri.data() + konum + 4, 4);
            girdiler.emplace_back(src, dst);
        }
        if (girdiler.empty() || girdiler[0].second != 5) continue;

        const auto& pk = props_kayitlari[size_t(aday.props_indeks)];
        std::map<uint32_t, Bytes> akislar;
        for (size_t idx = 1; idx < girdiler.size(); ++idx) {
            auto [src, dst] = girdiler[idx];
            if (src == 0 && dst == 0) break;
            std::optional<uint32_t> ham;
            if (aday.yorum == "rva") {
                ham = pe.rva_ham(src);
            } else {
                if (src < veri.size()) ham = src;
            }
            if (!ham) break;  // tablo sonu: src ham uzaya eşlenmiyor
            auto cozum = lzma_raw_coz(veri.data() + *ham, veri.size() - *ham,
                                      pk.dict, pk.lc, pk.lp, pk.pb);
            if (!cozum) break;  // decode hatası → sonraki aday tablosu
            LzmaAkisDetay a;
            a.girdi = uint32_t(idx);
            a.src_rva = src;
            a.src_ham = *ham;
            a.dst_rva = dst;
            a.uzunluk = cozum->size();
            detay.akislar.push_back(a);
            akislar[dst] = std::move(*cozum);
        }
        if (!akislar.empty()) {
            detay.tablo_ham = uint32_t(aday.tablo_ham);
            detay.src_yorumu = aday.yorum;
            detay.akis_sayisi = akislar.size();
            detay.kanit =
                "Y22 reçete + V468-0b canlı ölçüm (Src=RVA) · tablo ham " +
                hex0x(uint64_t(aday.tablo_ham)) + " (" + aday.yorum +
                " yorumu) · props ham " + hex0x(uint64_t(aday.props_ham)) +
                " [" + pk.etiket + "]";
            return akislar;
        }
        detay.akislar.clear();
    }

    // --- Tier-S: find_v39 — şifreli PACKER_INFO (klasik tablo yoksa) --------
    // Temiz-oda: VMProtect-Unpacker/module/decompression.cxx::find_v39.
    // dst[k] = stored[k] ^ rol32(key, 7k); key = stored_dst0 ^ seed;
    // seed her rsz=0 (BSS olmayan) hedef bölüm VA'sı denenir.
    {
        std::vector<uint32_t> dests;
        for (const auto& b : pe.bolumler)
            if (b.rsz == 0 && b.ham == 0 &&
                !(b.karakteristik & 0x80))  // CNT_UNINITIALIZED_DATA hariç
                dests.push_back(b.va);
        struct HamAralik {
            size_t bas, son;
        };
        std::vector<HamAralik> araliklar;
        for (const auto& b : pe.bolumler)
            if (b.ham && b.rsz) {
                size_t bas = b.ham;
                size_t son = std::min<size_t>(size_t(b.ham) + b.rsz, veri.size());
                if (son > bas) araliklar.push_back({bas, son});
            }
        const size_t n = dests.size();
        const uint8_t STOK[5] = {0x5D, 0x00, 0x00, 0x00, 0x04};
        uint32_t sd, slc, slp, spb;
        lzma_props_ayristir(STOK, sd, slc, slp, spb);
        auto block_raw = [&](uint32_t rva, uint32_t& ham_ofset) -> bool {
            auto h = pe.rva_ham(rva);
            if (!h || *h >= veri.size()) return false;
            ham_ofset = *h;
            return veri[*h] == 0;  // LZMA range-coder ilk bayt (00)
        };
        auto dest_mi = [&](uint32_t va) {
            for (uint32_t d : dests)
                if (d == va) return true;
            return false;
        };
        if (n >= 2) {
            const size_t need = n * 8;
            for (const auto& ar : araliklar) {
                if (ar.son - ar.bas < need) continue;
                const size_t son_konum = ar.son - need;
                for (size_t i = ar.bas; i <= son_konum; ++i) {
                    // 1) makulilik: her src RVA ham uzaya çözülür + ilk bayt 00
                    bool makul = true;
                    for (size_t k = 0; k < n && makul; ++k) {
                        uint32_t src;
                        memcpy(&src, veri.data() + i + k * 8, 4);
                        uint32_t ham_tmp;
                        makul = src && block_raw(src, ham_tmp);
                    }
                    if (!makul) continue;
                    // 2) anahtar: stored_dst0 ^ seed (her dest adayı için)
                    uint32_t sakli0;
                    memcpy(&sakli0, veri.data() + i + 4, 4);
                    for (uint32_t seed : dests) {
                        const uint32_t key = sakli0 ^ seed;
                        struct Girdi {
                            uint32_t src, dst, ham;
                        };
                        std::vector<Girdi> eslesen;
                        bool tamam = true;
                        for (size_t k = 0; k < n && tamam; ++k) {
                            uint32_t src, sakli_dst;
                            memcpy(&src, veri.data() + i + k * 8, 4);
                            memcpy(&sakli_dst, veri.data() + i + k * 8 + 4, 4);
                            const uint32_t dst =
                                sakli_dst ^
                                tier_s_rol32(key, unsigned(7 * k));
                            if (!dest_mi(dst)) {
                                tamam = false;
                                break;
                            }
                            for (const auto& e : eslesen)
                                if (e.dst == dst) tamam = false;
                            if (!tamam) break;
                            uint32_t ham_tmp;
                            if (!block_raw(src, ham_tmp)) {
                                tamam = false;
                                break;
                            }
                            eslesen.push_back({src, dst, ham_tmp});
                        }
                        if (!tamam || eslesen.size() != n) continue;
                        // 3) LZMA sondası: her akış stok props ile açılır
                        bool cozuluyor = true;
                        for (const auto& e : eslesen)
                            if (!lzma_sonda(veri.data() + e.ham,
                                            veri.size() - e.ham, sd, slc,
                                            slp, spb))
                                cozuluyor = false;
                        if (!cozuluyor) continue;
                        // 4) tam decode
                        std::map<uint32_t, Bytes> akislar;
                        bool hepsi_acildi = true;
                        for (size_t k = 0; k < eslesen.size() && hepsi_acildi;
                             ++k) {
                            const auto& e = eslesen[k];
                            auto cozum = lzma_raw_coz(
                                veri.data() + e.ham, veri.size() - e.ham, sd,
                                slc, slp, spb);
                            if (!cozum) {
                                hepsi_acildi = false;
                                break;
                            }
                            LzmaAkisDetay a;
                            a.girdi = uint32_t(k);
                            a.src_rva = e.src;
                            a.src_ham = e.ham;
                            a.dst_rva = e.dst;
                            a.uzunluk = cozum->size();
                            detay.akislar.push_back(a);
                            akislar[e.dst] = std::move(*cozum);
                        }
                        if (!hepsi_acildi || akislar.empty()) {
                            detay.akislar.clear();
                            continue;
                        }
                        detay.tablo_ham = uint32_t(i);
                        detay.src_yorumu = "v39-rol32";
                        detay.akis_sayisi = akislar.size();
                        detay.v39_sifreli = true;
                        detay.v39_anahtar = key;
                        detay.v39_seed_dst = seed;
                        detay.kanit =
                            "find_v39 şifreli PACKER_INFO: dst[k]=stored[k] "
                            "^ rol32(key,7k) · key=" +
                            hex0x(key) + " (seed dest " + hex0x(seed) +
                            ") · tablo ham " + hex0x(i) +
                            " · stok props 5d 00 00 00 04 (64MB) · " +
                            std::to_string(n) + " akış LZMA-sondasıyla "
                            "doğrulandı";
                        return akislar;
                    }
                }
            }
        }
    }

    if (props_konumlar.empty())
        throw HataRaporu("lzma", "props imzası + find_v39 şifreli tablo",
                         "tüm dosya", "0",
                         "LZMA props baytları bulunamadı ve şifreli PACKER_INFO "
                         "da doğrulanamadı — aile dışı veya bozuk dosya");
    throw HataRaporu("lzma", "PACKER_INFO girdilerinden LZMA FORMAT_RAW decode",
                     std::to_string(tablo_adaylari.size()) + " tablo adayı",
                     "0 akış",
                     "hiçbir aday tablo decode üretmedi (klasik + find_v39)");
}

}  // namespace vmp
