// vmp/unpack/lzma.cpp — liblzma FORMAT_RAW (LZMA1) tabanlı çeviri.
#include "vmp/unpack/lzma.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/core/hexutil.hpp"

#include <lzma.h>

namespace vmp {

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

    // --- props adayları ---------------------------------------------------
    std::vector<int64_t> props_konumlar;
    {
        int64_t k = ara(veri, props, 0);
        while (k >= 0) {
            props_konumlar.push_back(k);
            k = ara(veri, props, k + 1);
        }
    }
    if (props_konumlar.empty())
        throw HataRaporu("lzma", "props imzası " + hex_yaz(props),
                         "tüm dosya", "0",
                         "LZMA props baytları bulunamadı — aile dışı veya "
                         "bozuk dosya");
    for (auto k : props_konumlar) detay.props_ham.push_back(hex0x(uint64_t(k)));

    // --- PACKER_INFO tablo adayları (RVA yorumu önce, ham yedek) ----------
    struct Aday {
        int oncelik;        // 0 = rva, 1 = ham
        int64_t tablo_ham;
        std::string yorum;
        int64_t props_ham;
    };
    std::vector<Aday> tablo_adaylari;
    for (int64_t p : props_konumlar) {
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
                    {i, k, i == 0 ? "rva" : "ham", p});
                k = ara(veri, Bytes(desen, desen + 8), k + 1);
            }
        }
    }
    std::stable_sort(tablo_adaylari.begin(), tablo_adaylari.end(),
                     [](const Aday& a, const Aday& b) {
                         return a.oncelik < b.oncelik;
                     });
    if (tablo_adaylari.empty())
        throw HataRaporu(
            "lzma", "<props_RVA/ham><00000005> 8-bayt deseni", "tüm dosya",
            "0", "PACKER_INFO tablosu bulunamadı — tablo deseni yok (Y16/Y22)");

    // --- tablo oku + decode (ilk geçerli aday kazanır) --------------------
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
                                      dict_size, lc, lp, pb);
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
                " yorumu) · props ham " + hex0x(uint64_t(aday.props_ham));
            return akislar;
        }
        detay.akislar.clear();
    }
    throw HataRaporu("lzma", "PACKER_INFO girdilerinden LZMA FORMAT_RAW decode",
                     std::to_string(tablo_adaylari.size()) + " tablo adayı",
                     "0 akış",
                     "hiçbir aday tablo decode üretmedi");
}

}  // namespace vmp
