// vmp/core/kb.cpp
#include "vmp/core/kb.hpp"

#include <algorithm>
#include <cstring>
#include <dirent.h>

#include "vmp/core/hexutil.hpp"
#include <sys/stat.h>

namespace vmp {

KB KB::yukle(const std::string& kok) {
    KB kb;
    kb.kok_dizini_ = kok;
    DIR* d = opendir(kok.c_str());
    if (!d) throw KBHata("knowledge dizini açılamadı: " + kok);
    std::vector<std::string> adlar;
    while (dirent* e = readdir(d)) {
        std::string ad = e->d_name;
        if (ad.size() > 5 && ad.substr(ad.size() - 5) == ".yaml")
            adlar.push_back(ad);
    }
    closedir(d);
    std::sort(adlar.begin(), adlar.end());
    for (const auto& ad : adlar) {
        std::string tam = kok + "/" + ad;
        kb.dosyalar_[ad.substr(0, ad.size() - 5)] = yaml_oku(tam);
    }
    return kb;
}

const Dugum* KB::dosya(const std::string& ad) const {
    auto it = dosyalar_.find(ad);
    return it == dosyalar_.end() ? nullptr : &it->second;
}

void KB::dogrula() const {
    static const char* ZORUNLU[][8] = {
        {"lzma", "format.props_bayt", "filtreler.dict_size", "filtreler.lc",
         "filtreler.lp", "filtreler.pb", "packer_info.girdi_boyut", nullptr},
        {"imzalar", "lzma_props_bayt", "ad_aileleri", "teshis_kurallari",
         nullptr, nullptr, nullptr, nullptr},
        {"oep", "dllmain_prolog_imzasi.bayt", "aile_bilinen_degerler", nullptr,
         nullptr, nullptr, nullptr, nullptr},
        {"import", "mod_b_sifreli_y17.formul",
         "mod_b_sifreli_y17.bilinen_metin_listesi", nullptr, nullptr, nullptr,
         nullptr, nullptr},
        {"bolumler", "malzelestirme_kurali_v468_0d", nullptr, nullptr, nullptr,
         nullptr, nullptr, nullptr},
        {"altin", "ikililer", "kabul_kurali", nullptr, nullptr, nullptr,
         nullptr, nullptr},
    };
    for (auto& satir : ZORUNLU) {
        const std::string dosya_adi = satir[0];
        const Dugum* d = dosya(dosya_adi);
        if (!d) throw KBHata("knowledge/" + dosya_adi + ".yaml yok");
        for (int i = 1; satir[i]; ++i) {
            try {
                d->mecbur(satir[i]);
            } catch (const KBHata& e) {
                throw KBHata(e.what());
            }
        }
    }
    // çapraz-tutarlılık: props baytı iki dosyada aynı olmalı
    const Dugum* i1 = dosya("imzalar");
    const Dugum* i2 = dosya("lzma");
    if (i1 && i2) {
        std::string p1 = i1->mecbur("lzma_props_bayt").metin;
        std::string p2 = i2->mecbur("format").mecbur("props_bayt").metin;
        if (p1 != p2)
            throw KBHata("props baytı tutarsız: imzalar=" + p1 + " lzma=" + p2);
    }
}

std::vector<size_t> KB::desen_ara(const Bytes& buf,
                                  const std::string& desen_hex) const {
    // '55 8b ec 83 ?? 0c 01 75' → (bayt, maske) dizisi; '??' = 1 joker bayt.
    // Ardışık '?? ?? ?? ??' grupları N joker bayt üretir (Python
    // split('??') semantiğinin birebir karşılığı — çoklu-joker deseni
    // exe_crt imzasında kullanılır: "e8 ?? ?? ?? ?? e9 ?? ?? ?? ?? cc cc").
    struct Parca { Bytes sabit; size_t ofset; };  // sabit koşu + desen içi ofseti
    std::vector<std::pair<bool, uint8_t>> kodlama;  // (sabit-mi, bayt)
    {
        std::string tok;
        std::string bosluklu = desen_hex + ' ';
        for (char c : bosluklu) {
            if (c == ' ' || c == '\t') {
                if (!tok.empty()) {
                    if (tok == "?" || tok == "??")
                        kodlama.emplace_back(false, 0);
                    else {
                        Bytes b = bayt_dizisi(tok);
                        if (b.empty()) throw KBHata("desen parçası çözülemedi: " + tok);
                        for (uint8_t x : b) kodlama.emplace_back(true, x);
                    }
                    tok.clear();
                }
            } else {
                tok += c;
            }
        }
    }
    if (kodlama.empty()) throw KBHata("desen boş");
    bool tumu_joker = true;
    for (auto& [sabit, _] : kodlama)
        if (sabit) { tumu_joker = false; break; }
    if (tumu_joker) throw KBHata("desen tamamen maskeli");

    size_t desen_uz = kodlama.size();
    // sabit koşular
    std::vector<Parca> parcalar;
    for (size_t i = 0; i < desen_uz;) {
        if (!kodlama[i].first) {
            ++i;
            continue;
        }
        size_t j = i;
        while (j < desen_uz && kodlama[j].first) ++j;
        Parca p;
        for (size_t t = i; t < j; ++t) p.sabit.push_back(kodlama[t].second);
        p.ofset = i;
        parcalar.push_back(std::move(p));
        i = j;
    }
    // en uzun sabit koşu = çapa
    size_t cadir_i = 0;
    for (size_t i = 1; i < parcalar.size(); ++i)
        if (parcalar[i].sabit.size() > parcalar[cadir_i].sabit.size()) cadir_i = i;
    const Parca& cadir = parcalar[cadir_i];

    std::vector<size_t> konumlar;
    int64_t k = ara(buf, cadir.sabit, 0);
    while (k >= 0) {
        int64_t baslangic = k - int64_t(cadir.ofset);
        if (baslangic >= 0 &&
            baslangic + int64_t(desen_uz) <= int64_t(buf.size())) {
            bool tamam = true;
            for (const auto& p : parcalar) {
                if (memcmp(buf.data() + baslangic + p.ofset, p.sabit.data(),
                           p.sabit.size()) != 0) {
                    tamam = false;
                    break;
                }
            }
            if (tamam) konumlar.push_back(size_t(baslangic));
        }
        k = ara(buf, cadir.sabit, k + 1);
    }
    return konumlar;
}

// ── JsonYaz ─────────────────────────────────────────────────────────────────
void JsonYaz::ekle(const std::string& anahtar, const std::string& deger) {
    if (!icerik_.empty()) icerik_ += ",\n";
    icerik_ += "  \"" + anahtar + "\": \"" + deger + "\"";
}

void JsonYaz::satir(const std::string& metin) {
    if (!icerik_.empty()) icerik_ += ",\n";
    icerik_ += "  " + metin;
}

std::string rapor_metni(const std::string& arac_surum,
                        const std::string& girdi_yolu,
                        const std::string& girdi_sha, uint64_t girdi_boyut,
                        const std::string& asama_ozeti) {
    std::string s;
    s += arac_surum + " — UNPACK RAPORU\n";
    s += "============================================================\n";
    s += "girdi      : " + girdi_yolu + "\n";
    s += "sha256     : " + girdi_sha + "\n";
    s += "boyut      : " + std::to_string(girdi_boyut) + " bayt\n";
    s += "\n" + asama_ozeti + "\n";
    return s;
}

}  // namespace vmp
