// vmp/core/miniyaml.cpp — kb.py::_yorum_kes/_skaler/_blok çevirisi.
#include "vmp/core/hexutil.hpp"
#include "vmp/core/miniyaml.hpp"

#include <cctype>
#include <fstream>

namespace vmp {

namespace {

std::string yorum_kes(const std::string& satir) {
    bool tirnak = false;
    for (size_t i = 0; i < satir.size(); ++i) {
        char k = satir[i];
        if (k == '"') tirnak = !tirnak;
        else if (k == '#' && !tirnak) return satir.substr(0, i);
    }
    return satir;
}

void skaler_ata(Dugum& d, const std::string& metin) {
    std::string m = metin;
    // baş/son boşluk kes
    size_t a = m.find_first_not_of(" \t");
    size_t b = m.find_last_not_of(" \t");
    m = (a == std::string::npos) ? "" : m.substr(a, b - a + 1);
    d.tur = Dugum::Tur::Skaler;
    d.tamsayi = false;
    d.sayi = 0;
    if (m.size() >= 2 && m.front() == '"' && m.back() == '"') {
        d.metin = m.substr(1, m.size() - 2);
        return;
    }
    // tamsayı mı?
    bool tam = !m.empty();
    size_t i = 0;
    if (m[0] == '-' && m.size() > 1) i = 1;
    for (; i < m.size(); ++i)
        if (!std::isdigit(unsigned(m[i]))) { tam = false; break; }
    if (tam && !m.empty() && m != "-") {
        d.tamsayi = true;
        d.sayi = std::stoll(m);
    }
    d.metin = m;
}

struct Satir {
    int girinti;
    std::string icerik;
};

Dugum blok_coz(const std::vector<Satir>& satirlar, size_t& i, int girinti) {
    Dugum sonuc;
    sonuc.tur = Dugum::Tur::Sozluk;
    while (i < satirlar.size()) {
        const Satir& s = satirlar[i];
        if (s.girinti < girinti) break;
        if (s.girinti > girinti)
            throw KBHata("girinti sıçraması: '" + s.icerik + "'");
        size_t iki = s.icerik.find(':');
        if (iki == std::string::npos)
            throw KBHata("anahtar yok: '" + s.icerik + "'");
        std::string anahtar = s.icerik.substr(0, iki);
        std::string deger = s.icerik.substr(iki + 1);
        // baş/son boşluk
        {
            size_t a = deger.find_first_not_of(" \t");
            if (a != std::string::npos) {
                size_t b = deger.find_last_not_of(" \t");
                deger = deger.substr(a, b - a + 1);
            } else {
                deger = "";
            }
            a = anahtar.find_first_not_of(" \t");
            size_t b = anahtar.find_last_not_of(" \t");
            anahtar = anahtar.substr(a, b - a + 1);
        }
        if (!deger.empty()) {
            Dugum d;
            skaler_ata(d, deger);
            if (sonuc.sozluk.count(anahtar) == 0) sonuc.siralama.push_back(anahtar);
            sonuc.sozluk[anahtar] = std::move(d);
            ++i;
            continue;
        }
        // boş değer: alt sözlük mü liste mi?
        if (i + 1 < satirlar.size() && satirlar[i + 1].girinti > s.girinti) {
            if (satirlar[i + 1].icerik.rfind("- ", 0) == 0) {
                Dugum liste;
                liste.tur = Dugum::Tur::Liste;
                size_t j = i + 1;
                while (j < satirlar.size() && satirlar[j].girinti > s.girinti &&
                       satirlar[j].icerik.rfind("- ", 0) == 0) {
                    Dugum oge;
                    skaler_ata(oge, satirlar[j].icerik.substr(2));
                    liste.liste.push_back(std::move(oge));
                    ++j;
                }
                if (sonuc.sozluk.count(anahtar) == 0) sonuc.siralama.push_back(anahtar);
                sonuc.sozluk[anahtar] = std::move(liste);
                i = j;
            } else {
                size_t j = i + 1;
                Dugum alt = blok_coz(satirlar, j, satirlar[i + 1].girinti);
                if (sonuc.sozluk.count(anahtar) == 0) sonuc.siralama.push_back(anahtar);
                sonuc.sozluk[anahtar] = std::move(alt);
                i = j;
            }
        } else {
            Dugum bos;
            if (sonuc.sozluk.count(anahtar) == 0) sonuc.siralama.push_back(anahtar);
            sonuc.sozluk[anahtar] = std::move(bos);
            ++i;
        }
    }
    return sonuc;
}

}  // namespace

const Dugum& Dugum::mecbur(const std::string& yol) const {
    const Dugum* d = this;
    size_t bas = 0;
    while (true) {
        size_t nokta = yol.find('.', bas);
        std::string parca = yol.substr(bas, nokta == std::string::npos
                                               ? std::string::npos : nokta - bas);
        d = d->al(parca);
        if (!d) throw KBHata("KB alanı eksik: " + yol);
        if (nokta == std::string::npos) return *d;
        bas = nokta + 1;
    }
}

Dugum yaml_oku(const std::string& yol) {
    std::ifstream f(yol);
    if (!f) throw KBHata("dosya açılamadı: " + yol);
    std::vector<Satir> satirlar;
    std::string ham;
    while (std::getline(f, ham)) {
        if (!ham.empty() && ham.back() == '\r') ham.pop_back();
        std::string satir = yorum_kes(ham);
        // tamamen boş mu?
        bool bos = true;
        for (char c : satir)
            if (!std::isspace(unsigned(c))) { bos = false; break; }
        if (bos) continue;
        int girinti = 0;
        while (girinti < int(satir.size()) && satir[girinti] == ' ') ++girinti;
        size_t a = satir.find_first_not_of(" \t");
        size_t b = satir.find_last_not_of(" \t");
        satirlar.push_back({girinti, satir.substr(a, b - a + 1)});
    }
    if (satirlar.empty()) {
        Dugum bos;
        bos.tur = Dugum::Tur::Sozluk;
        return bos;
    }
    size_t i = 0;
    return blok_coz(satirlar, i, satirlar[0].girinti);
}

}  // namespace vmp
