// vmp/analysis/string_evrensel.cpp — Tier-SSS: evrensel string motoru.
#include "vmp/analysis/string_evrensel.hpp"

#include <algorithm>
#include <numeric>
#include <cstring>

namespace vmp {

// ── otomatik CYCLE keşfi ─────────────────────────────────────────────────────

CycleKesif cycle_kesfet(const Bytes& bolge, uint32_t bolge_va) {
    CycleKesif en_iyi;
    // null konumlarını topla: [01][xx 00] başlıklı havuz girdileri
    // (V481 modeli: başlık(3) + şifreli metin + null). Null konumu VA'sı
    // = girdi_va + 3 + uzunluk — başlıktaki uzunluk bilinmediği için
    // tarama: her [01] başlığından sonraki İLK SIFIR OLMAYAN dizinin
    // bittiği yer = ilk 0x00-öncesi değil; DOĞRUDAN yaklaşım: bölgedeki
    // her 0x00 baytı bir null adayıdır (faz kanıtı zayıf ama çok sayıda).
    //
    // Daha güçlü kanıt: [01][xx 00] başlığı → girdinin uzunluğu xx'te
    // taşınır (V481: uint16 uzunluk). başlık + uzunluk + null → kesin faz.
    struct NullKanit {
        uint32_t va;
        uint8_t deger;
    };
    std::vector<NullKanit> kanitlar;
    for (size_t i = 0; i + 3 < bolge.size(); ++i) {
        if (bolge[i] != 0x01) continue;
        uint16_t uzunluk = 0;
        memcpy(&uzunluk, bolge.data() + i + 1, 2);
        if (uzunluk == 0 || uzunluk > 4096) continue;
        const size_t null_konum = i + 3 + size_t(uzunluk);
        if (null_konum >= bolge.size()) continue;
        // şifreli metin null'u: bayt ≠ 0 olabilir (CYCLE fazı) —
        // ama S(0)=0 ⇒ bayt = CYCLE[VA % P]
        kanitlar.push_back({bolge_va + uint32_t(null_konum),
                            bolge[null_konum]});
        // bir sonraki [01] başlığına atla (girdi girişimleri üst üste
        // binmesin — kayan pencereyle ilerle)
    }
    if (kanitlar.size() < 4) {
        en_iyi.notlar =
            "yetersiz [01][uzunluk] null kanıtı (" +
            std::to_string(kanitlar.size()) + " < 4) — CYCLE keşfi yok";
        return en_iyi;
    }
    // her periyot için faz tutarlılığı
    for (unsigned P : {4u, 8u, 16u, 32u}) {
        std::map<unsigned, std::map<uint8_t, int>> faz_oylar;
        for (const auto& k : kanitlar) ++faz_oylar[k.va % P][k.deger];
        int tutarli = 0, toplam = 0;
        std::vector<uint8_t> anahtar(P, 0);
        std::map<unsigned, int> faz_sayac;
        for (const auto& [faz, oylar] : faz_oylar) {
            int en_cok = 0;
            uint8_t deger = 0;
            for (const auto& [d, o] : oylar)
                if (o > en_cok) {
                    en_cok = o;
                    deger = d;
                }
            const int faz_toplam = std::accumulate(
                oylar.begin(), oylar.end(), 0,
                [](int a, const auto& p) { return a + p.second; });
            tutarli += en_cok;
            toplam += faz_toplam;
            anahtar[faz] = deger;
            faz_sayac[faz] = faz_toplam;
        }
        if (!toplam) continue;
        const double guven = double(tutarli) / double(toplam);
        // kabul: tüm fazlar temsil edilsin + yüksek tutarlılık
        const bool tum_fazlar = faz_oylar.size() == P;
        if (tum_fazlar && guven >= 0.85 &&
            (!en_iyi.bulundu || guven > en_iyi.guven)) {
            en_iyi.bulundu = true;
            en_iyi.periyot = P;
            en_iyi.anahtar = anahtar;
            en_iyi.faz_kanit = toplam;
            en_iyi.guven = guven;
            en_iyi.faz_sayac = faz_sayac;
            en_iyi.notlar = "P=" + std::to_string(P) + " · " +
                            std::to_string(toplam) + " null kanıtı · " +
                            "tutarlılık %" + std::to_string(int(guven * 100));
        }
    }
    if (!en_iyi.bulundu)
        en_iyi.notlar = "faz tutarlılığı eşiği tutturulamadı (kanıt " +
                        std::to_string(kanitlar.size()) + ")";
    return en_iyi;
}

std::string cycle_coz_va(const Bytes& dll, uint32_t kaynak_va,
                         const CycleKesif& kesif, uint32_t va,
                         size_t uzunluk) {
    (void)kaynak_va;
    std::string out;
    if (!kesif.bulundu || kesif.anahtar.empty()) return out;
    const size_t bas = size_t(va) > size_t(kaynak_va)
                           ? size_t(va - kaynak_va)
                           : 0;
    if (bas >= dll.size()) return out;
    const size_t n = std::min(uzunluk, dll.size() - bas);
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const uint8_t sv = dll[bas + i] ^
                           kesif.anahtar[(va + uint32_t(i)) % kesif.periyot];
        out += (sv >= 32 && sv < 127) ? char(sv) : '~';
    }
    return out;
}

// ── STRING_DIRECTORY şema taraması ───────────────────────────────────────────

StringDizinSonuc string_dizin_tara(const Bytes& bolge, uint32_t bolge_va,
                                   uint32_t maks_girdi) {
    (void)bolge_va;
    StringDizinSonuc sonuc;
    // yapı: [NumberOfEntries ^ K][{Id,OffsetToData,Size} ^ K]×n · Id sıralı
    // Tarama: her 4-bayt hizalı konumda, n ∈ [1, maks] için K türet ve
    // TÜM girdileri doğrula (Id artan · ofset/boyut bölge içinde).
    for (size_t i = 0; i + 4 + 12 <= bolge.size(); i += 4) {
        uint32_t sakli_n = 0;
        memcpy(&sakli_n, bolge.data() + i, 4);
        const size_t bolge_son = bolge.size();
        for (uint32_t n = 1; n <= maks_girdi; ++n) {
            // bölge sığması
            if (i + 4 + size_t(n) * 12 > bolge_son) break;
            const uint32_t K = sakli_n ^ n;
            // girdileri doğrula
            bool gecerli = true;
            uint32_t onceki_id = 0;
            std::vector<StringDizinGirdi> girdiler;
            girdiler.reserve(n);
            for (uint32_t j = 0; j < n && gecerli; ++j) {
                uint32_t alanlar[3] = {0, 0, 0};
                memcpy(alanlar, bolge.data() + i + 4 + size_t(j) * 12, 12);
                StringDizinGirdi g;
                g.id = alanlar[0] ^ K;
                g.veri_ofset = alanlar[1] ^ K;
                g.boyut = alanlar[2] ^ K;
                // Id kesin artan (binary search şartı)
                if (j && g.id <= onceki_id) gecerli = false;
                // ofset/boyut bölge içinde
                if (g.veri_ofset >= bolge_son) gecerli = false;
                if (g.boyut == 0 || g.boyut > 0x10000) gecerli = false;
                if (size_t(g.veri_ofset) + g.boyut > bolge_son) gecerli = false;
                // Id'ler RVA-tarzı — aşırı büyük değerler elenir
                if (g.id > 0x7FFFFFFFu) gecerli = false;
                if (gecerli) {
                    onceki_id = g.id;
                    girdiler.push_back(g);
                }
            }
            if (!gecerli || girdiler.size() != n || n < 2) continue;
            // güçlü yapısal kanıt: string verisi girdi dizisinin HEMEN
            // arkasından başlar (şema: data_ + 4 + 12n) — küçük hizalama
            // payı dışındaki boşluk sahte eşleşmeleri eler
            {
                uint32_t min_ofset = 0xFFFFFFFFu;
                for (const auto& g : girdiler)
                    min_ofset = std::min(min_ofset, g.veri_ofset);
                const uint32_t dizin_son = uint32_t(i) + 4 + n * 12;
                if (min_ofset < dizin_son || min_ofset > dizin_son + 8)
                    continue;
                // bindirme-yasak + bitişik kiremitleme: girdiler ofsete göre
                // sıralanınca üst üste binme OLMAZ ve kiremitler arasında
                // ≤8 bayt boşluk kalır (sahte XOR çözümleri elenir)
                std::vector<StringDizinGirdi> sirali = girdiler;
                std::sort(sirali.begin(), sirali.end(),
                          [](const StringDizinGirdi& a,
                             const StringDizinGirdi& b) {
                              return a.veri_ofset < b.veri_ofset;
                          });
                bool kiremit_gecerli = true;
                for (size_t j = 1; j < sirali.size(); ++j) {
                    const uint32_t onceki_son =
                        sirali[j - 1].veri_ofset + sirali[j - 1].boyut;
                    if (sirali[j].veri_ofset < onceki_son ||
                        sirali[j].veri_ofset > onceki_son + 8) {
                        kiremit_gecerli = false;
                        break;
                    }
                }
                if (!kiremit_gecerli) continue;
            }
            // kabul: ilk eşleşen (dizin başlangıcı öncelikli)
            sonuc.bulundu = true;
            sonuc.bolge_ofset = uint32_t(i);
            sonuc.anahtar = K;
            sonuc.girdi_sayisi = n;
            sonuc.girdiler = std::move(girdiler);
            sonuc.notlar = "STRING_DIRECTORY @" + std::to_string(i) +
                           " · K=0x" + [=] {
                               char b[16];
                               snprintf(b, sizeof(b), "%x", K);
                               return std::string(b);
                           }() +
                           " · " + std::to_string(n) + " girdi";
            return sonuc;
        }
    }
    sonuc.notlar = "STRING_DIRECTORY şeması bulunamadı (bölge " +
                   std::to_string(bolge.size()) + " bayt)";
    return sonuc;
}

std::vector<std::pair<uint32_t, std::string>> string_dizin_icerik(
    const Bytes& bolge, const StringDizinSonuc& dizin) {
    std::vector<std::pair<uint32_t, std::string>> out;
    if (!dizin.bulundu) return out;
    for (const auto& g : dizin.girdiler) {
        if (size_t(g.veri_ofset) + g.boyut > bolge.size()) continue;
        std::string metin(reinterpret_cast<const char*>(
                              bolge.data() + g.veri_ofset),
                          g.boyut);
        out.push_back({g.id, std::move(metin)});
    }
    return out;
}

}  // namespace vmp
