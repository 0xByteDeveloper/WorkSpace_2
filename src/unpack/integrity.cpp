// vmp/unpack/integrity.cpp — Δk + KozCRC uygulaması.
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/integrity.hpp"

#include <algorithm>
#include <set>

#include <cstring>

// (vmp_crc32 aşağıda)

namespace vmp {

std::vector<DeltaKBilgi> delta_k_tablosu() {
    return {
        {"MOB (metin2-mobware-v3.dll)", 0xf3faa6e0, 0x79d9bb98,
         "V493 k4: 128.102.513 talimat · REGPATCH @#128.066.700 · "
         "'File corrupted' HİÇ"},
        {"SING (Singularity_final.dll)", 0x8128c1fc, 0x0702c7c1,
         "V493 s4: 141M+ talimat · NtRaiseHardError HİÇ · "
         "post-el-sıkışma SEH-devamı"},
    };
}

uint32_t delta_k_hesapla(uint32_t ebx_olculen, uint32_t ebx_tasarim) {
    return ebx_olculen ^ ebx_tasarim;
}

// ── KozCRC ──────────────────────────────────────────────────────────────────

const KozOlcum& koz_olcum_v525() {
    static const KozOlcum o = {0x4236ed, 0x66d152a1, 0x120, 0x390fd4,
                               0x00946bfb, 0x2f089a8a};
    return o;
}

// ── VMProtect CrcLayout CRC'si ───────────────────────────────────────────────
uint32_t vmp_crc32(const uint8_t* p, size_t n) {
    // reflected CRC32 · init=0 · xorout=0xFFFFFFFF
    // (zlib crc32: init=0xFFFFFFFF · xorout=0xFFFFFFFF — yalnız init farkı)
    uint32_t c = 0;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return c ^ 0xFFFFFFFFu;
}

namespace {

// Kayıt biçimi (V525 ölçümünden türetilmiş): 12 bayt/kayıt
//   [uint32 ofset][uint32 boyut][uint32 sakli(sarmal-XOR'lu CRC)]
constexpr size_t KOZ_KAYIT_BOYUT = 12;
constexpr int KOZ_MAKS_KAYIT = 64;

uint32_t rol7(uint32_t x) { return rol32(x, 7); }

std::optional<uint32_t> tablo_ara(const Bytes& dosya, uint32_t seed,
                                  uint32_t& out_kayit_sayisi,
                                  std::vector<KozKayit>& out_kayitlar) {
    // PE-header çapası + geri-yürüyüş: seed'i içeren sarmal zincir
    // tablosunu bul. İpucu verilmişse oradan; yoksa kayıt#0 deseniyle tara.
    for (size_t t = 0x1000; t + KOZ_MAKS_KAYIT * KOZ_KAYIT_BOYUT < dosya.size();
         t += 4) {
        // geçerli kayıt dizisi mi? (artan ofset + makul boyutlar)
        std::vector<KozKayit> adaylar;
        bool gecerli = true;
        uint32_t onceki_ofset = 0;
        for (int i = 0; i < KOZ_MAKS_KAYIT; ++i) {
            size_t konum = t + size_t(i) * KOZ_KAYIT_BOYUT;
            uint32_t ofset, boyut, sakli;
            memcpy(&ofset, dosya.data() + konum, 4);
            memcpy(&boyut, dosya.data() + konum + 4, 4);
            memcpy(&sakli, dosya.data() + konum + 8, 4);
            if (ofset == 0 && boyut == 0) break;  // dizi sonu
            if (ofset < 0x40 || ofset >= dosya.size() ||
                boyut == 0 || ofset < onceki_ofset) {
                gecerli = false;
                break;
            }
            onceki_ofset = ofset;
            KozKayit k{ofset, boyut, sakli, 0};
            adaylar.push_back(k);
        }
        if (!gecerli || adaylar.size() < 3) continue;
        // sarmal zincir doğrulaması: kayıtların ÇOĞU eşleşmeli
        uint32_t k = seed;
        int eslesen = 0;
        for (auto& kayit : adaylar) {
            kayit.beklenen = kayit.sakli ^ k;
            uint32_t crc = (size_t(kayit.ofset) + kayit.boyut <= dosya.size())
                               ? vmp_crc32(dosya.data() + kayit.ofset,
                                           kayit.boyut)
                               : 0;
            if (kayit.beklenen == crc) ++eslesen;
            k = rol7(k ^ kayit.sakli);
        }
        if (eslesen >= int(adaylar.size()) - 1) {  // ≤1 bozuk (yamalı dosya)
            out_kayit_sayisi = uint32_t(adaylar.size());
            out_kayitlar = std::move(adaylar);
            return uint32_t(t);
        }
    }
    return std::nullopt;
}

}  // namespace

KozCRCRapor kozcrc_dogrula(const Bytes& dosya, uint32_t tablo_ofset_hint,
                           uint32_t seed_hint) {
    KozCRCRapor r;
    uint32_t seed = seed_hint ? seed_hint : koz_olcum_v525().seed;
    r.seed = seed;

    std::vector<KozKayit> kayitlar;
    uint32_t kayit_sayisi = 0;
    std::optional<uint32_t> tablo;
    if (tablo_ofset_hint) {
        // ipucu: doğrudan çöz (kayıt geçerliliği: ilk GEÇERSİZ kayıtta dur)
        tablo = tablo_ofset_hint;
        uint32_t onceki_ofset = 0;
        for (int i = 0; i < KOZ_MAKS_KAYIT; ++i) {
            size_t konum = size_t(*tablo) + size_t(i) * KOZ_KAYIT_BOYUT;
            if (konum + KOZ_KAYIT_BOYUT > dosya.size()) break;
            KozKayit k;
            memcpy(&k.ofset, dosya.data() + konum, 4);
            memcpy(&k.boyut, dosya.data() + konum + 4, 4);
            memcpy(&k.sakli, dosya.data() + konum + 8, 4);
            if (k.ofset == 0 && k.boyut == 0) break;  // dizi sonu
            if (k.ofset < 0x40 || size_t(k.ofset) >= dosya.size() ||
                k.boyut == 0 || size_t(k.ofset) + k.boyut > dosya.size() ||
                k.ofset < onceki_ofset)
                break;  // geçersiz kayıt → dizi bitti
            onceki_ofset = k.ofset;
            kayitlar.push_back(k);
        }
    } else {
        tablo = tablo_ara(dosya, seed, kayit_sayisi, kayitlar);
    }
    if (!tablo || kayitlar.empty()) {
        r.notlar = "disk-CRC tablosu bulunamadı (seed " + hex0x(seed) + ")";
        return r;
    }
    r.tablo_bulundu = true;
    r.tablo_ofset = *tablo;
    r.toplam = int(kayitlar.size());

    uint32_t k = seed;
    for (size_t i = 0; i < kayitlar.size(); ++i) {
        auto& kayit = kayitlar[i];
        kayit.beklenen = kayit.sakli ^ k;
        uint32_t crc = (size_t(kayit.ofset) + kayit.boyut <= dosya.size())
                           ? vmp_crc32(dosya.data() + kayit.ofset,
                                       kayit.boyut)
                           : 0;
        bool eslesti = kayit.beklenen == crc;
        r.eslesme.push_back(eslesti ? 1 : 0);
        if (eslesti) ++r.eslesen;
        k = rol7(k ^ kayit.sakli);
    }
    r.kayitlar = kayitlar;  // beklenen değerler dolduktan sonra
    r.notlar = "CrcLayout.h (ROL7 sarmal-anahtar) · V525 statik port · " +
               std::to_string(r.eslesen) + "/" + std::to_string(r.toplam) +
               " kayıt";
    return r;
}

std::pair<Bytes, KozCRCRapor> kozcrc_yeniden_kodla(const Bytes& dosya,
                                                   uint32_t tablo_ofset,
                                                   uint32_t seed) {
    auto once = kozcrc_dogrula(dosya, tablo_ofset, seed);
    Bytes yeni = dosya;
    KozCRCRapor rapor;
    rapor.tablo_ofset = tablo_ofset;
    rapor.seed = seed;
    rapor.tablo_bulundu = once.tablo_bulundu;

    uint32_t k = seed;
    int i = 0;
    for (const auto& kayit : once.kayitlar) {
        // güncel içerikten CRC hesapla (CrcLayout değişkeni)
        uint32_t crc = (size_t(kayit.ofset) + kayit.boyut <= yeni.size())
                           ? vmp_crc32(yeni.data() + kayit.ofset, kayit.boyut)
                           : 0;
        uint32_t yeni_sakli = crc ^ k;
        // tabloya yaz (tablo bölgesinin kendisi CRC kapsamı dışında)
        size_t konum = size_t(tablo_ofset) + size_t(i) * KOZ_KAYIT_BOYUT;
        if (konum + KOZ_KAYIT_BOYUT > yeni.size()) break;
        memcpy(yeni.data() + konum + 8, &yeni_sakli, 4);
        KozKayit yeni_kayit = kayit;
        yeni_kayit.sakli = yeni_sakli;
        yeni_kayit.beklenen = crc;
        rapor.kayitlar.push_back(yeni_kayit);
        rapor.eslesme.push_back(1);
        ++rapor.eslesen;
        ++rapor.toplam;
        k = rol7(k ^ yeni_sakli);
        ++i;
    }
    rapor.notlar = "yeniden-kodlama: " + std::to_string(rapor.eslesen) + "/" +
                   std::to_string(rapor.toplam) + " kayıt yeni sarmal zincirle";
    // ileri-yürüyüş doğrulaması (V525 disiplini)
    auto teyit = kozcrc_dogrula(yeni, tablo_ofset, seed);
    rapor.notlar += " · ileri-yürüyüş teyidi: " +
                    std::to_string(teyit.eslesen) + "/" +
                    std::to_string(teyit.toplam);
    return {std::move(yeni), std::move(rapor)};
}

KozGozlem kozcrc_gozlem_v525(const Bytes& v524, const Bytes& v525) {
    KozGozlem g;
    const KozOlcum& o = koz_olcum_v525();
    g.v524_kayit0_crc =
        (size_t(o.kayit0_ofset) + o.kayit0_boyut <= v524.size())
            ? vmp_crc32(v524.data() + o.kayit0_ofset, o.kayit0_boyut)
            : 0;
    g.v524_kapi_bozuk = (g.v524_kayit0_crc != o.kayit0_crc_orijinal);
    // fark penceresi
    size_t ortak = std::min(v524.size(), v525.size());
    int64_t ilk = -1, son = -1;
    for (size_t i = 0; i < ortak; ++i) {
        if (v524[i] != v525[i]) {
            if (ilk < 0) ilk = int64_t(i);
            son = int64_t(i);
            ++g.fark_bayt;
        }
    }
    g.fark_ilk = uint32_t(ilk < 0 ? 0 : ilk);
    g.fark_son = uint32_t(son < 0 ? 0 : son);
    // değişen dword'lar: δ-döndürme özelliği (ROL7 zincir kanıtı)
    const uint32_t delta = o.kayit0_crc_orijinal ^ o.kayit0_crc_yamali;
    std::set<uint32_t> rols;
    for (int k = 0; k < 32; ++k)
        rols.insert(rol32(delta, unsigned(k)));
    g.hepsi_delta_rotasyonu = true;
    for (uint32_t of = o.tablo_ofset + 8; of + 4 <= o.tablo_ofset + 8 + 40;
         of += 4) {
        if (of + 4 > ortak) break;
        uint32_t a, b;
        memcpy(&a, v524.data() + of, 4);
        memcpy(&b, v525.data() + of, 4);
        if (a == b) continue;
        ++g.degisen_dword;
        if (!rols.count(a ^ b)) g.hepsi_delta_rotasyonu = false;
    }
    g.notlar = "V525 çapraz-kanıt: kayıt#0 vmp_crc32(orijinal)=0x00946bfb · "
               "vmp_crc32(yamalı)=0x2f089a8a · 40-bayt pencere · "
               "ROL7 zincir (δ-döndürmeleri)";
    return g;
}

}  // namespace vmp
