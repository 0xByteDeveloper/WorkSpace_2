// vmp/unpack/integrity.cpp — Δk + KozCRC uygulaması.
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/integrity.hpp"

#include <algorithm>

#include "vmp/unpack/lzma.hpp"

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


// ═════════════ Faz-2: GF(2) çözücü + G2 image-CRC keşfi ═════════════════════

bool gf2_rotl7_coz(uint32_t b, uint32_t cozum[2]) {
    // Denklem: rotl(x,7)[p] = x[(p-7) mod 32] → b[p] = x[(p-7)%32] ^ x[p]
    // → x[(cur-7)%32] = x[cur] ^ b[cur]  (bilinen bitten -7 yönünde yayılım;
    //   gcd(25,32)=1 → 32 adımda tüm bitler).
    // Faz-2 düzeltmesi: probe_crc_kesif'teki sürüm +7 yönünde YAYILIYOR ve
    // b'yi YANLIŞ endeksliyordu (0/1000 rastgele vektör çözüyordu — gizli
    // bug; G2 yalnız negatif bulgu ürettiği için hiç yakalanmamıştı).
    for (uint32_t baslangic = 0; baslangic <= 1; ++baslangic) {
        uint32_t x = baslangic;  // bit0 = başlangıç varsayımı
        int cur = 0;
        for (int adim = 0; adim < 32; ++adim) {
            int onceki = ((cur - 7) % 32 + 32) % 32;
            uint32_t xb = ((b >> cur) & 1u) ^ ((x >> cur) & 1u);
            x = (x & ~(1u << onceki)) | (xb << onceki);
            cur = onceki;
        }
        if ((rol32(x, 7) ^ x) == b) {
            cozum[0] = x;
            cozum[1] = x ^ 0xFFFFFFFFu;
            return true;
        }
    }
    return false;
}

std::vector<ImageCrcBuluntu> image_crc_tara(
    const std::vector<KesifTarama>& taramalar, const uint8_t* img,
    size_t img_uzunluk, const uint8_t* img_var) {
    std::vector<ImageCrcBuluntu> buluntular;
    // boyut hipotezleri: tam parça [3841,4096] (intel.cc:21447) + 12k
    std::vector<uint32_t> boyutlar;
    for (uint32_t s = 3841; s <= 4096; ++s) boyutlar.push_back(s);
    for (uint32_t s = 12; s < 3841; s += 12) boyutlar.push_back(s);

    for (const auto& T : taramalar) {
        for (size_t o = 0; o + 36 <= T.boyut; o += 4) {
            uint32_t s0, s1, s2;
            memcpy(&s0, T.veri + o, 4);
            memcpy(&s1, T.veri + o + 4, 4);
            memcpy(&s2, T.veri + o + 8, 4);
            if ((s0 | s1) == 0) continue;
            for (uint32_t boy : boyutlar) {
                // ── koz evrimi (kampanya 3.9.4, V525 kanıtlı):
                //    res=v^k · k' = rol7(k ^ v)
                {
                    uint32_t k1 = s1 ^ boy;
                    uint32_t seed = ((k1 >> 7) | (k1 << 25)) ^ s0;  // rotr7^s0
                    uint32_t a0 = s0 ^ seed;
                    if (a0 != 0 && a0 < img_uzunluk &&
                        uint64_t(a0) + boy <= img_uzunluk && img_var[a0]) {
                        uint32_t k2 = rol32(k1 ^ s1, 7);
                        uint32_t h0 = s2 ^ k2;
                        uint32_t crc = crc32_hesapla(img + a0, boy);
                        int varyant = 0;
                        if (h0 == crc) varyant = 1;
                        else if (h0 == 0u - crc) varyant = 2;
                        else if (s2 == 0u - crc) varyant = 3;
                        else if (s2 == crc) varyant = 4;
                        if (varyant) {
                            ImageCrcBuluntu b;
                            b.seed = seed;
                            b.tablo_konum = uint32_t(o);
                            b.dst_rva = T.dst_rva;
                            b.ham_bolum = T.ham;
                            b.adres = a0;
                            b.boyut = boy;
                            b.hash = s2;
                            b.varyant = varyant;
                            b.evrim = "koz";
                            buluntular.push_back(b);
                            if (buluntular.size() > 8) return buluntular;
                        }
                    }
                }
                // ── 3.5.1 evrimi (crypto.h CRCValueCryptor):
                //    res=v^k · k' = rotl(k,7) ^ res
                {
                    uint32_t b_vec = (s1 ^ boy) ^ s0;
                    uint32_t cozum[2];
                    if (!gf2_rotl7_coz(b_vec, cozum)) continue;
                    for (int c = 0; c < 2; ++c) {
                        uint32_t seed = cozum[c];
                        uint32_t a0 = s0 ^ seed;
                        if (a0 == 0 || a0 >= img_uzunluk ||
                            uint64_t(a0) + boy > img_uzunluk || !img_var[a0])
                            continue;
                        uint32_t k1 = rol32(seed, 7) ^ a0;
                        uint32_t k2 = rol32(k1, 7) ^ boy;
                        uint32_t h0 = s2 ^ k2;
                        uint32_t crc = crc32_hesapla(img + a0, boy);
                        int varyant = 0;
                        if (h0 == crc) varyant = 1;
                        else if (h0 == 0u - crc) varyant = 2;
                        else if (s2 == 0u - crc) varyant = 3;
                        else if (s2 == crc) varyant = 4;
                        if (varyant) {
                            ImageCrcBuluntu b;
                            b.seed = seed;
                            b.tablo_konum = uint32_t(o);
                            b.dst_rva = T.dst_rva;
                            b.ham_bolum = T.ham;
                            b.adres = a0;
                            b.boyut = boy;
                            b.hash = s2;
                            b.varyant = varyant;
                            b.evrim = "351";
                            buluntular.push_back(b);
                            if (buluntular.size() > 8) return buluntular;
                        }
                    }
                }
            }
        }
    }
    return buluntular;
}

std::vector<ImageCrcBuluntu> image_crc_kesif(const PE32& pe, const KB& kb,
                                             const Bytes& altin_veri) {
    // sanal görüntü: ÖNCE ham bölümler (VA→raw eşlem), ÜSTÜNE akışlar
    LzmaDetay detay;
    std::map<uint32_t, Bytes> akislar;
    try {
        akislar = lzma_asamasi(pe, kb, detay);
    } catch (const HataRaporu&) {
        akislar.clear();  // paketlenmemiş profil — ham bölümlerle devam
    }
    uint32_t img_sonu = 0;
    for (const auto& b : pe.bolumler)
        img_sonu = std::max(img_sonu, b.va + std::max(b.vsz, b.rsz));
    std::vector<uint8_t> img(img_sonu, 0);
    std::vector<uint8_t> img_var(img_sonu, 0);
    for (const auto& b : pe.bolumler) {
        if (b.rsz == 0 || b.ham >= pe.veri.size()) continue;
        for (uint32_t i = 0; i < b.rsz && b.va + i < img_sonu; ++i) {
            if (size_t(b.ham) + i < pe.veri.size()) {
                img[b.va + i] = pe.veri[b.ham + i];
                img_var[b.va + i] = 1;
            }
        }
    }
    for (auto& [dst, icerik] : akislar) {
        for (size_t i = 0; i < icerik.size() && size_t(dst) + i < img.size();
             ++i) {
            img[dst + i] = icerik[i];
            img_var[dst + i] = 1;
        }
    }
    // altın görüntü katkısı: çözülmemiş aralıklar orijinalden (isteğe bağlı;
    // bulgu doğrulaması yalnız img içindeki GEÇERLİ baytlarla yapılır)
    (void)altin_veri;
    // tarama konumları: akışlar + ham bölümler
    std::vector<KesifTarama> taramalar;
    for (auto& [dst, icerik] : akislar)
        taramalar.push_back({icerik.data(), icerik.size(), dst, false});
    for (const auto& b : pe.bolumler) {
        if (b.rsz >= 0x100 && size_t(b.ham) + b.rsz <= pe.veri.size())
            taramalar.push_back({pe.veri.data() + b.ham, b.rsz, b.va, true});
    }
    return image_crc_tara(taramalar, img.data(), img.size(), img_var.data());
}

}  // namespace vmp

