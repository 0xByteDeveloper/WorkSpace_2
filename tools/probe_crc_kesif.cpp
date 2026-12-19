// probe_crc_kesif2.cpp — G2 v2: kaynak-temelli seed geri-kazanımı.
// Detaylı kaynak gerekçesi için bkz. probe üst yorumu (önceki sürüm).
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

#include "vmp/analysis/tespit.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/loader_meta.hpp"
#include "vmp/unpack/lzma.hpp"

using namespace vmp;

// M(x) = rotl(x,7) ^ x = b → x çözümü (kernel {0, 0xFFFFFFFF}).
// 7 ile 32 aralarında asal → +7 döngüsü 32 adımda tüm bitleri dolaşır.
static bool gf2_coz(uint32_t b, uint32_t cozum[2]) {
    for (uint32_t baslangic = 0; baslangic <= 1; ++baslangic) {
        uint32_t x = baslangic;  // bit0 = başlangıç varsayımı
        int cur = 0;
        for (int adim = 0; adim < 32; ++adim) {
            int nxt = (cur + 7) % 32;
            uint32_t xb = ((b >> cur) & 1u) ^ ((x >> cur) & 1u);
            x = (x & ~(1u << nxt)) | (xb << nxt);
            cur = nxt;
        }
        if ((rol32(x, 7) ^ x) == b) {
            cozum[0] = x;
            cozum[1] = x ^ 0xFFFFFFFFu;
            return true;
        }
    }
    return false;
}

int main(int argc, char** argv) {
    if (argc < 4) {
        printf("kullanım: probe <kb-kok> <paketli> <altın-pe>\n");
        return 1;
    }
    KB kb = KB::yukle(std::string(argv[1]) + "/knowledge");
    auto pak = dosya_oku(argv[2]);
    auto altin = dosya_oku(argv[3]);
    if (!pak || !altin) { printf("dosya okunamadı\n"); return 1; }
    PE32 pe(*pak), pe_a(*altin);

    // sanal görüntü: ÖNCE ham bölümler (VA→raw eşlem), ÜSTÜNE akışlar
    LzmaDetay detay;
    auto akislar = lzma_asamasi(pe, kb, detay);
    uint32_t img_sonu = 0;
    for (auto& b : pe_a.bolumler)
        img_sonu = std::max(img_sonu, b.va + std::max(b.vsz, b.rsz));
    for (auto& b : pe.bolumler)
        img_sonu = std::max(img_sonu, b.va + std::max(b.vsz, b.rsz));
    std::vector<uint8_t> img(img_sonu, 0);
    std::vector<uint8_t> img_var(img_sonu, 0);
    // 1) ham bölümler (runtime/VM kodu burada yaşar — LZMA'lı DEĞİL)
    for (const auto& b : pe.bolumler) {
        if (b.rsz == 0) continue;
        for (uint32_t i = 0; i < b.rsz && b.va + i < img_sonu; ++i) {
            if (b.ham + i < pak->size()) {
                img[b.va + i] = (*pak)[b.ham + i];
                img_var[b.va + i] = 1;
            }
        }
    }
    // 2) LZMA akışları üstüne (özgün bölümler — çözülünce geçerli)
    for (auto& [dst, icerik] : akislar) {
        for (size_t i = 0; i < icerik.size() && dst + i < img_sonu; ++i) {
            img[dst + i] = icerik[i];
            img_var[dst + i] = 1;
        }
    }
    printf("sanal görüntü: %s · akış %zu\n", hex0x(img_sonu).c_str(),
           akislar.size());

    // tarama konumları: akışlar + ham bölüm aralıkları (tablo orada da olabilir)
    struct Tarama {
        const uint8_t* veri;
        size_t boyut;
        uint32_t dst_rva;  // konumun RVA karşılığı (kendi-CRC için)
        bool ham;
    };
    std::vector<Tarama> taramalar;
    for (auto& [dst, icerik] : akislar)
        taramalar.push_back({icerik.data(), icerik.size(), dst, false});
    for (const auto& b : pe.bolumler) {
        if (b.rsz >= 0x100 && b.ham + b.rsz <= pak->size())
            taramalar.push_back({pak->data() + b.ham, b.rsz, b.va, true});
    }

    // boyut hipotezleri: tam parça [3841,4096] (intel.cc:21447) + 12k (kendi-CRC)
    std::vector<uint32_t> boyutlar;
    for (uint32_t s = 3841; s <= 4096; ++s) boyutlar.push_back(s);
    for (uint32_t s = 12; s < 3841; s += 12) boyutlar.push_back(s);

    long long aday = 0, filtre1 = 0, hash_kontrol = 0, bulundu = 0;
    for (const auto& T : taramalar) {
        const uint8_t* veri = T.veri;
        const size_t boyut = T.boyut;
        const uint32_t dst = T.dst_rva;
        const bool ham = T.ham;
        (void)ham;
        for (size_t o = 0; o + 36 <= boyut; o += 4) {
            uint32_t s0, s1, s2;
            memcpy(&s0, veri + o, 4);
            memcpy(&s1, veri + o + 4, 4);
            memcpy(&s2, veri + o + 8, 4);
            if ((s0 | s1) == 0) continue;
            for (uint32_t boy : boyutlar) {
                // ── koz evrimi (kampanya 3.9.4, V525 kanıtlı):
                //    res=v^k · k' = rol7(k ^ v)
                {
                    uint32_t k1 = s1 ^ boy;
                    uint32_t seed = ((k1 >> 7) | (k1 << 25)) ^ s0;  // rotr7 ^ s0
                    uint32_t a0 = s0 ^ seed;
                    ++aday;
                    if (a0 != 0 && a0 < img_sonu && a0 + boy <= img_sonu &&
                        img_var[a0]) {
                        ++filtre1;
                        uint32_t k2 = rol32(k1 ^ s1, 7);
                        uint32_t h0 = s2 ^ k2;
                        ++hash_kontrol;
                        uint32_t crc = crc32_hesapla(img.data() + a0, boy);
                        int varyant = 0;
                        if (h0 == crc) varyant = 1;            // üçü-de-şifreli
                        else if (h0 == 0u - crc) varyant = 2;   // +negasyon
                        else if (s2 == 0u - crc) varyant = 3;   // hash-negasyon
                        else if (s2 == crc) varyant = 4;        // hash-açık
                        if (varyant) {
                            printf("BULUNDU (koz, v%d)! dst=%s konum=%s "
                                   "seed=%s boy=%s a0=%s %s\n",
                                   varyant, hex0x(dst).c_str(),
                                   hex0x(uint32_t(o)).c_str(),
                                   hex0x(seed).c_str(), hex0x(boy).c_str(),
                                   hex0x(a0).c_str(), ham ? "(ham-bölüm)" : "(akış)");
                            ++bulundu;
                            if (bulundu > 5) {
                                printf("... (ilk 6 gösterildi)\n");
                                printf("aday=%lld filtre=%lld hash=%lld\n",
                                       aday, filtre1, hash_kontrol);
                                return 0;
                            }
                        }
                    }
                }
                // ── 3.5.1 evrimi (crypto.h CRCValueCryptor):
                //    res=v^k · k' = rotl(k,7) ^ res
                {
                    uint32_t b_vec = (s1 ^ boy) ^ s0;
                    uint32_t cozum[2];
                    if (!gf2_coz(b_vec, cozum)) continue;
                    for (int c = 0; c < 2; ++c) {
                        uint32_t seed = cozum[c];
                        uint32_t a0 = s0 ^ seed;
                        ++aday;
                        if (a0 == 0 || a0 >= img_sonu ||
                            a0 + boy > img_sonu || !img_var[a0])
                            continue;
                        ++filtre1;
                        uint32_t k1 = rol32(seed, 7) ^ a0;
                        uint32_t k2 = rol32(k1, 7) ^ boy;
                        uint32_t h0 = s2 ^ k2;
                        ++hash_kontrol;
                        uint32_t crc = crc32_hesapla(img.data() + a0, boy);
                        int varyant = 0;
                        if (h0 == crc) varyant = 1;
                        else if (h0 == 0u - crc) varyant = 2;
                        else if (s2 == 0u - crc) varyant = 3;
                        else if (s2 == crc) varyant = 4;
                        if (varyant) {
                            printf("BULUNDU (351, v%d)! dst=%s konum=%s "
                                   "seed=%s boy=%s a0=%s\n",
                                   varyant, hex0x(dst).c_str(),
                                   hex0x(uint32_t(o)).c_str(),
                                   hex0x(seed).c_str(), hex0x(boy).c_str(),
                                   hex0x(a0).c_str(), ham ? "(ham-bölüm)" : "(akış)");
                            ++bulundu;
                            if (bulundu > 5) {
                                printf("... (ilk 6 gösterildi)\n");
                                printf("aday=%lld filtre=%lld hash=%lld\n",
                                       aday, filtre1, hash_kontrol);
                                return 0;
                            }
                        }
                    }
                }
            }
        }
    }
    printf("aday=%lld · a0-filtresi=%lld · hash-kontrol=%lld · bulunan=%lld\n",
           aday, filtre1, hash_kontrol, bulundu);
    if (!bulundu)
        printf("SONUÇ: bulunamadı — sonraki adımlar: kendi-CRC pencere "
               "kısıtı + tablo-hash çapası + loader-CRC varyantları\n");
    return bulundu ? 0 : 1;
}
