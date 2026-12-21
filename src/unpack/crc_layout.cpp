// vmp/unpack/crc_layout.cpp — Tier-A: CrcLayout keşfi (temiz-oda portu).
// Kaynak algoritma: KozCRC/src/CrcLayout.h (PE-çapalı keşif, geri-yürüyüş,
// awaitingImage). Teknik atıf: docs/TEMIZ_ODA_ATIFLARI.md.
#include "vmp/unpack/crc_layout.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/unpack/integrity.hpp"

namespace vmp {

uint32_t crc_rol7(uint32_t x) { return (x << 7) | (x >> 25); }

uint32_t crc_read32(const Bytes& b, size_t ofset) {
    uint32_t v = 0;
    if (ofset + 4 > b.size()) return 0;
    memcpy(&v, b.data() + ofset, 4);
    return v;
}

uint32_t crc32_reflected(const uint8_t* p, size_t n) {
    return vmp_crc32(p, n);  // integrity.cpp: init=0, xorout=~0
}

bool onceki_sarmal_anahtar(uint32_t cipher, uint32_t next, uint32_t& cozum) {
    // rotl7(k) ^ k = cipher ^ next → GF(2) çözümü (2 çözüm: k, ~k)
    uint32_t c[2] = {0, 0};
    if (!gf2_rotl7_coz(cipher ^ next, c)) return false;
    cozum = c[0];
    return true;
}

namespace {

/// Bölüm sayısı doğrulamaları (0 ya da >96 reddi; tablo sınırı).
bool bolum_sayisi_gecerli(uint16_t n) { return n != 0 && n <= 96; }
bool bolum_tablosu_sigar(uint16_t n, size_t kalan) {
    return size_t(n) * 40 <= kalan;
}

}  // namespace

bool pe_goruntuye_esle(const Bytes& ham, Bytes& goruntu,
                       size_t& checksum_ofset) {
    constexpr size_t BUTCE = 64 * 1024 * 1024;
    goruntu.clear();
    if (ham.size() < 0x40 || ham.size() > BUTCE) return false;
    uint32_t lfanew = 0;
    memcpy(&lfanew, ham.data() + 0x3C, 4);
    if (lfanew == 0 || lfanew > ham.size() || ham.size() - lfanew < 0x18 + 0xE0)
        return false;
    uint32_t sihirli = 0;
    memcpy(&sihirli, ham.data() + lfanew + 24, 2);
    const bool pe32plus = (sihirli == 0x20B);
    if (sihirli != 0x10B && !pe32plus) return false;
    uint16_t opt_boyut = 0, n_bolum = 0;
    memcpy(&opt_boyut, ham.data() + lfanew + 20, 2);
    memcpy(&n_bolum, ham.data() + lfanew + 6, 2);
    if (!bolum_sayisi_gecerli(n_bolum)) return false;
    if (opt_boyut < (pe32plus ? 0xF0 : 0xE0)) return false;
    // CheckSum her iki mimaride opt+64
    checksum_ofset = lfanew + 24 + 64;
    if (checksum_ofset <= 1 || checksum_ofset + 4 > lfanew + 24 + opt_boyut)
        return false;
    uint32_t size_of_image = 0, size_of_headers = 0;
    memcpy(&size_of_image, ham.data() + lfanew + 24 + 56, 4);
    memcpy(&size_of_headers, ham.data() + lfanew + 24 + 60, 4);
    if (!size_of_image || size_of_image > BUTCE ||
        size_of_headers > size_of_image || size_of_headers > ham.size())
        return false;
    const size_t bolum_tablosu = lfanew + 24 + opt_boyut;
    if (bolum_tablosu > ham.size() ||
        !bolum_tablosu_sigar(n_bolum, ham.size() - bolum_tablosu))
        return false;
    goruntu.resize(size_of_image);
    std::copy_n(ham.begin(), size_of_headers, goruntu.begin());
    for (uint16_t i = 0; i < n_bolum; ++i) {
        const size_t sh = bolum_tablosu + i * 40;
        uint32_t va = 0, rsz = 0, ham_ptr = 0, vsz = 0;
        memcpy(&vsz, ham.data() + sh + 8, 4);
        memcpy(&va, ham.data() + sh + 12, 4);
        memcpy(&rsz, ham.data() + sh + 16, 4);
        memcpy(&ham_ptr, ham.data() + sh + 20, 4);
        if (ham_ptr > ham.size() || rsz > ham.size() - ham_ptr ||
            va > goruntu.size() || rsz > goruntu.size() - va)
            return false;
        std::copy_n(ham.begin() + ham_ptr, rsz, goruntu.begin() + va);
    }
    return true;
}

CrcYerlesim crc_yerlesimi_kesfet(const Bytes& ham,
                                 bool izinli_disk_uyusmazlik,
                                 const Bytes* calisma_goruntusu,
                                 bool paketli_bekleyene_izin) {
    CrcYerlesim sonuc;
    Bytes goruntu;
    size_t checksum_ofset = 0;
    if (!pe_goruntuye_esle(ham, goruntu, checksum_ofset)) {
        sonuc.hata = "desteklenmeyen mimari ya da bozuk PE";
        return sonuc;
    }
    // mimari + bölüm tablosu bilgileri
    uint32_t lfanew = 0;
    memcpy(&lfanew, ham.data() + 0x3C, 4);
    uint32_t sihirli = 0;
    memcpy(&sihirli, ham.data() + lfanew + 24, 2);
    const bool pe32plus = (sihirli == 0x20B);
    uint16_t opt_boyut = 0, n_bolum = 0;
    memcpy(&opt_boyut, ham.data() + lfanew + 20, 2);
    memcpy(&n_bolum, ham.data() + lfanew + 6, 2);
    const size_t bolum_tablosu = lfanew + 24 + opt_boyut;
    // rsz=0 yürütülebilir bölüm → paketli (unpackEndRva)
    bool yurutulebilir_desteksiz = false;
    size_t unpack_end_rva = 0;
    for (uint16_t i = 0; i < n_bolum; ++i) {
        const size_t sh = bolum_tablosu + i * 40;
        uint32_t karakteristik = 0, va = 0, rsz = 0, vsz = 0;
        memcpy(&vsz, ham.data() + sh + 8, 4);
        memcpy(&va, ham.data() + sh + 12, 4);
        memcpy(&rsz, ham.data() + sh + 16, 4);
        memcpy(&karakteristik, ham.data() + sh + 36, 4);
        if ((karakteristik & 0x20000000) && !rsz && vsz) {
            yurutulebilir_desteksiz = true;
            unpack_end_rva = std::max(
                unpack_end_rva, size_t(va) + size_t(vsz) - 1);
        }
    }
    if (calisma_goruntusu) {
        if (calisma_goruntusu->size() != goruntu.size()) {
            sonuc.hata = "çalışma görüntüsü boyutu sabitlenmiş PE ile uyuşmuyor";
            return sonuc;
        }
        goruntu = *calisma_goruntusu;
    }
    // başlık kapsamları: {1, CheckSum-1) her zaman; PE32'de ek olarak
    // {CheckSum+4, SecurityDir) (yalnız ilki bulunamazsa denenir)
    struct BaslikKapsam {
        uint32_t start, length;
        bool takip_dogrula;
    };
    std::vector<BaslikKapsam> kapsamlar{{1, uint32_t(checksum_ofset - 1), false}};
    if (!pe32plus) {
        const size_t guvenlik_dizini = lfanew + 24 + 96 + 4 * 8;
        const uint32_t baslangic = uint32_t(checksum_ofset + 4);
        if (guvenlik_dizini <= baslangic || guvenlik_dizini > ham.size()) {
            sonuc.hata = "geçersiz PE32 başlık aralığı";
            return sonuc;
        }
        kapsamlar.push_back(
            {baslangic, uint32_t(guvenlik_dizini - baslangic), true});
    }
    size_t cephaneler = 0, disk_ham = 0;
    for (const auto& kapsam : kapsamlar) {
        const uint32_t baslik_crc =
            crc32_reflected(ham.data() + kapsam.start, kapsam.length);
        for (size_t i = 0; i + 12 <= ham.size(); ++i) {
            const auto seed = crc_read32(ham, i) ^ kapsam.start;
            const auto nxt = crc_rol7(seed) ^ kapsam.start;
            if ((crc_read32(ham, i + 4) ^ nxt) != kapsam.length) continue;
            if ((crc_read32(ham, i + 8) ^ crc_rol7(nxt) ^ kapsam.length) !=
                baslik_crc)
                continue;
            if (kapsam.takip_dogrula) {
                // bu kapsam image tablosunda da olabilir: takip eden kayıt
                // tam-ham-dosya CRC'si de doğrulanmalı
                if (i + 24 > ham.size()) continue;
                uint32_t sarmal =
                    crc_rol7(crc_rol7(nxt) ^ kapsam.length) ^ baslik_crc;
                uint32_t degerler[3] = {0, 0, 0};
                for (size_t f = 0; f < 3; ++f) {
                    degerler[f] = crc_read32(ham, i + 12 + f * 4) ^ sarmal;
                    sarmal = crc_rol7(sarmal) ^ degerler[f];
                }
                if (!degerler[1] || degerler[0] > ham.size() ||
                    degerler[1] > ham.size() - degerler[0] ||
                    crc32_reflected(ham.data() + degerler[0], degerler[1]) !=
                        degerler[2])
                    continue;
            }
            sonuc.seed = seed;
            disk_ham = i;
            ++cephaneler;
        }
        if (cephaneler) break;
    }
    if (cephaneler != 1) {
        sonuc.hata = "disk tablo çapası eksik ya da belirsiz";
        return sonuc;
    }

    // başlık kaydı tabloda herhangi bir yerde olabilir: sadece tam-kayıt
    // CRC eşleşmesiyle GERİ yürü
    size_t geri_kayit = 0;
    while (disk_ham >= 12) {
        if (++geri_kayit > 4096) {
            sonuc.hata = "disk tablo geri-keşif bütçesi aşıldı";
            return sonuc;
        }
        const size_t onceki = disk_ham - 12;
        uint32_t key2 = 0, onceki_seed = 0;
        size_t eslesme = 0;
        uint32_t cozumler[2] = {0, 0};
        if (gf2_rotl7_coz(crc_read32(ham, onceki + 8) ^ sonuc.seed,
                          cozumler)) {
            for (int kc = 0; kc < 2; ++kc) {
                const uint32_t k2 = kc ? ~cozumler[0] : cozumler[0];
                const uint32_t beklenen = crc_read32(ham, onceki + 8) ^ k2;
                uint32_t c1[2] = {0, 0};
                if (!gf2_rotl7_coz(crc_read32(ham, onceki + 4) ^ k2, c1))
                    continue;
                for (int k1i = 0; k1i < 2; ++k1i) {
                    const uint32_t k1 = k1i ? ~c1[0] : c1[0];
                    const uint32_t uzunluk = crc_read32(ham, onceki + 4) ^ k1;
                    if (!uzunluk || uzunluk > ham.size()) continue;
                    uint32_t c0[2] = {0, 0};
                    if (!gf2_rotl7_coz(crc_read32(ham, onceki) ^ k1, c0))
                        continue;
                    for (int k0i = 0; k0i < 2; ++k0i) {
                        const uint32_t k0 = k0i ? ~c0[0] : c0[0];
                        const uint32_t start = crc_read32(ham, onceki) ^ k0;
                        if (start > ham.size() ||
                            uzunluk > ham.size() - start ||
                            (!izinli_disk_uyusmazlik &&
                             crc32_reflected(ham.data() + start, uzunluk) !=
                                 beklenen))
                            continue;
                        onceki_seed = k0;
                        ++eslesme;
                    }
                }
            }
        }
        if (!eslesme) break;
        if (eslesme != 1) {
            sonuc.hata = "önceki disk kaydı belirsiz";
            return sonuc;
        }
        sonuc.seed = onceki_seed;
        disk_ham = onceki;
    }

    // kurtarılan tablo başlangıcından TÜM ilk kayıtları eşleştir
    const auto* capa = ham.data() + disk_ham;
    size_t disk_eslesme = 0;
    for (size_t i = 0; i + 12 <= goruntu.size(); ++i) {
        const uint32_t start = crc_read32(goruntu, i) ^ sonuc.seed;
        uint32_t k = crc_rol7(sonuc.seed) ^ start;
        const uint32_t uzunluk = crc_read32(goruntu, i + 4) ^ k;
        k = crc_rol7(k) ^ uzunluk;
        const uint32_t beklenen = crc_read32(goruntu, i + 8) ^ k;
        const bool disk = (memcmp(goruntu.data() + i, capa, 12) == 0);
        const Bytes& kaynak = disk ? ham : goruntu;
        if (!uzunluk || start > kaynak.size() ||
            uzunluk > kaynak.size() - start)
            continue;
        if (!(disk && izinli_disk_uyusmazlik) &&
            crc32_reflected(kaynak.data() + start, uzunluk) != beklenen)
            continue;
        CrcAralikTablosu tablo;
        tablo.rva = i;
        tablo.disk = disk;
        uint32_t sarmal = sonuc.seed;
        for (size_t ofset = i; ofset + 12 <= goruntu.size(); ofset += 12) {
            uint32_t degerler[3] = {0, 0, 0};
            for (size_t f = 0; f < 3; ++f) {
                degerler[f] = crc_read32(goruntu, ofset + f * 4) ^ sarmal;
                sarmal = crc_rol7(sarmal) ^ degerler[f];
            }
            if (!degerler[1] || degerler[0] > kaynak.size() ||
                degerler[1] > kaynak.size() - degerler[0])
                break;
            if (disk && !izinli_disk_uyusmazlik &&
                crc32_reflected(ham.data() + degerler[0], degerler[1]) !=
                    degerler[2])
                break;
            tablo.kayitlar.push_back(
                {degerler[0], degerler[1], degerler[2]});
        }
        if (!tablo.kayitlar.empty()) {
            if (disk) ++disk_eslesme;
            sonuc.tablolar.push_back(std::move(tablo));
        }
    }
    if (disk_eslesme == 1 && sonuc.tablolar.size() == 2 &&
        yurutulebilir_desteksiz && paketli_bekleyene_izin &&
        !calisma_goruntusu) {
        sonuc.awaiting_image = true;
        sonuc.unpack_end_rva = unpack_end_rva;
        return sonuc;
    }
    if (disk_eslesme != 1 || sonuc.tablolar.size() != 3) {
        // İzinli kipte (bütünlük envanteri: bozuk kayıt raporlama) kısmi
        // keşif KABUL edilir: çapa-kanıtlı disk tablosu bulunduysa (≥1)
        // tablolar tutulur — kayıtların eşleşme/uyuşmazlık durumu çağıran
        // tarafından BAĞIMSIZ yeniden-hesaplama ile raporlanır. Sıkı kipte
        // (izinli=false) tüm-ya-da-hiç denetimi aynen korunur.
        if (izinli_disk_uyusmazlik && disk_eslesme >= 1 &&
            !sonuc.tablolar.empty()) {
            sonuc.hata = "kısmi keşif (izinli kip): " +
                         std::to_string(sonuc.tablolar.size()) +
                         " tablo · disk eşleşme " +
                         std::to_string(disk_eslesme) +
                         " — bozuk/eksik kayıtlar raporlanmak üzere tutuldu";
            return sonuc;
        }
        sonuc.hata = "aralık tablo kümesi eksik ya da belirsiz (disk eşleşme=" +
                     std::to_string(disk_eslesme) + ", adaylar=";
        for (const auto& t : sonuc.tablolar)
            sonuc.hata += std::to_string(t.rva) + ":" +
                          std::to_string(t.kayitlar.size()) +
                          (t.disk ? "D " : "M ");
        sonuc.hata += ")";
        sonuc.tablolar.clear();
    }
    return sonuc;
}

}  // namespace vmp
