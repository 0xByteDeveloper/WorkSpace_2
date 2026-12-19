// vmp/unpack/integrity.hpp — Bütünlük katmanı: Δk imza düzeltmesi + KozCRC
// disk-CRC tablosu yeniden-kodlaması.
//
// Δk (V484/V414/V493): VMProtect 3.9.4 verdict penceresinde EBX yazmacı,
// dosyanın yama-pürüzü kadar "anahtar evrimi"nde sapar. Çözüm: verdict
// anında EBX ^= Δk yazarak cmp'yi DOĞAL geçirmek.
//   MOB  : EBX 0xf3faa6e0 → 0x79d9bb98 (tasarım anahtarı) — 128M talimat
//          Unicorn koşusunda "File corrupted" HİÇ (V493 k4).
//   SING : EBX 0x8128c1fc → 0x0702c7c1 — NtRaiseHardError HİÇ (V493 s4).
//
// KozCRC (V525): loader'ın disk-CRC tablosu (CrcLayout.h algoritması —
// ROL7 sarmal-anahtarlı XOR kayıtları). Yama sonrası tablo yeniden
// kodlanır: kayıt#0 beklenen CRC'si yeniden hesaplanır + sarmal zincir
// yeniden yazılır (V524→V525: 40 bayt @0x4236f5, 4/4 kayıt eşleşti).
#pragma once
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

// ── Δk sabitleri (V493 kanıt koşularından) ──────────────────────────────────
struct DeltaKBilgi {
    std::string ornek;
    uint32_t ebx_ilk = 0;       // verdict öncesi ölçülen
    uint32_t ebx_tasarim = 0;   // tasarım anahtarı (hedef)
    uint32_t delta_k() const { return ebx_ilk ^ ebx_tasarim; }
    std::string kanit;
};

/// Bilinen Δk değerleri (MOB / SING).
std::vector<DeltaKBilgi> delta_k_tablosu();

/// Δk hesaplayıcı: ölçülen EBX + tasarım anahtarından Δk üret.
uint32_t delta_k_hesapla(uint32_t ebx_olculen, uint32_t ebx_tasarim);

// ── KozCRC: disk-CRC tablosu ────────────────────────────────────────────────
struct KozKayit {
    uint32_t ofset = 0;    // dosya içi başlangıç
    uint32_t boyut = 0;    // kapsam uzunluğu
    uint32_t sakli = 0;    // tabloda sakılı (sarmal-XOR'lu) değer
    uint32_t beklenen = 0; // çözülen (sakli ^ k) — dosya CRC'si olmalı
};

struct KozCRCRapor {
    uint32_t tablo_ofset = 0;
    uint32_t seed = 0;
    std::vector<KozKayit> kayitlar;
    std::vector<int> eslesme;      // kayıt başına: 1 eşleşti, 0 BOZUK
    int eslesen = 0;
    int toplam = 0;
    bool tablo_bulundu = false;
    std::string notlar;
};

/// Disk-CRC tablosunu bul ve doğrula (V525 keşfi: tablo TEK kopya).
/// ROL7 sarmal-anahtar zinciri: k0 = seed; sakli = crc ^ k;
/// k' = ROL(k, 7) ^ sakli.  (Yeniden-kodlamada aynı zincir yazılır.)
KozCRCRapor kozcrc_dogrula(const Bytes& dosya, uint32_t tablo_ofset_hint = 0,
                           uint32_t seed_hint = 0);

/// Yama sonrası tabloyu yeniden kodla: kayıt CRC'lerini güncel içerikten
/// hesapla + sarmal zinciri yeniden yaz → (yeni_dosya, rapor).
std::pair<Bytes, KozCRCRapor> kozcrc_yeniden_kodla(const Bytes& dosya,
                                                   uint32_t tablo_ofset,
                                                   uint32_t seed);

/// Bilinen loader ölçümleri (V525): tablo 0x4236ed · seed 0x66d152a1 ·
/// kayıt#0 [0x120, +0x390fd4) crc=0x00946bfb.
struct KozOlcum {
    uint32_t tablo_ofset;
    uint32_t seed;
    uint32_t kayit0_ofset;
    uint32_t kayit0_boyut;
    uint32_t kayit0_crc_orijinal;
    uint32_t kayit0_crc_yamali;  // V523/V524 yamaları sonrası
};
const KozOlcum& koz_olcum_v525();

/// VMProtect CrcLayout CRC'si: reflected CRC32 · init=0 · xorout=0xFFFFFFFF.
/// (V525 çapraz-kanıt: ORIGINAL → 0x00946bfb · V524-yamalı → 0x2f089a8a)
uint32_t vmp_crc32(const uint8_t* p, size_t n);
inline uint32_t vmp_crc32(const Bytes& b) { return vmp_crc32(b.data(), b.size()); }

/// V524/V525 gözlem doğrulaması (gerçek kanıt — koz_crc_kesif.py kayboldu,
/// çıktıları bu fonksiyonla bağımsız yeniden üretilir):
///   · kayıt#0 bölgesinin vmp_crc32'si (yamalı içerik → 0x2f089a8a)
///   · V524: tablo beklentisi (0x00946bfb) ≠ içerik → kapı BOZUK (negatif test)
///   · V525: 40-bayt yeniden-kodlama penceresi [0x4236f5, 0x423725)
///   · tüm değişen dword'lar δ=0x2f9cf171'in bit-döndürmeleri (ROL7 zincir kanıtı)
struct KozGozlem {
    uint32_t v524_kayit0_crc = 0;       // ölçülen
    int fark_bayt = 0;                  // V524 vs V525 (40 olmalı)
    uint32_t fark_ilk = 0, fark_son = 0;
    int degisen_dword = 0;              // 10
    bool hepsi_delta_rotasyonu = false; // ROL7 zincir yapısal kanıtı
    bool v524_kapi_bozuk = false;       // beklenti ≠ içerik
    std::string notlar;
};
KozGozlem kozcrc_gozlem_v525(const Bytes& v524, const Bytes& v525);

// ── Faz-2: GF(2) çözücü + G2 image-CRC tablosu keşfi (probe_crc_kesif'ten
//    kütüphaneye alındı — tools/ bağımsız aracıydı) ──────────────────────────

/// M(x) = rotl(x,7) ^ x = b denkleminin GF(2) çözümü.
/// 7 ile 32 aralarında asal → +7 döngüsü 32 adımda tüm bitleri dolaşır.
/// Kernel {0, 0xFFFFFFFF} → 2 çözüm. Bulunamazsa false.
bool gf2_rotl7_coz(uint32_t b, uint32_t cozum[2]);

/// G2 image-CRC tablosu keşif bulgusu (tek kayıt adayı).
struct ImageCrcBuluntu {
    uint32_t seed = 0;
    uint32_t tablo_konum = 0;  // tarama tamponu içi kayıt başlangıcı
    uint32_t dst_rva = 0;      // taranan katmanın RVA'sı
    bool ham_bolum = false;    // LZMA akışı mı ham bölüm mü
    uint32_t adres = 0;        // çözülen a0 (CRC kapsamı başlangıcı)
    uint32_t boyut = 0;        // CRC kapsamı boyu
    uint32_t hash = 0;         // çözülen hash
    int varyant = 0;           // 1: üçü-şifreli · 2: +negasyon · 3: hash-neg · 4: hash-açık
    std::string evrim;         // "koz" (3.9.4) ya da "351" (CRCValueCryptor)
};

/// Keşif tarama aralığı (ham bölüm ya da çözülen akış).
struct KesifTarama {
    const uint8_t* veri = nullptr;
    size_t boyut = 0;
    uint32_t dst_rva = 0;
    bool ham = false;
};

/// Sanal görüntü üzerinde image-CRC kayıt araması: koz evrimi
/// (res=v^k · k'=rol7(k^v)) ve 3.5.1 evrimi (res=v^k · k'=rotl(k,7)^res)
/// denenir; a0 pencere geçerliliği + CRC eşleşmesiyle doğrulanır.
/// Bulgu yoksa dürüstçe boş döner (G2: MP kapalı profillerde tablo YOK).
std::vector<ImageCrcBuluntu> image_crc_tara(
    const std::vector<KesifTarama>& taramalar, const uint8_t* img,
    size_t img_uzunluk, const uint8_t* img_var);

/// Paketli PE + altın/orijinal görüntü üzerinden tam keşif: sanal görüntü
/// kur (ham bölümler + LZMA akışları) + tüm katmanları tara.
std::vector<ImageCrcBuluntu> image_crc_kesif(const PE32& pe, const KB& kb,
                                             const Bytes& altin_veri);

}  // namespace vmp
