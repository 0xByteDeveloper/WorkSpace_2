// vmp/unpack/crc_layout.hpp — Tier-A: PE-çapalı dinamik CRC tablos keşfi.
//
// Temiz-oda portu: KozCRC/src/CrcLayout.h::discoverFixtureLayout algoritması
// (WorkSpace_2 PE32 sınıfına + her iki mimariye uyarlandı; önceki
// integrity.cpp kozcrc_dogrula'dan farkı: SABİT RVA/seed KULLANMAZ — PE
// başlık yapısından çapalar üretir, GF(2) geri-yürüyüşüyle tablo başlangıcını
// ve TÜM Disk/Loader/Image tablolarını otomatik keşfeder; paketli dosyada
// awaitingImage + unpackEndRva taşır).
//
// Kayıt şeması: her 12 baytlık kayıt {start, length, expected} sarmal-anahtarlı
// XOR ile saklanır: k0 = seed; saklı_f = alan ^ k; k' = ROL7(k) ^ saklı_f.
// Başlık çapası: PE başlığının bilinen CRC'si kayıt#0'da aranır.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct CrcKayit {
    uint32_t start = 0;     // kapsam başlangıcı (disk: dosya ofseti)
    uint32_t length = 0;    // kapsam uzunluğu
    uint32_t expected = 0;  // çözülen beklenen CRC
};

struct CrcAralikTablosu {
    size_t rva = 0;         // tablonun görüntü içi RVA'sı
    bool disk = false;      // disk-tablosu mu (ham dosyadan doğrulanır)
    std::vector<CrcKayit> kayitlar;
};

struct CrcYerlesim {
    uint32_t seed = 0;
    std::vector<CrcAralikTablosu> tablolar;
    bool awaiting_image = false;   // paketli: loader image tablosu beklemede
    size_t unpack_end_rva = 0;     // rsz=0 yürütülebilir bölüm sonu (unpack bitişi)
    std::string hata;
};

/// ROL7 sarmal anahtarının bir ÖNCEKİ değerini çöz:
/// key' = ROL7(key) ^ (cipher ^ next) → rotl7(k)^k = cipher^next.
/// İki çözüm {k, ~k} — ikisi de denenmelidir (gf2_rotl7_coz ile aynı denklem).
bool onceki_sarmal_anahtar(uint32_t cipher, uint32_t next, uint32_t& cozum);

/// PE'yi görüntüye eşle (bölümleri VA'larına yerleştir). Boyut sınırlı.
bool pe_goruntuye_esle(const Bytes& ham, Bytes& goruntu,
                       size_t& checksum_ofset);

/// Disk/Image CRC tablolarını keşfet (sabit RVA/seed YOK — PE çapasından).
///  izinli_disk_uyusmazlik: onaylı negatif fixture (bozuk kayıt tutulur)
///  calisma_goruntusu: paketli hedefin loader-sonrası görüntüsü (opsiyonel)
///  paketli_bekleyene_izin: rsz=0 bölümü olan paketli dosyada awaiting_image
///                          sonucu üretme izni
CrcYerlesim crc_yerlesimi_kesfet(const Bytes& ham,
                                 bool izinli_disk_uyusmazlik = false,
                                 const Bytes* calisma_goruntusu = nullptr,
                                 bool paketli_bekleyene_izin = false);

/// ROL7 yardımcıları (public: testler ve yeniden-kodlama için).
uint32_t crc_rol7(uint32_t x);
uint32_t crc_read32(const Bytes& b, size_t ofset);
/// Reflected CRC32 (init=0, xorout=0xFFFFFFFF) — KozCRC fixtureCrc ile aynı.
uint32_t crc32_reflected(const uint8_t* p, size_t n);

}  // namespace vmp
