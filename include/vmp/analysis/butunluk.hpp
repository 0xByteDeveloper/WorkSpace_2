// vmp/analysis/butunluk.hpp — P0 entegrasyon: bütünlük (CRC) envanteri +
// "File corrupted" üç-durum raporu.
//
// Rakip-AI denetiminin kapatılmasına yönelik iki eksik:
//   1) CrcLayout/NativeCrc/integrity modülleri BAĞIMSIZ fonksiyon + test
//      düzeyindeydi — üretim analyze/unpack boru hattına bağlanmıyordu.
//      butunluk_envanteri() üç keşif hattını (disk/image CRC tabloları +
//      native CRC kod döngüleri + çözülen katmanlarda image-CRC kayıtları)
//      TEK kanıt zincirinde çalıştırır; her kayıt yeniden-hesapla ile
//      bağımsız doğrulanır (eşleşme/uyuşmazlık DÜRÜST raporlanır).
//   2) "File corrupted" mesajı statik tespit / CRC kapısı / emüle
//      çalışma-zamanı DURUMLARI ayrı raporlanıyordu... hiçbir yerde.
//      file_corrupted_ucdurum() üç durumu ayrı ayrı raporlar ve
//      'unpack sonrası bu mesajın çıkmayacağı GARANTİ EDİLMEZ' dürüstlük
//      çerçevesini taşır (üçüncü taraf korumasını devre dışı bırakma
//      iddiası YOK — yalnız ölçüm + kanıt raporlama).
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

// ── CRC/bütünlük envanteri (P0-a) ───────────────────────────────────────────

struct ButunlukKayit {
    uint32_t start = 0;     // kapsam başlangıcı (disk: dosya ofseti)
    uint32_t length = 0;    // kapsam uzunluğu
    uint32_t expected = 0;  // tablodan çözülen beklenen CRC
    uint32_t olculen = 0;   // bağımsız yeniden-hesaplama
    bool eslesti = false;
};

struct ButunlukTablo {
    bool disk = false;             // disk-tablosu (ham dosyadan doğrulanır)
    uint32_t rva = 0;              // tablo görüntü RVA'sı
    uint32_t seed = 0;
    std::vector<ButunlukKayit> kayitlar;
    int eslesen() const;
    int uyusmayan() const;
};

struct ButunlukRapor {
    // CrcLayout (disk + image tabloları; PE-çapalı dinamik keşif)
    bool tablo_bulundu = false;
    bool awaiting_image = false;   // paketli: loader image tablosu beklemede
    uint32_t unpack_end_rva = 0;
    std::string kesif_hata;        // dürüst keşif hatası (çapa yok vb.)
    std::vector<ButunlukTablo> tablolar;
    // NativeCrc (maskeli tablo + x86/x64 döngü kanıtı)
    int native_tablo = 0;
    int native_dongu_kanitli = 0;
    std::vector<std::string> native_detaylar;
    // image-CRC kayıtları (çözülen LZMA katmanlarında)
    int image_crc_buluntu = 0;
    std::vector<std::string> image_crc_detaylar;
    // özet (insan-okur; analiz_raporu + unpack raporuna akar)
    std::vector<std::string> ozet_satirlari;
    std::string json() const;
};

/// Bütünlük envanterini çıkar. akislar: LZMA çözülen akışlar (dst_rva →
/// içerik) — image-CRC kayıt taraması bunların üzerinden yapılır. Salt-okunur.
ButunlukRapor butunluk_envanteri(const PE32& pe,
                                 const std::map<uint32_t, Bytes>& akislar);

// ── "File corrupted" üç-durum (P0-b) ────────────────────────────────────────

struct FileCorruptedStatik {
    bool bulundu = false;
    bool utf16 = false;                 // UTF-16LE (L"" makrosu) mi
    std::vector<uint32_t> ham_konumlar; // dosya ofsetleri
    std::vector<uint32_t> rva_konumlar; // eşlenen RVA'lar (headers içinde olabilir)
    std::vector<uint32_t> va_konumlar;  // ImageBase + RVA
    std::string notlar;
};

/// Statik durum: mesaj metnini (UTF-16LE + ANSI, iki parça: "File corrupted!"
/// ve "manipulated") ham dosyada ara; konumları VA'ya eşle.
FileCorruptedStatik file_corrupted_statik(const PE32& pe);

/// Emülasyon gözcü VA listesi üret (LivestepAyar.gozlec_va): statik bulunan
/// her mesaj konumu + NtRaiseHardError etiketi. Mesaj yoksa boş döner.
std::vector<std::pair<uint32_t, std::string>> file_corrupted_gozlec_va(
    const FileCorruptedStatik& statik);

struct FileCorruptedUcDurum {
    // 1) statik
    FileCorruptedStatik statik;
    // 2) CRC kapısı (bütünlük envanterinden)
    bool crc_kapisi_taranmadi = true;  // tablo bulunamadı → kapı durumu bilinmiyor
    bool crc_tablosu_var = false;
    bool crc_kayit_uyusmazligi = false; // ≥1 kayıt BOZUK — dürüst rapor
    int crc_eslesen = 0;
    int crc_uyusmayan = 0;
    bool crc_awaiting_image = false;
    // 3) emülasyon (çağıran: LiveStep koşusu sonrası birleştirir)
    bool emulasyon_kosuldu = false;
    bool emulasyon_erisildi = false;    // gozlec VA'ya erişim OLDU
    bool emulasyon_harderror = false;   // NtRaiseHardError çağrıldı
    std::string emulasyon_notu;
    // üç-durum özet satırları (analyze/unpack/verify raporlarına akar)
    std::vector<std::string> rapor_satirlari;
    std::string json() const;
};

/// Üç-durum raporunu kur (statik + CRC bölümleri). Emülasyon bölümü
/// emulasyon_birlestir() ile koşu sonrası doldurulur.
FileCorruptedUcDurum file_corrupted_ucdurum(const PE32& pe,
                                            const ButunlukRapor& butunluk);

/// LivestepSonuc'tan emülasyon durumunu birleştir (LivestepSonuc bağımlılığı
/// emulator/livestep.hpp'te — burada yalnız alanlar alınıp verilir).
void emulasyon_birlestir(FileCorruptedUcDurum& fc, bool kosuldu,
                         bool mesaj_erisimi, bool harderror,
                         const std::string& notu);

}  // namespace vmp
