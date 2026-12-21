// vmp/diagnostics/boru.hpp — unpack boru hattı + rapor üretimi (cli.py + manifest.py).
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

/// Boru hattı aşamaları (cli.BUTUN_ASAMALAR).
struct Asamalar {
    bool tespit = true;
    bool lzma = true;
    bool surum = true;
    bool bolum = true;
    bool import = true;
    bool oep = true;
    bool tohum = true;
    bool okv = true;
    bool idata = true;
    bool strings = true;
    bool katman = true;   // Faz-4.5: LayerEngine iş kuyruğu (katman grafiği)
    bool butunluk = true; // P0: CRC/bütünlük envanteri + File-corrupted üç-durum
    bool iat = true;      // P1-c: referanssız .iat zinciri (find_xfers+StubEmu+OKV)

    static Asamalar hepsi() { return Asamalar{}; }
    static Asamalar yalniz(const std::string& ad);
    std::string etiketler() const;
};

struct BoruSonuc {
    std::string girdi_sha256;
    uint64_t girdi_boyut = 0;
    bool hata = false;
    std::string hata_asama;
    std::string hata_neden;
    bool paketsiz_mod = false;  // Faz-0: PACKED olmayan girdi — analiz devam eder
    // insan-okur özet satırları
    std::vector<std::string> ozet_satirlari;
    // üretilen dosyalar (ad → baytlar; kum havuzuna yazılır)
    std::map<std::string, Bytes> ciktilar;
    // sayaçlar
    int lzma_akis_sayisi = 0;
    int malzesen_bolum = 0;
    int tohum_site = 0;
    int okv_import = 0;
    bool altin_esit = false;
    std::string altin_durum;
    bool fullunpack_uretildi = false;
    bool fullunpack_v2_uretildi = false;
    bool fullunpack_v3_uretildi = false;
    long v2_text_fark_once = 0;
    long v2_text_fark_sonra = 0;
    // P1-c: referanssız .iat üretim zinciri ölçümleri
    bool fullunpack_v4_uretildi = false;
    int iat_aktarim = 0;
    int iat_siniflanan = 0;
    int iat_isim_cozulen = 0;
    int iat_yamalanan = 0;
    // P0: bütünlük envanteri (CRC tabloları) + File-corrupted üç-durum
    bool butunluk_calisti = false;
    bool file_corrupted_statik = false;
    bool file_corrupted_crc_uyusmazlik = false;
    int crc_eslesen_kayit = 0;
    int crc_uyusmayan_kayit = 0;
};

/// Ana boru hattı: dosya → teşhis → aç. Kanıt-izli, kum havuzlu.
BoruSonuc boru_hatti(const std::string& girdi_yolu, const Asamalar& asamalar,
                     const KB& kb, const std::string& cikti_koku,
                     bool oep_duzurt_istegi = false,
                     const std::string& referans_yolu = "");

}  // namespace vmp
