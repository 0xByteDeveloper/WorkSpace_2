// vmp/analysis/layer_engine.hpp — Evrensel Katman Grafı Motoru (Faz-1).
//
// Doğrusal boru hattı yerine Katman Analiz Grafiği (DAG + iş kuyruğu):
//   PE girdi → kök düğüm → bölüm düğümleri → (packed ise) LZMA çözülen her
//   akış YENİ düğüm olarak kuyruğa girer → çözülen katmanda yeniden sınıflama
//   (NATIVE_CODE / VM_BYTECODE / LOADER_METADATA / STRING_POOL /
//   ENCRYPTED_DATA hipotezleri). Her düğüm sha256 + kanıt + güven taşır.
//
// SSS-Tier ilkeleri: dönüşüm başarısızsa girdi değişmeden kalır; kanıt yoksa
// hipotez üretilmez; derinlik/boyut sınırlı (bounded); orijinal girdi
// asla değiştirilmez (motor salt-okunur çalışır).
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

enum class KatmanTuru {
    PE_FILE,
    SECTION,
    COMPRESSED_LZMA,
    ENCRYPTED_DATA,
    LOADER_METADATA,
    STRING_POOL,
    NATIVE_CODE,
    MUTATED_CODE,
    VM_BYTECODE,
    VM_STUB,
    DATA_BLOB,
};

/// Tür kodu → insan-okur metin ("COMPRESSED_LZMA" ...).
const char* katman_turu_metni(KatmanTuru t);

struct KatmanHipotez {
    std::string aile;       // "lzma-raw", "vm-bytecode-adayı", "string-pool"...
    std::string aciklama;
    double guven = 0.0;     // 0..1 (kalibre edilmemiş — göreli kanıt gücü)
    std::string dogrulama;  // "doğrulandı: ..." / "doğrulanamadı"
};

struct KatmanDugum {
    uint64_t id = 0;
    uint64_t parent_id = 0;          // 0 = kök (PE_FILE)
    KatmanTuru tur = KatmanTuru::DATA_BLOB;
    std::string ad;                  // ".text" / "lzma@0x22f86c#0" ...
    uint32_t rva = 0;
    uint32_t ham_ofset = 0;
    uint32_t boyut = 0;
    std::string sha256;              // katman İÇERİĞİNİN karması
    bool cozulmus_icerik_var = false;  // LZMA çözülmüşse true (sha çözülmüşten)
    double entropi = 0.0;
    std::vector<KatmanHipotez> hipotezler;
    std::string notlar;
};

struct LayerEngineRapor {
    std::vector<KatmanDugum> dugumler;    // DAG (parent_id ile bağlı)
    std::vector<std::string> olaylar;     // işleme günlüğü (denetim izi)
    bool packed = false;
    std::string teshis;
    std::string teshis_guveni;
    int lzma_cozulen = 0;
    int maks_ulasilan_derinlik = 0;
    // ── Faz-4.5 (denetim B4): gerçek iş kuyruğu ölçümleri ────────────────
    int islenen_oge = 0;        // kuyruktan çekilip işlenen öge sayısı
    int sha_dedup = 0;          // sha256 tekrar/döngü korumasına takılan
    int ic_lzma_cozulen = 0;    // iç içe (katman içinde) çözülen LZMA
    int ic_string_tablosu = 0;  // katman içinde bulunan string havuzu tablosu
    int ic_antianaliz_bulgu = 0;  // katmanlarda talimat-doğrulamalı bulgu
    // P1-b: evrensel string motoru (katmanlarda otomatik keşif)
    int ic_cycle_cozulen = 0;     // CYCLE anahtarı null-faz analiziyle çıkarıldı
    int ic_string_dizin = 0;      // STRING_DIRECTORY şeması kanıtlandı

    std::map<std::string, int> tur_sayimlari;
    std::vector<std::string> ozet_satirlari;

    /// Makine-okur JSON çıktısı (harici bağımlılık yok).
    std::string json() const;
};

/// Katman grafiğini kur ve işle. Salt-okunur; derinlik sınırlı.
LayerEngineRapor layer_engine_calistir(const PE32& pe, const KB& kb,
                                       int maks_derinlik = 4);

}  // namespace vmp
