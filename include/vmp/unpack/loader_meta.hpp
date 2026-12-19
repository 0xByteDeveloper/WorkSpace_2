// vmp/unpack/loader_meta.hpp — G1: VMP 3.5.1 loader-meta şema ayrıştırıcısı.
//
// Kaynak şema (DOĞRULANMIŞ — universalObfusPublicSrc, ZIP d93ef6fa…):
//   runtime/loader.h:6-113  → CRC_INFO / FILE_CRC_INFO / SECTION_INFO /
//                             PACKER_INFO / IAT_INFO / DLL_INFO+IMPORT_INFO /
//                             FIXUP_INFO / RELOCATION_INFO
//   runtime/loader.cc:840-865   → fixup işleme (BlockSize ≥ 8, type_offset)
//   runtime/loader.cc:2182-2286 → SECTION_INFO.Type = PE bölüm bayrakları
//   runtime/loader.cc:2286-2310 → PACKER_INFO LZMA akış döngüsü
//   runtime/loader.cc:2329-2355 → IAT __movsb + DLL/IMPORT çözümleme
//   runtime/loader.cc:2378-2423 → RELOCATION_INFO (unix: 0=IRELATIVE,1=PC32)
//   runtime/crypto.h:373-395    → CRCValueCryptor (ROL7 geri-beslemeli)
//
// SSS-Tier disiplini: FACE_* değerleri derleme-başı rastgele sabitler olduğundan
// sabit offset KULLANILMAZ; keşif = çapa (PACKER_INFO tablosu) + şema
// doğrulaması (sınır/alan denetimi). Bulunamayan tablo dürüstçe
// "bulunamadı" olarak raporlanır — tahmin üretilmez.
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/hexutil.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

// ── Kaynak şeması yapıları (loader.h:6-80 — alan sıraları birebir) ──────────
struct PackerKayit {          // PACKER_INFO {Src, Dst} — 8 bayt
    uint32_t src = 0;
    uint32_t dst = 0;
};
struct SectionKayit {         // SECTION_INFO {Address, Size, Type} — 12 bayt
    uint32_t address = 0;
    uint32_t size = 0;
    uint32_t type = 0;        // PE bölüm bayrakları (pefile.cc:5295 kanıtı)
};
struct IatKayit {             // IAT_INFO {Src, Dst, Size} — 12 bayt
    uint32_t src = 0;
    uint32_t dst = 0;
    uint32_t size = 0;
};
struct ImportKayit {          // IMPORT_INFO {Name, Address, Key} — 12 bayt
    uint32_t name = 0;        // RVA → API adı ya da ordinal | 0x80000000
    uint32_t address = 0;     // IAT yuvası RVA'sı
    int32_t key = 0;          // çözümleme anahtarı (Y17/OKV alanı)
};
struct DllKayit {             // DLL_INFO {Name} + IMPORT_INFO[] zinciri
    uint32_t name_rva = 0;
    std::string ad;           // çözülen DLL adı (varsa)
    std::vector<ImportKayit> imports;
};
struct FixupKayit {           // FIXUP_INFO {Address, BlockSize} + type_offset[]
    uint32_t address = 0;
    uint32_t block_size = 0;
};
struct RelocKayit {           // RELOCATION_INFO {Address, Source, Type} — 12
    uint32_t address = 0;
    uint32_t source = 0;
    uint32_t type = 0;        // unix: 0=R_386_IRELATIVE, 1=R_386_PC32
};
struct CrcKayit {             // CRC_INFO {Address, Size, Hash} — 12 bayt
    uint32_t address = 0;     // çözülmüş (CRCValueCryptor sonrası) RVA
    uint32_t size = 0;
    uint32_t hash = 0;        // CalcCRC(image_base+Address, Size) beklenir
};

/// CRCValueCryptor — runtime/crypto.h:373-395 birebir portu.
/// Decrypt: res = v ^ k; k' = rotl(k,7) ^ res   (kayıt sırası Address→Size→Hash)
/// Encrypt: eski = k; k' = rotl(k,7) ^ v; dönüş v ^ eski
class CrcDegerSifreleyici {
   public:
    explicit CrcDegerSifreleyici(uint32_t tohum) : anahtar_(tohum) {}
    uint32_t coz(uint32_t deger) {
        uint32_t res = deger ^ anahtar_;
        anahtar_ = rol32(anahtar_, 7) ^ res;
        return res;
    }
    uint32_t sifrele(uint32_t deger) {
        uint32_t eski = anahtar_;
        anahtar_ = rol32(anahtar_, 7) ^ deger;
        return deger ^ eski;
    }
    uint32_t anahtar() const { return anahtar_; }

   private:
    uint32_t anahtar_ = 0;
};

// ── Tablo bulgusu (SSS-Tier kanıt modeli) ───────────────────────────────────
struct TabloBulgu {
    std::string tur;          // "PACKER_INFO", "SECTION_INFO", ...
    bool bulundu = false;
    uint32_t tablo_ham = 0;   // dosya içi tablo ofseti
    int kayit_sayisi = 0;
    std::string dogrulama;    // nasıl doğrulandı (şema sınırı / decode / isim)
    std::string kanit;        // kaynak profili referansı
    std::vector<std::string> notlar;
};

struct LoaderMetaRapor {
    std::vector<TabloBulgu> tablolar;
    std::vector<PackerKayit> packer;
    std::vector<SectionKayit> sections;
    std::vector<IatKayit> iat;
    std::vector<DllKayit> dlls;
    std::vector<FixupKayit> fixups;
    std::vector<RelocKayit> relocations;
    std::vector<CrcKayit> crc_kayitlari;   // yalnız seed biliniyorsa çözülür
    uint32_t crc_seed = 0;
    bool crc_seed_biliniyor = false;
    std::vector<std::string> ozet_satirlari;
};

/// Loader-meta keşif+doğrulama. packer_tablo_hint = 0 → lzma aşaması
/// algoritmasıyla yeniden türetilir (props çapası). props = LZMA özellik
/// baytları (bilgi tabanı değeri: "5d 00 00 00 01"). Salt-okunur.
LoaderMetaRapor loader_meta_ayristir(const PE32& pe,
                                     uint32_t packer_tablo_hint = 0,
                                     const Bytes& props = {0x5d, 0x00, 0x00,
                                                           0x00, 0x01});

/// CRC_INFO tablosunu verilen seed ile çöz + doğrula.
/// referans_goruntu: kapsanan aralıkların baytları (paketli dosyada aralık
/// sıkıştırılmış olabilir — altın/orijinal görüntü verilirse Hash oradan
/// doğrulanır; boşsa yalnız şema sınırı denetlenir).
std::vector<CrcKayit> crc_tablo_coz(const PE32& pe, uint32_t tablo_ham,
                                    int kayit_sayisi, uint32_t seed,
                                    const Bytes& referans_goruntu,
                                    std::vector<int>& eslesme);

/// Seed geri-kazanımı: tablodaki ilk kaydın beklenen düz-metin değerlerinden
/// seed = saklı[0] ^ beklenen_Address (kaynak: Decrypt'in ilk adımı).
uint32_t crc_seed_turet(uint32_t sakli_adres, uint32_t beklenen_adres);

}  // namespace vmp
