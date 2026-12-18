// vmp/core/kb.hpp — knowledge/ bilgi tabanı (kb.py + manifest.py çevirisi).
#pragma once
#include <optional>
#include <string>

#include "vmp/core/miniyaml.hpp"
#include "vmp/core/types.hpp"

namespace vmp {

/// knowledge/ altındaki tüm YAML'ları tek sözlükte birleştirir.
/// Dönüş: { dosya-adı (uzantısız) → Dugum }
class KB {
   public:
    KB() = default;

    /// knowledge/ dizininden yükle. hata → KBHata.
    static KB yukle(const std::string& kok);

    /// Dosya düğümü (ör. "lzma", "imzalar_v2"); yoksa nullptr.
    const Dugum* dosya(const std::string& ad) const;

    /// Zorunlu yapı denetimi (kb.kb_dogrula): eksik → KBHata, çapraz → tutarlılık.
    void dogrula() const;

    /// '55 8b ec 83 ?? 0c 01 75' biçimli MASKELİ deseni ara → konum listesi
    /// (kb.desen_ara; '??' joker, en uzun sabit parça çapa).
    std::vector<size_t> desen_ara(const Bytes& buf,
                                  const std::string& desen_hex) const;

    const std::map<std::string, Dugum>& tumu() const { return dosyalar_; }
    const std::string& kok_dizin() const { return kok_dizini_; }

   private:
    std::map<std::string, Dugum> dosyalar_;
    std::string kok_dizini_;
};

// ── kum-havuzu çıktı yardımcıları (manifest.py) ─────────────────────────────

/// Basit JSON yazıcı (manifest.json için — değerler önceden dizgeleştirilir).
class JsonYaz {
   public:
    void ekle(const std::string& anahtar, const std::string& deger);
    void satir(const std::string& metin);  // ham satır (önceden biçimli)
    std::string sonuc() const { return icerik_; }

   private:
    std::string icerik_;
};

/// Manifest rapor metni üret (manifest._rapor_metni karşılığı — özet hali).
std::string rapor_metni(const std::string& arac_surum,
                        const std::string& girdi_yolu,
                        const std::string& girdi_sha, uint64_t girdi_boyut,
                        const std::string& asama_ozeti);

}  // namespace vmp
