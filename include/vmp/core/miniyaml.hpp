// vmp/core/miniyaml.hpp — mini-YAML (kb.py'nin birebir C++ çevirisi).
// Bilinçli kısıtlı gramer (KB dosyaları bu gramerle yazılır):
//   · tam-satır ve satır-sonu '#' yorumları
//   · 'anahtar: deger' (tırnaklı dizge / tam sayı / düz dizge)
//   · 'anahtar:' + derin girinti → iç-içe sözlük
//   · 'anahtar:' + '- oge' satırları → dizge listesi
#pragma once
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"

namespace vmp {

/// YAML düğümü: skaler (dizge/tamsayı) · liste · sözlük.
struct Dugum {
    enum class Tur { Skaler, Liste, Sozluk, Bos };
    Tur tur = Tur::Bos;

    std::string metin;   // Skaler
    bool tamsayi = false;
    int64_t sayi = 0;

    std::vector<Dugum> liste;                                // Liste
    std::map<std::string, Dugum> sozluk;                     // Sozluk
    std::vector<std::string> siralama;                       // ekleme sırası

    bool bos() const { return tur == Tur::Bos; }

    const Dugum* al(const std::string& anahtar) const {
        if (tur != Tur::Sozluk) return nullptr;
        auto it = sozluk.find(anahtar);
        return it == sozluk.end() ? nullptr : &it->second;
    }
    /// Zorunlu alan — yoksa KBHata (nokta-yolu destekli: "a.b.c").
    const Dugum& mecbur(const std::string& yol) const;
    std::string metin_veya(const std::string& k,
                           const std::string& varsayilan = "") const {
        const Dugum* d = al(k);
        return (d && d->tur == Tur::Skaler) ? d->metin : varsayilan;
    }
    int64_t sayi_veya(const std::string& k, int64_t varsayilan = 0) const {
        const Dugum* d = al(k);
        return (d && d->tur == Tur::Skaler && d->tamsayi) ? d->sayi : varsayilan;
    }
};

/// Tek mini-YAML dosyasını çöz.
Dugum yaml_oku(const std::string& yol);

}  // namespace vmp
