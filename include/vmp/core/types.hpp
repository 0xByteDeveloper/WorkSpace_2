// vmp/core/types.hpp — ortak tipler ve hata raporlama (K8 kanıt-izi).
// Python karşılığı: vmp394/asama_lzma.py::HataRaporu + kb.py::KBHata
#pragma once
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace vmp {

using Bytes = std::vector<uint8_t>;

/// Katı-mod hatası: ne arandı, nerede bakıldı, neden yok (K8).
struct HataRaporu : std::runtime_error {
    std::string asama;    // hangi aşama
    std::string aranan;   // ne arandı
    std::string bakilan;  // nerede bakıldı
    std::string bulunan;  // ne bulundu
    std::string neden;    // neden başarısız

    HataRaporu(std::string asama_, std::string aranan_, std::string bakilan_,
               std::string bulunan_, std::string neden_)
        : std::runtime_error("[" + asama_ + "] " + neden_),
          asama(std::move(asama_)), aranan(std::move(aranan_)),
          bakilan(std::move(bakilan_)), bulunan(std::move(bulunan_)),
          neden(std::move(neden_)) {}
};

/// Yumuşak hata (KB bozuk vs.) — Python KBHata karşılığı.
struct KBHata : std::runtime_error {
    explicit KBHata(const std::string& m) : std::runtime_error(m) {}
};

/// PE ayrıştırma hatası — Python PEHata karşılığı.
struct PEHata : std::runtime_error {
    explicit PEHata(const std::string& m) : std::runtime_error(m) {}
};

/// Aşama kanıt seviyesi (A/B/C disiplini — rapor kuralları).
enum class Seviye { A, B, C };

inline const char* seviye_ad(Seviye s) {
    switch (s) {
        case Seviye::A: return "A (algoritma kanıtlı)";
        case Seviye::B: return "B (entegre, uçtan uca değil)";
        case Seviye::C: return "C (gerçek girdiyle doğrulanmış)";
    }
    return "?";
}

}  // namespace vmp
