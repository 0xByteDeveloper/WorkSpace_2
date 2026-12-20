// vmp/pe/startup_layout.hpp — Tier-A: katı TLS & startup yerleşim doğrulayıcı.
//
// Temiz-oda portu: KozCRC/src/StartupLayout.h::readStartupLayout
// (PE32 + PE32+ birlikte; WorkSpace_2 PE32 sınıfıyla çalışır).
//
// Doğrulamalar: EP yürütülebilir bölümde; TLS dizini sınırları; callback
// dizisi sonlandırılmış (≤64); her callback yürütülebilir ve doğrulanmış
// görüntü içinde; callback ≠ EP (belirsiz kontrol-noktası reddi).
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct StartupYerlesim {
    uint32_t ep_rva = 0;
    bool tls_var = false;
    std::vector<uint32_t> callbackler;
    std::string hata;  // boş = kabul
};

/// Görüntü (file-mapped) üzerinde startup yerleşimini doğrula.
/// isaretci_tabani: VA hesabı için görüntü tabanı (PE32'de 32-bit taşma reddi).
StartupYerlesim startup_yerlesimi_dogrula(const PE32& pe,
                                           const Bytes& goruntu);

/// Dosyayı eşleyip doğrula (tek çağrı yardımcısı).
StartupYerlesim startup_yerlesimi_dogrula(const PE32& pe);

}  // namespace vmp
