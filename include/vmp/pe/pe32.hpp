// vmp/pe/pe32.hpp — PE32 ayrıştırıcı (pe32.py'nin birebir çevirisi).
// Salt-okur: dosya içeriği bayt dizisi olarak alınır, asla yazılmaz.
#pragma once
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"

namespace vmp {

struct Bolum {
    std::string ad;
    uint32_t vsz = 0;
    uint32_t va = 0;
    uint32_t rsz = 0;
    uint32_t ham = 0;
    uint32_t tablo_ofset = 0;  // bölüm başlığının dosyadaki ofseti
    uint32_t karakteristik = 0;
};

class PE32 {
   public:
    Bytes veri;
    uint32_t e_lfanew = 0;
    uint16_t n_bolum = 0;
    uint16_t karakteristik = 0;
    uint32_t ep_rva = 0;
    uint32_t goruntu_tabani = 0;
    uint32_t dosya_hizalama = 0x200;
    bool dll = false;
    std::vector<Bolum> bolumler;

    /// Dosya baytlarından çözümle; hata → PEHata.
    explicit PE32(Bytes veri_);

    // ── dönüşümler ──────────────────────────────────────────────────────────
    /// RVA → ham dosya ofseti (yoksa std::nullopt).
    std::optional<uint32_t> rva_ham(uint32_t rva) const;
    /// Ham ofset → RVA (yoksa std::nullopt).
    std::optional<uint32_t> ham_rva(uint32_t ham) const;
    /// EP'yi içeren bölüm (yoksa nullptr).
    const Bolum* ep_bolumu() const;
    /// vsz>0 ve rsz==0 bölümleri.
    std::vector<const Bolum*> rsz0_bolumler() const;
    /// En büyük ham-veri bölümü (rsz >= 0x100000; yoksa nullptr).
    const Bolum* vm_akis_bolumu() const;
    /// '.text' bölümü (yoksa nullptr).
    const Bolum* metin_bolumu() const;
    /// Adı eşleşen bölüm (yoksa nullptr).
    const Bolum* bolum(const std::string& ad) const;
    /// Ad ailesiyle başlayan ilk bölüm ("‌.retard" / ".UzA" / ".fyb" ...).
    const Bolum* aile_bolumu(const std::vector<std::string>& aileler) const;
};

}  // namespace vmp
