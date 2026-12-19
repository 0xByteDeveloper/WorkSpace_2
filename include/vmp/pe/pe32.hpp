// vmp/pe/pe32.hpp — PE32 ayrıştırıcı (pe32.py'nin birebir çevirisi).
// Salt-okur: dosya içeriği bayt dizisi olarak alınır, asla yazılmaz.
#pragma once
#include <algorithm>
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

/// PE DataDirectory girdisi (PE32: opt+96 · PE32+: opt+112 — Faz-1 merkezileştirme).
struct VeriDiziniGirdisi {
    uint32_t rva = 0;
    uint32_t boyut = 0;
};

class PE32 {
   public:
    Bytes veri;
    uint32_t e_lfanew = 0;
    uint16_t n_bolum = 0;
    uint16_t karakteristik = 0;
    uint32_t ep_rva = 0;
    uint32_t goruntu_tabani = 0;   // düşük 32 bit (x64 tam değer: goruntu_tabani64)
    uint64_t goruntu_tabani64 = 0; // PE32+ ImageBase (8 bayt) — tam değer
    uint32_t dosya_hizalama = 0x200;
    bool dll = false;
    bool x64 = false;              // PE32+ (0x20B) — Faz-1: x64 artık reddedilmez
    uint16_t opt_sihirli = 0;      // 0x10B | 0x20B
    uint32_t opt_ofset = 0;        // opsiyonel başlık dosya ofseti
    uint16_t opt_boyut = 0;
    std::vector<VeriDiziniGirdisi> veri_dizinleri;  // 16 giriş — merkezi parse
    std::vector<Bolum> bolumler;

    /// Dosya baytlarından çözümle; hata → PEHata.
    /// Faz-1: hem PE32 (0x10B) hem PE32+ (0x20B) kabul edilir.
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
    /// DataDirectory erisimi (no: 0..15; yoksa nullptr - merkezilestirilmis).
    const VeriDiziniGirdisi* veri_dizini(int no) const {
        if (no < 0 || size_t(no) >= veri_dizinleri.size()) return nullptr;
        return &veri_dizinleri[size_t(no)];
    }
    /// Bolhumun ham icerigini guvenli dilimle (sinir asimi kirpilir).
    Bytes bolum_icerigi(const Bolum& b) const {
        if (b.rsz == 0 || b.ham >= veri.size()) return {};
        size_t son = std::min<size_t>(size_t(b.ham) + b.rsz, veri.size());
        return Bytes(veri.begin() + b.ham, veri.begin() + son);
    }
};

}  // namespace vmp
