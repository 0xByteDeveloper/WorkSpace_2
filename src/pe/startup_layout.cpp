// vmp/pe/startup_layout.cpp — Tier-A: startup/TLS doğrulayıcı (temiz-oda).
// Kaynak algoritma: KozCRC/src/StartupLayout.h. Atıf:
// docs/TEMIZ_ODA_ATIFLARI.md.
#include "vmp/pe/startup_layout.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/unpack/crc_layout.hpp"

namespace vmp {

namespace {

/// RVA yürütülebilir bölümde mi?
bool yurutulebilir_mi(const PE32& pe, uint32_t rva, uint64_t goruntu_boyu) {
    if (!rva || rva >= goruntu_boyu) return false;
    for (const auto& b : pe.bolumler) {
        const uint64_t uzunluk = std::max<uint64_t>(b.vsz, b.rsz);
        if ((b.karakteristik & 0x20000000) && rva >= b.va &&
            rva - b.va < uzunluk)
            return true;
    }
    return false;
}

}  // namespace

StartupYerlesim startup_yerlesimi_dogrula(const PE32& pe,
                                          const Bytes& goruntu) {
    StartupYerlesim sonuc;
    auto reddet = [&](const char* mesaj) {
        sonuc.hata = mesaj;
        return sonuc;
    };
    // görüntü boyutu tutarlılığı: SizeOfImage ile eşleşmeli
    uint32_t size_of_image = 0;
    if (pe.e_lfanew + 24 + 56 + 4 <= pe.veri.size())
        memcpy(&size_of_image, pe.veri.data() + pe.e_lfanew + 24 + 56, 4);
    if (goruntu.empty() || (size_of_image && goruntu.size() < size_of_image))
        return reddet("görüntü eksik ya da boyut uyumsuz");
    if (size_of_image && goruntu.size() != size_of_image)
        return reddet("görüntü boyutu SizeOfImage ile eşleşmiyor");

    const uint64_t isaretci_tabani = pe.goruntu_tabani64;
    if (!isaretci_tabani) return reddet("geçersiz görüntü tabanı");
    if (!pe.x64 && isaretci_tabani + goruntu.size() > (uint64_t{1} << 32))
        return reddet("PE32 görüntü adres taşması");

    sonuc.ep_rva = pe.ep_rva;
    if (!yurutulebilir_mi(pe, sonuc.ep_rva, goruntu.size()))
        return reddet("giriş noktası yürütülebilir görüntü bölümlerinin dışında");

    const auto* tls_dd = pe.veri_dizini(9);  // IMAGE_DIRECTORY_ENTRY_TLS
    if (!tls_dd || (!tls_dd->rva && !tls_dd->boyut)) return sonuc;  // TLS yok → OK
    const bool isaretci_8 = pe.x64;
    const size_t tls_boyut = isaretci_8 ? 40 : 24;  // IMAGE_TLS_DIRECTORY64/32
    if (!tls_dd->rva || tls_dd->boyut < tls_boyut ||
        tls_dd->rva > goruntu.size() ||
        tls_dd->boyut > goruntu.size() - tls_dd->rva)
        return reddet("geçersiz TLS dizini sınırları");
    // TLS dizinini oku: Start/End/Index/Callbacks/ZeroFill
    auto rd64 = [&](size_t o) -> uint64_t {
        uint64_t v = 0;
        if (o + 8 <= goruntu.size()) memcpy(&v, goruntu.data() + o, 8);
        return v;
    };
    auto rd32 = [&](size_t o) -> uint32_t {
        uint32_t v = 0;
        if (o + 4 <= goruntu.size()) memcpy(&v, goruntu.data() + o, 4);
        return v;
    };
    const size_t d = tls_dd->rva;
    const uint64_t callback_va =
        isaretci_8 ? rd64(d + 24) : uint64_t(rd32(d + 12));
    sonuc.tls_var = true;
    if (!callback_va) return sonuc;  // TLS depo amaçlı — erken kontrol gerekmez

    auto rva_yap = [&](uint64_t va, uint32_t& rva) -> bool {
        if (va < isaretci_tabani ||
            va - isaretci_tabani >= goruntu.size())
            return false;
        rva = uint32_t(va - isaretci_tabani);
        return true;
    };
    uint32_t dizi_rva = 0;
    if (!rva_yap(callback_va, dizi_rva) ||
        size_t(dizi_rva) + (isaretci_8 ? 8 : 4) > goruntu.size())
        return reddet("TLS callback dizisi doğrulanmış görüntünün dışında");
    // (rva_yap uzunluk kontrolü: dizi RVA'sı görüntü içinde)
    constexpr size_t MAKS_CALLBACK = 64;
    for (size_t i = 0; i <= MAKS_CALLBACK; ++i) {
        const size_t slot =
            size_t(dizi_rva) + i * (isaretci_8 ? 8 : 4);
        if (slot > goruntu.size() ||
            (isaretci_8 ? 8 : 4) > goruntu.size() - slot)
            return reddet("sonlandırılmamış TLS callback dizisi");
        uint64_t cb = isaretci_8 ? rd64(slot) : uint64_t(rd32(slot));
        if (!cb) return sonuc;  // sonlandırılmış
        if (i == MAKS_CALLBACK)
            return reddet("TLS callback sayısı doğrulama sınırını aşıyor");
        uint32_t cb_rva = 0;
        if (!rva_yap(cb, cb_rva))
            return reddet("TLS callback doğrulanmış yürütülebilir görüntü "
                          "bölümlerinin dışında");
        if (!yurutulebilir_mi(pe, cb_rva, goruntu.size()))
            return reddet("TLS callback yürütülebilir bölümün dışında");
        if (cb_rva == sonuc.ep_rva)
            return reddet("TLS callback ve PE girişi belirsiz kontrol noktası "
                          "paylaşıyor");
        sonuc.callbackler.push_back(cb_rva);
    }
    return reddet("sonlandırılmamış TLS callback dizisi");
}

StartupYerlesim startup_yerlesimi_dogrula(const PE32& pe) {
    Bytes goruntu;
    size_t checksum_ofset = 0;
    if (!pe_goruntuye_esle(pe.veri, goruntu, checksum_ofset)) {
        StartupYerlesim s;
        s.hata = "görüntü eşlenemedi (bozuk PE?)";
        return s;
    }
    return startup_yerlesimi_dogrula(pe, goruntu);
}

}  // namespace vmp
