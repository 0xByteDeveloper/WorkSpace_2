// vmp/pe/pe32.cpp — pe32.py birebir çevirisi.
#include "vmp/pe/pe32.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/core/hexutil.hpp"

namespace vmp {

static uint16_t rd16(const Bytes& v, size_t o) {
    uint16_t x;
    memcpy(&x, v.data() + o, 2);
    return x;
}
static uint32_t rd32(const Bytes& v, size_t o) {
    uint32_t x;
    memcpy(&x, v.data() + o, 4);
    return x;
}
static uint64_t rd64(const Bytes& v, size_t o) {
    uint64_t x;
    memcpy(&x, v.data() + o, 8);
    return x;
}

PE32::PE32(Bytes veri_) : veri(std::move(veri_)) {
    const Bytes& v = veri;
    if (v.size() < 0x40 || v[0] != 'M' || v[1] != 'Z')
        throw PEHata("MZ imzası yok");
    e_lfanew = rd32(v, 0x3c);
    if (size_t(e_lfanew) + 24 > v.size() ||
        memcmp(v.data() + e_lfanew, "PE\0\0", 4) != 0)
        throw PEHata("PE imzası yok");
    n_bolum = rd16(v, e_lfanew + 6);
    karakteristik = rd16(v, e_lfanew + 22);
    opt_boyut = rd16(v, e_lfanew + 20);
    opt_ofset = e_lfanew + 24;
    opt_sihirli = rd16(v, opt_ofset);
    // Faz-1: PE32 (0x10B) VE PE32+ (0x20B) — x64 artık reddedilmez.
    if (opt_sihirli != 0x10b && opt_sihirli != 0x20b)
        throw PEHata("PE32/PE32+ değil (sihirli 0x" +
                     hex_yaz(v.data() + opt_ofset, 2) + ")");
    x64 = (opt_sihirli == 0x20b);
    ep_rva = rd32(v, opt_ofset + 16);
    if (x64) {
        // PE32+: ImageBase opt+24 (8 bayt).
        goruntu_tabani64 = rd64(v, opt_ofset + 24);
        goruntu_tabani = uint32_t(goruntu_tabani64);
    } else {
        goruntu_tabani = rd32(v, opt_ofset + 28);
        goruntu_tabani64 = goruntu_tabani;
    }
    // Faz-4.5 (denetim B1): FileAlignment HER İKİ mimaride opt+36'dadır
    // (PE format spesifikasyonu). Eski kod x64 dalında opt+32'yi — ki
    // SectionAlignment'dir (tipik 0x1000) — dosya hizalaması sanıyordu;
    // x64 bölüm malzemeleştirmesi yanlış hizalı boyut üretiyordu.
    dosya_hizalama = rd32(v, opt_ofset + 36);
    if (dosya_hizalama == 0) dosya_hizalama = 0x200;
    dll = (karakteristik & 0x2000) != 0;

    // ── Faz-1: DataDirectory'ler MERKEZİ olarak ayrıştırılır ────────────────
    // PE32: opt+96 · PE32+: opt+112 · 16 giriş × 8 bayt
    {
        size_t dd_bas = x64 ? size_t(opt_ofset) + 112 : size_t(opt_ofset) + 96;
        size_t dd_son = size_t(opt_ofset) + opt_boyut;
        for (int i = 0; i < 16; ++i) {
            size_t o = dd_bas + size_t(i) * 8;
            VeriDiziniGirdisi g;
            if (o + 8 <= v.size() && o + 8 <= dd_son) {
                g.rva = rd32(v, o);
                g.boyut = rd32(v, o + 4);
            }
            veri_dizinleri.push_back(g);
        }
    }

    uint32_t bt = opt_ofset + opt_boyut;
    for (uint16_t i = 0; i < n_bolum; ++i) {
        uint32_t o = bt + uint32_t(i) * 40;
        if (size_t(o) + 40 > v.size()) break;
        Bolum b;
        size_t ad_uz = 0;
        while (ad_uz < 8 && v[o + ad_uz] != 0) ++ad_uz;
        b.ad.assign(reinterpret_cast<const char*>(v.data() + o), ad_uz);
        b.vsz = rd32(v, o + 8);
        b.va = rd32(v, o + 12);
        b.rsz = rd32(v, o + 16);
        b.ham = rd32(v, o + 20);
        b.tablo_ofset = o;
        b.karakteristik = rd32(v, o + 36);
        bolumler.push_back(std::move(b));
    }
}

std::optional<uint32_t> PE32::rva_ham(uint32_t rva) const {
    for (const auto& b : bolumler) {
        uint32_t aralik = std::max(std::max(b.vsz, b.rsz), uint32_t(1));
        if (b.va <= rva && rva < b.va + aralik) {
            uint32_t d = rva - b.va;
            if (d < b.rsz) return b.ham + d;
            return std::nullopt;
        }
    }
    return std::nullopt;
}

std::optional<uint32_t> PE32::ham_rva(uint32_t ham) const {
    for (const auto& b : bolumler) {
        if (b.rsz > 0 && b.ham <= ham && ham < b.ham + b.rsz)
            return b.va + (ham - b.ham);
    }
    return std::nullopt;
}

const Bolum* PE32::ep_bolumu() const {
    for (const auto& b : bolumler)
        if (b.va <= ep_rva && ep_rva < b.va + std::max(b.vsz, uint32_t(1)))
            return &b;
    return nullptr;
}

std::vector<const Bolum*> PE32::rsz0_bolumler() const {
    std::vector<const Bolum*> out;
    for (const auto& b : bolumler)
        if (b.vsz > 0 && b.rsz == 0) out.push_back(&b);
    return out;
}

const Bolum* PE32::vm_akis_bolumu() const {
    const Bolum* en_iyi = nullptr;
    for (const auto& b : bolumler)
        if (b.rsz >= 0x100000 && (!en_iyi || b.rsz > en_iyi->rsz)) en_iyi = &b;
    return en_iyi;
}

const Bolum* PE32::metin_bolumu() const { return bolum(".text"); }

const Bolum* PE32::bolum(const std::string& ad) const {
    for (const auto& b : bolumler)
        if (b.ad == ad) return &b;
    return nullptr;
}

const Bolum* PE32::aile_bolumu(const std::vector<std::string>& aileler) const {
    for (const auto& b : bolumler)
        for (const auto& aile : aileler)
            if (ile_baslar(b.ad, aile)) return &b;
    return nullptr;
}

}  // namespace vmp
