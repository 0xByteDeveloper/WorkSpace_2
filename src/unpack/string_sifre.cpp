// vmp/unpack/string_sifre.cpp — string_sifre.py çevirisi (V488 modeli).
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/string_sifre.hpp"

#include <cstring>

namespace vmp {

const std::map<uint8_t, char> S_KANITLI = {
    {0x16, '%'}, {0x34, 's'}, {0x32, ','}, {0x33, ' '}, {0x10, '.'},
    {0x0b, '0'}, {0x37, 'f'}, {0x24, 'p'}, {0x03, 'x'},
};
const std::map<uint8_t, char> S_ADAY = {
    {0x4b, 'S'}, {0x3d, 'K'}, {0x19, 'H'}, {0x2c, 'Y'}, {0x53, 'N'},
    {0x27, 'I'}, {0x8a, 'X'}, {0x82, 'P'}, {0x86, '3'}, {0x56, '1'},
    {0xea, 'M'}, {0xca, '2'}, {0x3e, 'c'}, {0x3f, 'm'}, {0x1e, 'o'},
    {0x4f, 'v'}, {0xb2, 'n'}, {0x76, 'b'}, {0xd3, 'e'},
};

static const uint8_t CYCLE[8] = {0x32, 0x16, 0x14, 0x06, 0x22, 0x26, 0x34, 0x36};

DataBolge data_bolge_bul(const PE32& pe) {
    DataBolge b;  // ölçülmüş varsayılan (SING) — bulundu=false ile dürüst işaretli
    for (const auto& bol : pe.bolumler) {
        if (bol.ad == ".data" && bol.rsz > 0) {
            b.va = bol.va;
            b.ham = bol.ham;
            b.boyut = bol.rsz;
            b.bulundu = true;
            return b;
        }
    }
    return b;  // bulunamadı — SING ölçüm varsayılanı (bulundu=false)
}

std::string coz_va(const Bytes& dll, const DataBolge& bolge, uint32_t va,
                   size_t uzunluk, bool aday_ekle) {
    std::map<uint8_t, char> S = S_KANITLI;
    if (aday_ekle)
        for (const auto& [k, v] : S_ADAY) S.emplace(k, v);
    std::string out;
    for (size_t i = 0; i < uzunluk; ++i) {
        // Faz-0 düzeltmesi: VA→ham eşlemesi ÇAĞIRILANIN verdiği bölgeden —
        // eski kod Singularity'ye sabit 'varsayılan' kullanıyordu.
        uint64_t r = uint64_t(bolge.ham) + (uint64_t(va) + i - bolge.va);
        if (r >= dll.size()) break;
        uint8_t sv = dll[size_t(r)] ^ CYCLE[(va + uint32_t(i)) % 8];
        auto it = S.find(sv);
        out += (it != S.end()) ? it->second : '~';  // '~' = bilinmeyen (Python '·')
    }
    return out;
}

std::vector<std::pair<uint32_t, size_t>> segmentlere_bol(
    const Bytes& dll, const DataBolge& bolge, uint32_t va_bas, uint32_t va_son,
    size_t min_uzunluk) {
    std::vector<std::pair<uint32_t, size_t>> sonuc;
    std::optional<uint32_t> bas;
    uint32_t son_nullsuz = va_bas;
    for (uint32_t va = va_bas; va < va_son; ++va) {
        uint64_t r = uint64_t(bolge.ham) + (va - bolge.va);  // bölge parametresi
        if (r >= dll.size()) break;
        uint8_t sv = dll[size_t(r)] ^ CYCLE[va % 8];
        if (sv != 0) {
            if (!bas) bas = va;
            son_nullsuz = va;
        } else if (bas) {
            if (size_t(va - *bas) >= min_uzunluk)
                sonuc.emplace_back(*bas, size_t(va - *bas));
            bas.reset();
        }
    }
    if (bas && size_t(va_son - *bas) >= min_uzunluk)
        sonuc.emplace_back(*bas, size_t(va_son - *bas));
    return sonuc;
}

std::vector<std::map<std::string, uint64_t>> tablolari_bul(const Bytes& dll,
                                                            const DataBolge& bolge) {
    std::vector<std::map<std::string, uint64_t>> tablolar;
    // Faz-0 düzeltmesi (gizli OOB): bölge dosya sınırının dışındaysa
    // (ör. .data yok → SING varsayılan ham=0xaade00 küçük dosyada) dürüstçe
    // boş dön — 'dll.size() - bolge.ham' underflow'u SEGV üretiyordu.
    if (bolge.ham >= dll.size() || bolge.boyut == 0) return tablolar;
    const uint8_t* dd = dll.data() + bolge.ham;
    size_t dd_uz = std::min<size_t>(bolge.boyut, dll.size() - bolge.ham);
    if (dd_uz < 8) return tablolar;
    size_t i = 0;
    while (i + 8 < dd_uz) {
        if (dd[i] == 0x01 && dd[i + 2] == 0x00 && dd[i + 1] >= 0x40) {
            size_t j = i + 3;
            std::vector<uint16_t> offs;
            bool ok = true;
            while (true) {
                if (j + 2 > dd_uz) {
                    ok = false;
                    break;
                }
                uint16_t v;
                memcpy(&v, dd + j, 2);
                if (v == 0) break;
                if (!(v > 0 && v < 0x800) ||
                    (!offs.empty() && !(offs.back() < v))) {
                    ok = false;
                    break;
                }
                offs.push_back(v);
                j += 2;
                if (offs.size() > 100) {
                    ok = false;
                    break;
                }
            }
            if (ok && offs.size() >= 2) {
                std::map<std::string, uint64_t> t;
                t["va"] = bolge.va + i;
                t["xx"] = dd[i + 1];
                t["pool_va"] = bolge.va + j + 2;
                t["son_ofset"] = offs.back();
                std::string o;
                for (uint16_t v : offs) o += (o.empty() ? "" : ",") + std::to_string(v);
                t["offs_sayi"] = offs.size();
                tablolar.push_back(std::move(t));
                i = j + 2 + offs.back();
                continue;
            }
        }
        ++i;
    }
    return tablolar;
}

StringCozumRapor tumunu_coz(const Bytes& dll, const DataBolge& bolge,
                            bool aday_ekle) {
    StringCozumRapor rapor;
    rapor.varsayilan_bolge = !bolge.bulundu;
    rapor.bolge_notu =
        std::string(bolge.bulundu ? "[.data PE'den] "
                                  : "[.data YOK — SING ölçüm varsayılanı] ") +
        "va=" + hex0x(bolge.va) + " ham=" + hex0x(bolge.ham) +
        " boyut=" + hex0x(bolge.boyut);
    auto tablolar = tablolari_bul(dll, bolge);
    rapor.tablo_sayisi = int(tablolar.size());
    long bilinen = 0, toplam = 0;
    for (const auto& t : tablolar) {
        uint32_t pool_va = uint32_t(t.at("pool_va"));
        uint64_t son = t.at("son_ofset");
        // slot sınırları: 0..son (Python'daki sinir listesi)
        auto segmentler = segmentlere_bol(dll, bolge, pool_va,
                                         pool_va + uint32_t(son) + 16, 3);
        for (const auto& [sva, uz] : segmentler) {
            std::string metin = coz_va(dll, bolge, sva, uz, aday_ekle);
            for (char c : metin) {
                ++toplam;
                if (c != '~') ++bilinen;  // '~' dışındakiler = kanıtlı-S ile bilinen
            }
            ++rapor.segment_sayisi;
            if (rapor.ornek_satirlar.size() < 12)
                rapor.ornek_satirlar.push_back(hex0x(sva) + ": " + metin);
        }
    }
    rapor.toplam_karakter = toplam;
    rapor.bilinen_karakter = bilinen;
    rapor.bilinen_oran = toplam ? 100.0 * bilinen / toplam : 0.0;
    return rapor;
}

}  // namespace vmp
