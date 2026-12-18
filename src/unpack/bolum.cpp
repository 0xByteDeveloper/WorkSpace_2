// vmp/unpack/bolum.cpp — asama_bolum.py birebir çeviri.
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/bolum.hpp"

#include <cstring>

namespace vmp {

static uint32_t hizala(uint32_t x, uint32_t h) {
    return (x + h - 1) / h * h;
}

std::pair<Bytes, std::vector<MalzesenBolum>> bolum_asamasi(
    const PE32& pe, const std::map<uint32_t, Bytes>& akislar) {
    const Bytes& veri = pe.veri;
    uint32_t fa = pe.dosya_hizalama;
    Bytes cikti = veri;

    uint32_t son = 0;
    for (const auto& b : pe.bolumler)
        if (b.rsz > 0) son = std::max(son, b.ham + b.rsz);
    son = hizala(son, fa);

    std::vector<MalzesenBolum> malzelesenler;
    for (const auto& b : pe.bolumler) {
        if (b.rsz != 0) continue;
        auto it = akislar.find(b.va);
        if (it == akislar.end()) continue;  // akışı olmayan bölüm dokunulmaz
        const Bytes& akis = it->second;
        uint32_t rsz = hizala(uint32_t(akis.size()), fa);
        uint32_t ham = son;
        memcpy(cikti.data() + b.tablo_ofset + 16, &rsz, 4);
        memcpy(cikti.data() + b.tablo_ofset + 20, &ham, 4);
        if (cikti.size() < ham) cikti.resize(ham, 0);
        if (cikti.size() < size_t(ham) + akis.size())
            cikti.resize(size_t(ham) + akis.size(), 0);
        memcpy(cikti.data() + ham, akis.data(), akis.size());
        if (cikti.size() < size_t(ham) + rsz) cikti.resize(size_t(ham) + rsz, 0);
        son = ham + rsz;
        MalzesenBolum m;
        m.bolum = b.ad;
        m.va = b.va;
        m.yeni_rsz = rsz;
        m.yeni_ham = ham;
        m.akis_uzunlugu = akis.size();
        malzelesenler.push_back(std::move(m));
    }

    if (malzelesenler.empty()) {
        std::string dst_listesi;
        for (const auto& [dst, _] : akislar)
            dst_listesi += " " + hex0x(dst);
        throw HataRaporu(
            "bolum", "rsz==0 bölümlerine eşlenen decode akışları (dst==bölüm.VA)",
            std::to_string(pe.rsz0_bolumler().size()) + " rsz=0 bölüm · " +
                std::to_string(akislar.size()) + " akış (dst:" + dst_listesi + ")",
            "0", "hiçbir rsz=0 bölümüne akış eşleşmedi — dst/VA uyuşmazlığı");
    }
    return {std::move(cikti), std::move(malzelesenler)};
}

}  // namespace vmp
