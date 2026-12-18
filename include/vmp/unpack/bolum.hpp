// vmp/unpack/bolum.hpp — Aşama 3: malzemeleştirme + altın-düzen PE yeniden-inşası
// (asama_bolum.py çevirisi; kural V468-0d: EP DOKUNULMAZ, packed içerik korunur).
#pragma once
#include <map>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct MalzesenBolum {
    std::string bolum;
    uint32_t va = 0;
    uint32_t yeni_rsz = 0;
    uint32_t yeni_ham = 0;
    size_t akis_uzunlugu = 0;
};

/// (yeni_veri, malzeleşenler) — bayt-özdeş altın üretimi hedeflenir.
/// Hiçbir rsz=0 bölümüne akış eşleşmezse HataRaporu.
std::pair<Bytes, std::vector<MalzesenBolum>> bolum_asamasi(
    const PE32& pe, const std::map<uint32_t, Bytes>& akislar);

}  // namespace vmp
