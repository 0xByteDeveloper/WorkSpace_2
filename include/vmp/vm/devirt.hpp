// vmp/vm/devirt.hpp — Aşama H: import-koçan envanteri + geri-yazım (L4 köprüsü)
// (asama_devirt.py + asama_okv.py::kocan_geri_yaz çevirisi; V473-2/3, V476)
//
// IMGUIM profilinde kanıtlanan zincir:
//   1. KOÇAN ENVANTERİ: decode .text'te VM'ye yönlenen e8-rel32 çağrılarının
//      özgün karşılıkları ff25/ff15-koçanıdır.
//   2. GERİ-YAZIM: koçan baytları özgünüyle değiştir (V476: 2284 → 53 bayt,
//      %0,007).
//   3. Kanıt: altin.yaml imguim_cift_kabul_v471 text_dif_sabitleri.
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct VmGiris {
    uint32_t e8_rva = 0;
    uint32_t vm_rva = 0;
    int kayma = 0;
};

struct Kocan {
    std::string tip;   // "ff25" / "ff15"
    uint32_t rva = 0;
    size_t ofset = 0;
    uint32_t slot = 0;
    std::string api;
    bool paketli_ayni = false;
    std::vector<VmGiris> vm_girisleri;
};

struct KocanOzet {
    int ff_toplam = 0;
    int gecerli_slotlu = 0;
    int ayni_kalan = 0;
    int vm_yonlenen = 0;
    int e8_bulunamayan = 0;
    int benzersiz_vm_giris = 0;
    // Mimari kapısı (rakip-AI denetimi): x64 girişte dürüst ret
    bool desteklenmeyen_mimari = false;
    std::string mimari_not;  // UNSUPPORTED_ARCHITECTURE açıklaması
};

/// Özgün PE'den {IAT-slot-RVA: 'dll!api'} — DataDirectory sıfırlı olsa bile
/// NameRVA→ASCII-dll işaretinden descriptor dizisi geri bulunur (Ö53).
std::map<uint32_t, std::string> iat_slot_tablosu(const PE32& orj_pe);

/// Özgün ff25/ff15-koçanlarının paketli decode .text'teki durumu.
std::pair<std::vector<Kocan>, KocanOzet> kocan_envanteri(const Bytes& text_p,
                                                         const Bytes& text_o,
                                                         const PE32& orj_pe,
                                                         const PE32& pak_pe);

/// FULLUNPACK v2 (V476): koçan bölgelerini özgün talimatlarla geri yaz.
/// Dönüş: (restore .text baytları, fark_once, fark_sonra, kalan bölge listesi).
struct KocanGeriYazSonuc {
    Bytes restore;
    long fark_once = 0;
    long fark_sonra = 0;
    size_t text_boyut = 0;
    int kalan_bolge = 0;
    std::vector<std::pair<uint32_t, uint32_t>> kalan_bolge_listesi;  // (rva, boyut)
    int vm_yonlenen = 0;
    int kapanan = 0;
    // Mimari kapısı (rakip-AI denetimi): x64 girişte geri-yazım yapılmaz
    bool desteklenmeyen_mimari = false;
    std::string mimari_not;
};
KocanGeriYazSonuc kocan_geri_yaz(const Bytes& text_fu, const Bytes& text_o,
                                 const Bytes& text_p, const PE32& orj_pe,
                                 const PE32& pak_pe, const PE32& fu_pe);

}  // namespace vmp
