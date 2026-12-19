// vmp/vm/referanssiz.hpp — referanssız devirt bloğu (Aşama H adım-3):
// envanter + stub anatomisi + dinamik isim kayıtları + emülatör aşaması.
//
// Port kaynağı: legacy/python/vmp394/asama_devirt.py (V474/V475 · Ö54-Ö64).
// Referans (özgün dosya) YOKTUR — tüm ölçümler paketli dosyanın kendi
// iç-tutarlılığından gelir (K8 kanıt izi her alanda).
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/lzma.hpp"

namespace vmp {

/// Büyük VM bölümü (Ö27 sınıfı: IMGUIM .Okv · SING2 .fyb0 · MOB .retard0 ·
/// SING .UzA0). Seçim kuralı (V474): rsz=0/decode-hedefi bölümler arasında
/// vsz ≥ 1 MB olanlardan EN YÜKSEK VA'lısı — VMP VM bölümünü özgün
/// bölümlerin sonuna ekler.
const Bolum* vm_bolumu_bul(const PE32& pak_pe,
                           const std::map<uint32_t, Bytes>* akislar = nullptr);

struct VmGirisRef {
    uint32_t e8_rva = 0;
    uint32_t vm_rva = 0;
    bool kocan_tarzi = false;  // öncesinde push reg (50-57) var mı
};

struct ReferanssizOzet {
    int aday_giris = 0;
    int benzersiz_hedef = 0;
    int kocan_tarzi_push_e8 = 0;
    int duz_e8 = 0;
    std::string vm_bolumu;
    std::string notlar;
    std::string kanit = "V474-1 · Ö58 · doc/BL_07 §4c";
};

/// Decode .text'te e8-rel32 → VM-bölümü taraması (referans GEREKMEZ).
/// IMGUIM canlı ölçümü: 437 aday = 411 doğrulanmış giriş + 26 aday-operand.
std::pair<std::vector<VmGirisRef>, ReferanssizOzet> referanssiz_envanter(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>& akislar);

struct StubOrnek {
    uint32_t vm_rva = 0, sev1 = 0, sev2 = 0;
    bool decoy_yama = false;
    uint32_t derin_imm = 0;
    int imm_reg = -1;
};

struct StubAnatomi {
    bool hata = false;
    std::string hata_mesaji;
    std::map<std::string, int> prolog_dagilimi;
    int vip_retaddr_giris = 0;
    int ascii_ad_sayisi = 0;
    int decoy_yamali_giris = 0;
    int derin_imm_olculen = 0;
    int derin_imm_benzersiz = 0;
    double derin_imm_benzersiz_orani = 0.0;
    std::vector<StubOrnek> ornekler;
    std::string ders;
    std::string kanit = "V474-1/2/3 · Ö56-Ö60 · doc/BL_07 §4c";
};

/// Her VM girişinin decode-bayt anatomisi (Ö56/Ö59/Ö60): prolog sınıfları,
/// decoy-yama (9c 81 44 24 04 imm32) kanıtı, sev-1/sev-2 hedefleri ve
/// derin imm32 kimlik adayları.
StubAnatomi vm_stub_anatomi(const PE32& pak_pe,
                            const std::map<uint32_t, Bytes>& akislar,
                            const std::vector<VmGirisRef>& girisler,
                            int ornek_sayisi = 12);

struct DinamikIsimRapor {
    int hint_name_kayit_sayisi = 0;
    std::vector<std::array<std::string, 3>> hint_name_ornekler;  // (bölüm,rva,ad)
    std::vector<std::string> dll_adlari_benzersiz;
    std::string ders;
};

/// Paketli-ham bölümlerde çalışma-zamanı import verisi (Ö57):
/// \x00\x00İsim\x00 hint/name kayıtları + DLL adları.
DinamikIsimRapor dinamik_isim_kayitlari(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>* akislar = nullptr);

struct EmulatorAsamaRapor {
    bool hata = false;
    std::string hata_mesaji;
    int kosulan_stub = 0;
    std::map<std::string, int> durum_dagilimi;
    int deterministik_terminal = 0;
    double deterministik_oran = 0.0;
    double ortalama_catal = 0.0;
    struct TerminalOrnek {
        uint32_t e8_rva = 0;
        std::string durum;
        std::optional<uint32_t> vip_aday, vip_slot;
        int vip_belirsiz = -1;
        int yol = 0, catal = 0;
    };
    std::vector<TerminalOrnek> terminal_ornekleri;
    std::string kanit = "V475-2..4 · Ö61-Ö64";
};

/// H4 adım-1 (V475): koçan-tarzı stub'ları GERÇEK yoldan yürüt
/// (emulatu: belirsizlik-izli çatal arama + geri sarmalı DFS).
EmulatorAsamaRapor emulator_asamasi(const PE32& pak_pe,
                                    const std::map<uint32_t, Bytes>& akislar,
                                    int ornek_sayisi = 40,
                                    uint32_t kosu_butce = 30000);

/// Aşama H adım-3 referanssız blok: envanter + anatomi + isim kayıtları +
/// emülatör aşaması (tek rapor). Salt-okunur; orijinal girdi değişmez.
struct ReferanssizDevirtRapor {
    std::string mod = "referanssız (Aşama H adım-3)";
    ReferanssizOzet envanter_ozet;
    bool anatomi_var = false;
    StubAnatomi anatomi;
    DinamikIsimRapor dinamik_isimler;
    bool emulator_var = false;
    EmulatorAsamaRapor emulator;
    std::string kalan_halka;
    std::string kanit = "V474 · Ö56-Ö60 · doc/BL_07 §4c · scripts/v474_1..4";
};
ReferanssizDevirtRapor referanssiz_devirt(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>& akislar);

}  // namespace vmp
