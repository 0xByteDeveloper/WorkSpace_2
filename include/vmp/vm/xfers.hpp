// vmp/vm/xfers.hpp — Tier-S: CFG tabanlı VM aktarım keşfi + Unicorn
// yazma-geri-sarmalı stub sınıflandırıcısı.
//
// Temiz-oda: VMProtect-Unpacker/module/vmp.cxx::find_xfers (code_roots:
// EP/export/.pdata/TLS; Zydis recursive descent; örtüşme reddi; güvenli
// doğrusal yedek) + emulator.cxx (write-rollback stub yürütme; k_vm_call/
// k_vm_jmp/k_vm_mov sınıflama; sp_delta + resume çıkarma). Atıf:
// docs/TEMIZ_ODA_ATIFLARI.md.
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

/// VM bölümüne giden tek aktarım (call ya da jmp).
struct XferKaydi {
    bool jmp_mi = false;      // jmp (true) | call (false)
    uint32_t rva = 0;         // aktarım talimatının RVA'sı
    uint8_t uzunluk = 0;      // talimat uzunluğu
    uint32_t stub = 0;        // VM-bölümü hedef RVA
    uint32_t ret_rva = 0;     // call sonrası devam (rva+uzunluk)
    bool ret_var = false;
    std::string kok;          // keşif kökü: "cfg"|"lineer"
};

struct XfersRapor {
    std::vector<XferKaydi> aktarimlar;   // sıralı + tekilleştirilmiş
    int cfg_dugum = 0;
    int cfg_kok = 0;
    int dogrusal_aday = 0;
    std::string notlar;
};

/// CFG tabanlı aktarım keşfi. text: çözülmüş/ham .text içeriği (RVA
/// text_rva'dan başlar). vm_araliklari: VM bölümlerinin [bas, son) RVA
/// aralıkları. x64 → Zydis 64-bit çözümleme.
XfersRapor find_xfers(const PE32& pe, const Bytes& text, uint32_t text_rva,
                      const std::vector<std::pair<uint32_t, uint32_t>>&
                          vm_araliklari);

/// Kök keşfi (code_roots portu): EP · export dizini · .pdata unwind ·
/// TLS callback'leri (boşsa yürütülebilir bölümler).
std::vector<uint32_t> kod_kokleri(const PE32& pe, const Bytes& goruntu);

// ── StubEmulator ─────────────────────────────────────────────────────────────

enum class StubSinif { Bilinmiyor, KVmCall, KVmJmp, KVmMov };

const char* stub_sinif_metni(StubSinif s);

struct StubAnaliz {
    uint32_t stub_rva = 0;
    uint32_t xfer_rva = 0;       // kaynak aktarım
    StubSinif sinif = StubSinif::Bilinmiyor;
    uint32_t sp_delta = 0;       // duruş anında yığın farkı (bayt)
    uint32_t resume_rva = 0;     // dönen/kanıtlanan devam RVA'sı
    uint8_t uzunluk = 0;         // [Faz-A.5] aktarım talimatının Zydis-kanıtlı
                                 // uzunluğu (XferKaydi'den geçer — yama penceresi)
    uint64_t talimat = 0;        // yürütülen talimat sayısı
    bool tamamlandi = false;     // bütçe içinde SONUÇ çıktı
    std::string durus;           // duruş nedeni (denetim izi)
    std::string notlar;
};

struct StubEmulatorRapor {
    std::vector<StubAnaliz> sonuclar;
    int siniflandirilan = 0;
    int k_vm_call = 0, k_vm_jmp = 0, k_vm_mov = 0;
    int butce_asimi = 0;
    std::string notlar;
};

/// Stub'ları Unicorn'da yazma-geri-sarmalı yürütüp sınıflandır.
///   harita: RVA → bellek içeriği (image + VM bölümleri; motor haritalar)
///   talimat_siniri: referans k_max_stub_insns=768
///   Sınıflama: duruş = ret (yığın dengeli → k_vm_call; yazmaçta işaret →
///   k_vm_mov) / dış-dallanma (k_vm_jmp) / bütçe (Bilinmiyor — dürüst).
StubEmulatorRapor stublari_siniflandir(
    const PE32& pe, const std::map<uint32_t, Bytes>& harita,
    const std::vector<XferKaydi>& aktarimlar, bool x64,
    uint64_t talimat_siniri = 768);

}  // namespace vmp
