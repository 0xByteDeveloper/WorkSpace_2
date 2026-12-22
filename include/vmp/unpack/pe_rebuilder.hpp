// vmp/unpack/pe_rebuilder.hpp — Tier-S: referanssız .iat inşası + .text
// koçan geri-yazımı + --strip-vmp bölüm temizliği.
//
// Temiz-oda: VMProtect-Unpacker/module/iat.cxx (build_iat: Descriptors +
// ILT + IAT + Hint/Name dizileri; patch: FF15 call / FF25 jmp / 8B mov +
// jmp resume + nop dolgusu) + strip-vmp (VM bölümlerini at, hizala,
// DD/OEP/SizeOfImage güncelle). Atıf: docs/TEMIZ_ODA_ATIFLARI.md.
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

/// Çözülmüş VM-koçan eşleşmesi: xfer RVA → dll!api.
struct CozulmusKocan {
    uint32_t xfer_rva = 0;     // .text içindeki call/jmp konumu
    uint32_t resume_rva = 0;   // k_vm_call dönüş adresi (yama uzunluğu için)
    /// [Faz-A.5] Aktarım talimatının KANITLI uzunluğu (Zydis çözümlemesinden
    /// XferKaydi.uzunluk → StubAnaliz.uzunluk). Yama penceresi [xfer_rva,
    /// xfer_rva+uzunluk) ile SINIRLIDIR; resume_rva ve sonrası (sonraki
    /// talimat) ile xfer_rva-1 (kanıtsız muhtemel push öneki) DOKUNULMAZ.
    /// 0 = kanıt yok (k_vm_call için resume-xfer farkından türetilebilir;
    /// k_vm_jmp için türetilemez → dürüst atlama).
    uint8_t uzunluk = 0;
    bool jmp_mi = false;       // k_vm_jmp (FF25) | k_vm_call (FF15)
    uint8_t kayit = 0xFF;      // k_vm_mov: hedef yazmaç kodu (0=eax..)
    bool mov_mu = false;
    std::string dll;           // "kernel32.dll" (küçük harf)
    std::string api;           // "LocalAlloc"
};

struct IatInsaaSonuc {
    bool hata = false;
    std::string hata_mesaji;
    Bytes cikti;                 // yeni PE dosyası
    uint32_t iat_bolum_rva = 0;  // yeni .iat bölümü RVA'sı
    uint32_t trambolin_bolum_rva = 0;  // [Faz-A.5] .tramp RVA'sı (0 = yok)
    int slot_sayisi = 0;
    int yamanan_kocan = 0;
    int trambolin_kocan = 0;     // [Faz-A.5] E8/E9→trambolin ile yamanan
    int atlanan_kocan = 0;       // [Faz-A.5] güvenlik kuralıyla atlanan
    std::vector<std::string> notlar;
};

/// Referanssız .iat inşası + .text yaması:
///   1) çözülen dll!api kümesinden .iat bölümü üret (Descriptor + ILT +
///      IAT + Hint/Name; slot VA'ları deterministik sırada)
///   2) her koçanı FF15/FF25 [RIP+disp32] (x64) ya da FF15/FF25 [VA]
///      (x86) / 8B /r (mov) + jmp resume + 90 dolgusu ile yama
///   YALNIZ çözülmüş koçanlar yamanır; çözülemeyen BIRAKILIR (dürüst).
IatInsaaSonuc iat_insaa_ve_yama(const PE32& pe,
                                const std::vector<CozulmusKocan>& kocanlar,
                                const std::string& iat_bolum_adi = ".iat");

struct StripVmpSonuc {
    bool hata = false;
    std::string hata_mesaji;
    Bytes cikti;
    std::vector<std::string> atilan_bolumler;
    uint32_t yeni_oep = 0;
    std::string notlar;
};

/// --strip-vmp: VM/paketçi bölümlerini at, bölümleri hizala, OEP +
/// SizeOfImage + DataDirectory güncelle (.rsrc RVA'ları yeniden konumlar).
/// vm_adlari: atılacak bölüm adları (ör. {".Okv", ".]9M"}); boşsa
/// vsz>=0x100000 && rsz==0 heuristiği.
StripVmpSonuc strip_vmp(const PE32& pe, uint32_t yeni_oep,
                        const std::vector<std::string>& vm_adlari = {},
                        const std::string& yeni_ad = ".vmpclean");

}  // namespace vmp
