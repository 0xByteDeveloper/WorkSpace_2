// vmp/unpack/native_crc.hpp — Tier-A: native CRC kodu keşfi.
//
// Temiz-oda portu: KozCRC/src/NativeCrcDiscovery.h::discoverNativeCandidates
// + discoverCrcLoop + discoverX32CrcLoop. WorkSpace_2'nin Zydis
// disasm::Talimat + SabitYigin altyapısı üzerine yazıldı.
//
// Keşif hattı:
//   1) Maskeli CRC32 tablosu: table[i] ^ mask == kanonik_crc32[i] (256 giriş)
//   2) x64: 'lea reg,[rip+disp32]' hedefi tabloya düşen referanslar
//      x86: 'mov r32,[indeks*4+VA]' mutlak-referanslar
//   3) Döngü kanıtı: ConstantStack (SabitYigin) ile talimat yürüyüşü —
//      bayt-okuma → xor indeks,durum → and indeks,0xFF → tablo araması →
//      shr durum,8 → xor durum,indeks → xor durum,mask → jne döngü
//      (talimat sırası + durum-koruma koşullarıyla)
#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "vmp/core/disasm.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct NativeCrcAday {
    size_t tablo_rva = 0;         // maskeli tablo RVA'sı
    size_t referans_rva = 0;      // LEA/MOV referans talimatı RVA'sı
    size_t tamamlayici_rva = 0;   // 'not durum' (complement) konumu
    size_t sonuc_rva = 0;         // CRC sonucunun hazır olduğu RVA (döngü çıkışı)
    uint32_t maske = 0;
    std::string sonuc_kaydi;      // CRC durum yazmacı
    std::string giris_kaydi;      // veri işaretçisi yazmacı (kanıtlanırsa)
    std::string uzunluk_kaydi;    // sayaç yazmacı (x86 döngü kanıtında)
    std::set<size_t> talimatlar;  // kanıt kümesindeki talimat RVAları
    std::map<size_t, std::set<std::string>> okuma_girisleri;
};

struct NativeCrcRapor {
    std::vector<NativeCrcAday> adaylar;
    std::vector<std::string> notlar;
};

/// Maskeli CRC32 tablosu keşfi: image içinde table[i]^mask==kanonik[i]
/// sağlayan 1024-bayt blokları (rva → mask).
std::map<size_t, uint32_t> maskeli_crc_tablolari(const Bytes& goruntu);

/// Talimat 'durum' kaydını (ya da tablo kaydını) KORUYOR mu?
/// (KozCRC preservesCrcState — CRC durumunun ezilmediği kanıtı.)
bool crc_durumunu_korur(const disasm::Talimat& t, const std::string& kayit);

/// x64: LEA-referanslı tam döngü kanıtı (discoverCrcLoop portu).
bool crc_dongusu_kanitla(const PE32& pe, size_t kod_bas, size_t kod_son,
                         NativeCrcAday& aday);

/// x86: döngü-içi referanslı döngü kanıtı (discoverX32CrcLoop portu).
bool crc_dongusu_kanitla_x86(const PE32& pe, size_t kod_bas, size_t kod_son,
                             size_t dongu_bas, NativeCrcAday& aday);

/// Tüm keşif hattı: PE (file-mapped görüntü) üzerinde native CRC adayları.
/// kod_tarama_siniri > 0 ise EP bölümü taraması ilk N baytla sınırlanır
/// (üretim hattı bütçesi — 0 = sınırsız, test/sentetik kullanım).
NativeCrcRapor native_crc_kesfet(const PE32& pe, const Bytes& goruntu,
                                 size_t kod_tarama_siniri = 0);

}  // namespace vmp
