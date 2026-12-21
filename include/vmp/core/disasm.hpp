// vmp/core/disasm.hpp — talimat-düzeyi çözümleme omurgası (Faz-1).
//
// Zydis (x86/x86-64, MIT) sarmalayıcısı. VMP_HAVE_ZYDIS=0 derlemelerinde
// modül 'geri dönüş' modunda çalışır: coz() boş döner, hazir()=false ve
// çağıranlar eski bayt-taramasına dürüstçe işaretlenmiş şekilde düşer.
//
// Kullanım ilkesi: hiçbir analiz modülü ham bayt çifti aramasını
// 'talimat bulgusu' olarak sunamaz; Zydis varsa talimat sınırları
// doğrulanır (operand içindeki önekler sayılmaz).
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"

namespace vmp {
namespace disasm {

/// Yapılandırılmış operand (Tier-A: ConstantStack / CPUID-slice / CRC
/// döngü kanıtlayıcıları metin ayrıştırmadan çalışır — Zydis'ten doğrudan).
struct Operand {
    enum class Tip { YOK, KAYIT, BELLEK, IMM } tip = Tip::YOK;
    std::string kayit;          // kanonik kayıt adı ("eax", "r8d" ...)
    // bellek operandı
    std::string taban;          // bellek taban kaydı ("rsp", "rip", "")
    std::string indeks;         // indeks kaydı
    uint64_t olcek = 1;         // indeks ölçeği (1/2/4/8)
    int64_t sapma = 0;          // yer değiştirme (disp) — RIP-göreli dahil
    bool rip_goreli = false;    // rip+disp32
    bool segment_fs = false;     // kesim öneki fs: (PEB erişim taramaları)
    bool segment_gs = false;     // kesim öneki gs: (x64 PEB erişimi)
    // anlık değer (imm)
    bool imm_isaretli = false;  // işaret-uzatmalı imm
    uint64_t imm = 0;           // imm değeri (işaretsiz gösterim)
    unsigned bitler = 0;        // operand bit genişliği (8/16/32/64)
};

/// Çözülmüş tek talimat.
struct Talimat {
    uint64_t va = 0;             // talimat adresi (verilen başlangıç + ilerleme)
    size_t ofset = 0;            // girdi tamponu içi ofset
    size_t boyut = 0;            // bayt cinsinden uzunluk
    std::string mnemonik;        // "mov", "cpuid", "rdtsc"...
    std::string metin;           // "mov eax, dword ptr [esi]" (Intel söz dizimi)
    bool gecerli = false;        // çözülemeyen baytlar için false (geç atlama)
    // anlamsal bayraklar (x86/x64 ortak)
    bool cpuid_mi = false;
    bool rdtsc_mi = false;
    bool int_mi = false;         // herhangi bir int N (imm dahil)
    uint8_t int_numarasi = 0;    // int N imm değeri
    bool dr_erisimi = false;     // MOV r32,DRx / MOV DRx,r32
    bool cr_erisimi = false;     // MOV r32,CRx / MOV CRx,r32
    bool dallanma_mi = false;    // jmp/jcc/call/loop
    bool cagri_mi = false;       // call (rel32 / reg / mem)
    bool ret_mi = false;         // ret / ret imm16
    bool hedef_biliniyor = false;
    uint64_t hedef = 0;          // rel dal/cagri mutlak hedefi
    // Tier-A yapılandırılmış operandlar: op[0]=hedef, op[1]=kaynak (varsa).
    // BELLEK hedefli 'mov [rsp+8], imm' gibi formlarda op[0].tip=BELLEK olur.
    Operand op[2];
};

/// Zydis derlemeye dahil mi? (false → geri dönüş modu)
bool hazir();

/// Bayt tamponunu doğrusal süpürme ile çöz (başlangıç = tampon başı).
/// Geçersiz baytta 1-bayt atlama ile yeniden eşzamanlar.
/// maks_talimat = 0 → tampon sonuna kadar.
std::vector<Talimat> coz(const uint8_t* veri, size_t boyut, uint64_t bas_va,
                         size_t maks_talimat = 0);

/// x86-64 (LONG_64) sürümü — PE32+ hedefler için.
std::vector<Talimat> coz64(const uint8_t* veri, size_t boyut, uint64_t bas_va,
                           size_t maks_talimat = 0);

/// Bytes sürümleri.
std::vector<Talimat> coz(const Bytes& veri, uint64_t bas_va,
                         size_t maks_talimat = 0);
std::vector<Talimat> coz64(const Bytes& veri, uint64_t bas_va,
                           size_t maks_talimat = 0);

/// Belirli ofsette TEK talimat çöz (dispatch-site yürüyüşü için).
/// Geçersizse gecerli=false döner. x64=true → LONG_64 kip (Faz-4.5).
Talimat coz_tek(const uint8_t* veri, size_t boyut, size_t ofset,
                uint64_t va, bool x64 = false);

/// Talimat listesinde anlamsal süzgeç: koşulu sağlayan talimatların
/// ofsetlerini döndürür (talimat-doğrulamalı sayaçlar için).
std::vector<size_t> suz(const std::vector<Talimat>& talimatlar,
                        bool (*kosul)(const Talimat&));

/// Shannon entropisi (0..8) — katman sınıflandırma yardımcısı.
double entropi(const uint8_t* veri, size_t boyut);

}  // namespace disasm
}  // namespace vmp
