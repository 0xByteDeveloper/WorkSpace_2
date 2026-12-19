// vmp/emulator/livestep.hpp — Unicorn livestep motoru (emulatu.py + V493
// k4/s4 derslerinin C++ birleşimi).
//
// Yetenekler (kanıt zinciri):
//   · PE + decode akışlarını Unicorn x86-32 belleğine eşleme
//   · REGPATCH/MEMPATCH: talimat sayacı penceresinde yazmaç/bellek yaması
//   · EBX evrim izleme (Δk verdict penceresi — V493 k4: 0xf3faa6e0→0x79d9bb98)
//   · verdict gözcüleri: "File corrupted" dizesi erişimi + NtRaiseHardError
//     çağrısı tespiti (V493 s4: hiç tetiklenmemeli)
//   · talimat bütçesi (123-141M talimat koşularının karşılığı)
//
// VMP_HAVE_UNICORN=0 ise motor stub olarak derlenir (livestep_kullanilabilir
// false döner) — build asla kırılmaz.
#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct EbxGozlem {
    uint64_t talimat_no = 0;
    uint32_t ebx = 0;
};

struct LivestepSonuc {
    bool kullanilabilir = false;   // unicorn bağlı mı
    bool tamamlandi = false;       // bütçe/bitış
    uint64_t talimat_sayisi = 0;
    std::string durma_nedeni;
    std::vector<EbxGozlem> ebx_evrimi;   // kararlı değerler (değişim anları)
    bool file_corrupted_erisimi = false; // verdict gözcüsü
    bool nt_raise_harderror = false;     // sessiz intihar gözcüsü
    // ── Faz-4: TEB/PEB + API shim gözlemleri ──────────────────────────────
    bool shim_kurulu = false;            // sahte ntdll/kernel32 + API shims
    std::map<std::string, int> api_cagrilari;   // API adı → çağrı sayısı
    uint32_t arena_ustu = 0;              // ayrılan bayt (LocalAlloc/VirtualAlloc)
    uint64_t peb_erisimi = 0;             // PEB okuma sayısı (anti-debug gözlemi)
    uint64_t peb_being_debugged_okundu = 0;  // PEB+2 (BeingDebugged) okuma
    std::string shim_notu;
    std::string notlar;
};

struct LivestepAyar {
    uint64_t talimat_butcesi = 200'000'000;  // V493: 128-141M civarı
    uint32_t giris_rva = 0;                  // koşu başlangıcı (EP ya da VM stub)
    uint32_t yigin_boyut = 1 << 20;
    // REGPATCH: talimat penceresi [bas, son) içinde ebx ^= delta_k
    bool regpatch_var = false;
    uint64_t regpatch_bas = 0;
    uint64_t regpatch_son = 10;
    uint32_t delta_k = 0;
    // verdict gözcüleri: bu VA aralıklarına erişim raporlanır
    std::vector<std::pair<uint32_t, std::string>> gozlec_va;  // (va, etiket)
    // EBX izleme örnekleme sıklığı (talimat)
    uint64_t ebx_ornekleme = 1 << 20;
    // null-yakını erişimde sayfa aç (shim'siz uzun koşular için; Python
    // emulatu 'rastgele_doldur' disiplininin deterministik karşılığı)
    bool null_sayfa_ac = false;
    // ── Faz-4: TEB/PEB/GDT + sahte ntdll/kernel32 + API shim katmanı ──────
    // kozvm_x32_kesif.py mimarisi (sentetik — wine DLL dosyası GEREKMEZ):
    // TEB@0x7ffdf000 · PEB@0x7ffdb000 · FS_BASE→TEB · sahte modüller +
    // export dizini + ~25 API shim (LocalAlloc/VirtualAlloc/IsDebuggerPresent/
    // NtQueryInformationProcess/GetSystemFirmwareTable/...) · arena@0x61000000
    bool shim_kur = true;
};

/// Bellek görüntüsü kur: PE bölümleri + decode akışları + yığın.
/// Unicorn yoksa false döner.
bool bellek_gorseli_kur(class LivestepMotor& motor, const PE32& pe,
                        const std::map<uint32_t, Bytes>& akislar);

/// Livestep koşusu. Kullanılamıyorsa (unicorn yok) sonuç.kullanilabilir=false.
class LivestepMotor {
   public:
    LivestepMotor();
    ~LivestepMotor();
    LivestepMotor(const LivestepMotor&) = delete;
    LivestepMotor& operator=(const LivestepMotor&) = delete;

    /// Bellek görüntüsü kur (bölümler ImageBase'e eşlenir, akışlar VA'ya).
    bool gorsel_kur(const PE32& pe, const std::map<uint32_t, Bytes>& akislar);

    /// Koşuyu başlat; sonuç raporunu döndür.
    LivestepSonuc kos(const LivestepAyar& ayar);

    /// Dahili duruma erişim (impl).
    struct Impl;
    Impl& impl() { return *impl_; }

   private:
    Impl* impl_ = nullptr;

public:
    /// Faz-4: TEB/PEB + sahte modüller + API shim kurulumu (gorsel_kur).
    void shim_katmani_kur(const PE32& pe);
    /// Faz-4: shim API çağrısı — argümanları yığıttan okur, EAX'ı belirler.
    /// (hook geri-çağrısından erişilir — public)
    void shim_cagrisi(uint32_t adres);
};

/// Unicorn bağlı mı?
bool livestep_kullanilabilir();

}  // namespace vmp
