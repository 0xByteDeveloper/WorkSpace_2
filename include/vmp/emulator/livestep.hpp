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
    // ── Faz-4.5 (denetim livestep): dürüstlük etiketi + duruş tanılığı ────
    /// Her livestep çıktısının taşıdığı etiket: emülasyon SONUÇLARI gerçek
    /// Windows çalışma-zamanı davranışı DEĞİLDİR (shim'ler sentetiktir).
    std::string etiket = "MOCKED_EMULATION";
    uint32_t durus_eip = 0;             // hata duruşunda EIP (ölçüm-önce)
    int32_t durus_rva = -1;             // görüntü-içi RVA (-1 = görüntü dışı)
    uint32_t durus_esp = 0;             // duruş anında ESP
    uint32_t son_api_esp = 0;           // son shim çağrısı anında ESP
    std::string durus_son_talimat;      // son yürütülen talimat (hex bayt)
    std::string son_api;                // duruştan önceki son shim çağrısı
    bool durus_shim_bolgesinde = false; // duruş noktası shim bölgesinde mi
    bool ldr_kurulu = false;            // PEB→Ldr üçlü listesi kurulu mu
    int iat_slot_sayisi = 0;            // shim'e bağlanan IAT yuvası sayısı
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
    /// Tier-S: x64 katman (GS-TEB · Ldr64 · kernelbase/ucrtbase · ApiSetMap
    /// v6 · SYSCALL/CPUID/RDTSC kancaları kos() içinde bağlanır).
    void x64_shim_katmani_kur(const PE32& pe);
    /// Tier-S: x64 sahte modül (PE32+ başlık + export iskeleti).
    void modul_yaz64(uint32_t modul, const char* dll_adi);
    /// Faz-4: shim API çağrısı — argümanları yığıttan okur, EAX'ı belirler.
    /// (hook geri-çağrısından erişilir — public)
    void shim_cagrisi(uint32_t adres);
    /// Faz-4.5: PE'nin import/IAT yuvalarını shim stub adreslerine bağlar.
    /// YALNIZ emülasyon belleğinde (MOCKED_EMULATION) — disk çıktısı YOK.
    /// Import dizini sıfırlanmış (VMP-strip) hedeflerde bağlanacak yuva yok.
    void iat_bagla(const PE32& pe);
    // ── Faz-4.5 tanılama API'leri (test + rapor için) ─────────────────────
    bool bellek_oku(uint64_t va, void* cikti, size_t boyut) const;
    int iat_bagli_sayisi() const;
    bool shim_bolgesinde(uint32_t va) const;
    /// Ldr üçlü listesinde DLL adı ara → DllBase döner. [Faz-A.5] çıkış
    /// parametresi uint64_t: x64'te 4 GB ÜZERİ modül tabanları (gerçek
    /// Windows'ta 0x7FF... hep böyledir) KESİLMEDEN korunur; x86 değerleri
    /// genişleterek aynı kalır.
    bool ldr_modul_tabani(const char* dll_adi, uint64_t& taban) const;
};

/// Unicorn bağlı mı?
bool livestep_kullanilabilir();

}  // namespace vmp
