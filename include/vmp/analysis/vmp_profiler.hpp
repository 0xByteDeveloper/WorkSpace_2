// vmp/analysis/vmp_profiler.hpp — Tier-A: VMP 3.3.1→3.12.0 sürüm & koruma
// parmak izleyici.
//
// Temiz-oda kaynakları (yalnız ALGORİTMA/DESEN bilgisi; kod kopyalanmadı —
// docs/TEMIZ_ODA_ATIFLARI.md):
//   · KozDbg/direct_syscalls.inl::scanSyscalls — ClusteredSyscalls (3.6:
//     ±0x400 içinde ≥4 '0f 05' kümesi) vs ScatteredSyscalls (3.8+:
//     '0f 05' sonrası push/pushfq/call-rel32 devamlılığı) motor ayrımı;
//     rangeDecoderPage (81 Fx 00 00 00 01 + 0F B6 + C1 /5 08 + jcc)
//   · KozDbg/x86_syscalls.inl — WOW64 far-jump gate (EA .. 33 00)
//   · KozDbg/direct_syscalls.inl — POPFD/RDTSC/NOP TF-tuzağı (9D 0F 31 90),
//     NtOpenFile("\\??\\TitanHide") kalıbı, DbgUiRemoteBreakin gözcüsü
//   · KozVM/plugin.cpp::handler — CPUID (0F A2) sonrası sınırlı yürüyüşle
//     4-çıktı store-slice doğrulayıcı (yalancı CPUID gürültüsünü eler)
//   · KozVM/plugin.cpp::firmwareSignature — 8-vendor karşılaştırma zinciri
//     tarayıcısı (QEMU/Oracle/innotek/VirtualBox/Virtual Platform/VMware/
//     Parallels/777777) + 3.9.4/3.10.1 prolog ayrımı
//
// Kapsam: YALNIZ statik tespit. Bu modül kanıt üretir, hüküm vermez;
// 'sürüm' çıktıları desen-kanıt zincirlerine bağlıdır.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

/// VMP native çağrı motoru (KozDbg Engine sınıflaması).
enum class VmpMotor {
    Bilinmiyor,       // kanıt yok
    Api,              // 3.3.1–3.5.x: native çağrı yok / API-tabanlı
    KumeliSyscall,    // 3.6: ±0x400 içinde ≥4 syscall kümesi
    DaginikSyscall,   // 3.8+: syscall + push/call devamlılığı
};

const char* vmp_motor_metni(VmpMotor m);

struct VmpProfilerRapor {
    VmpMotor motor = VmpMotor::Bilinmiyor;
    std::string surum_araligi;         // kanıt zincirinden üretilen aralık
    // syscall parmak izi
    int syscall_sayisi = 0;            // talimat-doğrulanmış '0f 05'
    bool kumeleme = false;             // en az bir kume (≥4 site ±0x400)
    int kume_site_sayisi = 0;
    bool daginik_devamlilik = false;   // push/pushfq/call-rel32 devamı
    int devamsiz_site = 0;             // devamlılık KANITLANAMAYAN site sayısı
    std::vector<uint32_t> syscall_rvalar;  // ilk N kanıt RVA'sı
    // yan kalıplar
    bool range_decoder_sayfasi = false;
    std::vector<uint32_t> range_decoder_rvalar;
    bool wow64_kapi = false;
    std::vector<uint32_t> wow64_rvalar;
    bool tf_tuzagi = false;            // 9D 0F 31 90
    std::vector<uint32_t> tf_rvalar;
    bool titanhide = false;
    bool dbgui_remote_breakin = false;
    // CPUID (KozVM handler doğrulaması — x64)
    int cpuid_site_sayisi = 0;
    int dogrulanmis_cpuid_handler = 0; // slice-kanıtlı
    std::vector<uint32_t> dogrulanmis_cpuid_rvalar;
    // firmware (KozVM 8-vendor tarayıcısı — x64)
    bool firmware_tarayici = false;
    uint32_t firmware_rva = 0;
    std::string firmware_prolog;       // "3.9.4+" | "3.10.1"
    std::vector<std::string> vendor_zincirleri;  // doğrulanan vendor adları
    // özet
    std::string surum_profili;         // insan-okur karar metni
    std::vector<std::string> kanitlar; // kanıt zinciri (denetim izi)
    bool zydis_dogrulamali = false;    // talimat-sınırı doğrulaması yapıldı mı
};

/// PE üzerinde VMP sürüm/koruma parmak izi çıkar. Salt-okunur.
/// x64=true → CPUID-handler/firmware taramaları dahil (bunlar x64 desenleri).
VmpProfilerRapor vmp_profili_cikar(const PE32& pe);

}  // namespace vmp
