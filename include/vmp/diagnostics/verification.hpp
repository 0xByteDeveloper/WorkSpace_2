// vmp/diagnostics/verification.hpp — Tier-GOD-SSS: kapalı döngü doğrulama
// motoru (--verify).
//
/// 1) YAPISAL DOĞRULAMA: çıktı PE diskten yeniden PE32 + StartupLayout ile
///    doğrulanır (bölümler · hizalamalar · DataDirectory · IAT Hint/Name ·
///    TLS · çağrı hedefleri).
/// 2) ÇALIŞMA-ZAMANI DOĞRULAMA: çıktı PE kendi LiveStep motoruna yüklenir
///    (mock etiketli PEB→Ldr + export + ApiSetMap + syscall shims),
///    yeniden-inşa edilmiş OEP'den başlatılır: geçerli IAT yuvaları
///    üzerinden hangi DLL!API'ler çağrıldığı · CRT başlatmasının ilerleyişi
///    · sorunsuz yürütülen talimat sayısı ölçülür. Kırılma olursa durduğu
///    RVA + son talimat + eksik import raporlanır; BAŞARISIZ doğrulama
///    asla 'başarılı' sayılmaz.
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "vmp/analysis/butunluk.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct YapisalDogrulama {
    bool gecerli = false;
    std::vector<std::string> hatalar;
    std::vector<std::string> bilgiler;
    int bolum_sayisi = 0;
    bool iat_descriptor_var = false;
    int iat_api_sayisi = 0;
    bool tls_dogrulandi = false;
};

struct CalismaDogrulama {
    bool kosulabildi = false;         // LiveStep yüklenebildi mi
    bool tamamlandi = false;          // doğal son ya da bütçe dolması
    uint64_t talimat_sayisi = 0;
    int api_cagri_turu = 0;           // farklı API sayısı
    std::map<std::string, int> api_cagrilari;
    std::string durma_nedeni;
    uint32_t durus_eip = 0;
    int32_t durus_rva = -1;
    std::string durus_son_talimat;
    std::string son_api;
    int iat_slot_sayisi = 0;
    std::string notlar;               // MOCKED_EMULATION etiketi daima
};

struct VerificationRapor {
    YapisalDogrulama yapisal;
    CalismaDogrulama calisma;
    // P0-b: "File corrupted" üç-durum (statik + CRC + emülasyon gözcüsü —
    // gözcü VA'ları artık otomatik yapılandırılır)
    FileCorruptedUcDurum file_corrupted;
    bool basarili = false;            // yapısal + koşu ölçüm bileşimi
    std::string karar;                // insan-okur özet
    std::string etiket = "MOCKED_EMULATION";
};

/// Kapalı döngü doğrulama: diskteki PE dosyasını yapısal + çalışma-zamanı
/// olarak doğrula. talimat_butcesi: LiveStep koşu bütçesi.
VerificationRapor verify_pe(const Bytes& dosya,
                            uint32_t talimat_butcesi = 2'000'000);

}  // namespace vmp
