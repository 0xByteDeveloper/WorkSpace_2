// vmp/analysis/analiz_envanter.hpp — P1-a: 13 anti-debug kontrolü + 5 anti-VM
// bacağının TAM envanteri (rakip-AI denetimi: "13 kontrolün tamamının bağımsız
// analiz motoruyla uygulandığı anlamına gelmiyor" — bu modül her kontrolün
// durumunu KANITLA raporlar; bulunamayan 'uygulama-dışı' değil BULUNAMADI,
// statik taramayla kanıtlanamayan ALGILAMA-SINIRLI olarak işaretlenir).
//
// Durum taksonomisi (prompt1.txt §11 ile uyumlu):
//   BULUNDU          — statik kanıt bulundu (konum + kanıt açıklaması ile)
//   BULUNAMADI       — tarama yapıldı, kanıt yok (yokluk-kanıtı DEĞİL)
//   ALGILAMA-SINIRLI — bu kontrol statik analizle tam kanıtlanamaz
//                      (ör. CloseHandle(0xFFFFFFFF) — yaygın API)
//   UYGULAMA-DIŞI    — yalnız çalışma-zamanında gözlemlenebilir (livestep)
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "vmp/analysis/anti_analiz.hpp"
#include "vmp/analysis/butunluk.hpp"
#include "vmp/analysis/vmp_profiler.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

enum class EnvDurum { BULUNDU, BULUNAMADI, ALGILAMA_SINIRLI, UYGULAMA_DISI };

const char* env_durum_metni(EnvDurum d);

struct EnvKontrol {
    std::string ad;         // "PEB BeingDebugged" ...
    EnvDurum durum = EnvDurum::BULUNAMADI;
    int adet = 0;           // kanıt konumu sayısı (BULUNDU iken >0)
    std::string kanit;      // nasıl bulundu (desen/İHA/sabit)
    std::vector<uint32_t> konumlar;  // RVA'lar (maks 8)
    std::string notlar;     // dürüst kısıt açıklaması
};

struct AnalizEnvanter {
    // anti_debug.yaml 13 kontrol — SIRALI (yaml sırası)
    std::vector<EnvKontrol> kontrol_13;
    // anti_vm.yaml 5 bacak — SIRALI
    std::vector<EnvKontrol> bacak_5;
    int bulundu_kontrol = 0;
    int sinirli_kontrol = 0;
    int bulundu_bacak = 0;
    std::vector<std::string> ozet_satirlari;
};

/// Mevcut analiz kanıtlarını (anti-analiz bulguları + sürüm profili +
/// bütünlük envanteri) birleştir + eksik kalan statik taramaları çalıştır.
/// aa/vp/bt işaretçileri opsiyonel (nullptr → o kanıt katkısı atlanır).
AnalizEnvanter analiz_envanteri_cikar(
    const PE32& pe, const std::map<uint32_t, Bytes>& akislar,
    const AntiAnalizRapor* aa, const VmpProfilerRapor* vp,
    const ButunlukRapor* bt);

}  // namespace vmp
