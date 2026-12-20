// MOB EP livestep koşusu — Faz-4.5 duruş tanısı ölçümü (denetim livestep-a).
// Amaç: 101K duruşunun NEDENİNİ varsaymadan ÖNCE ölçmek: EIP/RVA/son-talimat/
// ESP/son-API. Tüm çıktılar MOCKED_EMULATION etiketlidir.
#include <cstdio>
#include <filesystem>
#include <map>
#include <string>

#include "vmp/core/hexutil.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/emulator/livestep.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/lzma.hpp"

using namespace vmp;

int main(int argc, char** argv) {
    std::string yol =
        argc > 1 ? argv[1] : "tests/fixtures/metin2-mobware-v3-loader.V525.exe";
    if (!std::filesystem::exists(yol)) {
        printf("fixture yok: %s\n", yol.c_str());
        return 1;
    }
    auto v = dosya_oku(yol);
    printf("dosya: %s (%zu bayt)\n", yol.c_str(), v->size());
    PE32 pe(*v);
    printf("x64=%d EP_RVA=%#x bölümler=%u\n", int(pe.x64), pe.ep_rva,
           unsigned(pe.n_bolum));

    KB kb = KB::yukle(argc > 2 ? argv[2] : "knowledge");
    LzmaDetay detay;
    auto akislar = lzma_asamasi(pe, kb, detay);
    printf("LZMA akışı: %zu\n", akislar.size());

    LivestepMotor motor;
    if (!motor.gorsel_kur(pe, akislar)) {
        printf("gorsel_kur BAŞARISIZ (x64=%d — livestep yalnız x86-32)\n",
               int(pe.x64));
        return 2;
    }
    printf("IAT bağlama: %d yuva · PEB→Ldr: KURULU\n", motor.iat_bagli_sayisi());

    LivestepAyar ayar;
    ayar.giris_rva = pe.ep_rva;
    ayar.talimat_butcesi = 300000;   // 101K eşiğinin üstü
    LivestepSonuc s = motor.kos(ayar);

    printf("========== KOŞU SONUCU (MOCKED_EMULATION) ==========\n");
    printf("talimat: %llu · tamamlandı: %d\n",
           (unsigned long long)s.talimat_sayisi, int(s.tamamlandi));
    printf("durma: %s\n", s.durma_nedeni.c_str());
    printf("etiket: %s\n", s.etiket.c_str());
    printf("duruş: EIP=%#x RVA=%d ESP=%#x shim-bölge=%d son-api=%s\n",
           s.durus_eip, int(s.durus_rva), s.durus_esp,
           int(s.durus_shim_bolgesinde), s.son_api.c_str());
    printf("son-talimat baytları: %s\n",
           s.durus_son_talimat.c_str());
    printf("API çağrıları (%zu farklı):\n", s.api_cagrilari.size());
    for (const auto& [ad, n] : s.api_cagrilari)
        printf("  %-32s %d\n", ad.c_str(), n);
    printf("PEB erişimi: %llu · BeingDebugged okuma: %llu\n",
           (unsigned long long)s.peb_erisimi,
           (unsigned long long)s.peb_being_debugged_okundu);
    printf("File-corrupted: %d · NtRaiseHardError: %d\n",
           int(s.file_corrupted_erisimi), int(s.nt_raise_harderror));
    printf("notlar: %s\n", s.notlar.c_str());
    return 0;
}
