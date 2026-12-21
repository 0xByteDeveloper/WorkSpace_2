// vmp/diagnostics/verification.cpp — Tier-GOD-SSS: --verify motoru.
#include "vmp/diagnostics/verification.hpp"

#include <cstring>

#include "vmp/analysis/butunluk.hpp"
#include "vmp/emulator/livestep.hpp"
#include "vmp/pe/startup_layout.hpp"

namespace vmp {

namespace {

void yapisal_dogrula(const PE32& pe, YapisalDogrulama& y) {
    y.bolum_sayisi = int(pe.bolumler.size());
    y.bilgiler.push_back("bölüm sayısı: " + std::to_string(y.bolum_sayisi));
    // DataDirectory tutarlılığı
    if (pe.veri_dizinleri.size() != 16)
        y.hatalar.push_back("DataDirectory 16 giriş değil (" +
                            std::to_string(pe.veri_dizinleri.size()) + ")");
    // import dizini → descriptor + Hint/Name okunabilirliği
    if (const auto* imp = pe.veri_dizini(1)) {
        if (imp->rva && imp->boyut) {
            y.iat_descriptor_var = true;
            auto d0 = pe.rva_ham(imp->rva);
            if (!d0) {
                y.hatalar.push_back("import dizini RVA'ya eşlenmiyor");
            } else {
                size_t d = *d0;
                int dll_sayisi = 0;
                while (d + 20 <= pe.veri.size() && dll_sayisi < 64) {
                    uint32_t oft = 0, ft = 0, ad_rva = 0;
                    memcpy(&oft, pe.veri.data() + d, 4);
                    memcpy(&ad_rva, pe.veri.data() + d + 12, 4);
                    memcpy(&ft, pe.veri.data() + d + 16, 4);
                    if (!oft && !ft && !ad_rva) break;
                    // DLL adı okunabilir mi
                    auto ao = pe.rva_ham(ad_rva);
                    if (!ao || *ao >= pe.veri.size()) {
                        y.hatalar.push_back("descriptor DLL adı okunamıyor @" +
                                            std::to_string(d));
                        break;
                    }
                    std::string ad;
                    for (size_t q = *ao;
                         q < pe.veri.size() && ad.size() < 32; ++q) {
                        char ch = char(pe.veri[q]);
                        if (!ch) break;
                        ad += ch;
                    }
                    if (ad.empty())
                        y.hatalar.push_back("boş DLL adı (descriptor " +
                                            std::to_string(dll_sayisi) + ")");
                    // thunk dizisi + Hint/Name
                    uint32_t isaret = oft ? oft : ft;
                    int api = 0;
                    for (uint32_t k = 0; k < 4096; ++k) {
                        auto io = pe.rva_ham(isaret + k * 4);
                        if (!io || *io + 4 > pe.veri.size()) break;
                        uint32_t thunk = 0;
                        memcpy(&thunk, pe.veri.data() + *io, 4);
                        if (!thunk) break;
                        if (!(thunk & 0x80000000u)) {
                            auto no = pe.rva_ham(thunk + 2);
                            if (!no || *no >= pe.veri.size()) {
                                y.hatalar.push_back(
                                    "Hint/Name okunamıyor (thunk " +
                                    std::to_string(thunk) + ")");
                                break;
                            }
                            ++api;
                        }
                    }
                    y.iat_api_sayisi += api;
                    ++dll_sayisi;
                    d += 20;
                }
                y.bilgiler.push_back("import: " + std::to_string(dll_sayisi) +
                                     " DLL · " +
                                     std::to_string(y.iat_api_sayisi) +
                                     " API");
            }
        }
    }
    // startup/TLS
    StartupYerlesim sy = startup_yerlesimi_dogrula(pe);
    y.tls_dogrulandi = sy.hata.empty();
    if (!y.tls_dogrulandi)
        y.hatalar.push_back("startup/TLS: " + sy.hata);
    else
        y.bilgiler.push_back("startup/TLS: KABUL (EP @" +
                             std::to_string(sy.ep_rva) + " · TLS " +
                             (sy.tls_var ? "var" : "yok") + ")");
    y.gecerli = y.hatalar.empty();
}

}  // namespace

VerificationRapor verify_pe(const Bytes& dosya, uint32_t talimat_butcesi) {
    VerificationRapor r;
    // ── 1) yapısal ─────────────────────────────────────────────────────────────
    try {
        PE32 pe(dosya);
        yapisal_dogrula(pe, r.yapisal);
        // ── P0-b: "File corrupted" üç-durum — statik + CRC bölümleri ──────
        // (keşif: boş akış kümesiyle — verify çıktı PE'si paketli DEĞİLDIR;
        // LZMA katmanı yoktur, disk tabloları doğrudan taranır)
        {
            ButunlukRapor bt = butunluk_envanteri(pe, {});
            r.file_corrupted = file_corrupted_ucdurum(pe, bt);
        }
        // ── 2) çalışma-zamanı (LiveStep) ──────────────────────────────────
        if (livestep_kullanilabilir()) {
            LivestepMotor motor;
            if (motor.gorsel_kur(pe, {})) {
                r.calisma.kosulabildi = true;
                LivestepAyar ayar;
                ayar.giris_rva = pe.ep_rva;
                ayar.talimat_butcesi = talimat_butcesi;
                // P0-b: verdict gözcüleri ARTIK otomatik kurulur — statik
                // bulunan her "File corrupted" konumu gozlec_va'ya girer
                // (önce: çağıran hiçbir yerde yapılandırmıyordu → gözcü
                // hep boş kalıyordu — rakip-AI bulgusu).
                ayar.gozlec_va = file_corrupted_gozlec_va(r.file_corrupted.statik);
                LivestepSonuc s = motor.kos(ayar);
                r.calisma.tamamlandi = s.tamamlandi;
                r.calisma.talimat_sayisi = s.talimat_sayisi;
                r.calisma.api_cagrilari = s.api_cagrilari;
                r.calisma.api_cagri_turu = int(s.api_cagrilari.size());
                r.calisma.durma_nedeni = s.durma_nedeni;
                r.calisma.durus_eip = s.durus_eip;
                r.calisma.durus_rva = s.durus_rva;
                r.calisma.durus_son_talimat = s.durus_son_talimat;
                r.calisma.son_api = s.son_api;
                r.calisma.iat_slot_sayisi = s.iat_slot_sayisi;
                r.calisma.notlar =
                    s.etiket + " · LiveStep koşusu (MOCK çalışma-zamanı — "
                    "gerçek Windows davranışının KANITI DEĞİL, ölçümüdür)";
                // P0-b: emülasyon durumunu üç-durum raporuna birleştir
                emulasyon_birlestir(
                    r.file_corrupted, true, s.file_corrupted_erisimi,
                    s.nt_raise_harderror,
                    "gözcü " +
                        std::to_string(r.file_corrupted.statik.va_konumlar.size()) +
                        " VA (otomatik) · " +
                        std::to_string(s.talimat_sayisi) + " talimat");
            } else {
                r.calisma.notlar = "LiveStep görüntü kuramadı";
            }
        } else {
            r.calisma.notlar = "unicorn bağlı değil — çalışma-zamanı doğrulama "
                               "atlandı (yapısal tek başına yetersiz)";
        }
    } catch (const PEHata& e) {
        r.yapisal.hatalar.push_back(std::string("PE çözümleme: ") + e.what());
    }
    // ── karar ───────────────────────────────────────────────────────────────
    const bool calisma_olcumu_var = r.calisma.kosulabildi;
    const bool calisma_saglikli =
        !calisma_olcumu_var ||
        (r.calisma.talimat_sayisi > 0 &&
         (r.calisma.tamamlandi || r.calisma.talimat_sayisi >= talimat_butcesi));
    r.basarili = r.yapisal.gecerli && calisma_saglikli;
    r.karar =
        std::string(r.basarili ? "DOĞRULANDI" : "DOĞRULANAMADI") +
        " · yapısal: " + (r.yapisal.gecerli ? "geçti" : "hata") + " (" +
        std::to_string(r.yapisal.hatalar.size()) + " hata) · çalışma: " +
        (r.calisma.kosulabildi
             ? std::to_string(r.calisma.talimat_sayisi) + " talimat · " +
                   std::to_string(r.calisma.api_cagri_turu) + " API türü"
             : std::string("koşulamadı"));
    if (!r.basarili && !r.yapisal.hatalar.empty())
        r.karar += " · ilk hata: " + r.yapisal.hatalar[0];
    return r;
}

}  // namespace vmp
