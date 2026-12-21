// vmp/unpack/idata.cpp — asama_idata.py çevirisi (Y467-Y473).
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/idata.hpp"

#include <algorithm>
#include <cstring>

namespace vmp {

namespace {

// Y467 sözlüğü: standart MSVC/Win32 isimleri (kamuya açık ad uzayı).
const char* STANDART_SOZLUK[] = {
    "InitializeCriticalSectionAndSpinCount",
    "_invalid_parameter_noinfo_noreturn",
    "_register_thread_local_exe_atexit_callback",
    "_execute_thread_local_dtors_and_abort",
    "_initialize_narrow_environment",
    "_initialize_wide_environment",
    "InitializeSListHead", "QueryPerformanceCounter",
    "GetCurrentProcessId", "UnhandledExceptionFilter",
    "SetUnhandledExceptionFilter", "GetSystemTimeAsFileTime",
    "InterlockedCompareExchange", "InterlockedExchange",
    "IsProcessorFeaturePresent", "GetUserObjectInformationA",
    "GetLastActivePopup", "GetActiveWindow", "CorExitProcess",
    "DecodePointer", "EncodePointer",
    "FlsAlloc", "FlsFree", "FlsGetValue", "FlsSetValue",
    "TerminateProcess", "GetCurrentProcess",
};
constexpr int SAGLAM_K = 33;   // K[0..32] çapa-oylamasıyla kanıtlı bölge
constexpr uint32_t DIZI_KOSU_UST = 0x100;

std::optional<uint32_t> rva2off(const PE32& pe, uint32_t rva) {
    for (const auto& b : pe.bolumler) {
        uint32_t aralik = std::max(b.vsz, b.rsz);
        if (b.va <= rva && rva < b.va + aralik)
            return b.ham + (rva - b.va);
    }
    return std::nullopt;
}

/// Y467: K kuyruğunu sözlük adaylarından oylamayla düzelt/uzat.
std::pair<Bytes, int> k_kuyruk_duzelt(const Bytes& k0,
                                      const std::vector<OkvKayit>& kayitlar,
                                      const Bytes& ham, uint32_t b9_lo) {
    int duzeltme = 0;
    if (k0.size() < size_t(SAGLAM_K)) return {k0, 0};
    Bytes k = k0;
    // pozisyon → {değer → oy}
    std::map<size_t, std::map<uint8_t, int>> destek;
    for (const char* isim_c : STANDART_SOZLUK) {
        Bytes isim(isim_c, isim_c + strlen(isim_c));
        for (const auto& kay : kayitlar) {
            size_t bas = size_t(kay.dw2) - b9_lo;
            if (bas >= ham.size()) continue;
            size_t b_uz = std::min(isim.size() + 2, ham.size() - bas);
            if (b_uz < size_t(SAGLAM_K)) continue;
            bool tamam = true;
            for (size_t j = 0; j < std::min<size_t>({size_t(SAGLAM_K), isim.size(), b_uz}); ++j)
                if ((ham[bas + j] ^ k[j]) != isim[j]) {
                    tamam = false;
                    break;
                }
            if (!tamam) continue;
            for (size_t j = SAGLAM_K; j < std::min(isim.size() + 1, b_uz); ++j) {
                uint8_t p = ham[bas + j] ^ (j < isim.size() ? isim[j] : 0);
                ++destek[j][p];
            }
        }
    }
    // düzeltmeler (mevcut pozisyonlar): ≥2 oy
    for (size_t j = SAGLAM_K; j < k.size(); ++j) {
        auto it = destek.find(j);
        if (it == destek.end()) continue;
        uint8_t deger = 0;
        int oy = 0;
        for (auto& [d, o] : it->second)
            if (o > oy) {
                oy = o;
                deger = d;
            }
        if (oy >= 2 && deger != k[j]) {
            k[j] = deger;
            ++duzeltme;
        }
    }
    // uzatma: tek oy yeter (sözlük-çapalı bilinen-düzmetin)
    size_t j = k.size();
    while (j < 56) {
        auto it = destek.find(j);
        if (it == destek.end()) break;
        uint8_t deger = 0;
        int oy = 0;
        for (auto& [d, o] : it->second)
            if (o > oy) {
                oy = o;
                deger = d;
            }
        if (oy >= 1) {
            k.push_back(deger);
            ++j;
        } else {
            break;
        }
    }
    return {std::move(k), duzeltme};
}

/// Y468 birincil: geri-yazımlı .text ff15/ff25 VA-operand taraması.
/// YALNIZ x86 modeli: x64'te FF15/FF25 disp32 RIP-göreli olduğundan mutlak
/// VA çıkarımı YANLIŞ sonuç üretir — x64 girişte dürüstçe boş döner
/// (rakip-AI denetimi: eskiden uint32_t dönüşümüyle üst 32 bit kesilip
/// sessiz yanlış slot hesaplanıyordu).
std::map<uint32_t, int> yuva_tara_text(const Bytes& fu_veri, const PE32& fu_pe,
                                       uint32_t iat_lo, uint32_t iat_hi) {
    std::map<uint32_t, int> yuvalar;
    if (fu_pe.x64) return yuvalar;  // UNSUPPORTED_ARCHITECTURE (x86 modeli)
    // Tier-0 (denetim): elle opt+28 (ImageBase) okuma yerine merkezi
    // mimari-farkındalıklı alan — PE32+'ta opt+28 YÜKSEK dword'dur (yanlış
    // değer üretir); goruntu_tabani64 her iki mimaride doğru tabanı taşır.
    const uint32_t image_base = uint32_t(fu_pe.goruntu_tabani64);
    const Bolum* mt = fu_pe.metin_bolumu();
    if (!mt) return yuvalar;
    const uint8_t* text = fu_veri.data() + mt->ham;
    size_t text_uz = std::min<size_t>(mt->rsz, fu_veri.size() - mt->ham);
    for (const uint8_t* desen : {(const uint8_t*)"\xff\x25", (const uint8_t*)"\xff\x15"}) {
        int64_t j = ara(text, text_uz, desen, 2, 0);
        while (j >= 0) {
            if (size_t(j) + 6 <= text_uz) {
                uint32_t va;
                memcpy(&va, text + j + 2, 4);
                uint32_t slot = va - image_base;
                if (iat_lo <= slot && slot < iat_hi) ++yuvalar[slot];
            }
            j = ara(text, text_uz, desen, 2, j + 2);
        }
    }
    return yuvalar;
}

struct Dizi {
    uint32_t bas_rva;
    std::vector<uint32_t> yuvalar;
};

/// Y468 ikincil: paketli-decode .idata dolu-pozisyon yürüyüşü.
std::vector<Dizi> yuva_yuruyus_idata(const Bytes& ida, uint32_t ida_va) {
    std::vector<std::pair<uint32_t, uint32_t>> diziler;
    size_t n = ida.size() / 4;
    std::vector<uint32_t> dolu;
    for (size_t i = 0; i < n; ++i) {
        uint32_t v;
        memcpy(&v, ida.data() + i * 4, 4);
        if (v) dolu.push_back(uint32_t(i));
    }
    std::vector<Dizi> sonuc;
    if (dolu.empty()) return sonuc;
    uint32_t bas = dolu[0], once = dolu[0];
    bool kirildi = false;
    for (size_t i = 1; i < dolu.size(); ++i) {
        uint32_t d = dolu[i];
        if (d - once > 2) {
            if ((once - bas + 1) * 4 > DIZI_KOSU_UST) {
                kirildi = true;
                break;
            }
            diziler.emplace_back(bas, once);
            bas = d;
        }
        once = d;
    }
    if (!kirildi && (once - bas + 1) * 4 <= DIZI_KOSU_UST)
        diziler.emplace_back(bas, once);
    for (auto& [a, b] : diziler) {
        Dizi d;
        d.bas_rva = ida_va + a * 4;
        for (uint32_t i = a; i <= b; ++i)
            d.yuvalar.push_back(ida_va + i * 4);
        sonuc.push_back(std::move(d));
    }
    return sonuc;
}

}  // namespace

IdataRapor idata_asamasi(const PE32& pak_pe, const Bytes& pak_veri,
                         const std::map<uint32_t, Bytes>& akislar, const KB& kb,
                         const Bytes& fu_veri, const PE32& fu_pe,
                         std::optional<Bytes>& fu3_cikti) {
    IdataRapor sonuc;
    fu3_cikti.reset();

    // Mimari kapısı (rakip-AI denetimi): .idata yeniden-inşası x86 mutlak-VA
    // FF15/FF25 modeline bağlıdır; x64 RIP-göreli modeli henüz uygulanmadı —
    // sessizce yanlış 32-bit sonuç üretmek yerine AÇIK reddet.
    if (pak_pe.x64 || fu_pe.x64) {
        sonuc.durum = "hata";
        sonuc.neden =
            "UNSUPPORTED_ARCHITECTURE — İDATA yeniden-inşası x86 mutlak-VA "
            "FF15/FF25 koçan modeli gerektirir; x64 RIP-göreli analizi "
            "henüz uygulanmadı (dürüst reddi)";
        return sonuc;
    }

    // 1) OKV bağlamı
    auto kayitlar = kayit_dizisi_bul(pak_pe, pak_veri, akislar);
    if (kayitlar.size() < 50) {
        sonuc.neden = "kayıt dizisi yok — OKV sınıfı profil değil";
        return sonuc;
    }
    const Bolum* b9 = nullptr;
    for (const auto& b : pak_pe.bolumler)
        if (b.va <= pak_pe.ep_rva &&
            pak_pe.ep_rva < b.va + std::max(b.vsz, uint32_t(1)) && b.rsz > 0) {
            b9 = &b;
            break;
        }
    if (!b9) {
        sonuc.neden = "EP bölümü yok";
        return sonuc;
    }
    Bytes ham(pak_veri.begin() + b9->ham,
              pak_veri.begin() + std::min<size_t>(b9->ham + b9->rsz, pak_veri.size()));
    // VM akışı (okv ile aynı kural — V474 Ö60)
    const Bolum* vm = vm_bolumu_bul(pak_pe, akislar);
    Bytes okv_icerik;
    if (vm) {
        if (vm->rsz == 0) {
            auto it = akislar.find(vm->va);
            if (it != akislar.end()) okv_icerik = it->second;
        } else {
            okv_icerik.assign(pak_veri.begin() + vm->ham,
                              pak_veri.begin() + std::min<size_t>(vm->ham + vm->rsz,
                                                                  pak_veri.size()));
        }
    }
    OkvRapor okv_detay;
    auto k0_opt = k_onyukle(kayitlar, ham, b9->va, okv_icerik, okv_detay);
    if (!k0_opt) {
        sonuc.neden = "K önyüklemesi başarısız";
        return sonuc;
    }
    auto [K, duzeltme] = k_kuyruk_duzelt(*k0_opt, kayitlar, ham, b9->va);
    sonuc.K_boyut_once = int(k0_opt->size());
    sonuc.K_boyut_sonra = int(K.size());
    sonuc.duzeltme_sayisi = duzeltme;

    // 2) .idata + yuva keşfi (Y468)
    const Bolum* ida_bolum = pak_pe.bolum(".idata");
    if (!ida_bolum) {
        sonuc.neden = ".idata bölümü yok";
        return sonuc;
    }
    Bytes ida;
    if (ida_bolum->rsz == 0) {
        auto it = akislar.find(ida_bolum->va);
        if (it != akislar.end()) ida = it->second;
    } else {
        ida.assign(pak_veri.begin() + ida_bolum->ham,
                   pak_veri.begin() + std::min<size_t>(ida_bolum->ham + ida_bolum->rsz,
                                                       pak_veri.size()));
    }
    if (ida.size() < ida_bolum->vsz) ida.resize(ida_bolum->vsz, 0);
    uint32_t ida_va = ida_bolum->va, ida_vsz = ida_bolum->vsz;

    std::vector<Dizi> diziler;
    auto yuvalar_text = yuva_tara_text(fu_veri, fu_pe, ida_va, ida_va + ida_vsz);
    auto diziler_yuruyus = yuva_yuruyus_idata(ida, ida_va);
    if (!yuvalar_text.empty()) {
        std::vector<uint32_t> yuvalar;
        for (const auto& [y, _] : yuvalar_text) yuvalar.push_back(y);
        std::sort(yuvalar.begin(), yuvalar.end());
        uint32_t bas = yuvalar[0], once = yuvalar[0];
        for (size_t i = 1; i <= yuvalar.size(); ++i) {
            if (i == yuvalar.size() || yuvalar[i] - once > 4) {
                Dizi d;
                d.bas_rva = bas;
                for (uint32_t y = bas; y <= once + 4; y += 4)
                    d.yuvalar.push_back(y);
                diziler.push_back(std::move(d));
                if (i < yuvalar.size()) bas = yuvalar[i];
            }
            if (i < yuvalar.size()) once = yuvalar[i];
        }
        sonuc.kesif_modu = "text-tarama (Y468 birincil)";
    } else {
        diziler = diziler_yuruyus;
        sonuc.kesif_modu = "idata-yürüyüş (Y468 ikincil)";
    }
    int tum_yuva = 0;
    std::set<uint32_t> yuruyus_kumesi;
    for (const auto& d : diziler_yuruyus)
        for (auto y : d.yuvalar) yuruyus_kumesi.insert(y);
    int capraz = 0;
    for (const auto& d : diziler) {
        tum_yuva += int(d.yuvalar.size());
        for (auto y : d.yuvalar)
            if (yuruyus_kumesi.count(y)) ++capraz;
    }
    sonuc.yuva_sayisi = tum_yuva;
    sonuc.dizi_sayisi = int(diziler.size());
    sonuc.capraz_teyit =
        std::to_string(capraz) + "/" + std::to_string(yuruyus_kumesi.size());
    if (diziler.empty() || tum_yuva == 0) {
        sonuc.neden = "IAT yuvası bulunamadı";
        return sonuc;
    }

    // 3) gruplar + eşleme + boşluklar (Y469/Y470)
    // kayıtları DLL-grup pencerelerine ayır
    std::vector<std::pair<std::string, std::vector<std::string>>> gruplar;
    {
        std::string aktif = "?";
        std::vector<std::pair<std::string, std::string>> cozum;  // (dll, api)
        const std::set<uint8_t>& KK = *([] {
            static std::set<uint8_t> s;
            const char* kume = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                               "abcdefghijklmnopqrstuvwxyz0123456789_@?$";
            while (*kume) s.insert(uint8_t(*kume++));
            return &s;
        })();
        for (const auto& kay : kayitlar) {
            // dw1 → DLL adı mı
            if (b9->va <= kay.dw1 && kay.dw1 < b9->va + b9->rsz) {
                size_t bas = size_t(kay.dw1) - b9->va;
                if (bas + 4 <= ham.size()) {
                    Bytes ad;
                    bool tk = true;
                    for (size_t j = 0; j < 40 && bas + j < ham.size(); ++j) {
                        uint8_t p = ham[bas + j] ^
                                    (j < K.size() ? K[j] : 0);
                        if (p == 0) break;
                        if (p < 0x20 || p >= 0x7F) {
                            tk = false;
                            break;
                        }
                        ad.push_back(p);
                    }
                    std::string s(ad.begin(), ad.end());
                    if (tk && (ile_biter(s, ".dll") || ile_biter(s, ".DLL")))
                        aktif = s;
                }
            }
            // dw2 → API adı
            size_t bas = size_t(kay.dw2) - b9->va;
            if (bas >= ham.size()) continue;
            Bytes ad;
            bool tk = true;
            for (size_t j = 0; j < 64 && bas + j < ham.size(); ++j) {
                uint8_t p = ham[bas + j] ^ (j < K.size() ? K[j] : 0);
                if (p == 0) break;
                if (!KK.count(p)) {
                    tk = false;
                    break;
                }
                ad.push_back(p);
            }
            if (tk && ad.size() >= 3 && ad.size() <= 48 && aktif != "?")
                cozum.emplace_back(aktif, std::string(ad.begin(), ad.end()));
        }
        std::map<std::string, std::set<std::string>> tekil;
        std::vector<std::string> sira;
        for (const auto& [dll, api] : cozum) {
            if (!tekil.count(dll)) {
                tekil[dll] = {};
                sira.push_back(dll);
            }
            tekil[dll].insert(api);
        }
        for (const auto& dll : sira) {
            std::vector<std::string> apis(tekil[dll].begin(), tekil[dll].end());
            gruplar.emplace_back(dll, std::move(apis));
        }
    }
    // grupları ASCII sırala + dizilere ata (Y469)
    std::sort(gruplar.begin(), gruplar.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    // eşleşme
    std::vector<std::tuple<std::string, const Dizi*,
                           const std::vector<std::string>*>> eslesme;
    for (size_t i = 0; i < gruplar.size() && i < diziler.size(); ++i)
        eslesme.emplace_back(gruplar[i].first, &diziler[i], &gruplar[i].second);

    // boşluk yuvaları: paketli .idata içinde değeri düzmetin (geçerli .idata-RVA)
    std::set<uint32_t> bosluklar;
    for (const auto& d : diziler)
        for (uint32_t y : d.yuvalar) {
            size_t o = size_t(y) - ida_va;
            if (o + 4 > ida.size()) continue;
            uint32_t v;
            memcpy(&v, ida.data() + o, 4);
            if (ida_va <= v && v < ida_va + ida.size()) bosluklar.insert(y);
        }
    sonuc.bosluk_yuva = int(bosluklar.size());

    // atama (Y470): kayıtları sırayla, boşluk atlayarak
    std::map<std::pair<std::string, uint32_t>, std::map<uint32_t, std::string>> atamalar;
    int atanan = 0;
    for (const auto& [dll, dizi, apis] : eslesme) {
        auto it = apis->begin();
        for (uint32_t y : dizi->yuvalar) {
            if (bosluklar.count(y)) continue;
            if (it == apis->end()) break;
            atamalar[{dll, dizi->bas_rva}][y] = *it;
            ++it;
            ++atanan;
        }
    }
    sonuc.referanssiz_isim =
        std::to_string(atanan) + "/" + std::to_string(tum_yuva);
    sonuc.bosluk_tamamlama =
        "yok — boşluk yuvaları BILINMIYOR kalır (sözlük tekliği yok)";

    // 4) yapı inşası (Y473)
    uint32_t diziler_son = 0;
    for (const auto& d : diziler)
        diziler_son = std::max(diziler_son, d.yuvalar.back() + 4);
    uint32_t desc_rva = (diziler_son + 0x2f) & ~0xfu;
    // sıralama: dizi başına göre
    std::vector<std::pair<std::pair<std::string, uint32_t>,
                          std::map<uint32_t, std::string>*>>
        sira;
    for (auto& [anahtar, atama] : atamalar) sira.emplace_back(anahtar, &atama);
    std::sort(sira.begin(), sira.end(),
              [](const auto& a, const auto& b) {
                  return a.first.second < b.first.second;
              });
    size_t n_grup = sira.size();
    if (n_grup == 0) {
        sonuc.durum = "hata";
        sonuc.neden = "atama yok";
        return sonuc;
    }
    uint32_t imlec = desc_rva + uint32_t(n_grup + 1) * 20;
    std::map<std::pair<std::string, uint32_t>, uint32_t> dll_konum;
    for (const auto& [anahtar, _] : sira) {
        dll_konum[anahtar] = imlec;
        imlec += uint32_t(anahtar.first.size()) + 1;
    }
    uint32_t isim_rva_bas = (imlec + 0xf) & ~0xfu;
    std::map<uint32_t, uint32_t> isim_konum;  // yuva → hint/name RVA
    imlec = isim_rva_bas;
    for (const auto& [anahtar, atama] : sira) {
        std::vector<uint32_t> ys;
        for (const auto& [y, _] : *atama) ys.push_back(y);
        std::sort(ys.begin(), ys.end());
        for (uint32_t y : ys) {
            isim_konum[y] = imlec;
            uint32_t boy = 2 + uint32_t(atama->at(y).size()) + 1;
            imlec += boy + (boy & 1);
        }
    }
    uint32_t oft_rva_bas = (imlec + 0xf) & ~0xfu;
    std::map<std::pair<std::string, uint32_t>, uint32_t> oft_konum;
    imlec = oft_rva_bas;
    for (const auto& [anahtar, atama] : sira) {
        oft_konum[anahtar] = imlec;
        imlec += uint32_t(atama->size() + 1) * 4;
    }
    uint32_t son_rva = imlec;
    if (son_rva > ida_va + ida_vsz) {
        sonuc.durum = "hata";
        sonuc.neden = ".idata alan yetersiz: gerekli " + hex0x(son_rva) +
                      " > " + hex0x(ida_va + ida_vsz);
        return sonuc;
    }
    sonuc.desc_rva = hex0x(desc_rva);
    sonuc.son_rva = hex0x(son_rva);
    sonuc.kullanilan_bayt = std::to_string(son_rva - desc_rva);
    sonuc.alan_bayt = std::to_string(ida_va + ida_vsz - desc_rva);

    Bytes veri = fu_veri;
    // eski şifreli bölgeyi temizle
    auto temiz_lo = rva2off(fu_pe, desc_rva);
    auto temiz_hi = rva2off(fu_pe, son_rva);
    if (temiz_lo && temiz_hi && *temiz_hi > *temiz_lo &&
        *temiz_hi <= veri.size())
        memset(veri.data() + *temiz_lo, 0, size_t(*temiz_hi - *temiz_lo));
    // descriptors
    for (size_t i = 0; i < sira.size(); ++i) {
        auto d_ofs = rva2off(fu_pe, desc_rva + uint32_t(i) * 20);
        if (!d_ofs) continue;
        const auto& anahtar = sira[i].first;
        uint32_t degerler[5] = {oft_konum[anahtar], 0, 0, dll_konum[anahtar],
                                anahtar.second};
        memcpy(veri.data() + *d_ofs, degerler, 20);
    }
    if (auto d_ofs = rva2off(fu_pe, desc_rva + uint32_t(n_grup) * 20)) {
        uint32_t sifir[5] = {0, 0, 0, 0, 0};
        memcpy(veri.data() + *d_ofs, sifir, 20);
    }
    // DLL adları
    for (const auto& [anahtar, konum] : dll_konum) {
        auto o = rva2off(fu_pe, konum);
        if (!o) continue;
        memcpy(veri.data() + *o, anahtar.first.c_str(),
               anahtar.first.size() + 1);
    }
    // hint/name (hint=0)
    for (const auto& [y, konum] : isim_konum) {
        auto o = rva2off(fu_pe, konum);
        if (!o) continue;
        std::string api;
        for (const auto& [anahtar, atama] : atamalar) {
            auto it = atama.find(y);
            if (it != atama.end()) {
                api = it->second;
                break;
            }
        }
        veri[*o] = 0;
        veri[*o + 1] = 0;
        memcpy(veri.data() + *o + 2, api.c_str(), api.size() + 1);
    }
    // OFT dizileri
    for (const auto& [anahtar, atama] : atamalar) {
        auto o = rva2off(fu_pe, oft_konum[anahtar]);
        if (!o) continue;
        std::vector<uint32_t> ys;
        for (const auto& [y, _] : atama) ys.push_back(y);
        std::sort(ys.begin(), ys.end());
        for (size_t i = 0; i < ys.size(); ++i) {
            uint32_t v = isim_konum[ys[i]];
            memcpy(veri.data() + *o + i * 4, &v, 4);
        }
        uint32_t sifir = 0;
        memcpy(veri.data() + *o + ys.size() * 4, &sifir, 4);
    }
    // IAT yuvaları (yerinde) + dizi sonlandırıcıları
    for (const auto& d : diziler) {
        for (uint32_t y : d.yuvalar) {
            if (!isim_konum.count(y)) continue;
            auto o = rva2off(fu_pe, y);
            if (!o) continue;
            uint32_t v = isim_konum[y];
            memcpy(veri.data() + *o, &v, 4);
        }
        auto o = rva2off(fu_pe, d.yuvalar.back() + 4);
        if (o && *o + 4 <= veri.size()) {
            uint32_t sifir = 0;
            memcpy(veri.data() + *o, &sifir, 4);
        }
    }

    // 5) TLS + DD düzeltmeleri (Y471/Y472)
    {
        // Faz-4.5 (denetim B2): DD tabanı mimariden gelir (PE32: opt+96,
        // PE32+: opt+112) - elle sabit yerine çözülmüş başlık alanları.
        uint32_t dd = fu_pe.opt_ofset + (fu_pe.x64 ? 112u : 96u);
        // Tier-0 (denetim): elle opt+28 yerine merkezi mimari-farkındalıklı
        // alan (PE32+'ta opt+28 yüksek dword'dur).
        const uint32_t image_base = uint32_t(fu_pe.goruntu_tabani64);
        const Bolum* tls_bolum = fu_pe.bolum(".tls");
        uint32_t tls_rva, tls_boy;
        memcpy(&tls_rva, veri.data() + dd + 9 * 8, 4);
        memcpy(&tls_boy, veri.data() + dd + 9 * 8 + 4, 4);
        if (tls_rva && tls_bolum) {
            auto t_ofs = rva2off(fu_pe, tls_rva);
            if (t_ofs) {
                uint32_t vmp_start, vmp_end, vmp_index, vmp_cb;
                memcpy(&vmp_start, veri.data() + *t_ofs, 4);
                memcpy(&vmp_end, veri.data() + *t_ofs + 4, 4);
                memcpy(&vmp_index, veri.data() + *t_ofs + 8, 4);
                memcpy(&vmp_cb, veri.data() + *t_ofs + 12, 4);
                (void)vmp_cb;
                uint32_t tls_boyut = vmp_end - vmp_start;
                uint32_t yeni[6] = {image_base + tls_bolum->va,
                                    image_base + tls_bolum->va + tls_boyut,
                                    vmp_index, 0, 0, 0x300000};
                memcpy(veri.data() + *t_ofs, yeni, 24);
                uint32_t dizi[2] = {tls_rva, 0x18};
                memcpy(veri.data() + dd + 9 * 8, dizi, 8);
                sonuc.tls_not = "TLS kuruldu (Start=.tls VA · Callbacks=0) — Y471";
            }
        }
        uint32_t dbg_rva;
        memcpy(&dbg_rva, veri.data() + dd + 6 * 8, 4);
        if (dbg_rva) {
            uint32_t sifir2[2] = {0, 0};
            memcpy(veri.data() + dd + 6 * 8, sifir2, 8);
            sonuc.debug_not = "DD[6]=0 — debug içeriği sıyrılmış (Y472-not)";
        }
        // LoadConfig çerezi (Y472: 0xBB40E64E deseni)
        uint32_t lc_rva;
        memcpy(&lc_rva, veri.data() + dd + 10 * 8, 4);
        if (lc_rva) {
            auto lc_ofs = rva2off(fu_pe, lc_rva);
            if (lc_ofs && *lc_ofs + 0x64 <= veri.size()) {
                uint32_t mevcut;
                memcpy(&mevcut, veri.data() + *lc_ofs + 0x60, 4);
                const Bolum* mt = fu_pe.metin_bolumu();
                if (mt) {
                    const uint8_t* text = veri.data() + mt->ham;
                    size_t text_uz = std::min<size_t>(mt->rsz, veri.size() - mt->ham);
                    const uint8_t desen[4] = {0x4E, 0xE6, 0x40, 0xBB};
                    int64_t kon = ara(text, text_uz, desen, 4, 0);
                    uint32_t cookie = 0;
                    if (kon >= 6) {
                        for (int64_t geri = std::max<int64_t>(0, kon - 16);
                             geri < kon - 2; ++geri) {
                            if (text[geri] == 0xa1) {
                                memcpy(&cookie, text + geri + 1, 4);
                                break;
                            }
                            if (text[geri] == 0x8b && geri + 5 <= int64_t(text_uz) &&
                                (text[geri + 1] == 0x0d || text[geri + 1] == 0x15 ||
                                 text[geri + 1] == 0x1d || text[geri + 1] == 0x2d ||
                                 text[geri + 1] == 0x35 || text[geri + 1] == 0x3d ||
                                 text[geri + 1] == 0x05 || text[geri + 1] == 0x0b ||
                                 text[geri + 1] == 0x1b || text[geri + 1] == 0x2b ||
                                 text[geri + 1] == 0x3b)) {
                                memcpy(&cookie, text + geri + 2, 4);
                                break;
                            }
                        }
                    }
                    if (cookie && cookie != mevcut) {
                        memcpy(veri.data() + *lc_ofs + 0x60, &cookie, 4);
                        sonuc.loadconfig_not =
                            "SecurityCookie düzeltildi: " + hex0x(mevcut) +
                            " → " + hex0x(cookie) + " (Y472)";
                    } else {
                        sonuc.loadconfig_not =
                            "desen bulunamadı ya da zaten doğru — dokunulmadı";
                    }
                }
            }
        }
        // DD[1]/DD[12] yazımı
        uint32_t dd1[2] = {desc_rva, uint32_t(n_grup + 1) * 20};
        memcpy(veri.data() + dd + 1 * 8, dd1, 8);
        uint32_t iat_bas = diziler[0].bas_rva;
        uint32_t iat_son = diziler_son;
        uint32_t dd12[2] = {iat_bas, iat_son - iat_bas};
        memcpy(veri.data() + dd + 12 * 8, dd12, 8);
        sonuc.dd_not = "DD1=" + hex0x(desc_rva) + " · DD12=" + hex0x(iat_bas) +
                       "+" + hex0x(iat_son - iat_bas);
    }

    sonuc.durum = "tamam";
    fu3_cikti = std::move(veri);
    return sonuc;
}

}  // namespace vmp
