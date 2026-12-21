// vmp/unpack/pe_rebuilder.cpp — Tier-S: referanssız .iat + strip-vmp.
// Kaynak: VMProtect-Unpacker/module/iat.cxx (temiz-oda). Atıf:
// docs/TEMIZ_ODA_ATIFLARI.md.
//
// Faz-A (rakip-AI denetimi) düzeltmeleri:
//   [1A] sozluk[dll][api] içine GERÇEK IAT slot ofseti yazılır (eskiden hep
//        0 kalıyordu → tüm FF15/FF25 yamaları .iat+0'a yani descriptor
//        dizisinin başına gidiyordu — slot_va() daima va_yeni+0 döndürüyordu).
//   [1B] Tampon boyut hesabı API SAYISINI değil API ADI UZUNLUKLARINI
//        toplar (eskiden `apis.size()` map büyüklüğüydü → 30+ API'li
//        gerçek dosyada iat_icerik memcpy taşması).
//   [1C] Her DLL için KENDİ ILT/IAT sonlandırıcısına yer ayrılır (eskiden
//        toplamda yalnız 1 sonlandırıcı payı vardı → 2+ DLL'de diziler
//        birbirini eziyordu).
//   [1D] strip_vmp: bölüm VA'ları KORUNUR (güvenli kural — DD/.reloc/TLS/
//        .pdata/.rsrc-bölüm-içi RVA'lar geçerliliğini korur); atılan VM
//        bölümlerine işaret eden DataDirectory girdileri dürüstçe sıfırlanır.
#include "vmp/unpack/pe_rebuilder.hpp"

#include <algorithm>
#include <cstring>

namespace vmp {

namespace {

uint32_t rd32(const Bytes& b, size_t o) {
    uint32_t v = 0;
    if (o + 4 <= b.size()) memcpy(&v, b.data() + o, 4);
    return v;
}

void wr32(Bytes& b, size_t o, uint32_t v) {
    if (o + 4 <= b.size()) memcpy(b.data() + o, &v, 4);
}

void wr16(Bytes& b, size_t o, uint16_t v) {
    if (o + 2 <= b.size()) memcpy(b.data() + o, &v, 2);
}

}  // namespace

IatInsaaSonuc iat_insaa_ve_yama(const PE32& pe,
                                const std::vector<CozulmusKocan>& kocanlar,
                                const std::string& iat_bolum_adi) {
    IatInsaaSonuc sonuc;
    Bytes f = pe.veri;
    // ── 0) benzersiz dll!api kümesi (deterministik sıra) ───────────────────
    std::map<std::string, std::map<std::string, uint32_t>> sozluk;  // dll→api→slot
    for (const auto& k : kocanlar) {
        if (k.dll.empty() || k.api.empty()) continue;
        sozluk[k.dll][k.api] = 0;  // slot aşağıda GERÇEK ofsetle yazılır [1A]
    }
    if (sozluk.empty()) {
        sonuc.hata = true;
        sonuc.hata_mesaji = "çözülmüş dll!api girdisi yok — .iat inşası yok";
        return sonuc;
    }
    // ── 1) yeni .iat bölümü içerik planı ──────────────────────────────────
    // düzen: [Descriptors (n+1)*20] [ILT dizisi (api+n_dll sonlandırıcı)]
    //        [IAT dizisi (api+n_dll sonlandırıcı)] [DLL adları] [Hint/Name]
    const size_t n_dll = sozluk.size();
    size_t toplam_api = 0;
    for (const auto& [d, apis] : sozluk) toplam_api += apis.size();
    const size_t isaretci = pe.x64 ? 8 : 4;
    size_t boyut =
        (n_dll + 1) * 20 +                        // descriptor dizisi (+ sond.)
        (toplam_api + n_dll) * isaretci +         // ILT  [1C] DLL başına sond.
        (toplam_api + n_dll) * isaretci;          // IAT  [1C]
    const size_t dll_adlari_bas = boyut;
    for (const auto& [d, apis] : sozluk) {        // DLL adları
        (void)apis;
        boyut += d.size() + 1;
        if (boyut & 1) ++boyut;
    }
    const size_t ipucu_bas = boyut;
    for (const auto& [d, apis] : sozluk)          // [1B] AD UZUNLUKLARI
        for (const auto& [api, _] : apis) {
            (void)d;
            (void)_;
            boyut += 2 + api.size() + 1;          // Hint(2)+isim+NUL
            if (boyut & 1) ++boyut;               // 2'ye hizala
        }
    boyut = (boyut + 0xFFF) & ~size_t(0xFFF);  // sayfa hizala
    // ── 2) yeni bölüm tablosu + içerik ────────────────────────────────────
    const uint32_t e = pe.e_lfanew;
    uint16_t n_bolum = 0;
    memcpy(&n_bolum, f.data() + e + 6, 2);
    uint16_t opt_boyut2 = 0;
    memcpy(&opt_boyut2, f.data() + e + 20, 2);
    // son bölümün dosya sonu → yeni bölüm ham ofseti
    uint32_t son_ham = 0, son_va = 0;
    for (const auto& b : pe.bolumler) {
        son_ham = std::max(son_ham, b.ham + b.rsz);
        son_va = std::max(son_va, b.va + b.vsz);
    }
    const uint32_t dosya_hizalama = pe.dosya_hizalama;
    uint32_t ham_yeni = (son_ham + dosya_hizalama - 1) & ~(dosya_hizalama - 1);
    const uint32_t va_yeni = (son_va + 0xFFF) & ~0xFFFu;
    // bölüm tablosu genişletme: yeni başlık ham_yeni'DEN ÖNCE sığmalı —
    // sığmıyorsa ham_yeni'yi ileri taşı (içerik yeni bölümde, çakışma yok)
    {
        const size_t yeni_sh_son =
            size_t(e) + 24 + size_t(opt_boyut2) + size_t(n_bolum) * 40 + 40;
        if (yeni_sh_son > ham_yeni)
            ham_yeni = uint32_t((yeni_sh_son + dosya_hizalama - 1) &
                                ~(dosya_hizalama - 1));
    }
    // içerik tamponu
    Bytes iat_icerik(boyut, 0);
    // descriptor dizisi
    const size_t descriptor_bas = 0;
    // ILT + IAT dizileri
    const size_t ilt_bas = (n_dll + 1) * 20;
    const size_t iat_dizi_bas = ilt_bas + (toplam_api + n_dll) * isaretci;
    // DLL adları + Hint/Name ofsetleri (plan düzeniyle birebir)
    std::map<std::string, uint32_t> dll_ad_ofset;
    {
        size_t p = dll_adlari_bas;
        for (const auto& [d, apis] : sozluk) {
            (void)apis;
            dll_ad_ofset[d] = uint32_t(p);
            p += d.size() + 1;
            if (p & 1) ++p;
        }
    }
    std::map<std::string, uint32_t> api_hint_ofset;
    {
        size_t p = ipucu_bas;
        for (const auto& [d, apis] : sozluk) {
            (void)d;
            for (const auto& [api, _] : apis) {
                (void)_;
                api_hint_ofset[api] = uint32_t(p);
                p += 2 + api.size() + 1;
                if (p & 1) ++p;
            }
        }
    }
    // dizileri yaz — [1A] slot ofseti sozluk'a GERÇEK değerle yazılır
    size_t ilt_imlec = ilt_bas, iat_imlec = iat_dizi_bas;
    size_t di = 0;
    std::map<std::string, uint32_t> dll_iat_baslangic;
    for (const auto& [d, apis] : sozluk) {
        dll_iat_baslangic[d] = uint32_t(iat_imlec);
        for (const auto& [api, _] : apis) {
            (void)_;
            sozluk[d][api] = uint32_t(iat_imlec);  // [1A] GERÇEK slot ofseti
            const uint32_t hint_ofset = api_hint_ofset[api];  // bölüm-içi
            // [Faz-A ek] thunk DEĞERİ tam RVA olmalı (va_yeni + ofset) —
            // eskiden bölüm-içi göreli ofset yazılıyordu → import-okuyucu
            // thunk'ı hiç çözemezdi (gevşek test bunu yakalamıyordu)
            const uint64_t thunk = uint64_t(va_yeni) + hint_ofset;
            if (pe.x64) {
                memcpy(iat_icerik.data() + ilt_imlec, &thunk, 8);
                memcpy(iat_icerik.data() + iat_imlec, &thunk, 8);
                ilt_imlec += 8;
                iat_imlec += 8;
            } else {
                uint32_t t32 = uint32_t(thunk);
                memcpy(iat_icerik.data() + ilt_imlec, &t32, 4);
                memcpy(iat_icerik.data() + iat_imlec, &t32, 4);
                ilt_imlec += 4;
                iat_imlec += 4;
            }
            // Hint/Name kaydı
            uint16_t ipucu = 0;
            memcpy(iat_icerik.data() + hint_ofset, &ipucu, 2);
            memcpy(iat_icerik.data() + hint_ofset + 2, api.c_str(),
                   api.size() + 1);
        }
        // [1C] bu DLL'in KENDİ sonlandırıcısı (ILT + IAT)
        if (pe.x64) {
            uint64_t sifir = 0;
            memcpy(iat_icerik.data() + ilt_imlec, &sifir, 8);
            memcpy(iat_icerik.data() + iat_imlec, &sifir, 8);
            ilt_imlec += 8;
            iat_imlec += 8;
        } else {
            uint32_t sifir = 0;
            memcpy(iat_icerik.data() + ilt_imlec, &sifir, 4);
            memcpy(iat_icerik.data() + iat_imlec, &sifir, 4);
            ilt_imlec += 4;
            iat_imlec += 4;
        }
        // descriptor: OriginalFirstThunk · TimeDate · Forwarder · Name ·
        // FirstThunk — [Faz-A ek] TÜM alanlar TAM RVA (va_yeni + bölüm-içi
        // ofset); eskiden yalnız bölüm-içi ofset yazılıyordu → import
        // çözümleyici (Windows loader dahil) tabloları BULAMAZDI
        const size_t d_ofset = descriptor_bas + di * 20;
        wr32(iat_icerik, d_ofset + 0,
             uint32_t(va_yeni) + uint32_t(ilt_bas) +
                 (dll_iat_baslangic[d] - uint32_t(iat_dizi_bas)));
        wr32(iat_icerik, d_ofset + 4, 0);
        wr32(iat_icerik, d_ofset + 8, 0);
        wr32(iat_icerik, d_ofset + 12,
             uint32_t(va_yeni) + dll_ad_ofset[d]);
        wr32(iat_icerik, d_ofset + 16,
             uint32_t(va_yeni) + dll_iat_baslangic[d]);
        ++di;
    }
    // DLL adları
    for (const auto& [d, ofset] : dll_ad_ofset)
        memcpy(iat_icerik.data() + ofset, d.c_str(), d.size() + 1);
    // ── 3) dosyaya yeni bölüm ekle ────────────────────────────────────────
    f.resize(ham_yeni + boyut, 0);
    memcpy(f.data() + ham_yeni, iat_icerik.data(), boyut);
    {
        const size_t sh = size_t(e) + 24 + opt_boyut2 + size_t(n_bolum) * 40;
        memset(f.data() + sh, 0, 40);
        memcpy(f.data() + sh, iat_bolum_adi.c_str(),
               std::min<size_t>(8, iat_bolum_adi.size()));
        wr32(f, sh + 8, uint32_t(boyut));   // VSZ
        wr32(f, sh + 12, va_yeni);          // VA
        wr32(f, sh + 16, uint32_t(boyut));  // RSZ
        wr32(f, sh + 20, ham_yeni);         // ham
        wr32(f, sh + 36, 0xC0000040);       // INITIALIZED|READ|WRITE
        wr16(f, e + 6, n_bolum + 1);
        // SizeOfImage güncelle
        wr32(f, size_t(pe.opt_ofset) + 56, va_yeni + uint32_t(boyut));
        // DD[1] (Import) → yeni descriptor dizisi
        const size_t dd = size_t(pe.opt_ofset) + (pe.x64 ? 112u : 96u);
        wr32(f, dd + 1 * 8, va_yeni + uint32_t(descriptor_bas));
        wr32(f, dd + 1 * 8 + 4, uint32_t((n_dll + 1) * 20));
        // DD[12] (IAT) → IAT dizisi ([1C] tüm sonlandırıcılar dahil)
        wr32(f, dd + 12 * 8, va_yeni + uint32_t(iat_dizi_bas));
        wr32(f, dd + 12 * 8 + 4,
             uint32_t((toplam_api + n_dll) * isaretci));
    }
    sonuc.iat_bolum_rva = va_yeni;
    sonuc.slot_sayisi = int(toplam_api);
    // ── 4) .text koçan yamaları ───────────────────────────────────────────
    const uint64_t taban = pe.goruntu_tabani64;
    auto slot_va = [&](const std::string& dll, const std::string& api) -> uint64_t {
        auto it = sozluk.find(dll);
        if (it == sozluk.end()) return 0;
        auto jt = it->second.find(api);
        if (jt == it->second.end()) return 0;
        return taban + va_yeni + jt->second;  // [1A] artık GERÇEK slot ofseti
    };
    for (const auto& k : kocanlar) {
        const uint64_t slot = slot_va(k.dll, k.api);
        if (!slot) continue;
        auto ham = pe.rva_ham(k.xfer_rva);
        if (!ham || *ham >= f.size()) continue;
        size_t o = *ham;
        // talimat seçimi
        uint32_t yama_uzunluk = 6;  // ff15/ff25 + disp32 (varsayılan)
        if (k.resume_rva > k.xfer_rva)
            yama_uzunluk = std::min<uint32_t>(k.resume_rva - k.xfer_rva, 16);
        if (k.mov_mu) {
            // 8B /r: mov r32, [VA] (x86) — x64 RIP-göreli
            if (pe.x64) {
                const int32_t disp = int32_t(int64_t(slot) -
                                             int64_t(taban + k.xfer_rva + 7));
                f[o] = 0x8B;
                f[o + 1] = uint8_t(0x05 | ((k.kayit & 7) << 3));
                memcpy(f.data() + o + 2, &disp, 4);
            } else {
                f[o] = 0x8B;
                f[o + 1] = uint8_t(0x05 | ((k.kayit & 7) << 3));
                uint32_t slot32 = uint32_t(slot);
                memcpy(f.data() + o + 2, &slot32, 4);
            }
            for (uint32_t q = 6; q < yama_uzunluk; ++q) f[o + q] = 0x90;
        } else {
            const uint8_t op = k.jmp_mi ? 0x25 : 0x15;  // FF25 jmp / FF15 call
            if (pe.x64) {
                const int32_t disp = int32_t(int64_t(slot) -
                                             int64_t(taban + k.xfer_rva + 6));
                f[o] = 0xFF;
                f[o + 1] = op;
                memcpy(f.data() + o + 2, &disp, 4);
            } else {
                f[o] = 0xFF;
                f[o + 1] = op;
                uint32_t slot32 = uint32_t(slot);
                memcpy(f.data() + o + 2, &slot32, 4);
            }
            for (uint32_t q = 6; q < yama_uzunluk; ++q) f[o + q] = 0x90;
        }
        ++sonuc.yamanan_kocan;
    }
    sonuc.cikti = std::move(f);
    sonuc.notlar.push_back(".iat bölümü: " + std::to_string(n_dll) +
                           " descriptor · " + std::to_string(toplam_api) +
                           " API yuvası · RVA " + std::to_string(va_yeni));
    sonuc.notlar.push_back("yamalı koçan: " + std::to_string(sonuc.yamanan_kocan) +
                           " / " + std::to_string(kocanlar.size()) +
                           " (yalnız ÇÖZÜLENLER — dürüst)");
    return sonuc;
}

StripVmpSonuc strip_vmp(const PE32& pe, uint32_t yeni_oep,
                        const std::vector<std::string>& vm_adlari,
                        const std::string& yeni_ad) {
    StripVmpSonuc sonuc;
    // atılacak bölümler
    auto atilacak = [&](const Bolum& b) {
        for (const auto& ad : vm_adlari)
            if (b.ad == ad) return true;
        if (vm_adlari.empty())
            return b.vsz >= 0x100000 && b.rsz == 0;  // dürüst sezgi
        return false;
    };
    Bytes f = pe.veri;
    const uint32_t e = pe.e_lfanew;
    uint16_t n_bolum = 0;
    memcpy(&n_bolum, f.data() + e + 6, 2);
    uint16_t opt_boyut = 0;
    memcpy(&opt_boyut, f.data() + e + 20, 2);
    // kalan bölümler
    std::vector<const Bolum*> kalan;
    for (const auto& b : pe.bolumler)
        if (!atilacak(b)) kalan.push_back(&b);
    if (kalan.size() == pe.bolumler.size())
        sonuc.notlar = "atılacak VM bölümü bulunamadı (ad listesi boş ve "
                       "vsz>=1MB rsz=0 bölüm yok) — çıktı girdiyle aynı";
    const uint32_t dosya_hizalama = pe.dosya_hizalama;
    const size_t tablo_son = size_t(e) + 24 + opt_boyut + kalan.size() * 40;
    uint32_t ham_imlec = uint32_t((tablo_son + dosya_hizalama - 1) &
                                  ~(dosya_hizalama - 1));
    Bytes cikti(ham_imlec, 0);
    // başlıkları kopyala (bölüm tablosu dahil ilk bölüme kadar)
    memcpy(cikti.data(), f.data(), std::min<size_t>(tablo_son, cikti.size()));
    // bölümleri yerleştir — [1D] ÖZGÜN VA'LAR KORUNUR:
    // yeniden hizalama yalnız HAM düzende yapılır; VA'lar sabit kalınca
    // DD girdileri, .reloc, TLS ve .pdata/.rsrc bölüm-içi RVA'ları
    // geçerliliğini korur (eski kod 0x1000'den yeniden RSA hizalıyordu ve
    // hiçbir DD'yi güncellemiyordu → tüm referanslar kopuyordu).
    uint32_t va_son = 0x1000;
    for (size_t i = 0; i < kalan.size(); ++i) {
        const Bolum& b = *kalan[i];
        const uint32_t vsz_yeni = b.vsz;
        const uint32_t rva_yeni = b.va;  // [1D] özgün VA korunur
        uint32_t rsz_yeni = 0, ham_yeni = 0;
        if (b.rsz && size_t(b.ham) + b.rsz <= f.size()) {
            rsz_yeni = b.rsz;
            ham_yeni = ham_imlec;
            cikti.resize(ham_imlec + rsz_yeni, 0);
            memcpy(cikti.data() + ham_yeni, f.data() + b.ham, rsz_yeni);
            ham_imlec = (ham_imlec + rsz_yeni + dosya_hizalama - 1) &
                        ~(dosya_hizalama - 1);
        }
        // bölüm başlığı yaz
        const size_t sh = size_t(e) + 24 + opt_boyut + i * 40;
        memset(cikti.data() + sh, 0, 40);
        memcpy(cikti.data() + sh, b.ad.c_str(),
               std::min<size_t>(8, b.ad.size()));
        wr32(cikti, sh + 8, vsz_yeni);
        wr32(cikti, sh + 12, rva_yeni);
        wr32(cikti, sh + 16, rsz_yeni);
        wr32(cikti, sh + 20, ham_yeni);
        wr32(cikti, sh + 36, b.karakteristik);
        va_son = std::max(va_son, (rva_yeni + vsz_yeni + 0xFFF) & ~0xFFFu);
    }
    wr16(cikti, e + 6, uint16_t(kalan.size()));
    // OEP + SizeOfImage + SizeOfHeaders; DD girdileri:
    //   - kalan bölümlere işaret edenler DOKUNULMAZ (VA'lar korundu)
    //   - atılan VM bölümlerine işaret edenler dürüstçe sıfırlanır [1D]
    wr32(cikti, size_t(pe.opt_ofset) + 16, yeni_oep);
    wr32(cikti, size_t(pe.opt_ofset) + 56, va_son);
    wr32(cikti, size_t(pe.opt_ofset) + 60,
         uint32_t((tablo_son + dosya_hizalama - 1) & ~(dosya_hizalama - 1)));
    {
        const size_t dd = size_t(pe.opt_ofset) + (pe.x64 ? 112u : 96u);
        int sifirlanan = 0;
        for (int d = 0; d < 16; ++d) {
            const uint32_t rva = rd32(cikti, dd + size_t(d) * 8);
            if (!rva) continue;
            for (const auto& b : pe.bolumler) {
                if (!atilacak(b)) continue;
                if (rva >= b.va && rva < b.va + b.vsz) {
                    wr32(cikti, dd + size_t(d) * 8, 0);
                    wr32(cikti, dd + size_t(d) * 8 + 4, 0);
                    ++sifirlanan;
                    break;
                }
            }
        }
        if (sifirlanan)
            sonuc.notlar += (sonuc.notlar.empty() ? "" : " · ") +
                            std::to_string(sifirlanan) +
                            " DD girdisi sıfırlandı (atılan bölüme işaret "
                            "ediyordu)";
    }
    for (const auto& b : pe.bolumler)
        if (atilacak(b)) sonuc.atilan_bolumler.push_back(b.ad);
    sonuc.yeni_oep = yeni_oep;
    sonuc.cikti = std::move(cikti);
    sonuc.notlar += std::string(sonuc.notlar.empty() ? "" : " · ") +
                    "strip-vmp: " + std::to_string(sonuc.atilan_bolumler.size()) +
                    " bölüm atıldı · " + std::to_string(kalan.size()) +
                    " bölüm korundu (özgün VA'larla — DD/reloc/TLS "
                    "referansları geçerli) · ham düzen compaktlandı · yeni "
                    "SizeOfImage=" + std::to_string(va_son);
    (void)yeni_ad;
    (void)n_bolum;
    return sonuc;
}

}  // namespace vmp
