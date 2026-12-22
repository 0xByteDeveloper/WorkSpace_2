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
//
// Faz-A.5 (ikili denetim: 5-bayt taşması + x64 DllBase kesilmesi) düzeltmesi:
//   [1E] TALİMAT-SINIRI GÜVENLİ YAMA. Eski kod `resume_rva - xfer_rva == 5`
//        (çıplak 5 baytlık E8/E9) durumunda bile 6 bayt (FF15/FF25 + disp32)
//        yazıyordu → SONRAKİ TALİMATIN İLK BAYTI eziliyordu (NOP dolgulu
//        test fixture'ı bunu gizliyordu). Yeni kural:
//        - Kanıtlı pencere [xfer_rva, xfer_rva+uzunluk) — uzunluk Zydis
//          çözümlemesinden (XferKaydi→StubAnaliz→CozulmusKocan.uzunluk);
//          k_vm_call için resume==xfer+uzunluk eşitliğinden türetilebilir.
//          resume_rva ve sonrası DOKUNULMAZ; xfer_rva-1'deki muhtemel push
//          öneki KANITSIZDIR → asla yama alanına katılmaz (denetim kuralı:
//          "önceki baytta push reg bulunması tek başına 6 bayt alan kanıtı
//          DEĞİLDİR").
//        - uzunluk >= 6: yerinde FF15/FF25 (veya 8B mov) + pencere sonuna
//          kadar 90 dolgusu (eski davranış, artık sınırlı).
//        - uzunluk == 5: yerinde 5 baytlık E8 (call) / E9 (jmp) rel32 →
//          yeni YÜRÜTÜLEBİLİR .tramp bölümünde FF25 [slot] trambolini.
//          Çağrı semantiği: E8 dönüş adresi iter (xfer+5 == kanıtlı resume),
//          trambolin FF25 IAT yuvasına atlar, API ret ile resume'ya döner.
//          x86 mov+5 bayt pencere: A1 <abs32> (yalnız EAX); aksi dürüst atlama.
//        - uzunluk < 5 ya da kanıt yok ya da call dönüş adresi talimat sonuyla
//          uyuşmuyor: DÜRÜŞT ATLAMA + neden sayacı (asla gevşetilmiş eşleştirme
//          ya da komşu talimat ezme YOK).
#include "vmp/unpack/pe_rebuilder.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <set>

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
    const uint64_t taban = pe.goruntu_tabani64;  // [Faz-A.5] planlamada da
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
    const size_t ilt_bas = (n_dll + 1) * 20;
    const size_t iat_dizi_bas = ilt_bas + (toplam_api + n_dll) * isaretci;
    // [Faz-A.5] slot ofsetleri ÖN-GEÇİŞLE atanır (aşağıdaki yazım döngüsüyle
    // AYNI yineleme düzeni → aynı ofsetler; tek gerçek kaynak kalır)
    {
        size_t imlec = iat_dizi_bas;
        for (const auto& [d, apis] : sozluk) {
            for (const auto& [api, _] : apis) {
                (void)_;
                sozluk[d][api] = uint32_t(imlec);  // [1A] GERÇEK slot ofseti
                imlec += isaretci;
            }
            imlec += isaretci;  // [1C] DLL sonlandırıcısı
        }
    }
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
    // bölüm tablosu genişletme: yeni başlık(lar) ham_yeni'DEN ÖNCE sığmalı —
    // sığmıyorsa ham_yeni'yi ileri taşı (içerik yeni bölümde, çakışma yok).
    // [Faz-A.5] .iat + olası .tramp → İKİ başlık payı (trambolin sayısı
    // burada henüz bilinmediğinden daima muhafazakâr 2×40 ayrılır)
    {
        const size_t yeni_sh_son =
            size_t(e) + 24 + size_t(opt_boyut2) + size_t(n_bolum) * 40 + 80;
        if (yeni_sh_son > ham_yeni)
            ham_yeni = uint32_t((yeni_sh_son + dosya_hizalama - 1) &
                                ~(dosya_hizalama - 1));
    }
    // içerik tamponu
    Bytes iat_icerik(boyut, 0);
    // descriptor dizisi
    const size_t descriptor_bas = 0;
    // (ilt_bas / iat_dizi_bas yukarıda tanımlı — ön-geçiş bunları kullandı)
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
    // dizileri yaz — [1A] slot ofsetleri ön-geçişte atandı (yazım döngüsü
    // yalnızca okur; iki imleç AYNI düzenle ilerler → özdeş ofsetler)
    size_t ilt_imlec = ilt_bas, iat_imlec = iat_dizi_bas;
    size_t di = 0;
    std::map<std::string, uint32_t> dll_iat_baslangic;
    for (const auto& [d, apis] : sozluk) {
        dll_iat_baslangic[d] = uint32_t(iat_imlec);
        for (const auto& [api, _] : apis) {
            (void)_;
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
    // ── 3) [Faz-A.5] koçan yama PLANI — kanıtlı talimat penceresi ────────
    // Kurallar (ikili denetim):
    //   a) Pencere = [xfer_rva, xfer_rva + uzunluk). uzunluk Zydis kanıtı
    //      (CozulmusKocan.uzunluk); k_vm_call için sınıflayıcı
    //      resume == xfer + uzunluk yazdığından uzunluk=0 kayıtlarda bu
    //      eşitlikten türetilir. k_vm_jmp/k_vm_mov için kanıt yoksa ATLAMA.
    //   b) resume_rva ve sonrası (sonraki talimat) ASLA yazılmaz.
    //   c) xfer_rva-1 (muhtemel push öneki) kanıtsız → yama alanına ALINMAZ.
    //   d) call yaması dönüş adresi korumalı: yerinde FF15 xfer+6'ya döner,
    //      pencere sonuna 90 dolgusu akışı kanıtlı resume'ya taşır;
    //      5-bayt trambolin E8'i xfer+5'i iter (== resume). resume
    //      xfer+uzunluk değilse call yamanmaz (dönüş semantiği kanıtlanamaz).
    enum class YamaTur { Yerinde, Trambolin, Atlama };
    struct YamaPlani {
        YamaTur tur;
        uint32_t xfer_rva;
        uint32_t uzunluk;   // kanıtlı pencere (bayt)
        uint32_t slot_off;  // .iat-içi slot ofseti
        bool mov_mu;
        bool jmp_mi;
        uint8_t kayit;
    };
    std::vector<YamaPlani> plan;
    std::set<uint32_t> trambolin_slotlar;  // trambolin isteyen slot ofsetleri
    std::map<std::string, int> atlama_nedenleri;
    auto atla = [&](const std::string& neden) {
        ++atlama_nedenleri[neden];
        ++sonuc.atlanan_kocan;
    };
    auto slot_coz = [&](const CozulmusKocan& k) -> uint32_t {
        auto it = sozluk.find(k.dll);
        if (it == sozluk.end()) return 0;
        auto jt = it->second.find(k.api);
        if (jt == it->second.end()) return 0;
        return jt->second;
    };
    for (const auto& k : kocanlar) {
        const uint32_t slot_off = slot_coz(k);
        if (!slot_off) {
            atla("slot çözülemedi (dll/api sözlükte değil)");
            continue;
        }
        // kanıtlı pencere uzunluğu
        uint32_t uzunluk = k.uzunluk;
        if (!uzunluk && !k.jmp_mi && !k.mov_mu &&
            k.resume_rva > k.xfer_rva &&
            uint32_t(k.resume_rva - k.xfer_rva) <= 16) {
            // k_vm_call sınıflayıcısı resume = ret = xfer+uzunluk YAZAR →
            // uzunluk eşitlikten kanıtla türetilir (uzunluk=0 eski kayıtlar)
            uzunluk = k.resume_rva - k.xfer_rva;
        }
        if (uzunluk == 0 || uzunluk > 16) {
            atla("talimat uzunluğu kanıtı yok");
            continue;
        }
        if (k.mov_mu) {
            // gereken alan: x64 r8..r15 → REX'li 7B · x64 r0..r7 → 6B
            //                x86 6B (8B /r) · x86 5B yalnız EAX (A1)
            bool yeter = false;
            if (pe.x64)
                yeter = uzunluk >= (k.kayit >= 8 ? 7u : 6u);
            else if (uzunluk >= 6)
                yeter = true;
            else
                yeter = (uzunluk == 5 && k.kayit == 0);  // A1: yalnız EAX
            if (!yeter) {
                atla("mov penceresi yetersiz (güvenli kodlama yok)");
                continue;
            }
            plan.push_back({YamaTur::Yerinde, k.xfer_rva, uzunluk, slot_off,
                            true, k.jmp_mi, k.kayit});
            continue;
        }
        // call/jmp — call dönüş adresi kanıtı: resume==0 = KAYIT YOK
        // (doğal call semantiği: FF15/E8 dönüşü talimat sonudur); yalnız
        // KAYITLI ve talimat sonuyla ÇELİŞEN resume reddedilir
        // (stub-ayarlı dönüş — üretim k_vm_call sınıflayıcısı resume'u
        // HER ZAMAN xfer+uzunluk olarak kaydeder)
        if (!k.jmp_mi && k.resume_rva != 0 &&
            k.resume_rva != k.xfer_rva + uzunluk) {
            atla("call dönüş adresi talimat sonuyla uyuşmuyor");
            continue;
        }
        if (uzunluk >= 6) {
            // yerinde FF15/FF25 (6B) + pencere sonuna 90 dolgusu
            plan.push_back({YamaTur::Yerinde, k.xfer_rva, uzunluk, slot_off,
                            false, k.jmp_mi, k.kayit});
        } else if (uzunluk == 5) {
            // 5-bayt pencere: E8/E9 rel32 → .tramp trambolini
            plan.push_back({YamaTur::Trambolin, k.xfer_rva, uzunluk, slot_off,
                            false, k.jmp_mi, k.kayit});
            trambolin_slotlar.insert(slot_off);
        } else {
            atla("pencere < 5 bayt (E8/E9 sığmaz)");
        }
    }
    // ── 3b) trambolin bölüm düzeni (.tramp — YÜRÜTÜLEBİLİR) ──────────
    constexpr uint32_t TRAMP_GIRDI = 8;  // FF 25 <ref32> CC CC (6+2)
    const uint32_t tramp_sayisi = uint32_t(trambolin_slotlar.size());
    const uint32_t tramp_va = va_yeni + uint32_t(boyut);  // boyut sayfa-hizalı
    const uint32_t tramp_vsz = tramp_sayisi * TRAMP_GIRDI;
    const uint32_t tramp_rsz =
        tramp_sayisi
            ? ((tramp_vsz + dosya_hizalama - 1) & ~(dosya_hizalama - 1))
            : 0;
    const uint32_t tramp_ham = ham_yeni + uint32_t(boyut);
    // ── 4) dosyaya yeni bölüm(ler)i ekle ──────────────────────────────────
    f.resize(size_t(ham_yeni) + boyut + tramp_rsz, 0);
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
        if (tramp_sayisi) {
            // .tramp: CODE|EXECUTE|READ — DEP altında yürütülebilir
            const size_t sh2 = sh + 40;
            memset(f.data() + sh2, 0, 40);
            memcpy(f.data() + sh2, ".tramp", 6);  // 6 karakter — PE ad alanı 8 bayt
            wr32(f, sh2 + 8, tramp_vsz);    // VSZ
            wr32(f, sh2 + 12, tramp_va);    // VA
            wr32(f, sh2 + 16, tramp_rsz);   // RSZ
            wr32(f, sh2 + 20, tramp_ham);   // ham
            wr32(f, sh2 + 36, 0x60000020);  // CODE|EXECUTE|READ
        }
        wr16(f, e + 6, uint16_t(n_bolum + (tramp_sayisi ? 2 : 1)));
        // SizeOfImage güncelle
        const uint32_t yeni_image_sonu =
            tramp_sayisi ? ((tramp_va + tramp_vsz + 0xFFF) & ~0xFFFu)
                         : (va_yeni + uint32_t(boyut));
        wr32(f, size_t(pe.opt_ofset) + 56, yeni_image_sonu);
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
    sonuc.trambolin_bolum_rva = tramp_sayisi ? tramp_va : 0;
    sonuc.slot_sayisi = int(toplam_api);
    // trambolin girdileri: FF 25 <slot referansı> CC CC
    std::map<uint32_t, uint32_t> tramp_indeks;  // slot_off → girdi indeksi
    {
        uint32_t idx = 0;
        for (uint32_t slot_off : trambolin_slotlar) {  // set → deterministik
            const size_t o = size_t(tramp_ham) + idx * TRAMP_GIRDI;
            const uint64_t slot_va = taban + va_yeni + slot_off;
            bool olur = false;
            if (pe.x64) {
                const int64_t disp = int64_t(slot_va) -
                                     int64_t(taban + tramp_va +
                                             idx * TRAMP_GIRDI + 6);
                if (disp >= INT32_MIN && disp <= INT32_MAX) {
                    f[o] = 0xFF;
                    f[o + 1] = 0x25;
                    const int32_t d32 = int32_t(disp);
                    memcpy(f.data() + o + 2, &d32, 4);
                    olur = true;
                }
            } else if (slot_va <= UINT32_MAX) {
                f[o] = 0xFF;
                f[o + 1] = 0x25;
                const uint32_t s32 = uint32_t(slot_va);
                memcpy(f.data() + o + 2, &s32, 4);
                olur = true;
            }
            if (olur) {
                f[o + 6] = 0xCC;
                f[o + 7] = 0xCC;
                tramp_indeks[slot_off] = idx;
            }  // menzil dışı → girdi tramp_indeks'e girmez → kullanıcıları
               // yama aşamasında dürüstçe atlanır
            ++idx;
        }
    }
    // ── 5) .text koçan yamaları (plan uygulanır — pencere dışına ASLA) ────
    auto slot_va_of = [&](uint32_t slot_off) -> uint64_t {
        return taban + va_yeni + slot_off;  // [1A] GERÇEK slot ofseti
    };
    for (const auto& p : plan) {
        auto ham = pe.rva_ham(p.xfer_rva);
        if (!ham || size_t(*ham) + p.uzunluk > f.size()) {
            atla("xfer RVA ham görüntüye eşlenmiyor");
            continue;
        }
        const size_t o = *ham;
        const uint64_t slot = slot_va_of(p.slot_off);
        if (p.tur == YamaTur::Yerinde) {
            if (p.mov_mu) {
                if (pe.x64) {
                    const uint32_t n = (p.kayit >= 8) ? 7u : 6u;
                    const int64_t disp = int64_t(slot) -
                                         int64_t(taban + p.xfer_rva + n);
                    if (disp < INT32_MIN || disp > INT32_MAX) {
                        atla("mov RIP-rel32 menzili");
                        continue;
                    }
                    size_t q = o;
                    // REX.R (0x44) hedef yazmacın REG alanını r8..r15'e
                    // uzatır (REX.B=0x41 RM/tabandır — 8B /r'da hedef REG'dir)
                    if (p.kayit >= 8) f[q++] = 0x44;
                    f[q++] = 0x8B;
                    f[q++] = uint8_t(0x05 | ((p.kayit & 7) << 3));
                    const int32_t d32 = int32_t(disp);
                    memcpy(f.data() + q, &d32, 4);
                    for (size_t t = o + n; t < o + p.uzunluk; ++t) f[t] = 0x90;
                } else if (p.uzunluk >= 6) {
                    if (slot > UINT32_MAX) {
                        atla("slot VA 32 bite sığmıyor (x86 mov)");
                        continue;
                    }
                    f[o] = 0x8B;
                    f[o + 1] = uint8_t(0x05 | ((p.kayit & 7) << 3));
                    const uint32_t s32 = uint32_t(slot);
                    memcpy(f.data() + o + 2, &s32, 4);
                    for (size_t t = o + 6; t < o + p.uzunluk; ++t) f[t] = 0x90;
                } else {
                    // 5 baytlık pencere + EAX → A1 <abs32> (mov eax, [slot])
                    if (slot > UINT32_MAX) {
                        atla("slot VA 32 bite sığmıyor (x86 A1)");
                        continue;
                    }
                    f[o] = 0xA1;
                    const uint32_t s32 = uint32_t(slot);
                    memcpy(f.data() + o + 1, &s32, 4);
                }
            } else {
                const uint8_t op = p.jmp_mi ? 0x25 : 0x15;  // FF25/FF15
                if (pe.x64) {
                    const int64_t disp = int64_t(slot) -
                                         int64_t(taban + p.xfer_rva + 6);
                    if (disp < INT32_MIN || disp > INT32_MAX) {
                        atla("FF15/FF25 RIP-rel32 menzili");
                        continue;
                    }
                    f[o] = 0xFF;
                    f[o + 1] = op;
                    const int32_t d32 = int32_t(disp);
                    memcpy(f.data() + o + 2, &d32, 4);
                } else {
                    if (slot > UINT32_MAX) {
                        atla("slot VA 32 bite sığmıyor (x86 FF15/FF25)");
                        continue;
                    }
                    f[o] = 0xFF;
                    f[o + 1] = op;
                    const uint32_t s32 = uint32_t(slot);
                    memcpy(f.data() + o + 2, &s32, 4);
                }
                // pencere kalanı 90 dolgusu — call dönüşü (xfer+6) NOP'larla
                // kanıtlı resume'ya (xfer+uzunluk) akar
                for (size_t t = o + 6; t < o + p.uzunluk; ++t) f[t] = 0x90;
            }
        } else {  // Trambolin — 5 baytlık pencere, E8 (call) / E9 (jmp)
            auto ti = tramp_indeks.find(p.slot_off);
            if (ti == tramp_indeks.end()) {
                atla("trambolin girdisi üretilemedi (menzil)");
                continue;
            }
            const uint32_t tramp_rva = tramp_va + ti->second * TRAMP_GIRDI;
            const int64_t rel = int64_t(tramp_rva) - int64_t(p.xfer_rva + 5);
            if (rel < INT32_MIN || rel > INT32_MAX) {
                atla("E8/E9 rel32 menzili (site→trambolin)");
                continue;
            }
            f[o] = p.jmp_mi ? 0xE9 : 0xE8;
            const int32_t r32 = int32_t(rel);
            memcpy(f.data() + o + 1, &r32, 4);
            // o+5 == kanıtlı pencere sonu == resume — SONRAKİ TALİMATA
            // DOKUNULMAZ (eski kod burada 6. baytı yazıyordu)
            ++sonuc.trambolin_kocan;
        }
        ++sonuc.yamanan_kocan;
    }
    sonuc.cikti = std::move(f);
    sonuc.notlar.push_back(".iat bölümü: " + std::to_string(n_dll) +
                           " descriptor · " + std::to_string(toplam_api) +
                           " API yuvası · RVA " + std::to_string(va_yeni));
    if (tramp_sayisi)
        sonuc.notlar.push_back(
            ".tramp trambolin bölümü: " + std::to_string(tramp_sayisi) +
            " girdi (EXEC|READ) · RVA " + std::to_string(tramp_va) +
            " · " + std::to_string(sonuc.trambolin_kocan) +
            " koçan E8/E9→trambolin ile yamandı");
    sonuc.notlar.push_back("yamalı koçan: " + std::to_string(sonuc.yamanan_kocan) +
                           " / " + std::to_string(kocanlar.size()) +
                           " (yalnız ÇÖZÜLENLER — dürüst)");
    if (sonuc.atlanan_kocan) {
        std::string d = "atlanan koçan: " + std::to_string(sonuc.atlanan_kocan) +
                        " (nedenler: ";
        bool ilk = true;
        for (const auto& [neden, adet] : atlama_nedenleri) {
            if (!ilk) d += ", ";
            ilk = false;
            d += neden + "=" + std::to_string(adet);
        }
        d += ")";
        sonuc.notlar.push_back(std::move(d));
    }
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
