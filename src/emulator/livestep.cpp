// vmp/emulator/livestep.cpp — Unicorn 2.x C API sarmalayıcı + livestep.
#include "vmp/core/hexutil.hpp"
#include "vmp/emulator/livestep.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

#if VMP_HAVE_UNICORN
#include <unicorn/unicorn.h>
#endif

namespace vmp {

bool livestep_kullanilabilir() {
#if VMP_HAVE_UNICORN
    return true;
#else
    return false;
#endif
}

#if VMP_HAVE_UNICORN

struct LivestepMotor::Impl {
    LivestepMotor* motor = nullptr;   // hook geri-çağrısı için
    uc_engine* uc = nullptr;
    uint32_t image_base = 0;
    uint32_t goruntu_boyut = 0;

    // koşu durumu (hook callback'lerinden erişilir)
    uint64_t talimat_no = 0;
    LivestepAyar ayar;
    LivestepSonuc* sonuc = nullptr;
    uint32_t son_ebx = 0;
    bool regpatch_uygulandi = false;

    // yumuşak bellek (Python emulatu.py 'yumusak' modu): haritalanmamış
    // erişimde sayfa anında açılır — koşu durmaz (V493 uzun koşuların şartı)
    bool yumusak_bellek = true;
    uint64_t yumusak_sayfa = 0;
    uint64_t null_yakin_isabet = 0;
    uint64_t son_hata_adresi = 0;

    // ── Faz-4: TEB/PEB + API shim katmanı (kozvm_x32_kesif.py mimarisi) ──
    static constexpr uint32_t TEB = 0x7FFDF000, PEB = 0x7FFDB000;
    static constexpr uint32_t K32 = 0x7C800000, NTDLL = 0x7C900000;
    static constexpr uint32_t ARENA = 0x61000000;
    uint32_t arena_imleci = 0;
    bool shim_hazir = false;
    std::map<uint32_t, std::string> shim_adres_ad;   // stub VA → API adı
    // ── Faz-4.5 (denetim livestep): duruş tanılığı + IAT bağlama ──────────
    uint64_t son_kod_adresi = 0;      // son yürütülen talimat VA'sı
    std::string son_api;              // son çağrılan shim API adı
    uint32_t son_api_esp = 0;         // son shim çağrısı anında ESP
    int iat_slot_sayisi = 0;          // bağlanan IAT yuvası sayısı
    bool ldr_kurulu = false;          // PEB→Ldr üçlü listesi kurulu mu

    ~Impl() {
        if (uc) uc_close(uc);
    }
};

static uint32_t rol_ebx(uint32_t x) { return (x << 7) | (x >> 25); }

// kod hook'u: talimat sayacı + EBX izleme + REGPATCH + gözcüler
static void uc_kod_hook(uc_engine* uc, uint64_t adres, uint32_t boyut,
                        void* kullaniciveri) {
    auto* impl = static_cast<LivestepMotor::Impl*>(kullaniciveri);
    ++impl->talimat_no;
    impl->son_kod_adresi = adres;  // Faz-4.5: duruş tanılığı (son talimat)
    LivestepSonuc& s = *impl->sonuc;
    if (impl->talimat_no > impl->ayar.talimat_butcesi) {
        s.tamamlandi = true;
        s.durma_nedeni = "talimat bütçesi doldu";
        uc_emu_stop(uc);
        return;
    }
    // EBX izleme — Faz-4 PERFORMANS: uc_reg_read yalnız örnekleme/REGPATCH
    // penceresi anlarında çağrılır (talimat başına DEĞİL — 100M+ talimatlık
    // koşularda darboğazdı; rakip-AI denetimi bulgusunun karşılığı)
    bool pencere_icinde = impl->ayar.regpatch_var &&
                          !impl->regpatch_uygulandi &&
                          impl->talimat_no >= impl->ayar.regpatch_bas &&
                          impl->talimat_no <= impl->ayar.regpatch_son;
    bool ornekleme_aninda =
        impl->talimat_no % impl->ayar.ebx_ornekleme == 0 ||
        impl->talimat_no < 16;
    if (pencere_icinde || ornekleme_aninda) {
        uint32_t ebx = 0;
        uc_reg_read(uc, UC_X86_REG_EBX, &ebx);
        if (ebx != impl->son_ebx) {
            if (s.ebx_evrimi.empty() ||
                s.ebx_evrimi.back().ebx != ebx ||
                impl->talimat_no - s.ebx_evrimi.back().talimat_no >=
                    impl->ayar.ebx_ornekleme)
                s.ebx_evrimi.push_back({impl->talimat_no, ebx});
            impl->son_ebx = ebx;
        }
        if (pencere_icinde) {
            ebx ^= impl->ayar.delta_k;
            uc_reg_write(uc, UC_X86_REG_EBX, &ebx);
            impl->regpatch_uygulandi = true;
            impl->son_ebx = ebx;
            s.ebx_evrimi.push_back({impl->talimat_no, ebx});
        }
    }
}

// Faz-4: shim API çağrı hook'u (yalnız shim bölgesinde — aralıklı hook)
static void uc_shim_hook(uc_engine* uc, uint64_t adres, uint32_t boyut,
                          void* kullaniciveri) {
    auto* impl = static_cast<LivestepMotor::Impl*>(kullaniciveri);
    (void)boyut;
    if (adres == LivestepMotor::Impl::K32 ||
        adres == LivestepMotor::Impl::NTDLL)
        return;  // modül MZ bölgesi — stub değil
    impl->motor->shim_cagrisi(uint32_t(adres));
}

// Faz-4: PEB okuma gözcüsü — anti-debug gözlemi (BeingDebugged okundu mu?)
static bool uc_peb_hook(uc_engine* uc, int tur, uint64_t adres, int boyut,
                         int64_t deger, void* kullaniciveri) {
    auto* impl = static_cast<LivestepMotor::Impl*>(kullaniciveri);
    (void)uc; (void)tur; (void)boyut; (void)deger;
    if (impl->sonuc) {
        ++impl->sonuc->peb_erisimi;
        if (adres == LivestepMotor::Impl::PEB + 2)
            ++impl->sonuc->peb_being_debugged_okundu;
    }
    return true;
}

// bellek erişim gözcüsü: verdict dizeleri + kritik VA'lar
static bool uc_mem_hook(uc_engine* uc, int tur, uint64_t adres, int boyut,
                        int64_t deger, void* kullaniciveri) {
    auto* impl = static_cast<LivestepMotor::Impl*>(kullaniciveri);
    LivestepSonuc& s = *impl->sonuc;
    for (const auto& [va, etiket] : impl->ayar.gozlec_va) {
        if (adres >= va && adres < va + 32) {
            if (etiket.find("File corrupted") != std::string::npos)
                s.file_corrupted_erisimi = true;
            if (etiket.find("NtRaiseHardError") != std::string::npos)
                s.nt_raise_harderror = true;
        }
    }
    (void)tur;
    (void)boyut;
    (void)deger;
    return true;
}

// yumuşak bellek hook'u: haritalanmamış erişimde sayfayı aç ve devam et
static bool uc_mem_unmapped_hook(uc_engine* uc, int tur, uint64_t adres,
                                 int boyut, int64_t deger, void* kullaniciveri) {
    auto* impl = static_cast<LivestepMotor::Impl*>(kullaniciveri);
    (void)tur;
    (void)boyut;
    (void)deger;
    if (!impl->yumusak_bellek) return false;
    if (adres < 0x10000) {          // null-yakını
        ++impl->null_yakin_isabet;
        impl->son_hata_adresi = adres;
        if (!impl->ayar.null_sayfa_ac) return false;
        // null sayfasını deterministik dolguyla aç (shim'siz devam)
    }
    uint64_t sayfa = adres & ~0xFFFULL;
    uc_err e = uc_mem_map(uc, sayfa, 0x1000, UC_PROT_ALL);
    if (e == UC_ERR_OK) {
        // deterministik dolgu (LCG) — koşu-koşu tekrarlanabilir;
        // çoklu-yol uzlaşımı için tohum ayarla (Ö59 disiplini)
        uint32_t durum = uint32_t(sayfa) ^ 0x9E3779B9u;
        uint8_t dolgu[0x1000];
        for (size_t i = 0; i < 0x1000; i += 4) {
            durum = durum * 1664525u + 1013904223u;
            dolgu[i] = uint8_t(durum);
            dolgu[i + 1] = uint8_t(durum >> 8);
            dolgu[i + 2] = uint8_t(durum >> 16);
            dolgu[i + 3] = uint8_t(durum >> 24);
        }
        uc_mem_write(uc, sayfa, dolgu, 0x1000);
        ++impl->yumusak_sayfa;
    }
    return true;  // erişimi yeniden dene — artık haritalı
}

LivestepMotor::LivestepMotor() : impl_(new Impl) { impl_->motor = this; }
LivestepMotor::~LivestepMotor() { delete impl_; }

bool LivestepMotor::gorsel_kur(const PE32& pe,
                               const std::map<uint32_t, Bytes>& akislar) {
    if (impl_->uc) uc_close(impl_->uc);
    impl_->uc = nullptr;
    if (uc_open(UC_ARCH_X86, UC_MODE_32, &impl_->uc) != UC_ERR_OK)
        return false;
    // Faz-4.5 (denetim livestep-g): x64 DÜRÜST RED — LiveStep yalnız x86-32
    // (Unicorn UC_MODE_32). x64 hedefler statik yolda analiz edilir
    // (disasm::coz64 + PE32+ + .pdata); 32-bit kipte x64 kod koşmak sessiz
    // yanlış sonuç üretirdi.
    if (pe.x64) return false;
    impl_->image_base = pe.goruntu_tabani;
    uint32_t son_va = 0;
    for (const auto& b : pe.bolumler)
        son_va = std::max(son_va, b.va + ((b.vsz + 0xFFF) & ~0xFFFu));
    impl_->goruntu_boyut = std::max(son_va, uint32_t(0x10000)) + 0x10000;

    uc_err e = uc_mem_map(impl_->uc, impl_->image_base, impl_->goruntu_boyut,
                          UC_PROT_ALL);
    if (e != UC_ERR_OK) return false;
    // PE başlığı
    uc_mem_write(impl_->uc, impl_->image_base, pe.veri.data(),
                 std::min<size_t>(0x1000, pe.veri.size()));
    // bölümler: rsz>0 ham içerik; rsz==0 → decode akışı (varsa)
    for (const auto& b : pe.bolumler) {
        const Bytes* icerik = nullptr;
        Bytes tampon;
        if (b.rsz > 0) {
            if (size_t(b.ham) + b.rsz <= pe.veri.size()) {
                tampon.assign(pe.veri.begin() + b.ham,
                              pe.veri.begin() + b.ham + b.rsz);
                icerik = &tampon;
            }
        } else {
            auto it = akislar.find(b.va);
            if (it != akislar.end()) icerik = &it->second;
        }
        if (icerik && !icerik->empty())
            uc_mem_write(impl_->uc, impl_->image_base + b.va, icerik->data(),
                         icerik->size());
    }
    // yığın
    uc_mem_map(impl_->uc, 0x00200000, 0x00100000, UC_PROT_ALL);
    uint32_t esp = 0x00280000;
    uc_reg_write(impl_->uc, UC_X86_REG_ESP, &esp);
    // Faz-4 shim katmanı: ayar.shim_kur varsayılan AÇIK; kapatılırsa
    // kurulum atlanır (koşu eski shim'siz modda)
    // NOT: ayar kos() içinde gelir — kurulum her zaman yapılır, kos()
    // yalnızca hook'ları bağlar (shim_kur=false → hook bağlanmaz).
    shim_katmani_kur(pe);
    iat_bagla(pe);  // Faz-4.5: IAT yuvaları → shim stub'ları (emülasyon içi)
    return true;
}

// ── Faz-4: TEB/PEB + sahte modüller + API shim katmanı ─────────────────────
// Mimari: legacy/scripts/kozvm_x32_kesif.py (sentetik uyarlama — wine DLL
// dosyası gerekmez). Sahte modüller minimal export dizini taşır; her API
// tek-bayt 'ret' stub'ıdır — UC_HOOK_CODE (ARALIKLI hook, yalnız shim
// bölgesi) çağrıyı yakalar, argümanları yığıttan okur, EAX'ı belirler.
void LivestepMotor::shim_katmani_kur(const PE32& pe) {
    uc_engine* uc = impl_->uc;
    impl_->arena_imleci = 0;
    impl_->shim_adres_ad.clear();
    impl_->ldr_kurulu = false;
    // TEB + PEB + arena + sahte modüller
    uc_mem_map(uc, Impl::PEB, 0x4000, UC_PROT_ALL);           // PEB + komşu
    uc_mem_map(uc, Impl::TEB, 0x4000, UC_PROT_ALL);           // TEB
    uc_mem_map(uc, Impl::ARENA, 0x02000000, UC_PROT_ALL);     // 32 MB arena
    uc_mem_map(uc, Impl::K32, 0x10000, UC_PROT_ALL);          // sahte kernel32
    uc_mem_map(uc, Impl::NTDLL, 0x10000, UC_PROT_ALL);        // sahte ntdll
    // TEB: kendine işaret + PEB işaretçisi (fs:[0x18]/fs:[0x30] yolu)
    uint32_t tek = Impl::TEB;
    uc_mem_write(uc, Impl::TEB + 0x18, &tek, 4);
    uint32_t peb_p = Impl::PEB;
    uc_mem_write(uc, Impl::TEB + 0x30, &peb_p, 4);
    uc_mem_write(uc, Impl::TEB + 0xF24, "\x00\x00\x00\x00", 4);  // GDIFlag
    // PEB: BeingDebugged=0 · ImageBase · NtGlobalFlag=0
    uc_mem_write(uc, Impl::PEB + 0x02, "\x00", 1);
    uc_mem_write(uc, Impl::PEB + 0x08, &impl_->image_base, 4);
    uc_mem_write(uc, Impl::PEB + 0x68, "\x00\x00\x00\x00", 4);
    // FS tabanı → TEB: GERÇEK GDT bootstrap (kozvm_x32_kesif.py yöntemi —
    // Unicorn 2.x'te FS_BASE yazımı deprecated/no-op; segment seçici +
    // GDTR ile kurulum gerekir: null + kod + veri + TEB girişleri)
    {
        const uint32_t GDT_BOLGE = 0x40000;
        uc_mem_map(uc, GDT_BOLGE, 0x1000, UC_PROT_ALL);
        auto gdt_giris_yaz = [&](int indeks, uint32_t taban, uint32_t limit,
                                 uint8_t erisim, uint8_t bayraklar) {
            uint8_t e[8] = {0};
            e[0] = uint8_t(limit & 0xFF);
            e[1] = uint8_t((limit >> 8) & 0xFF);
            e[2] = uint8_t(taban & 0xFF);
            e[3] = uint8_t((taban >> 8) & 0xFF);
            e[4] = uint8_t((taban >> 16) & 0xFF);
            e[5] = erisim;
            e[6] = uint8_t(((limit >> 16) & 0x0F) | (bayraklar << 4));
            e[7] = uint8_t((taban >> 24) & 0xFF);
            uc_mem_write(uc, GDT_BOLGE + indeks * 8, e, 8);
        };
        gdt_giris_yaz(0, 0, 0, 0, 0);                      // null
        gdt_giris_yaz(1, 0, 0xFFFFF, 0x9A, 0xC);           // kod32 ring0
        gdt_giris_yaz(2, 0, 0xFFFFF, 0x92, 0xC);           // veri32 ring0
        gdt_giris_yaz(3, Impl::TEB, 0xFFFFF, 0xF2, 0xC);   // TEB (FS) ring3
        uc_x86_mmr gdtr;
        memset(&gdtr, 0, sizeof(gdtr));
        gdtr.base = GDT_BOLGE;
        gdtr.limit = 8 * 4 - 1;
        uc_reg_write(uc, UC_X86_REG_GDTR, &gdtr);
        uint16_t fs_secici = 3 * 8 + 3;  // giriş 3, RPL=3 → 0x1B
        uc_reg_write(uc, UC_X86_REG_FS, &fs_secici);
        // KRİTİK (izole testle doğrulandı): GDTR kurulunca CS/DS/SS
        // seçicileri null kalırsa push (SS:ESP) yazması UC_ERR_WRITE_UNMAPPED
        // üretir — tüm segment seçicileri açık kurulmalı.
        uint16_t cs_secici = 1 * 8, ds_secici = 2 * 8, ss_secici = 2 * 8;
        uc_reg_write(uc, UC_X86_REG_CS, &cs_secici);
        uc_reg_write(uc, UC_X86_REG_DS, &ds_secici);
        uc_reg_write(uc, UC_X86_REG_SS, &ss_secici);
    }
    // ── Faz-4.5 (denetim livestep-b): ÇAĞRI SÖZLEŞMESİ tabloda beyanlı ────
    // x86 Win32 API'leri __stdcall'dır: CALLEE argümanları yığıttan atar
    // (ret imm16 = 0xC2 N 0x00). Eski kod her stub'a tek bayt 0xC3 yazıyordu
    // → her çağrıda 4*argc bayt stack kayması, çağıranın çerçevesi bozuluyor
    // (ChatGPT/Gemini ortak bulgusu). TEK MEKANİZMA: stub kendi temizler;
    // shim hook ESP'ye DOKUNMAZ (çift temizleme riski yok — kozvm_x32_kesif
    // finish(args_pop) davranışının talimat-düzeyi karşılığı).
    struct ApiTanim {
        const char* ad;
        uint32_t adres;
        uint16_t arg_sayisi;   // __stdcall → ret 4*arg_sayisi
    };
    static const ApiTanim K32_API[] = {
        {"LocalAlloc", Impl::K32 + 0x1000, 2},
        {"LocalFree", Impl::K32 + 0x1004, 1},
        {"VirtualAlloc", Impl::K32 + 0x1008, 4},
        {"VirtualProtect", Impl::K32 + 0x100C, 4},
        {"IsDebuggerPresent", Impl::K32 + 0x1010, 0},
        {"GetVersion", Impl::K32 + 0x1014, 0},
        {"GetModuleHandleA", Impl::K32 + 0x1018, 1},
        {"GetModuleHandleW", Impl::K32 + 0x101C, 1},
        {"GetProcAddress", Impl::K32 + 0x1020, 2},
        {"LoadLibraryA", Impl::K32 + 0x1024, 1},
        {"LoadLibraryW", Impl::K32 + 0x1028, 1},
        {"GetCurrentProcess", Impl::K32 + 0x102C, 0},
        {"CloseHandle", Impl::K32 + 0x1030, 1},
        {"GetLastError", Impl::K32 + 0x1034, 0},
        {"SetLastError", Impl::K32 + 0x1038, 1},
        {"HeapCreate", Impl::K32 + 0x103C, 3},
        {"HeapAlloc", Impl::K32 + 0x1040, 3},
        {"HeapFree", Impl::K32 + 0x1044, 3},
        {"GetProcessHeap", Impl::K32 + 0x1048, 0},
        {"InterlockedIncrement", Impl::K32 + 0x104C, 1},
        {"InitializeCriticalSection", Impl::K32 + 0x1050, 1},
        {"GetSystemFirmwareTable", Impl::K32 + 0x1054, 4},
        {"GetTickCount", Impl::K32 + 0x1058, 0},
        {"Sleep", Impl::K32 + 0x105C, 1},
        {"QueryPerformanceCounter", Impl::K32 + 0x1060, 1},
        {"TlsAlloc", Impl::K32 + 0x1064, 0},
        {"TlsGetValue", Impl::K32 + 0x1068, 1},
        {"TlsSetValue", Impl::K32 + 0x106C, 2},
        {"lstrlenA", Impl::K32 + 0x1070, 1},
    };
    static const ApiTanim NT_API[] = {
        {"NtQueryInformationProcess", Impl::NTDLL + 0x1000, 5},
        {"NtQuerySystemInformation", Impl::NTDLL + 0x1004, 4},
        {"NtProtectVirtualMemory", Impl::NTDLL + 0x1008, 5},
        {"NtRaiseHardError", Impl::NTDLL + 0x100C, 6},
        {"RtlAllocateHeap", Impl::NTDLL + 0x1010, 3},
        {"NtOpenSection", Impl::NTDLL + 0x1014, 3},
    };
    auto api_yaz = [&](const ApiTanim* dizi, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            if (dizi[i].arg_sayisi) {
                // 0xC2 imm16 — stdcall callee-clean (tek mekanizma)
                uint8_t kod[3] = {0xC2,
                                  uint8_t(dizi[i].arg_sayisi * 4), 0x00};
                uc_mem_write(uc, dizi[i].adres, kod, 3);
            } else {
                uint8_t kod = 0xC3;  // argümansız — düz ret
                uc_mem_write(uc, dizi[i].adres, &kod, 1);
            }
            impl_->shim_adres_ad[dizi[i].adres] = dizi[i].ad;
        }
    };
    api_yaz(K32_API, sizeof(K32_API) / sizeof(K32_API[0]));
    api_yaz(NT_API, sizeof(NT_API) / sizeof(NT_API[0]));
    // ── Faz-4.5 (denetim livestep-c): GERÇEK MZ/PE başlığı ve ─────────────
    // IMAGE_EXPORT_DIRECTORY. Eski export_yaz() özel [sayı][ad,stub] tablosu
    // yazıyordu — DataDirectory[0] okuyan gerçek kod (PE loader, VMP stub)
    // hiçbir şey bulamıyordu. Yeni yapı: modül tabanında geçerli PE32
    // başlığı; DD[0] → gerçek export dizini (Functions/Names/Ordinals).
    auto modul_yaz = [&](uint32_t modul, const char* dll_adi,
                         const ApiTanim* dizi, size_t n) {
        const uint32_t EXPORT_RVA = 0x2000, FONK_RVA = 0x2100,
                       ADLAR_RVA = 0x2200, SIRA_RVA = 0x2300,
                       ISIM_RVA = 0x3000;
        // MZ başlığı + e_lfanew=0x40
        Bytes mz(0x40, 0);
        mz[0] = 'M';
        mz[1] = 'Z';
        uint32_t lfa = 0x40;
        memcpy(mz.data() + 0x3C, &lfa, 4);
        uc_mem_write(uc, modul, mz.data(), mz.size());
        // COFF (20B) + opsiyonel başlık (0xE0) — DD[0] = export
        Bytes ust;
        auto e8 = [&](uint8_t v) { ust.push_back(v); };
        auto e16 = [&](uint16_t v) {
            ust.push_back(uint8_t(v));
            ust.push_back(uint8_t(v >> 8));
        };
        auto e32 = [&](uint32_t v) {
            for (int k = 0; k < 4; ++k) ust.push_back(uint8_t(v >> (8 * k)));
        };
        ust.push_back('P');
        ust.push_back('E');
        e8(0);
        e8(0);
        e16(0x014C);   // makine i386
        e16(0);        // bölüm sayısı 0
        e32(0);        // timestamp
        e32(0);        // sembol tablosu
        e32(0);        // sembol sayısı
        e16(0xE0);     // opt boyut
        e16(0x2102);   // karakteristik
        std::vector<uint8_t> opt(0xE0, 0);
        auto w16 = [&](size_t o, uint16_t v) {
            memcpy(opt.data() + o, &v, 2);
        };
        auto w32 = [&](size_t o, uint32_t v) {
            memcpy(opt.data() + o, &v, 4);
        };
        w16(0, 0x10B);                 // sihirli PE32
        w32(16, 0x1000);               // AddressOfEntryPoint (stub bölgesi)
        w32(28, modul);                // ImageBase
        w32(32, 0x1000);               // SectionAlignment
        w32(36, 0x200);                // FileAlignment
        w32(56, 0x10000);              // SizeOfImage
        w32(60, 0x200);                // SizeOfHeaders
        w32(92, 16);                   // NumberOfRvaAndSizes=16 — Tier-0:
                                      // sıkı PE export okuyucu 0 görüp
                                      // DataDirectory dizisini ATLIYORDU
        w32(96, EXPORT_RVA);           // DD[0].rva  ← gerçek export dizini
        w32(100, 40 + uint32_t(n) * 10);  // DD[0].boyut (yaklaşık üst sınır)
        ust.insert(ust.end(), opt.begin(), opt.end());
        uc_mem_write(uc, modul + 0x40, ust.data(), ust.size());
        // isim bölgesi: API adları + sonda modül adı (export Name alanı)
        uint32_t isim_ofset = 0;
        for (size_t i = 0; i < n; ++i)
            isim_ofset += uint32_t(strlen(dizi[i].ad)) + 1;
        const uint32_t modul_adi_rva = ISIM_RVA + isim_ofset;
        // IMAGE_EXPORT_DIRECTORY (40B)
        uint8_t ed[40] = {0};
        auto ed32 = [&](size_t o, uint32_t v) { memcpy(ed + o, &v, 4); };
        ed32(0x0C, modul_adi_rva);  // Name (RVA)
        ed32(0x10, 1);              // Base
        ed32(0x14, uint32_t(n));    // NumberOfFunctions
        ed32(0x18, uint32_t(n));    // NumberOfNames
        ed32(0x1C, FONK_RVA);       // AddressOfFunctions
        ed32(0x20, ADLAR_RVA);      // AddressOfNames
        ed32(0x24, SIRA_RVA);       // AddressOfNameOrdinals
        uc_mem_write(uc, modul + EXPORT_RVA, ed, 40);
        // diziler + isimler
        uint32_t im = 0;
        for (size_t i = 0; i < n; ++i) {
            uint32_t fonk = dizi[i].adres - modul;  // stub RVA
            uc_mem_write(uc, modul + FONK_RVA + 4 * uint32_t(i), &fonk, 4);
            uint32_t ad_rva = ISIM_RVA + im;
            uc_mem_write(uc, modul + ADLAR_RVA + 4 * uint32_t(i), &ad_rva, 4);
            uint16_t sira = uint16_t(i);
            uc_mem_write(uc, modul + SIRA_RVA + 2 * uint32_t(i), &sira, 2);
            uc_mem_write(uc, modul + ISIM_RVA + im, dizi[i].ad,
                         strlen(dizi[i].ad) + 1);
            im += uint32_t(strlen(dizi[i].ad)) + 1;
        }
        uc_mem_write(uc, modul + modul_adi_rva, dll_adi, strlen(dll_adi) + 1);
    };
    modul_yaz(Impl::K32, "kernel32.dll", K32_API,
              sizeof(K32_API) / sizeof(K32_API[0]));
    modul_yaz(Impl::NTDLL, "ntdll.dll", NT_API,
              sizeof(NT_API) / sizeof(NT_API[0]));
    // ── Faz-4.5 (denetim livestep-d): PEB+0x0C → PEB_LDR_DATA ────────────
    // + InLoadOrder/InMemoryOrder/InInitializationOrder üçlü DAİRESEL liste.
    // Eski kod PEB+0x0C'yı boş bırakıyordu — modül listesi okuyan kod
    // (VMP loaderları, Ldr tabanlı çözümlemeler) null'e takılıyordu.
    {
        const uint32_t LDR = Impl::PEB + 0x3000;    // PEB_LDR_DATA gövdesi
        const uint32_t KAYIT = Impl::PEB + 0x3100;  // 3 kayıt × 0x40
        const uint32_t ISIM = Impl::PEB + 0x3800;   // UTF-16 ad tamponu
        const uint32_t MODUL_BOYUTU = 0x10000;
        struct Mod {
            uint32_t taban;
            const char* ad;
        };
        const Mod modlar[3] = {
            {impl_->image_base, "vmp_target.exe"},
            {Impl::NTDLL, "ntdll.dll"},
            {Impl::K32, "kernel32.dll"},
        };
        uint32_t isim_imlec = ISIM;
        for (int i = 0; i < 3; ++i) {
            uint32_t k = KAYIT + uint32_t(i) * 0x40;
            uint32_t onceki = KAYIT + uint32_t((i + 2) % 3) * 0x40;
            uint32_t sonraki = KAYIT + uint32_t((i + 1) % 3) * 0x40;
            // InLoadOrderLinks (+0x00)
            uc_mem_write(uc, k + 0x00, &sonraki, 4);
            uc_mem_write(uc, k + 0x04, &onceki, 4);
            // InMemoryOrderLinks (+0x08)
            uint32_t sn8 = sonraki + 8, on8 = onceki + 8;
            uc_mem_write(uc, k + 0x08, &sn8, 4);
            uc_mem_write(uc, k + 0x0C, &on8, 4);
            // InInitializationOrderLinks (+0x10)
            uint32_t sn10 = sonraki + 0x10, on10 = onceki + 0x10;
            uc_mem_write(uc, k + 0x10, &sn10, 4);
            uc_mem_write(uc, k + 0x14, &on10, 4);
            // DllBase (+0x18) · EntryPoint (+0x1C) · SizeOfImage (+0x20)
            uc_mem_write(uc, k + 0x18, &modlar[i].taban, 4);
            uint32_t sifir = 0;
            uc_mem_write(uc, k + 0x1C, &sifir, 4);
            uc_mem_write(uc, k + 0x20, &MODUL_BOYUTU, 4);
            // FullDllName (+0x24) / BaseDllName (+0x2C) — UNICODE_STRING
            uint32_t uzunluk = uint32_t(strlen(modlar[i].ad) * 2);
            uint8_t us[8] = {0};
            memcpy(us, &uzunluk, 2);
            uint16_t maks = uint16_t(uzunluk + 2);
            memcpy(us + 2, &maks, 2);
            memcpy(us + 4, &isim_imlec, 4);
            uc_mem_write(uc, k + 0x24, us, 8);
            uc_mem_write(uc, k + 0x2C, us, 8);
            for (const char* p = modlar[i].ad; *p; ++p) {
                uint16_t c = uint16_t(uint8_t(*p));
                uc_mem_write(uc, isim_imlec, &c, 2);
                isim_imlec += 2;
            }
            uint16_t son_nul = 0;
            uc_mem_write(uc, isim_imlec, &son_nul, 2);
            isim_imlec += 2;
        }
        // PEB_LDR_DATA: Length/Initialized + üç liste başı (dairesel)
        uint32_t uzunluk = 0x30, bir = 1;
        uc_mem_write(uc, LDR, &uzunluk, 4);
        uc_mem_write(uc, LDR + 4, &bir, 4);
        uint32_t ilk = KAYIT, son_k = KAYIT + 2 * 0x40;
        uc_mem_write(uc, LDR + 0x0C, &ilk, 4);
        uc_mem_write(uc, LDR + 0x10, &son_k, 4);
        uint32_t ilk8 = KAYIT + 8, son8 = KAYIT + 2 * 0x40 + 8;
        uc_mem_write(uc, LDR + 0x14, &ilk8, 4);
        uc_mem_write(uc, LDR + 0x18, &son8, 4);
        uint32_t ilk10 = KAYIT + 0x10, son10 = KAYIT + 2 * 0x40 + 0x10;
        uc_mem_write(uc, LDR + 0x1C, &ilk10, 4);
        uc_mem_write(uc, LDR + 0x20, &son10, 4);
        // PEB+0x0C → PEB_LDR_DATA
        uint32_t ldr_ptr = LDR;
        uc_mem_write(uc, Impl::PEB + 0x0C, &ldr_ptr, 4);
        impl_->ldr_kurulu = true;
    }
    impl_->shim_hazir = true;
    (void)pe;
}

// ── Faz-4.5 (denetim livestep-e): IAT bağlama ──────────────────────────────
// PE'nin import tablosundaki her isimli thunk, shim stub adresiyle
// (emülasyon belleğindeki) IAT yuvasına yazılır. Import dizini sıfırlanmış
// (VMP-strip) hedeflerde bağlanacak yuva yoktur — dürüst boş geçilir.
void LivestepMotor::iat_bagla(const PE32& pe) {
    uc_engine* uc = impl_->uc;
    impl_->iat_slot_sayisi = 0;
    const VeriDiziniGirdisi* imp = pe.veri_dizini(1);
    if (!imp || imp->rva == 0 || imp->boyut == 0) return;  // strip / yok
    auto d0 = pe.rva_ham(imp->rva);
    if (!d0) return;
    size_t d = *d0;
    while (d + 20 <= pe.veri.size()) {
        uint32_t oft = 0, ft = 0;
        memcpy(&oft, pe.veri.data() + d, 4);       // OriginalFirstThunk
        memcpy(&ft, pe.veri.data() + d + 16, 4);   // FirstThunk
        if (oft == 0 && ft == 0) break;            // tanımlayıcı dizisi sonu
        uint32_t isaret = oft ? oft : ft;          // isim thunk dizisi
        for (uint32_t k = 0; k < 4096; ++k) {  // savunma: sınırsız yürüme yok
            auto io = pe.rva_ham(isaret + k * 4);
            if (!io || *io + 4 > pe.veri.size()) break;
            uint32_t thunk = 0;
            memcpy(&thunk, pe.veri.data() + *io, 4);
            if (thunk == 0) break;                 // dizi sonu
            if (thunk & 0x80000000u) continue;     // ordinal — isim yok
            auto no = pe.rva_ham(thunk + 2);       // Hint(2) atlandı → isim
            if (!no || *no >= pe.veri.size()) continue;
            std::string isim;
            // NOT: thunk+2 zaten 2-bayt ipucunu (Hint) atlar; isim *no'dan
            // başlar (burada ikinci bir +2 YOK — çift atlama hatası).
            for (size_t q = *no;
                 q < pe.veri.size() && isim.size() < 64; ++q) {
                char ch = char(pe.veri[q]);
                if (ch == 0) break;
                isim += ch;
            }
            for (const auto& [va, api] : impl_->shim_adres_ad) {
                if (api == isim) {
                    uint32_t slot = impl_->image_base + ft + k * 4;
                    uc_mem_write(uc, slot, &va, 4);
                    ++impl_->iat_slot_sayisi;
                    break;
                }
            }
        }
        d += 20;
    }
}

// ── Faz-4.5 tanılama API'leri ──────────────────────────────────────────────
bool LivestepMotor::bellek_oku(uint32_t va, void* cikti, size_t boyut) const {
    return impl_->uc &&
           uc_mem_read(impl_->uc, va, cikti, boyut) == UC_ERR_OK;
}

int LivestepMotor::iat_bagli_sayisi() const {
    return impl_->iat_slot_sayisi;
}

bool LivestepMotor::shim_bolgesinde(uint32_t va) const {
    return va >= Impl::K32 && va < Impl::NTDLL + 0x10000;
}

bool LivestepMotor::ldr_modul_tabani(const char* dll_adi,
                                     uint32_t& taban) const {
    if (!impl_->ldr_kurulu || !impl_->uc) return false;
    uint32_t ldr = 0;
    if (uc_mem_read(impl_->uc, Impl::PEB + 0x0C, &ldr, 4) != UC_ERR_OK ||
        ldr == 0)
        return false;
    uint32_t k = 0;
    if (uc_mem_read(impl_->uc, ldr + 0x0C, &k, 4) != UC_ERR_OK || !k)
        return false;
    uint32_t ilk = k;
    for (int adim = 0; adim < 16 && k; ++adim) {
        uint16_t uzun = 0;
        uint32_t tampon = 0;
        uc_mem_read(impl_->uc, k + 0x2C, &uzun, 2);   // BaseDllName.Length
        uc_mem_read(impl_->uc, k + 0x30, &tampon, 4); // .Buffer
        if (uzun && uzun <= 64 && tampon) {
            std::string ad;
            for (uint16_t q = 0; q + 1 < uzun; q += 2) {
                uint16_t ch = 0;
                if (uc_mem_read(impl_->uc, tampon + q, &ch, 2) != UC_ERR_OK)
                    break;
                if (!ch) break;
                ad += char(tolower(uint8_t(ch)));
            }
            if (ad == dll_adi)
                return uc_mem_read(impl_->uc, k + 0x18, &taban, 4) ==
                       UC_ERR_OK;
        }
        uint32_t sonraki = 0;
        if (uc_mem_read(impl_->uc, k, &sonraki, 4) != UC_ERR_OK) break;
        if (sonraki == ilk || sonraki == 0) break;
        k = sonraki;
    }
    return false;
}

// shim API çağrısı: argümanları yığıttan oku, EAX'ı belirle
void LivestepMotor::shim_cagrisi(uint32_t adres) {
    uc_engine* uc = impl_->uc;
    LivestepSonuc& s = *impl_->sonuc;
    auto it = impl_->shim_adres_ad.find(adres);
    if (it == impl_->shim_adres_ad.end()) return;
    const std::string& ad = it->second;
    ++s.api_cagrilari[ad];
    uint32_t esp = 0;
    uc_reg_read(uc, UC_X86_REG_ESP, &esp);
    // Faz-4.5 (denetim livestep-a): duruş tanılığı — son API + ESP kaydı
    impl_->son_api = ad;
    impl_->son_api_esp = esp;
    auto arg_oku = [&](int no) -> uint32_t {
        uint32_t v = 0;
        uc_mem_read(uc, esp + 4 + 4 * no, &v, 4);
        return v;
    };
    auto yaz32 = [&](uint32_t hedef, uint32_t v) {
        uc_mem_write(uc, hedef, &v, 4);
    };
    auto eax_yaz = [&](uint32_t v) {
        uc_reg_write(uc, UC_X86_REG_EAX, &v);
    };
    auto arena_ayir = [&](uint32_t boyut) -> uint32_t {
        boyut = (boyut + 15) & ~15u;
        if (impl_->arena_imleci + boyut >= 0x02000000) return 0;
        uint32_t p = Impl::ARENA + impl_->arena_imleci;
        impl_->arena_imleci += boyut;
        s.arena_ustu += boyut;
        // sıfırla (LocalAlloc LPTR semantiği)
        for (uint32_t k = 0; k < boyut; k += 0x1000) {
            std::vector<uint8_t> sifir(std::min<uint32_t>(0x1000, boyut - k), 0);
            uc_mem_write(uc, p + k, sifir.data(), sifir.size());
        }
        return p;
    };
    auto ad_oku = [&](uint32_t va) -> std::string {
        std::string isim;
        if (va < 0x10000 || va > 0xFFFF0000) return isim;
        for (int k = 0; k < 64; ++k) {
            uint8_t c = 0;
            if (uc_mem_read(uc, va + k, &c, 1) != UC_ERR_OK) break;
            if (c == 0) break;
            isim += char(c);
        }
        return isim;
    };
    if (ad == "LocalAlloc" || ad == "HeapAlloc" || ad == "RtlAllocateHeap") {
        uint32_t boyut = ad == "LocalAlloc" ? arg_oku(1) : arg_oku(2);
        eax_yaz(arena_ayir(boyut ? boyut : 16));
    } else if (ad == "VirtualAlloc") {
        eax_yaz(arena_ayir(arg_oku(1) ? arg_oku(1) : 0x1000));
    } else if (ad == "VirtualProtect") {
        if (arg_oku(3)) yaz32(arg_oku(3), 0x40);  // *lpflOldProtect
        eax_yaz(1);
    } else if (ad == "NtProtectVirtualMemory") {
        if (arg_oku(4)) yaz32(arg_oku(4), 0x40);
        eax_yaz(1);
    } else if (ad == "IsDebuggerPresent") {
        eax_yaz(0);  // shim modu: hata ayıklayıcı YOK (açık beyan)
    } else if (ad == "GetVersion") {
        eax_yaz(0x0A280105);  // Win10 benzeri
    } else if (ad == "GetModuleHandleA" || ad == "GetModuleHandleW" ||
               ad == "LoadLibraryA" || ad == "LoadLibraryW") {
        uint32_t a0 = arg_oku(0);
        if (a0 == 0) { eax_yaz(impl_->image_base); return; }
        bool genis = (ad.back() == 'W');
        std::string isim;
        for (int k = 0; k < 32; ++k) {
            uint8_t c = 0;
            if (uc_mem_read(uc, a0 + uint32_t(k) * (genis ? 2 : 1), &c, 1) !=
                UC_ERR_OK)
                break;
            if (c == 0) break;
            if (c >= 32) isim += char(tolower(c));
        }
        if (isim.find("ntdll") != std::string::npos)
            eax_yaz(Impl::NTDLL);
        else if (isim.find("kernel32") != std::string::npos)
            eax_yaz(Impl::K32);
        else if (isim.find("user32") != std::string::npos)
            eax_yaz(0x7CA00000);  // bilinmeyen modül → sahte taban
        else
            eax_yaz(impl_->image_base);  // kendisi
    } else if (ad == "GetProcAddress") {
        uint32_t a1 = arg_oku(1);
        std::string isim = ad_oku(a1);
        for (const auto& [va, api] : impl_->shim_adres_ad)
            if (api == isim) {
                eax_yaz(va);
                return;
            }
        eax_yaz(0);  // bulunamadı — dürüst
    } else if (ad == "GetCurrentProcess" || ad == "GetProcessHeap") {
        eax_yaz(0xFFFFFFFF);
    } else if (ad == "CloseHandle" || ad == "LocalFree" || ad == "HeapFree" ||
               ad == "Sleep" || ad == "SetLastError" ||
               ad == "InitializeCriticalSection" || ad == "TlsSetValue" ||
               ad == "HeapCreate") {
        eax_yaz(1);
    } else if (ad == "GetLastError" || ad == "GetTickCount" ||
               ad == "TlsAlloc" || ad == "InterlockedIncrement") {
        eax_yaz(0);
    } else if (ad == "TlsGetValue" || ad == "LocalFree0") {
        eax_yaz(0);
    } else if (ad == "QueryPerformanceCounter") {
        if (arg_oku(0)) {
            yaz32(arg_oku(0), 0x00112233);
            yaz32(arg_oku(0) + 4, 0x00000042);
        }
        eax_yaz(1);
    } else if (ad == "lstrlenA") {
        std::string isim = ad_oku(arg_oku(0));
        eax_yaz(uint32_t(isim.size()));
    } else if (ad == "GetSystemFirmwareTable") {
        // 'RSMB' (0x52534D42) — küçük sahte SMBIOS bloğu
        uint32_t saglayici = arg_oku(0), tampon = arg_oku(2),
                 boyut = arg_oku(3);
        if (saglayici == 0x52534D42u && tampon && boyut >= 8) {
            uint8_t smbios[8] = {0, 1, 8, 0, 'V', 'M', 'P', 0};
            uc_mem_write(uc, tampon, smbios, 8);
            eax_yaz(8);
        } else {
            eax_yaz(0);
        }
    } else if (ad == "NtQueryInformationProcess") {
        uint32_t sinif = arg_oku(1), tampon = arg_oku(2);
        if (sinif == 0x1A && tampon) {  // ProcessCookie (V525 koz kampanyası)
            yaz32(tampon, 0x2B7A81F3);
            if (arg_oku(4)) yaz32(arg_oku(4), 4);
            eax_yaz(0);  // STATUS_SUCCESS
        } else if (sinif == 7 && tampon) {  // ProcessDebugPort
            yaz32(tampon, 0);
            eax_yaz(0);
        } else if (sinif == 0x1E && tampon) {  // ProcessDebugObjectHandle
            yaz32(tampon, 0);
            eax_yaz(0xC0000353);  // STATUS_PORT_NOT_SET
        } else {
            eax_yaz(0xC0000004);  // STATUS_INFO_LENGTH_MISMATCH
        }
    } else if (ad == "NtQuerySystemInformation") {
        uint32_t sinif = arg_oku(0), tampon = arg_oku(1);
        if (sinif == 76 && tampon) {  // SystemKernelDebuggerInformation
            yaz32(tampon, 0);
            yaz32(tampon + 4, 0);
            if (arg_oku(3)) yaz32(arg_oku(3), 2);
            eax_yaz(0);
        } else {
            eax_yaz(0xC0000004);
        }
    } else if (ad == "NtRaiseHardError") {
        s.nt_raise_harderror = true;  // sessiz intihar gözcüsü — korumalı
        eax_yaz(0xC0000022);          // STATUS_ACCESS_DENIED
    } else if (ad == "NtOpenSection") {
        eax_yaz(0xC0000034);  // STATUS_OBJECT_NAME_NOT_FOUND (VM-detect yolu)
    } else {
        eax_yaz(0);
    }
}

LivestepSonuc LivestepMotor::kos(const LivestepAyar& ayar) {
    LivestepSonuc s;
    s.kullanilabilir = true;
    if (!impl_->uc) {
        s.durma_nedeni = "bellek görüntüsü kurulmamış";
        return s;
    }
    impl_->ayar = ayar;
    impl_->talimat_no = 0;
    impl_->son_ebx = 0;
    impl_->regpatch_uygulandi = false;
    impl_->sonuc = &s;

    uc_hook h_kod, h_mem, h_unmapped, h_shim, h_peb;
    uc_hook_add(impl_->uc, &h_kod, UC_HOOK_CODE, (void*)uc_kod_hook, impl_, 1, 0);
    if (!ayar.gozlec_va.empty())
        uc_hook_add(impl_->uc, &h_mem, UC_HOOK_MEM_READ,
                    (void*)uc_mem_hook, impl_, 1, 0);
    uc_hook_add(impl_->uc, &h_unmapped, UC_HOOK_MEM_UNMAPPED,
                (void*)uc_mem_unmapped_hook, impl_, 1, 0);
    if (impl_->shim_hazir && ayar.shim_kur) {
        s.shim_kurulu = true;
        // ARALIKLI kod hook'u: yalnızca shim bölgesi [K32, NTDLL+0x10000)
        uc_hook_add(impl_->uc, &h_shim, UC_HOOK_CODE, (void*)uc_shim_hook,
                    impl_, LivestepMotor::Impl::K32,
                    LivestepMotor::Impl::NTDLL + 0x10000);
        // PEB okuma gözcüsü (anti-debug gözlemi — aralıklı hook)
        uc_hook_add(impl_->uc, &h_peb, UC_HOOK_MEM_READ, (void*)uc_peb_hook,
                    impl_, LivestepMotor::Impl::PEB,
                    LivestepMotor::Impl::PEB + 0x1000);
        s.shim_notu =
            "MOCKED_EMULATION · TEB/PEB+Ldr(üçlü liste) + sahte ntdll/"
            "kernel32 (GERÇEK IMAGE_EXPORT_DIRECTORY) + __stdcall "
            "ret-imm16 shim'leri — stub davranışları gerçek Windows sonucu "
            "DEĞİLDİR (sentetik test kipleri)";
    }

    uint32_t giris = impl_->image_base + ayar.giris_rva;
    uint32_t esp = 0x00280000;
    uc_reg_write(impl_->uc, UC_X86_REG_ESP, &esp);
    uc_err e = uc_emu_start(impl_->uc, giris, 0, 0, 0);
    s.talimat_sayisi = impl_->talimat_no;
    if (!s.tamamlandi) {
        s.tamamlandi = (e == UC_ERR_OK);
        s.durma_nedeni =
            e == UC_ERR_OK ? "doğal son (ret/exit)"
                           : std::string("unicorn durdu: ") + uc_strerror(e);
    }
    // ── Faz-4.5 (denetim livestep-a): ÖLÇÜM ÖNCE, NEDEN SONRA ─────────────
    // Hata duruşunda EIP/RVA/son-talimat-baytları/ESP/son-API kaydedilir;
    // hiçbir nedensel atıf ("şundan durdu") bu ölçüm olmadan yazılmaz.
    if (e != UC_ERR_OK) {
        uint32_t eip = 0, esp = 0;
        uc_reg_read(impl_->uc, UC_X86_REG_EIP, &eip);
        uc_reg_read(impl_->uc, UC_X86_REG_ESP, &esp);
        s.durus_eip = eip;
        s.durus_esp = esp;
        s.son_api_esp = impl_->son_api_esp;
        s.durus_rva =
            (eip >= impl_->image_base &&
             eip < impl_->image_base + impl_->goruntu_boyut)
                ? int32_t(eip - impl_->image_base)
                : -1;
        s.durus_shim_bolgesinde = shim_bolgesinde(eip);
        s.son_api = impl_->son_api;
        if (impl_->son_kod_adresi) {
            uint8_t bayt[16] = {0};
            if (uc_mem_read(impl_->uc, impl_->son_kod_adresi, bayt, 16) ==
                UC_ERR_OK) {
                for (int i = 0; i < 16; ++i) {
                    char b[4];
                    snprintf(b, sizeof(b), "%02x ", bayt[i]);
                    s.durus_son_talimat += b;
                }
            }
        }
        s.durma_nedeni +=
            " · tanı: EIP=" + hex0x(eip) + " RVA=" +
            (s.durus_rva >= 0 ? hex0x(uint32_t(s.durus_rva))
                              : std::string("(görüntü dışı)")) +
            " ESP=" + hex0x(esp) + " son-talimat@" +
            hex0x(uint32_t(impl_->son_kod_adresi)) + "=[" +
            (s.durus_son_talimat.empty() ? "?" : s.durus_son_talimat) +
            "] son-api=" + (s.son_api.empty() ? "-" : s.son_api) +
            " api-esp=" + hex0x(impl_->son_api_esp) +
            (s.durus_shim_bolgesinde ? " (durüş shim bölgesinde!)" : "");
    }
    // EBX final
    uint32_t ebx = 0;
    uc_reg_read(impl_->uc, UC_X86_REG_EBX, &ebx);
    s.ebx_evrimi.push_back({s.talimat_sayisi, ebx});
    s.ldr_kurulu = impl_->ldr_kurulu;
    s.iat_slot_sayisi = impl_->iat_slot_sayisi;
    s.notlar = "MOCKED_EMULATION · Unicorn 2.x livestep x86-32 (x64 yok — "
               "dürüst sınır) · V493 k4/s4 disiplini · REGPATCH=" +
               (ayar.regpatch_var ? "açık (Δk=" + hex0x(ayar.delta_k) + ")"
                                  : std::string("kapalı")) +
               " · yumuşak sayfa " + std::to_string(impl_->yumusak_sayfa) +
               " · null-yakını " +
               std::to_string(impl_->null_yakin_isabet) +
               " · son hata adresi " + hex0x(impl_->son_hata_adresi) +
               " · PEB→Ldr " + (impl_->ldr_kurulu ? "KURULU" : "YOK") +
               " · IAT-yuvası " + std::to_string(impl_->iat_slot_sayisi);
    return s;
}

#else  // VMP_HAVE_UNICORN == 0 → stub

struct LivestepMotor::Impl {};

LivestepMotor::LivestepMotor() : impl_(new Impl) { impl_->motor = this; }
LivestepMotor::~LivestepMotor() { delete impl_; }
bool LivestepMotor::gorsel_kur(const PE32&, const std::map<uint32_t, Bytes>&) {
    return false;
}
LivestepSonuc LivestepMotor::kos(const LivestepAyar&) {
    LivestepSonuc s;
    s.kullanilabilir = false;
    s.durma_nedeni = "unicorn bağlı değil — emulator STUB (VMP_HAVE_UNICORN=0)";
    return s;
}
void LivestepMotor::shim_katmani_kur(const PE32&) {}
void LivestepMotor::shim_cagrisi(uint32_t) {}
void LivestepMotor::iat_bagla(const PE32&) {}
bool LivestepMotor::bellek_oku(uint32_t, void*, size_t) const { return false; }
int LivestepMotor::iat_bagli_sayisi() const { return 0; }
bool LivestepMotor::shim_bolgesinde(uint32_t) const { return false; }
bool LivestepMotor::ldr_modul_tabani(const char*, uint32_t&) const {
    return false;
}

#endif

bool bellek_gorseli_kur(LivestepMotor& motor, const PE32& pe,
                        const std::map<uint32_t, Bytes>& akislar) {
    return motor.gorsel_kur(pe, akislar);
}

}  // namespace vmp
