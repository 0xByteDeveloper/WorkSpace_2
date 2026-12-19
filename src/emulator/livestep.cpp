// vmp/emulator/livestep.cpp — Unicorn 2.x C API sarmalayıcı + livestep.
#include "vmp/core/hexutil.hpp"
#include "vmp/emulator/livestep.hpp"

#include <algorithm>
#include <cctype>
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
    // modül MZ imzaları + API stub'ları (her stub: tek 'ret')
    uc_mem_write(uc, Impl::K32, "MZ", 2);
    uc_mem_write(uc, Impl::NTDLL, "MZ", 2);
    struct ApiTanim {
        const char* ad;
        uint32_t adres;
    };
    // kernel32 API'leri @K32+0x1000.. · ntdll @NTDLL+0x1000..
    static const ApiTanim K32_API[] = {
        {"LocalAlloc", Impl::K32 + 0x1000},      {"LocalFree", Impl::K32 + 0x1004},
        {"VirtualAlloc", Impl::K32 + 0x1008},    {"VirtualProtect", Impl::K32 + 0x100C},
        {"IsDebuggerPresent", Impl::K32 + 0x1010}, {"GetVersion", Impl::K32 + 0x1014},
        {"GetModuleHandleA", Impl::K32 + 0x1018}, {"GetModuleHandleW", Impl::K32 + 0x101C},
        {"GetProcAddress", Impl::K32 + 0x1020},  {"LoadLibraryA", Impl::K32 + 0x1024},
        {"LoadLibraryW", Impl::K32 + 0x1028},    {"GetCurrentProcess", Impl::K32 + 0x102C},
        {"CloseHandle", Impl::K32 + 0x1030},     {"GetLastError", Impl::K32 + 0x1034},
        {"SetLastError", Impl::K32 + 0x1038},    {"HeapCreate", Impl::K32 + 0x103C},
        {"HeapAlloc", Impl::K32 + 0x1040},       {"HeapFree", Impl::K32 + 0x1044},
        {"GetProcessHeap", Impl::K32 + 0x1048},  {"InterlockedIncrement", Impl::K32 + 0x104C},
        {"InitializeCriticalSection", Impl::K32 + 0x1050},
        {"GetSystemFirmwareTable", Impl::K32 + 0x1054},
        {"GetTickCount", Impl::K32 + 0x1058},    {"Sleep", Impl::K32 + 0x105C},
        {"QueryPerformanceCounter", Impl::K32 + 0x1060},
        {"TlsAlloc", Impl::K32 + 0x1064},        {"TlsGetValue", Impl::K32 + 0x1068},
        {"TlsSetValue", Impl::K32 + 0x106C},     {"lstrlenA", Impl::K32 + 0x1070},
    };
    static const ApiTanim NT_API[] = {
        {"NtQueryInformationProcess", Impl::NTDLL + 0x1000},
        {"NtQuerySystemInformation", Impl::NTDLL + 0x1004},
        {"NtProtectVirtualMemory", Impl::NTDLL + 0x1008},
        {"NtRaiseHardError", Impl::NTDLL + 0x100C},
        {"RtlAllocateHeap", Impl::NTDLL + 0x1010},
        {"NtOpenSection", Impl::NTDLL + 0x1014},
    };
    uint8_t ret_kod = 0xC3;
    auto api_yaz = [&](const ApiTanim* dizi, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            uc_mem_write(uc, dizi[i].adres, &ret_kod, 1);
            impl_->shim_adres_ad[dizi[i].adres] = dizi[i].ad;
        }
    };
    api_yaz(K32_API, sizeof(K32_API) / sizeof(K32_API[0]));
    api_yaz(NT_API, sizeof(NT_API) / sizeof(NT_API[0]));
    // minimal export dizini: ad→stub eşlemesi (dışa aktarma yürüten kod için)
    // biçim: [uint32 sayı][{uint32 ad-ofset, uint32 stub-adres}...] + adlar
    auto export_yaz = [&](uint32_t modul, const ApiTanim* dizi, size_t n) {
        uint32_t tablo = modul + 0x2000, adlar = modul + 0x3000;
        uint32_t sayi = uint32_t(n);
        uc_mem_write(uc, tablo, &sayi, 4);
        for (size_t i = 0; i < n; ++i) {
            uint32_t giris[2] = {adlar, dizi[i].adres};
            uc_mem_write(uc, tablo + 4 + i * 8, giris, 8);
            uc_mem_write(uc, adlar, dizi[i].ad,
                         strlen(dizi[i].ad) + 1);
            adlar += uint32_t(strlen(dizi[i].ad) + 1);
        }
    };
    export_yaz(Impl::K32, K32_API, sizeof(K32_API) / sizeof(K32_API[0]));
    export_yaz(Impl::NTDLL, NT_API, sizeof(NT_API) / sizeof(NT_API[0]));
    impl_->shim_hazir = true;
    (void)pe;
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
            "TEB/PEB (FS_BASE) + sahte ntdll/kernel32 + API shim "
            "(kozvm_x32_kesif.py mimarisi, sentetik) — stub davranışları "
            "gerçek Windows sonucu DEĞİLDİR (test kipleri)";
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
    // EBX final
    uint32_t ebx = 0;
    uc_reg_read(impl_->uc, UC_X86_REG_EBX, &ebx);
    s.ebx_evrimi.push_back({s.talimat_sayisi, ebx});
    s.notlar = "Unicorn 2.x livestep · V493 k4/s4 disiplini · REGPATCH=" +
               (ayar.regpatch_var ? "açık (Δk=" + hex0x(ayar.delta_k) + ")"
                                  : std::string("kapalı")) +
               " · yumuşak sayfa " + std::to_string(impl_->yumusak_sayfa) +
               " · null-yakını " +
               std::to_string(impl_->null_yakin_isabet) +
               " · son hata adresi " + hex0x(impl_->son_hata_adresi);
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

#endif

bool bellek_gorseli_kur(LivestepMotor& motor, const PE32& pe,
                        const std::map<uint32_t, Bytes>& akislar) {
    return motor.gorsel_kur(pe, akislar);
}

}  // namespace vmp
