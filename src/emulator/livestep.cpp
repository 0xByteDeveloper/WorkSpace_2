// vmp/emulator/livestep.cpp — Unicorn 2.x C API sarmalayıcı + livestep.
#include "vmp/core/hexutil.hpp"
#include "vmp/emulator/livestep.hpp"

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
    // EBX izleme (örnekleme + değişim anları)
    uint32_t ebx = 0;
    uc_reg_read(uc, UC_X86_REG_EBX, &ebx);
    if (ebx != impl->son_ebx) {
        if (impl->talimat_no % impl->ayar.ebx_ornekleme < 2 ||
            !s.ebx_evrimi.empty()) {
            // değişim anını kaydet (ilk değişim + örneklemeler)
            if (s.ebx_evrimi.empty() ||
                s.ebx_evrimi.back().ebx != ebx ||
                impl->talimat_no - s.ebx_evrimi.back().talimat_no >=
                    impl->ayar.ebx_ornekleme)
                s.ebx_evrimi.push_back({impl->talimat_no, ebx});
        }
        impl->son_ebx = ebx;
    }
    // REGPATCH penceresi: ebx ^= Δk (yalnız bir kez)
    if (impl->ayar.regpatch_var && !impl->regpatch_uygulandi &&
        impl->talimat_no >= impl->ayar.regpatch_bas &&
        impl->talimat_no <= impl->ayar.regpatch_son) {
        ebx ^= impl->ayar.delta_k;
        uc_reg_write(uc, UC_X86_REG_EBX, &ebx);
        impl->regpatch_uygulandi = true;
        impl->son_ebx = ebx;
        s.ebx_evrimi.push_back({impl->talimat_no, ebx});
    }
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

LivestepMotor::LivestepMotor() : impl_(new Impl) {}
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
    return true;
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

    uc_hook h_kod, h_mem, h_unmapped;
    uc_hook_add(impl_->uc, &h_kod, UC_HOOK_CODE, (void*)uc_kod_hook, impl_, 1, 0);
    if (!ayar.gozlec_va.empty())
        uc_hook_add(impl_->uc, &h_mem, UC_HOOK_MEM_READ,
                    (void*)uc_mem_hook, impl_, 1, 0);
    uc_hook_add(impl_->uc, &h_unmapped, UC_HOOK_MEM_UNMAPPED,
                (void*)uc_mem_unmapped_hook, impl_, 1, 0);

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

LivestepMotor::LivestepMotor() : impl_(new Impl) {}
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
