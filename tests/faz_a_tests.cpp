// tests/faz_a_tests.cpp — FAZ-A (rakip-AI ortak denetimi) kırıcı regresyon
// testleri. Her düzeltmenin ESKİ kodda ÇALIŞTIĞINI (testin kırıcı olduğunu)
// kanıtlayan testlerdir:
//   A1) r8..r15 imkânsız ASCII koşulu (constant_stack + vmp_profiler)
//   A2) pe_rebuilder .iat slot ofseti [1A] + boyut hesabı [1B] + DLL başına
//       sonlandırıcı [1C] + sıkı import-okuyucu doğrulaması
//   A3) strip_vmp özgün-VA koruma kuralı [1D] + atılan bölüme işaret eden
//       DD girdilerinin sıfırlanması
//   A4) livestep modul_yaz64 PE32+ NumberOfRvaAndSizes=opt+108 + GERÇEK
//       export tabloları + SizeOfHeapReserve bölgesi dokunulmaz
//   A5) livestep x64 shim: GetProcAddress / LoadLibraryA / VirtualProtect
//   A6) oep_asamasi → oep64_bul üretim bağlantısı (x64 skrt-seh64)
//   A7) idata_asamasi / kocan_envanteri x64 dürüst UNSUPPORTED_ARCHITECTURE
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "vmp/analysis/constant_stack.hpp"
#include "vmp/analysis/vmp_profiler.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/emulator/livestep.hpp"
#include "vmp/unpack/idata.hpp"
#include "vmp/unpack/oep.hpp"
#include "vmp/unpack/pe_rebuilder.hpp"
#include "vmp/vm/devirt.hpp"

namespace {

int fa_gecen = 0, fa_kalan = 0;

#define FKONTROL(kosul, mesaj)                                        \
    do {                                                             \
        if (kosul) {                                                 \
            ++fa_gecen;                                              \
        } else {                                                     \
            ++fa_kalan;                                              \
            printf("  KALDI: %s (satır %d)\n",                       \
                   std::string(mesaj).c_str(), __LINE__);            \
        }                                                            \
    } while (0)

using vmp::Bytes;

// ── sentetik PE üreticileri ─────────────────────────────────────────────────

Bytes pe_uret(bool x64, const Bytes& text, uint32_t text_va = 0x1000,
              uint32_t ep_ici = 0) {
    const size_t ham_taban = 0x400;
    const size_t text_rsz = ((text.size() + 0x1FF) / 0x200) * 0x200;
    const size_t opt_boyut = x64 ? 0xF0 : 0xE0;
    const size_t sh = 0x58 + opt_boyut;
    Bytes f(std::max(ham_taban + text_rsz, sh + 40), 0);
    auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
    auto w64 = [&](size_t o, uint64_t v) { memcpy(f.data() + o, &v, 8); };
    f[0] = 'M';
    f[1] = 'Z';
    w32(0x3C, 0x40);
    f[0x40] = 'P';
    f[0x41] = 'E';
    w16(0x44, x64 ? 0x8664 : 0x014C);
    w16(0x46, 1);
    w16(0x54, uint16_t(opt_boyut));
    w16(0x56, 0x0022);
    const size_t opt = 0x58;
    w16(opt, x64 ? 0x20B : 0x10B);
    w32(opt + 16, text_va + ep_ici);  // EP
    if (x64)
        w64(opt + 24, 0x140000000ull);  // ImageBase (4 GB ÜZERİ — A7 için)
    else
        w32(opt + 28, 0x10000000);
    w32(opt + 32, 0x1000);
    w32(opt + 36, 0x200);
    w32(opt + 56, text_va + text_rsz);
    w32(opt + 60, 0x400);
    // NumberOfRvaAndSizes — mimariye göre doğru ofset (A4'ün kaynak tarafı)
    w32(opt + (x64 ? 108u : 92u), 16);
    memcpy(f.data() + sh, ".text", 5);
    w32(sh + 8, uint32_t(text.size() ? text.size() : 1));
    w32(sh + 12, text_va);
    w32(sh + 16, uint32_t(text_rsz));
    w32(sh + 20, ham_taban);
    w32(sh + 36, 0x60000020);
    memcpy(f.data() + ham_taban, text.data(),
           std::min(text.size(), f.size() - ham_taban));
    return f;
}

// __scrt_common_main_seh gövdesi (tier-s deseni — A6 için)
Bytes scrt_seh64_govde() {
    Bytes b;
    auto ekle = [&](std::initializer_list<uint8_t> xs) {
        for (uint8_t x : xs) b.push_back(x);
    };
    ekle({0x48, 0x89, 0x5C, 0x24, 0x08});               // mov [rsp+8], rbx
    ekle({0x48, 0x89, 0x74, 0x24, 0x10});               // mov [rsp+10], rsi
    ekle({0x57});                                        // push rdi
    ekle({0x48, 0x83, 0xEC, 0x28});                      // sub rsp, 28
    ekle({0xB9, 0x01, 0x00, 0x00, 0x00});                // mov ecx, 1
    ekle({0xE8, 0x00, 0x00, 0x00, 0x00});                // call init_crt
    ekle({0x84, 0xC0});                                  // test al, al
    ekle({0xC7, 0x05, 0x00, 0x00, 0x00, 0x00,
          0x01, 0x00, 0x00, 0x00});                      // mov [rip+d],1
    ekle({0x48, 0x8D, 0x15, 0x00, 0x00, 0x00, 0x00});    // lea rdx, [rip+d]
    ekle({0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00});    // lea rcx, [rip+d]
    ekle({0xE8, 0x00, 0x00, 0x00, 0x00});                // call _initterm
    ekle({0xB8, 0xFF, 0x00, 0x00, 0x00});                // mov eax, 0FFh
    for (int i = 0; i < 8; ++i) b.push_back(0x90);
    return b;
}

// ── A1: r8..r15 kayıt ailesi ────────────────────────────────────────────────

void test_a1_r8_r15() {
    printf("[faz-a A1 r8..r15]\n");
    using vmp::kayit_ailesi;
    // Eski kod `kayit[1] >= '8' && kayit[1] <= '5'` koşuluyla bunların HEPSİNİ
    // boş döndürüyordu ('8'=56 > '5'=53 → koşul imkânsız).
    FKONTROL(kayit_ailesi("r8") == "r8", "r8 kökü tanınır");
    FKONTROL(kayit_ailesi("r9") == "r9", "r9 kökü tanınır");
    FKONTROL(kayit_ailesi("r10") == "r10", "r10 kökü tanınır (3 karakter!)");
    FKONTROL(kayit_ailesi("r15") == "r15", "r15 kökü tanınır");
    FKONTROL(kayit_ailesi("r8d") == "r8", "r8d → r8");
    FKONTROL(kayit_ailesi("r10d") == "r10", "r10d → r10");
    FKONTROL(kayit_ailesi("r11w") == "r11", "r11w → r11");
    FKONTROL(kayit_ailesi("r15b") == "r15", "r15b → r15");
    // negatifler: r7 yok, r16 yok, r80 yok, rax zaten aile tablosunda
    FKONTROL(kayit_ailesi("r7").empty(), "r7 tanınmaz (yok)");
    FKONTROL(kayit_ailesi("r16").empty(), "r16 tanınmaz (aralık 8..15)");
    FKONTROL(kayit_ailesi("r80").empty(), "r80 tanınmaz");
    FKONTROL(kayit_ailesi("rax") == "rax", "rax ailesi değişmedi");
    FKONTROL(vmp::kayit_bitleri("r8") == 64, "r8 64 bit");
    FKONTROL(vmp::kayit_bitleri("r12d") == 32, "r12d 32 bit (dword listesi)");
}

// ── A2/A3: pe_rebuilder çoklu-DLL .iat + slot doğrulaması ───────────────────

void test_a2_iat_slot_coklu_dll() {
    printf("[faz-a A2 .iat slot/çoklu-DLL]\n");
    // .text: 6 koçan (ff15/ff25 mutlak VA, x86) — 2 DLL × 3 API
    Bytes text;
    auto kocan_yaz = [&](bool jmp) {
        text.push_back(0xFF);
        text.push_back(jmp ? 0x25 : 0x15);
        for (int i = 0; i < 4; ++i) text.push_back(0);  // disp/VA yerine
    };
    for (int i = 0; i < 6; ++i) kocan_yaz(i % 2 == 0);
    text.push_back(0xC3);
    Bytes pe_b = pe_uret(false, text);
    vmp::PE32 pe(pe_b);

    std::vector<vmp::CozulmusKocan> kocanlar;
    const char* dll1 = "kernel32.dll";
    const char* dll2 = "advapi32.dll";
    // UZUN isimli 3+3 API (30+ karakter — eski boyut hesabı [1B] taşır;
    // 2 DLL — eski tek-sonlandırıcı payı [1C] dizileri ezerdi)
    const char* apiler1[] = {"GetCurrentProcessIdOfExtendedThreadContext",
                             "InitializeSynchronizationBarrierWithSpin",
                             "GetFileInformationByHandleExW"};
    const char* apiler2[] = {"CryptAcquireContextUMachineKeyFlags",
                             "SetNamedSecurityInfoWExplicitDescriptor",
                             "SystemFunction036LongBufferName"};
    for (int i = 0; i < 6; ++i) {
        vmp::CozulmusKocan k;
        k.xfer_rva = 0x1000 + uint32_t(i) * 6;
        k.uzunluk = 6;  // [Faz-A.5] FF15/FF25 aktarımı 6 bayt (fixture'ta öyle)
        k.dll = (i < 3) ? dll1 : dll2;
        k.api = (i < 3) ? apiler1[i] : apiler2[i - 3];
        k.jmp_mi = (i % 2 == 0);
        kocanlar.push_back(k);
    }
    vmp::IatInsaaSonuc ins = vmp::iat_insaa_ve_yama(pe, kocanlar);
    FKONTROL(!ins.hata, ".iat inşası hatasız");
    if (ins.hata) return;
    FKONTROL(ins.slot_sayisi == 6, "6 API yuvası");
    FKONTROL(ins.yamanan_kocan == 6, "6 koçan yamalandı");

    vmp::PE32 yeni(ins.cikti);
    const vmp::Bolum* iat = yeni.bolum(".iat");
    FKONTROL(iat != nullptr, ".iat bölümü mevcut");
    if (!iat) return;
    const uint32_t iat_rva = iat->va;
    // ── [1A] KIRICI: yamalı her koçanın disp32'si GERÇEK IAT slotuna
    // işaret etmeli (eskiden hepsi .iat+0'a = descriptor başına gidiyordu)
    std::set<uint32_t> gorulen_slotlar;
    std::map<uint32_t, std::string> slot_api;  // slot RVA → api
    for (int i = 0; i < 6; ++i) {
        auto ham = yeni.rva_ham(0x1000 + uint32_t(i) * 6);
        if (!ham) {
            FKONTROL(false, "koçan ham ofseti çözüldü");
            continue;
        }
        const uint8_t op1 = ins.cikti[*ham];
        const uint8_t op2 = ins.cikti[*ham + 1];
        const bool jmp = (i % 2 == 0);
        FKONTROL(op1 == 0xFF && op2 == (jmp ? 0x25 : 0x15),
                 "koçan FF15/FF25 yamalı");
        uint32_t va = 0;
        memcpy(&va, ins.cikti.data() + *ham + 2, 4);
        const uint32_t slot_rva = va - uint32_t(yeni.goruntu_tabani64);
        FKONTROL(slot_rva > iat_rva,
                 "slot VA'sı .iat başından İLERİDE (eskiden hep +0'dı)");
        FKONTROL(slot_rva >= iat_rva + 0x40 && slot_rva < iat_rva + iat->vsz,
                 "slot .iat IAT-dizi bölgesinde");
        gorulen_slotlar.insert(slot_rva);
        slot_api[slot_rva] = (i < 3) ? apiler1[i] : apiler2[i - 3];
    }
    FKONTROL(gorulen_slotlar.size() == 6, "6 koçan 6 FARKLI slota (benzersiz)");
    // ── sıkı import-okuyucu: descriptor dizisinden tüm isimler çözülmeli
    auto d0 = yeni.rva_ham(iat_rva);
    FKONTROL(bool(d0), "descriptor dizisi .iat RVA'sına eşlenir");
    if (!d0) return;
    int cozulen_dll = 0, cozulen_api = 0;
    size_t d = *d0;
    std::set<std::string> isimler;
    while (d + 20 <= ins.cikti.size()) {
        uint32_t oft = 0, name_rva = 0, ft = 0;
        memcpy(&oft, ins.cikti.data() + d, 4);
        memcpy(&name_rva, ins.cikti.data() + d + 12, 4);
        memcpy(&ft, ins.cikti.data() + d + 16, 4);
        if (!oft && !ft) break;
        auto dno = yeni.rva_ham(name_rva);
        if (dno) {
            std::string dll_adi(
                reinterpret_cast<const char*>(ins.cikti.data() + *dno));
            FKONTROL(dll_adi == "kernel32.dll" || dll_adi == "advapi32.dll",
                     "descriptor DLL adı doğru okunur");
            ++cozulen_dll;
        }
        // ILT üzerinden isimli thunk'lar
        uint32_t isaret = oft ? oft : ft;
        for (uint32_t t = 0; t < 64; ++t) {
            auto io = yeni.rva_ham(isaret + t * 4);
            if (!io || *io + 4 > ins.cikti.size()) break;
            uint32_t thunk = 0;
            memcpy(&thunk, ins.cikti.data() + *io, 4);
            if (!thunk) break;
            if (thunk & 0x80000000u) continue;
            auto no = yeni.rva_ham(thunk);
            if (!no) break;
            std::string api_adi(reinterpret_cast<const char*>(
                ins.cikti.data() + *no + 2));  // Hint(2) sonrası
            isimler.insert(api_adi);
            ++cozulen_api;
        }
        d += 20;
    }
    FKONTROL(cozulen_dll == 2, "2 descriptor okundu");
    FKONTROL(cozulen_api == 6, "6 isimli thunk OKUNDU (sonlandırıcılar [1C])");
    // uzun isimler BÜTÜN haliyle yerleşmiş olmalı (eskiden boyut hesabı
    // API sayısını topluyordu → буfer taşması/kesik isimler)
    for (const char* a : apiler1)
        FKONTROL(isimler.count(a) == 1, std::string("uzun isim tamam: ") + a);
    for (const char* a : apiler2)
        FKONTROL(isimler.count(a) == 1, std::string("uzun isim tamam: ") + a);
    // her koçanın slotu gerçekten KENDİ api'sinin thunk'ını taşıyor mu?
    for (const auto& [slot_rva, api] : slot_api) {
        auto so = yeni.rva_ham(slot_rva);
        if (!so) {
            FKONTROL(false, "slot ham ofseti");
            continue;
        }
        uint32_t thunk = 0;
        memcpy(&thunk, ins.cikti.data() + *so, 4);
        auto no = yeni.rva_ham(thunk);
        bool tamam = false;
        if (no) {
            std::string okunan(reinterpret_cast<const char*>(
                ins.cikti.data() + *no + 2));
            tamam = (okunan == api);
        }
        FKONTROL(tamam, "slot içeriği KENDİ API'sinin thunk'ı (" + api + ")");
    }
}

// ── A3: strip_vmp özgün-VA koruma + DD sıfırlama ────────────────────────────

void test_a3_strip_va_koruma() {
    printf("[faz-a A3 strip-vmp VA/DD]\n");
    // 3 bölümlü PE: .text(0x1000) + .rsrc(0x2000) + .vmp(0x3000)
    const size_t sh = 0x58 + 0xE0;
    Bytes f(0x2000, 0);
    auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
    f[0] = 'M';
    f[1] = 'Z';
    w32(0x3C, 0x40);
    f[0x40] = 'P';
    f[0x41] = 'E';
    w16(0x44, 0x014C);
    w16(0x46, 3);
    w16(0x54, 0xE0);
    w16(0x56, 0x0022);
    const size_t opt = 0x58;
    w16(opt, 0x10B);
    w32(opt + 16, 0x1000);
    w32(opt + 28, 0x10000000);
    w32(opt + 32, 0x1000);
    w32(opt + 36, 0x200);
    w32(opt + 56, 0x6000);
    w32(opt + 60, 0x400);
    w32(opt + 92, 16);
    // DD[2] (.rsrc) → .rsrc içinde; DD[5] (.reloc) → .vmp İÇİNDE (atıldığında
    // sıfırlanmalı); DD[1] import → .text içinde (kalmalı)
    const size_t dd = opt + 96;
    w32(dd + 1 * 8, 0x1100);   // import → .text içinde
    w32(dd + 2 * 8, 0x2100);   // rsrc → .rsrc içinde
    w32(dd + 5 * 8, 0x3100);   // reloc → .vmp içinde (atıldı → sıfırlanır)
    auto bolum = [&](size_t i, const char* ad, uint32_t vsz, uint32_t va,
                     uint32_t rsz, uint32_t ham) {
        size_t o = sh + i * 40;
        memcpy(f.data() + o, ad, strlen(ad));
        w32(o + 8, vsz);
        w32(o + 12, va);
        w32(o + 16, rsz);
        w32(o + 20, ham);
        w32(o + 36, 0x60000020);
    };
    bolum(0, ".text", 0x200, 0x1000, 0x200, 0x400);
    bolum(1, ".rsrc", 0x200, 0x2000, 0x200, 0x600);
    bolum(2, ".vmp", 0x1000, 0x3000, 0x200, 0x800);
    vmp::PE32 pe(f);

    vmp::StripVmpSonuc st = vmp::strip_vmp(pe, 0x1000, {".vmp"});
    FKONTROL(!st.hata, "strip-vmp hatasız");
    FKONTROL(st.atilan_bolumler.size() == 1 && st.atilan_bolumler[0] == ".vmp",
             ".vmp atıldı");
    try {
        vmp::PE32 yeni(st.cikti);
        const vmp::Bolum* text = yeni.bolum(".text");
        const vmp::Bolum* rsrc = yeni.bolum(".rsrc");
        FKONTROL(text && text->va == 0x1000, ".text ÖZGÜN RVA'da (0x1000)");
        FKONTROL(rsrc && rsrc->va == 0x2000, ".rsrc ÖZGÜN RVA'da (0x2000)");
        // [1D] KIRICI: eskiden bölümler 0x1000'den yeniden RSA'hizalanıyordu
        // → .rsrc 0x3000'e kayıyordu ve DD[2] kopuyordu. Artık VA sabit.
        // DD kontrolü (çıktı dosyasında ham okuma)
        const uint32_t e = yeni.e_lfanew;
        (void)e;
        const size_t ydd = size_t(yeni.opt_ofset) + 96;
        uint32_t dd_import = 0, dd_rsrc = 0, dd_reloc = 0;
        memcpy(&dd_import, st.cikti.data() + ydd + 8, 4);
        memcpy(&dd_rsrc, st.cikti.data() + ydd + 2 * 8, 4);
        memcpy(&dd_reloc, st.cikti.data() + ydd + 5 * 8, 4);
        FKONTROL(dd_import == 0x1100, "DD[1] import KORUNDU (.text içinde)");
        FKONTROL(dd_rsrc == 0x2100,
                 "DD[2] rsrc KORUNDU (.rsrc VA sabit — referans geçerli)");
        FKONTROL(dd_reloc == 0,
                 "DD[5] reloc SIFIRLANDI (atılan .vmp'e işaret ediyordu)");
        FKONTROL(yeni.ep_rva == 0x1000, "OEP güncellendi");
        // SizeOfImage: kalan bölümlerin sonunu kapsamalı
        uint32_t soi = 0;
        memcpy(&soi, st.cikti.data() + yeni.opt_ofset + 56, 4);
        FKONTROL(soi >= 0x3000, "SizeOfImage kalan bölümleri kapsar");
    } catch (const vmp::PEHata&) {
        FKONTROL(false, "strip çıktısı PE olarak çözülemedi");
    }
}

// ── A4/A5: livestep x64 PE32+ başlık + export + shim API'leri ──────────────

void test_a4_livestep_x64_pe32plus() {
    printf("[faz-a A4 livestep-x64 PE32+]\n");
    if (!vmp::livestep_kullanilabilir()) {
        printf("  SKIP: unicorn yok — A4 atlandı\n");
        return;
    }
    Bytes text = {0xEB, 0xFE};  // jmp $ (yalnız kurulum; koşu yok)
    Bytes pe_b = pe_uret(true, text);
    vmp::PE32 pe(pe_b);
    vmp::LivestepMotor motor;
    FKONTROL(motor.gorsel_kur(pe, {}), "x64 görüntü kuruldu");
    // sahte kernel32 modül başlığı: modul=0x7C800000, opt=0x7C800058
    const uint64_t K32 = 0x7C800000;
    const uint64_t opt = K32 + 0x40 + 24;
    uint32_t n_rva = 0, dd0_rva = 0, dd0_boyut = 0;
    motor.bellek_oku(opt + 108, &n_rva, 4);          // PE32+ NumberOfRvaAndSizes
    motor.bellek_oku(opt + 112, &dd0_rva, 4);        // DD[0].rva
    motor.bellek_oku(opt + 116, &dd0_boyut, 4);      // DD[0].boyut
    FKONTROL(n_rva == 16,
             "PE32+ NumberOfRvaAndSizes=16 @opt+108 (eskiden 92'ye "
             "yazılıyordu — sıkı okuyucu 0 görüyordu)");
    FKONTROL(dd0_rva == 0x2000, "DD[0].rva=0x2000 export dizini");
    FKONTROL(dd0_boyut > 40, "DD[0].boyut dolu");
    // eski bug'ın kirlettiği alan: SizeOfHeapReserve yüksek dword'u (opt+92)
    uint32_t heap_kirlilik = 1;
    motor.bellek_oku(opt + 92, &heap_kirlilik, 4);
    FKONTROL(heap_kirlilik == 0,
             "SizeOfHeapReserve bölgesi (opt+92) artık kirletilmiyor");
    // ── GERÇEK export tablosu (eskiden NumberOfFunctions=0/NumberOfNames=0)
    uint32_t n_fonk = 0, n_isim = 0, fonk_rva = 0, isim_rva = 0;
    motor.bellek_oku(K32 + 0x2000 + 0x14, &n_fonk, 4);
    motor.bellek_oku(K32 + 0x2000 + 0x18, &n_isim, 4);
    motor.bellek_oku(K32 + 0x2000 + 0x1C, &fonk_rva, 4);
    motor.bellek_oku(K32 + 0x2000 + 0x20, &isim_rva, 4);
    FKONTROL(n_fonk > 0 && n_isim > 0,
             "export NumberOfFunctions/NumberOfNames > 0 (eskiden 0/0)");
    // sıkı export okuyucu: isim tablosundan 'GetProcAddress' bulunmalı
    bool gpa_bulundu = false, lla_bulundu = false, la_bulundu = false;
    for (uint32_t i = 0; i < n_isim && i < 64; ++i) {
        uint32_t ad_rva = 0;
        if (!motor.bellek_oku(K32 + isim_rva + 4 * i, &ad_rva, 4)) break;
        char ad[64] = {0};
        if (!motor.bellek_oku(K32 + ad_rva, ad, 63)) break;
        if (std::string(ad) == "GetProcAddress") gpa_bulundu = true;
        if (std::string(ad) == "LoadLibraryA") lla_bulundu = true;
        if (std::string(ad) == "LocalAlloc") la_bulundu = true;
    }
    FKONTROL(gpa_bulundu, "sıkı export okuyucu GetProcAddress'i bulur");
    FKONTROL(lla_bulundu, "sıkı export okuyucu LoadLibraryA'yı bulur");
    FKONTROL(la_bulundu, "sıkı export okuyucu LocalAlloc'u bulur");
    // fonksiyon tablosu dolu (ilk girdi sıfır olmamalı)
    uint32_t fonk0 = 0;
    motor.bellek_oku(K32 + fonk_rva, &fonk0, 4);
    FKONTROL(fonk0 != 0, "export AddressOfFunctions[0] dolu");
}

void test_a5_livestep_x64_shim() {
    printf("[faz-a A5 livestep-x64 shim API]\n");
    if (!vmp::livestep_kullanilabilir()) {
        printf("  SKIP: unicorn yok — A5 atlandı\n");
        return;
    }
    const uint64_t K32 = 0x7C800000;
    const uint64_t GPA = K32 + 0x1020;      // GetProcAddress stub
    const uint64_t LLA = K32 + 0x1024;      // LoadLibraryA stub
    const uint64_t VP = K32 + 0x100C;       // VirtualProtect stub
    const uint64_t LA = K32 + 0x1000;       // LocalAlloc stub (GPA hedefi)
    // 1. geç: yer tutucu sabitlerle kodu üret → BOYUT'u öğren (tüm
    // talimat uzunlukları imm değerlerinden bağımsız — ikinci geç aynı
    // boyutu verir)
    Bytes kod;
    auto b8 = [&](uint8_t x) { kod.push_back(x); };
    auto b64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) kod.push_back(uint8_t(v >> (8 * i)));
    };
    // 1. blok: GetProcAddress
    b8(0x48); b8(0xB9); b64(0); b8(0x48); b8(0xBA); b64(0);
    b8(0x48); b8(0xB8); b64(0); b8(0xFF); b8(0xD0);
    b8(0x48); b8(0xBB); b64(0); b8(0x48); b8(0x89); b8(0x03);
    // 2. blok: LoadLibraryA
    b8(0x48); b8(0xB9); b64(0); b8(0x48); b8(0xB8); b64(0);
    b8(0xFF); b8(0xD0);
    b8(0x48); b8(0xBB); b64(0); b8(0x48); b8(0x89); b8(0x03);
    // 3. blok: VirtualProtect — mov r8d, imm32 = 41 B8 <4 bayt>
    b8(0x48); b8(0xB9); b64(0); b8(0x48); b8(0xBA); b64(0x1000);
    b8(0x41); b8(0xB8); b8(0x40); b8(0x00); b8(0x00); b8(0x00);
    b8(0x49); b8(0xB9); b64(0); b8(0x48); b8(0xB8); b64(0);
    b8(0xFF); b8(0xD0);
    b8(0x48); b8(0xBB); b64(0); b8(0x48); b8(0x89); b8(0x03);
    b8(0xEB); b8(0xFE);  // jmp $
    kod.resize((kod.size() + 15) & ~size_t(15), 0);  // 16 hizala (boyut sabit)
    // yerleşim: kod + isimler + işaretçiler tek .text içinde
    Bytes text = kod;
    const uint32_t isim1_rva = 0x1000 + uint32_t(text.size());
    text.insert(text.end(), {'L', 'o', 'c', 'a', 'l', 'A', 'l', 'l', 'o', 'c', 0});
    const uint32_t isim2_rva = 0x1000 + uint32_t(text.size());
    text.insert(text.end(),
                {'k', 'e', 'r', 'n', 'e', 'l', '3', '2', '.', 'd', 'l', 'l', 0});
    const uint32_t eski_rva = 0x1000 + uint32_t(text.size());
    text.resize(text.size() + 8, 0);
    const uint32_t m1_rva = 0x1000 + uint32_t(text.size());
    text.resize(text.size() + 16, 0);
    const uint32_t m2_rva = 0x1000 + uint32_t(text.size());
    text.resize(text.size() + 16, 0);
    const uint32_t m3_rva = 0x1000 + uint32_t(text.size());
    text.resize(text.size() + 16, 0);
    // kodu GERÇEK VA sabitleriyle yeniden üret (tüm talimat uzunlukları
    // sabit — yerleşim kaymaz)
    kod.clear();
    auto va = [&](uint32_t rva) { return 0x140000000ull + rva; };
    // 1. blok: GetProcAddress(K32, "LocalAlloc") → [m1]
    b8(0x48); b8(0xB9); b64(K32);
    b8(0x48); b8(0xBA); b64(va(isim1_rva));
    b8(0x48); b8(0xB8); b64(GPA);
    b8(0xFF); b8(0xD0);
    b8(0x48); b8(0xBB); b64(va(m1_rva));
    b8(0x48); b8(0x89); b8(0x03);
    // 2. blok: LoadLibraryA("kernel32.dll") → [m2]
    b8(0x48); b8(0xB9); b64(va(isim2_rva));
    b8(0x48); b8(0xB8); b64(LLA);
    b8(0xFF); b8(0xD0);
    b8(0x48); b8(0xBB); b64(va(m2_rva));
    b8(0x48); b8(0x89); b8(0x03);
    // 3. blok: VirtualProtect(isim1, 0x1000, 0x40, &eski) → [m3]
    b8(0x48); b8(0xB9); b64(va(isim1_rva));
    b8(0x48); b8(0xBA); b64(0x1000);
    b8(0x41); b8(0xB8); b8(0x40); b8(0x00); b8(0x00); b8(0x00);
    b8(0x49); b8(0xB9); b64(va(eski_rva));
    b8(0x48); b8(0xB8); b64(VP);
    b8(0xFF); b8(0xD0);
    b8(0x48); b8(0xBB); b64(va(m3_rva));
    b8(0x48); b8(0x89); b8(0x03);
    b8(0xEB); b8(0xFE);
    kod.resize((kod.size() + 15) & ~size_t(15), 0);
    if (kod.size() > isim1_rva - 0x1000) {
        FKONTROL(false, "iç hata: kod isim bölgesini eziyor");
        return;
    }
    memcpy(text.data(), kod.data(), kod.size());

    Bytes pe_b = pe_uret(true, text);
    vmp::PE32 pe(pe_b);
    vmp::LivestepMotor motor;
    FKONTROL(motor.gorsel_kur(pe, {}), "görüntü kuruldu");
    vmp::LivestepAyar ayar;
    ayar.giris_rva = 0x1000;
    ayar.talimat_butcesi = 2000;
    vmp::LivestepSonuc s = motor.kos(ayar);
    FKONTROL(s.api_cagrilari.count("GetProcAddress") == 1,
             "GetProcAddress x64 shim'de ÇAĞRILDI (eskiden yoktu)");
    FKONTROL(s.api_cagrilari.count("LoadLibraryA") == 1,
             "LoadLibraryA x64 shim'de ÇAĞRILDI (eskiden yoktu)");
    FKONTROL(s.api_cagrilari.count("VirtualProtect") == 1,
             "VirtualProtect x64 shim'de ÇAĞRILDI (eskiden yoktu)");
    uint64_t m1 = 0, m2 = 0, m3 = 0, eski = 0;
    motor.bellek_oku(va(m1_rva), &m1, 8);
    motor.bellek_oku(va(m2_rva), &m2, 8);
    motor.bellek_oku(va(m3_rva), &m3, 8);
    motor.bellek_oku(va(eski_rva), &eski, 8);
    FKONTROL(m1 == LA, "GetProcAddress('LocalAlloc') → LocalAlloc stub VA");
    FKONTROL(m2 == K32, "LoadLibraryA('kernel32.dll') → K32 tabanı (Ldr)");
    FKONTROL(m3 == 1, "VirtualProtect → TRUE döner");
    FKONTROL(eski == 0x40, "VirtualProtect *lpflOldProtect=PAGE_READ...=0x40");
}

// ── A6: oep_asamasi → oep64_bul üretim bağlantısı ──────────────────────────

void test_a6_oep_x64_baglanti(const std::string& kok, const vmp::KB& kb) {
    printf("[faz-a A6 oep-x64 bağlantı]\n");
    Bytes text = scrt_seh64_govde();
    Bytes pe_b = pe_uret(true, text, 0x1000, 0);
    vmp::PE32 pe(pe_b);
    // ESKİ davranış: oep_asamasi x64 girişte '.text akışı yok' ile erken
    // dönüyordu (akislar boş) — oep64_bul HİÇ çağrılmıyordu (yetim modül).
    vmp::OepRapor r = vmp::oep_asamasi(pe, {}, kb, "");
    bool scrt_eklendi = r.giris_turu.find("scrt-seh64") != std::string::npos;
    FKONTROL(scrt_eklendi,
             "oep_asamasi x64'te scrt-seh64 adayı ÜRETTİ (oep64_bul artık "
             "üretim hattında — eskiden erken dönüyordu)");
    bool adayda = false;
    for (uint32_t a : r.adaylar)
        if (a == 0x1000) adayda = true;
    FKONTROL(adayda, "EP (0x1000) aday listesinde");
}

// ── A7: x64 dürüst UNSUPPORTED_ARCHITECTURE ────────────────────────────────

void test_a7_x64_desteklenmeyen_mimari() {
    printf("[faz-a A7 x64 dürüst ret]\n");
    Bytes text(0x40, 0x90);
    Bytes pe_b = pe_uret(true, text, 0x1000, 0);
    vmp::PE32 pe64(pe_b);
    // idata_asamasi: x64 → açık ret (eskiden sessiz yanlış 32-bit sonuç)
    std::optional<Bytes> fu3;
    vmp::IdataRapor ir = vmp::idata_asamasi(pe64, pe64.veri, {}, vmp::KB(),
                                            pe64.veri, pe64, fu3);
    FKONTROL(ir.durum == "hata",
             "idata_asamasi x64'te hata durumu döner");
    FKONTROL(ir.neden.find("UNSUPPORTED_ARCHITECTURE") != std::string::npos,
             "neden metni UNSUPPORTED_ARCHITECTURE içerir");
    FKONTROL(!fu3.has_value(), "fu3 çıktı üretilmedi");
    // kocan_envanteri: x64 → desteklenmeyen_mimari bayrağı
    auto [kocanlar, ozet] =
        vmp::kocan_envanteri(text, text, pe64, pe64);
    FKONTROL(kocanlar.empty(), "x64'te koçan listesi boş (yanlış eşleşme yok)");
    FKONTROL(ozet.desteklenmeyen_mimari,
             "KocanOzet.desteklenmeyen_mimari=doğru");
    FKONTROL(ozet.mimari_not.find("UNSUPPORTED_ARCHITECTURE") !=
                 std::string::npos,
             "KocanOzet.mimari_not UNSUPPORTED_ARCHITECTURE içerir");
    // x86 yolu DEĞİŞMEDİ: aynı giriş x86 PE'de bayrak kalkık değil
    Bytes pe86_b = pe_uret(false, text, 0x1000, 0);
    vmp::PE32 pe86(pe86_b);
    auto [k86, o86] = vmp::kocan_envanteri(text, text, pe86, pe86);
    FKONTROL(!o86.desteklenmeyen_mimari, "x86 girişte mimari kapısı kapalı");
}

// ── A1b: CPUID handler r8-tabanlı store-slice (Zydis) ──────────────────────

void test_a1b_cpuid_r8() {
    printf("[faz-a A1b CPUID r8-slice]\n");
    if (!vmp::disasm::hazir()) {
        printf("  SKIP: zydis yok — A1b atlandı\n");
        return;
    }
    // cpuid; sub r8, 0xC; mov [r8+0xC],eax; mov [r8+8],ebx;
    // mov [r8+4],ecx; mov [r8+0],edx; ret   → taban=r8 (REX.B)
    // (modrm 0x40: mod=01 reg=000(eax) rm=000(r8) — 0x45 OLMAZ, o r13!)
    Bytes text = {
        0x0F, 0xA2,                                  // cpuid
        0x49, 0x81, 0xE8, 0x0C, 0x00, 0x00, 0x00,    // sub r8, 0xC
        0x41, 0x89, 0x40, 0x0C,                      // mov [r8+0xC], eax
        0x41, 0x89, 0x58, 0x08,                      // mov [r8+0x8], ebx
        0x41, 0x89, 0x48, 0x04,                      // mov [r8+0x4], ecx
        0x41, 0x89, 0x50, 0x00,                      // mov [r8+0x0], edx
        0xC3,                                        // ret
        0xEB, 0xFE};
    Bytes pe_b = pe_uret(true, text, 0x1000, 0);
    vmp::PE32 pe(pe_b);
    vmp::VmpProfilerRapor r = vmp::vmp_profili_cikar(pe);
    // Eski kodda taban_no("r8") hep 16 döndürüyordu → rm==taban asla
    // sağlanamıyor → doğrulanan handler 0'dı. Düzeltme ile 1 olmalı.
    FKONTROL(r.cpuid_site_sayisi >= 1, "1 CPUID sitesi");
    FKONTROL(r.dogrulanmis_cpuid_handler >= 1,
             "r8-tabanlı CPUID handler slice-DOĞRULANDI (eskiden r8 taban "
             "hiç tanınmıyordu → 0 doğrulama)");
}

}  // namespace

namespace vmp_test {

void faz_a_testleri(const std::string& kok, const vmp::KB& kb) {
    printf("[FAZ-A — rakip-AI denetim düzeltmeleri: kırıcı regresyon]\n");
    test_a1_r8_r15();
    test_a1b_cpuid_r8();
    test_a2_iat_slot_coklu_dll();
    test_a3_strip_va_koruma();
    test_a4_livestep_x64_pe32plus();
    test_a5_livestep_x64_shim();
    test_a6_oep_x64_baglanti(kok, kb);
    test_a7_x64_desteklenmeyen_mimari();
    printf("FAZ-A geçti: %d · kaldı: %d\n", fa_gecen, fa_kalan);
    (void)kok;
}

int faz_a_gecen() { return fa_gecen; }
int faz_a_kalan() { return fa_kalan; }

}  // namespace vmp_test
