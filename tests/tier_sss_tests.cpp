// tests/tier_sss_tests.cpp — Tier-SSS + GOD-SSS testleri
// (BijectiveChain + evrensel string + MutationCleaner + VM lifter +
//  VerificationEngine).
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "vmp/analysis/algebraic_solver.hpp"
#include "vmp/analysis/mutation_cleaner.hpp"
#include "vmp/analysis/string_evrensel.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/types.hpp"
#include "vmp/diagnostics/verification.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/vm/vm_lifter.hpp"

namespace {

int gecen = 0, kalan = 0;

#define GKONTROL(kosul, mesaj)                                     \
    do {                                                           \
        if (kosul) {                                               \
            ++gecen;                                               \
        } else {                                                   \
            ++kalan;                                               \
            printf("  KALDI: %s (satır %d)\n",                      \
                   std::string(mesaj).c_str(), __LINE__);           \
        }                                                          \
    } while (0)

using namespace vmp;

}  // namespace

// ── BijectiveChain ───────────────────────────────────────────────────────────
static void test_bijective_chain() {
    printf("[tier-sss BijectiveChain]\n");
    // a) tüm operatör aileleri — 32 bit
    {
        auto z = BijectiveChain::yap(32);
        z.op(BiOp::Xor, 0x5A3C7E91)
            .op(BiOp::Rol, 7)
            .op(BiOp::Add, 0x1337)
            .op(BiOp::ImulOdd, 0x9E3779B1)
            .op(BiOp::Not)
            .op(BiOp::Sub, 42)
            .op(BiOp::Ror, 13)
            .op(BiOp::Neg)
            .op(BiOp::Inc)
            .op(BiOp::Bswap)
            .op(BiOp::Dec);
        GKONTROL(z.dogrula(0xFEEDFACE, 128), "32-bit tam zincir ters-uyuşması");
        auto t = z.tersi();
        GKONTROL(t.has_value(), "ters zincir üretildi");
    }
    // b) 64-bit
    {
        auto z = BijectiveChain::yap(64);
        z.op(BiOp::ImulOdd, 0xC2B2AE3D27D4EB4Full)
            .op(BiOp::Xor, 0xDEADBEEFCAFEBABEull)
            .op(BiOp::Rol, 31)
            .op(BiOp::Add, 7);
        GKONTROL(z.dogrula(0x0123456789ABCDEF, 96), "64-bit zincir");
    }
    // c) modüler ters doğruluğu
    {
        uint64_t t = 0;
        bool ok1 = mod_ters(3, 32, t);
        GKONTROL(ok1 && ((t * 3) & 0xFFFFFFFFu) == 1u, "3⁻¹ mod 2^32");
        bool ok2 = mod_ters(0x9E3779B1, 32, t);
        GKONTROL(ok2 && ((t * 0x9E3779B1u) & 0xFFFFFFFFu) == 1u,
                 "altın-oran sabiti tersi");
        GKONTROL(!mod_ters(4, 32, t), "çift sayının tersi yok (bijektif değil)");
    }
    // d) çift IMUL → bijektif değil → ters yok
    {
        auto z = BijectiveChain::yap(32);
        z.op(BiOp::ImulOdd, 6);  // çift!
        GKONTROL(!z.tersi().has_value(), "çift IMUL reddedilir");
    }
    // e) ValueCryptor-tarzı zincir: xor-rol-xor evrimi
    {
        auto z = BijectiveChain::yap(32);
        z.op(BiOp::Xor, 0xA1).op(BiOp::Rol, 7).op(BiOp::Xor, 0xB2);
        uint64_t x = 0x11223344;
        uint64_t y = z.uygula(x);
        auto t = z.tersi();
        GKONTROL(t && t->uygula(y) == x, "anahtar-evrim terslemesi");
    }
}

// ── evrensel string motoru ───────────────────────────────────────────────────
static void test_string_evrensel() {
    printf("[tier-sss string-evrensel]\n");
    // a) otomatik CYCLE keşfi: P=8 anahtarlı sentetik havuz
    {
        const uint8_t ANAHTAR[8] = {0x32, 0x16, 0x14, 0x06, 0x22, 0x26, 0x34, 0x36};
        const uint32_t bolge_va = 0x2000;
        // havuz: [01][uzunluk u16][şifreli metin][null=CYCLE fazı]
        Bytes bolge;
        std::vector<std::pair<uint32_t, std::string>> girdiler;
        // faz kapsama döngüsü: tüm 8 faz en az 2 kez null kanıtı alsın
        {
            std::map<unsigned, int> faz_oy;
            int uzunluk = 1;
            int deneme = 0;
            while (deneme < 200) {
                ++deneme;
                const std::string metin(uzunluk, char('a' + uzunluk % 26));
                const uint32_t giris_va = bolge_va + uint32_t(bolge.size());
                bolge.push_back(0x01);
                uint16_t uz = uint16_t(metin.size());
                bolge.push_back(uint8_t(uz));
                bolge.push_back(uint8_t(uz >> 8));
                for (size_t i = 0; i < metin.size(); ++i) {
                    const uint32_t va = giris_va + 3 + uint32_t(i);
                    bolge.push_back(uint8_t(metin[i]) ^ ANAHTAR[va % 8]);
                }
                const uint32_t null_va = giris_va + 3 + uint32_t(metin.size());
                bolge.push_back(ANAHTAR[null_va % 8]);
                ++faz_oy[null_va % 8];
                girdiler.push_back({giris_va, metin});
                bool hepsi = true;
                for (int p = 0; p < 8; ++p)
                    if (faz_oy[p] < 2) hepsi = false;
                if (hepsi) break;
                uzunluk = uzunluk % 12 + 1;  // 1..12 döngü — fazlar dağılır
            }
        }
        CycleKesif k = cycle_kesfet(bolge, bolge_va);
        GKONTROL(k.bulundu, "CYCLE otomatik keşfedildi");
        GKONTROL(k.periyot == 8, "periyot 8 doğru");
        GKONTROL(k.anahtar.size() == 8 &&
                     memcmp(k.anahtar.data(), ANAHTAR, 8) == 0,
                 "anahtar birebir");
        // çözüm doğrulaması
        if (k.bulundu && girdiler.size() >= 1) {
            const auto& [giris_va, metin] = girdiler[0];
            std::string cozum =
                cycle_coz_va(bolge, bolge_va, k, giris_va + 3, metin.size());
            GKONTROL(cozum == metin, "ilk string birebir çözüldü");
        }
    }
    // b) farklı periyot (P=16) — evrensellik
    {
        std::vector<uint8_t> anahtar(16);
        for (int i = 0; i < 16; ++i) anahtar[i] = uint8_t(0x11 * (i + 1));
        const uint32_t bolge_va = 0x3000;
        Bytes bolge;
        {
            std::map<unsigned, int> faz_oy;
            int uzunluk = 1, deneme = 0;
            while (deneme < 400) {
                ++deneme;
                const std::string metin(uzunluk, char('A' + uzunluk % 26));
                const uint32_t giris_va = bolge_va + uint32_t(bolge.size());
                bolge.push_back(0x01);
                uint16_t uz = uint16_t(metin.size());
                bolge.push_back(uint8_t(uz));
                bolge.push_back(uint8_t(uz >> 8));
                for (size_t i = 0; i < metin.size(); ++i) {
                    const uint32_t va = giris_va + 3 + uint32_t(i);
                    bolge.push_back(uint8_t(metin[i]) ^ anahtar[va % 16]);
                }
                const uint32_t null_va = giris_va + 3 + uint32_t(metin.size());
                bolge.push_back(anahtar[null_va % 16]);
                ++faz_oy[null_va % 16];
                bool hepsi = true;
                for (int p = 0; p < 16; ++p)
                    if (faz_oy[p] < 2) hepsi = false;
                if (hepsi) break;
                uzunluk = uzunluk % 14 + 1;
            }
        }
        CycleKesif k = cycle_kesfet(bolge, bolge_va);
        GKONTROL(k.bulundu && k.periyot == 16,
                 "P=16 varyantı keşfedilir (evrensel)");
        GKONTROL(k.bulundu && memcmp(k.anahtar.data(), anahtar.data(), 16) == 0,
                 "P=16 anahtarı birebir");
    }
    // c) STRING_DIRECTORY şema taraması
    {
        const uint32_t K = 0xABCD1234u;
        struct Girdi {
            uint32_t id, ofset, boyut;
        };
        std::vector<std::pair<uint32_t, std::string>> icerikler = {
            {0x100, "merhaba"}, {0x110, "dunya"},
            {0x120, "vmprotect"}, {0x130, "string"},
            {0x140, "directory"}, {0x150, "semasi"},
        };
        // dizge bölgesi: veri ofsetleri dizin sonundan başlar
        Bytes dizgeler;
        std::vector<Girdi> girdiler;
        for (const auto& [id, metin] : icerikler) {
            girdiler.push_back({id, uint32_t(4 + 6 * 12 + dizgeler.size()),
                                uint32_t(metin.size())});
            dizgeler.insert(dizgeler.end(), metin.begin(), metin.end());
        }
        Bytes bolge;
        uint32_t n = 6;
        uint32_t s_n = n ^ K;
        // Rakip-AI denetimi (P0): 4 baytlık diziye 12 bayt memcpy — stack
        // buffer overflow (GCC -Warray-bounds). Doğru boyut: 12.
        uint8_t b4[12];
        memcpy(b4, &s_n, 4);
        bolge.insert(bolge.end(), b4, b4 + 4);
        for (const auto& g : girdiler) {
            uint32_t alanlar[3] = {g.id ^ K, g.ofset ^ K, g.boyut ^ K};
            memcpy(b4, alanlar, 12);
            bolge.insert(bolge.end(), b4, b4 + 12);
        }
        bolge.insert(bolge.end(), dizgeler.begin(), dizgeler.end());
        StringDizinSonuc d = string_dizin_tara(bolge, 0);
        GKONTROL(d.bulundu, "STRING_DIRECTORY bulundu");
        GKONTROL(d.anahtar == K, "32-bit XOR anahtarı çözüldü");
        GKONTROL(d.girdi_sayisi == 6, "6 girdi");
        auto cozulen = string_dizin_icerik(bolge, d);
        GKONTROL(cozulen.size() == 6, "6 girdinin içeriği çıkarıldı");
        if (cozulen.size() == 6)
            GKONTROL(cozulen[0].second == "merhaba",
                     "ilk girdi içeriği doğru");
    }
    // d) negatif: rastgele veri → dizin yok
    {
        Bytes cop(256);
        for (size_t i = 0; i < cop.size(); ++i) cop[i] = uint8_t(i * 31 + 7);
        StringDizinSonuc d = string_dizin_tara(cop, 0);
        GKONTROL(!d.bulundu, "rastgele veride sahte dizin üretilmez");
    }
}

// ── MutationCleaner ──────────────────────────────────────────────────────────
static void test_mutation_cleaner() {
    printf("[tier-sss MutationCleaner]\n");
    if (!disasm::hazir()) {
        printf("  SKIP: zydis yok\n");
        return;
    }
    // a) junk eleme: nop + mov r,r + lea r,[r] + dead-store
    {
        Bytes kod = {
            0x90,                                      // nop
            0x89, 0xC0,                                // mov eax, eax (junk)
            0x8D, 0x00,                                // lea eax, [eax] (junk)
            0xB9, 0x2A, 0x00, 0x00, 0x00,              // mov ecx, 42 (dead)
            0xB8, 0x05, 0x00, 0x00, 0x00,              // mov eax, 5
            0x83, 0xC0, 0x03,                          // add eax, 3
            0x90,                                      // nop
        };
        auto tal = disasm::coz(kod, 0x1000);
        auto temiz = mutation_temizle(tal, false);
        GKONTROL(temiz.rapor.atilan_olumlu >= 3,
                 "junk + dead-store atıldı (nop/mov/lea/dec-ecx)");
        GKONTROL(temiz.talimatlar.size() < tal.size(),
                 "talimat sayısı düştü");
        // kalan: mov eax,5 + add eax,3 (eax okunmadan bitiyor — dead-store
        // kuralı 'son yazma' için yalnız iç bloklarda uygulanır; kabul)
    }
    // b) opaque predicate: xor eax,eax; test; jz → kanıtlanmış dal
    {
        Bytes kod = {
            0x31, 0xC0,        // xor eax, eax
            0x85, 0xC0,        // test eax, eax
            0x74, 0x02,        // jz +2 (KANITLANMIŞ alınır)
            0xEB, 0x00,        // jmp $ (iplenecek)
            0x90,              // nop
        };
        auto tal = disasm::coz(kod, 0x1000);
        auto temiz = mutation_temizle(tal, false);
        GKONTROL(temiz.rapor.budanan_opaque >= 1,
                 "opaque predicate kanıtla budandı");
    }
    // c) jump threading: jmp A; A: jmp B; B: jmp C
    {
        Bytes kod(0x30, 0x90);
        kod[0x00] = 0xE9;  // jmp 0x10
        int32_t r1 = 0x10 - 0x05;
        memcpy(kod.data() + 1, &r1, 4);
        kod[0x10] = 0xE9;  // jmp 0x20
        int32_t r2 = 0x20 - 0x15;
        memcpy(kod.data() + 0x11, &r2, 4);
        kod[0x20] = 0xE9;  // jmp 0x28
        int32_t r3 = 0x28 - 0x25;
        memcpy(kod.data() + 0x21, &r3, 4);
        auto tal = disasm::coz(kod, 0x1000);
        auto temiz = mutation_temizle(tal, false);
        GKONTROL(temiz.rapor.iplenen_dal >= 2, "jmp zinciri iplendi");
    }
    // d) ölü-kod bloğu: gerçek obfuscation sentezi
    {
        // VMP-mutation tarzı: anlamsız kayıt dansı + gerçek iş (add eax,ecx)
        Bytes kod = {
            0xB9, 0x99, 0x00, 0x00, 0x00,   // mov ecx, 0x99 (junk-dead)
            0x89, 0xC9,                     // mov ecx, ecx (junk)
            0x87, 0xC9,                     // xchg ecx, ecx (xchg r,r)
            0xB8, 0x0A, 0x00, 0x00, 0x00,   // mov eax, 10
            0x83, 0xC0, 0x20,               // add eax, 0x20 → 42
            0x90,                           // nop
        };
        auto tal = disasm::coz(kod, 0x1000);
        auto temiz = mutation_temizle(tal, false);
        GKONTROL(temiz.talimatlar.size() <= 4,
                 "mutasyon bloğu temizlendı (giriş 9 → çıkış <= 4)");
        int toplam = temiz.rapor.atilan_olumlu;
        GKONTROL(toplam >= 3, "en az 3 junk/ölü talimat atıldı");
    }
}

// ── VM lifter ────────────────────────────────────────────────────────────────
static void test_vm_lifter() {
    printf("[tier-god VM-lifter]\n");
    if (!disasm::hazir()) {
        printf("  SKIP: zydis yok\n");
        return;
    }
    // sentetik VM: .text içinde vmenter (pushfq + push imm + call VM)
    // + VM bölümünde dispatch gövdesi
    const uint32_t text_rva = 0x1000, vmp_rva = 0x4000;
    Bytes text(0x200, 0x90);
    text[0x10] = 0x9C;                     // pushfq
    text[0x11] = 0x68;                     // push imm32 (0x77)
    uint32_t imm = 0x77;
    memcpy(text.data() + 0x12, &imm, 4);
    text[0x16] = 0xE8;                     // call 0x4010
    int32_t rel = int32_t(0x4010 - (0x1000 + 0x16 + 5));
    memcpy(text.data() + 0x17, &rel, 4);
    // VM bölümü: push ebx (VIP) + push ebp (VSP) + call handler + ret
    Bytes vmp(0x100, 0xCC);
    vmp[0x10] = 0x53;                      // push ebx
    vmp[0x11] = 0x55;                      // push ebp
    vmp[0x12] = 0xE8;                      // call 0x4040 (handler)
    {
        int32_t rel_h = int32_t(0x4040 - (0x4012 + 5));
        memcpy(vmp.data() + 0x13, &rel_h, 4);
    }
    vmp[0x17] = 0xC3;                      // ret
    // handler @0x4040: mov eax, 0x42; ret → V_PUSH_IMM
    vmp[0x40] = 0xB8;
    uint32_t imm42 = 0x42;
    memcpy(vmp.data() + 0x41, &imm42, 4);
    vmp[0x45] = 0xC3;
    // PE iskeleti
    Bytes f(0x400 + 0x200 + 0x100 + 0x100, 0);
    auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
    f[0] = 'M'; f[1] = 'Z'; w32(0x3C, 0x40);
    f[0x40] = 'P'; f[0x41] = 'E';
    w16(0x44, 0x014C); w16(0x46, 2); w16(0x54, 0xE0); w16(0x56, 0x0022);
    const size_t opt = 0x58;
    w16(opt, 0x10B); w32(opt + 16, 0x1000); w32(opt + 28, 0x10000000);
    w32(opt + 32, 0x1000); w32(opt + 36, 0x200);
    w32(opt + 56, 0x6000); w32(opt + 60, 0x400); w32(opt + 92, 16);
    const size_t sh = 0x58 + 0xE0;
    auto bolum = [&](size_t i, const char* ad, uint32_t vsz, uint32_t va,
                     uint32_t rsz, uint32_t ham, uint32_t kr) {
        size_t o = sh + i * 40;
        memcpy(f.data() + o, ad, strlen(ad));
        w32(o + 8, vsz); w32(o + 12, va);
        w32(o + 16, rsz); w32(o + 20, ham);
        w32(o + 36, kr);
    };
    bolum(0, ".text", 0x200, 0x1000, 0x200, 0x400, 0x60000020);
    bolum(1, ".vmp", 0x100, 0x4000, 0x100, 0x600, 0x60000020);
    memcpy(f.data() + 0x400, text.data(), text.size());
    memcpy(f.data() + 0x600, vmp.data(), vmp.size());
    PE32 pe(f);
    std::map<uint32_t, Bytes> harita;
    harita[text_rva] = text;
    harita[vmp_rva] = vmp;

    // a) scan_vmenters: pushfq + call VM örüntüsü
    auto girisler = scan_vmenters(pe, harita, {{vmp_rva, vmp_rva + 0x100}});
    GKONTROL(!girisler.empty(), "vmenter keşfedildi (pushfq+call)");
    bool vip_bulundu = false;
    for (const auto& c : girisler)
        if (c.giris_rva == 0x4010 && !c.vip_kayit.empty()) vip_bulundu = true;
    GKONTROL(vip_bulundu, "VM girişi 0x4010 + VIP kaydı (push ebx) çıkarıldı");

    // b) handler lifter: push imm handler → V_PUSH_IMM
    {
        // handler gövdesi: mov eax, 0x42; ret (VIP/VSP yazılmaz)
        Bytes h = {0xB8, 0x42, 0x00, 0x00, 0x00, 0xC3};
        std::map<uint32_t, Bytes> h2 = harita;
        h2[0x5000] = h;
        VmContext c;
        c.giris_rva = 0x5000;
        c.vip_kayit = "ebx";
        c.vsp_kayit = "ebp";
        VmIrTalimat ir = handler_lifetle(pe, h2, c, 0x5000);
        GKONTROL(ir.op == VmOp::VPushImm, "sabit-yükleme handler → V_PUSH_IMM");
        GKONTROL(ir.imm == 0x42, "imm değeri taşınır");
    }
    // c) tam hatt: vasm/pseudo-c/vip_trace üretimi
    {
        VmLifterRapor r = vm_lifter_calistir(pe, harita,
                                             {{vmp_rva, vmp_rva + 0x100}});
        GKONTROL(!r.girisler.empty(), "lifter hattı girişleri buldu");
        GKONTROL(r.vasm.find("V_PUSH_IMM") != std::string::npos,
                 "devirt.vasm IR üretildi (V_PUSH_IMM handler'dan)");
        GKONTROL(!r.cfg_json.empty(), "cfg.json üretildi");
        GKONTROL(r.notlar.find("vmenter") != std::string::npos,
                 "rapor notu taşınır");
    }
}

// ── VerificationEngine ───────────────────────────────────────────────────────
static void test_verification() {
    printf("[tier-god VerificationEngine]\n");
    // a) geçerli minimal PE → yapısal geçerli (+ LiveStep ölçümü)
    {
        const uint32_t text_rsz = 0x100;
        Bytes f(0x400 + text_rsz, 0);
        auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
        auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
        f[0] = 'M'; f[1] = 'Z'; w32(0x3C, 0x40);
        f[0x40] = 'P'; f[0x41] = 'E';
        w16(0x44, 0x014C); w16(0x46, 1); w16(0x54, 0xE0); w16(0x56, 0x0022);
        const size_t opt = 0x58;
        w16(opt, 0x10B); w32(opt + 16, 0x1000); w32(opt + 28, 0x10000000);
        w32(opt + 32, 0x1000); w32(opt + 36, 0x200);
        w32(opt + 56, 0x3000); w32(opt + 60, 0x400); w32(opt + 92, 16);
        const size_t sh = 0x58 + 0xE0;
        memcpy(f.data() + sh, ".text", 5);
        w32(sh + 8, text_rsz); w32(sh + 12, 0x1000);
        w32(sh + 16, text_rsz); w32(sh + 20, 0x400);
        w32(sh + 36, 0x60000020);
        // kod: mov eax, 42; ret
        f[0x400] = 0xB8; uint32_t v42 = 42;
        memcpy(f.data() + 0x401, &v42, 4);
        f[0x405] = 0xC3;
        VerificationRapor r = verify_pe(f, 10000);
        GKONTROL(r.yapisal.gecerli, "yapısal doğrulama geçti");
        if (r.calisma.kosulabildi) {
            GKONTROL(r.calisma.talimat_sayisi >= 2,
                     "LiveStep OEP koşusu ölçüldü");
            GKONTROL(r.calisma.notlar.find("MOCKED_EMULATION") !=
                         std::string::npos,
                     "çalışma doğrulaması MOCK etiketi taşır");
        } else {
            printf("  NOT: unicorn yok — yapısal tek başına\n");
        }
        GKONTROL(r.basarili == (r.yapisal.gecerli &&
                                (!r.calisma.kosulabildi ||
                                 r.calisma.talimat_sayisi > 0)),
                 "karar = yapısal ∧ çalışma bileşimi");
    }
    // b) bozuk PE → dürüst başarısız
    {
        Bytes cop(64, 0xAB);
        VerificationRapor r = verify_pe(cop, 100);
        GKONTROL(!r.basarili && !r.yapisal.gecerli,
                 "bozuk dosya DOĞRULANAMADI (sahte başarı yok)");
        GKONTROL(r.karar.find("DOĞRULANAMADI") != std::string::npos,
                 "karar metni dürüst");
    }
    // c) IAT'lı yeniden-inşa edilmiş PE (S-4 çıktısı tarzı) — yapısal
    {
        // S-4 testindeki .iat zincirini burada da kur (kısaltılmış)
        // — yapısal IAT doğrulaması: descriptor + Hint/Name okunur
        const uint32_t text_rsz = 0x100;
        Bytes f(0x400 + text_rsz, 0);
        auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
        auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
        f[0] = 'M'; f[1] = 'Z'; w32(0x3C, 0x40);
        f[0x40] = 'P'; f[0x41] = 'E';
        w16(0x44, 0x014C); w16(0x46, 1); w16(0x54, 0xE0); w16(0x56, 0x0022);
        const size_t opt = 0x58;
        w16(opt, 0x10B); w32(opt + 16, 0x1000); w32(opt + 28, 0x10000000);
        w32(opt + 32, 0x1000); w32(opt + 36, 0x200);
        w32(opt + 56, 0x3000); w32(opt + 60, 0x400); w32(opt + 92, 16);
        const size_t sh = 0x58 + 0xE0;
        memcpy(f.data() + sh, ".text", 5);
        w32(sh + 8, text_rsz); w32(sh + 12, 0x1000);
        w32(sh + 16, text_rsz); w32(sh + 20, 0x400);
        w32(sh + 36, 0x60000020);
        f[0x400] = 0xC3;  // ret
        // import: elle .text içine değil — DD[1] boş → yapısal yine geçer
        VerificationRapor r = verify_pe(f, 1000);
        GKONTROL(r.yapisal.gecerli,
                 "importsuz minimal PE yapısal olarak geçerli");
    }
}

int tier_sss_gecen() { return gecen; }
int tier_sss_kalan() { return kalan; }

void tier_sss_testleri();
void tier_sss_testleri() {
    printf("vmp-suite TIER-SSS + GOD-SSS test paketi\n");
    printf("==========================================\n");
    test_bijective_chain();
    test_string_evrensel();
    test_mutation_cleaner();
    test_vm_lifter();
    test_verification();
    printf("==========================================\n");
    printf("tier-sss+god geçti: %d · kaldı: %d\n", gecen, kalan);
}
