// tests/tier_a_tests.cpp — Tier-A testleri (temiz-oda portları:
// KozCRC ConstantStack/CrcLayout/NativeCrc + KozVM CPUID/Firmware +
// KozDbg motor desenleri + StartupLayout).
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "vmp/analysis/constant_stack.hpp"
#include "vmp/analysis/vmp_profiler.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/pe/startup_layout.hpp"
#include "vmp/unpack/crc_layout.hpp"
#include "vmp/unpack/native_crc.hpp"

namespace {

int gecen = 0, kalan = 0;

#define TKONTROL(kosul, mesaj)                                     \
    do {                                                           \
        if (kosul) {                                               \
            ++gecen;                                               \
        } else {                                                   \
            ++kalan;                                               \
            printf("  KALDI: %s (satır %d)\n",                      \
                   std::string(mesaj).c_str(), __LINE__);           \
        }                                                          \
    } while (0)

}  // namespace

// vmp_tests.cpp main'inden çağrılır (tek çalıştırılabilir).
int tier_a_gecen() { return gecen; }
int tier_a_kalan() { return kalan; }
void tier_a_testleri();

using namespace vmp;

/// Tier-A esnek sentetik PE üreticisi (x86/x64 + TLS DD + rsz=0 bölüm).
struct TierAPe {
    Bytes dosya;
    uint64_t image_base = 0;
    uint32_t text_rva = 0x1000, text_ham = 0x400, text_rsz = 0;
    uint32_t data_rva = 0x2000, data_ham = 0, data_rsz = 0;
    uint32_t bos_rva = 0x3000, bos_vsz = 0;
    bool x64 = false;
    uint32_t size_of_image = 0;
    uint32_t checksum_ofset = 0;
};

TierAPe tier_a_pe_uret(bool x64, const Bytes& text_icerik,
                       const Bytes& data_icerik, uint32_t bos_vsz,
                       bool tls_ekle = false) {
    TierAPe p;
    p.x64 = x64;
    p.text_rsz = uint32_t(text_icerik.size());
    p.data_rsz = uint32_t(data_icerik.size());
    p.bos_vsz = bos_vsz;
    const uint16_t opt_boyut = x64 ? 0xF0 : 0xE0;
    const uint16_t sihirli = x64 ? 0x20B : 0x10B;
    const uint16_t makine = x64 ? 0x8664 : 0x014C;
    p.image_base = x64 ? 0x140000000u : 0x10000000u;
    p.data_ham = p.text_ham + ((p.text_rsz + 0x1FF) & ~0x1FFu);
    p.size_of_image = bos_vsz ? p.bos_rva + 0x1000 : p.data_rva + 0x1000;
    const uint16_t n_bolum = uint16_t(bos_vsz ? 3 : 2);
    const size_t bolum_tablo = 0x40 + 4 + 20 + opt_boyut;
    const size_t ham_son = p.data_ham + p.data_rsz;
    Bytes f(ham_son, 0);
    auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
    auto w64 = [&](size_t o, uint64_t v) { memcpy(f.data() + o, &v, 8); };
    f[0] = 'M';
    f[1] = 'Z';
    w32(0x3C, 0x40);
    f[0x40] = 'P';
    f[0x41] = 'E';
    w16(0x44, makine);
    w16(0x46, n_bolum);
    w16(0x54, opt_boyut);
    w16(0x56, 0x0022);
    const size_t opt = 0x58;
    w16(opt, sihirli);
    w32(opt + 16, p.text_rva);  // EP = .text başı
    if (x64)
        w64(opt + 24, p.image_base);
    else
        w32(opt + 28, p.image_base);
    w32(opt + 32, 0x1000);
    w32(opt + 36, 0x200);
    w32(opt + 56, p.size_of_image);
    w32(opt + 60, 0x400);
    w32(opt + 68, 3);
    // Rakip-AI denetimi: NumberOfRvaAndSizes mimariye göre — x86: opt+92,
    // PE32+: opt+108 (eskiden her iki mimaride de 92 yazılıyordu)
    w32(opt + (x64 ? 108u : 92u), 16);
    const size_t dd = opt + (x64 ? 112u : 96u);
    p.checksum_ofset = opt + 64;
    if (tls_ekle) {
        w32(dd + 9 * 8, 0x2000);          // TLS dizini .data başında
        w32(dd + 9 * 8 + 4, x64 ? 40 : 24);
    }
    size_t sh = bolum_tablo;
    auto bolum_yaz = [&](size_t i, const char* ad, uint32_t vsz, uint32_t va,
                         uint32_t rsz, uint32_t ham, uint32_t kr) {
        size_t o = sh + i * 40;
        memcpy(f.data() + o, ad, strlen(ad));
        w32(o + 8, vsz);
        w32(o + 12, va);
        w32(o + 16, rsz);
        w32(o + 20, ham);
        w32(o + 36, kr);
    };
    bolum_yaz(0, ".text", p.text_rsz, p.text_rva, p.text_rsz, p.text_ham,
              0x60000020);
    bolum_yaz(1, ".data", p.data_rsz, p.data_rva, p.data_rsz, p.data_ham,
              0xC0000040);
    if (bos_vsz)
        bolum_yaz(2, ".bos", bos_vsz, p.bos_rva, 0, ham_son, 0x60000020);
    memcpy(f.data() + p.text_ham, text_icerik.data(), text_icerik.size());
    memcpy(f.data() + p.data_ham, data_icerik.data(), data_icerik.size());
    p.dosya = std::move(f);
    return p;
}

uint32_t rol7(uint32_t x) { return (x << 7) | (x >> 25); }

// ── ConstantStack ────────────────────────────────────────────────────────────
static void test_constant_stack() {
    printf("[tier-a ConstantStack]\n");
    if (!disasm::hazir()) {
        printf("  SKIP: zydis yok\n");
        return;
    }
    // a) opaque predicate: xor eax,eax → test → jz KANITLANIR
    {
        Bytes kod = {0x31, 0xC0, 0x85, 0xC0, 0x74, 0x05};
        auto tal = disasm::coz(kod, 0x1000);
        SabitYigin sy(4);
        for (size_t i = 0; i + 1 < tal.size(); ++i)
            sy.uygula(tal[i], tal[i + 1].va);
        TKONTROL(tal.size() == 3, "kod çözüldü");
        TKONTROL(sy.dal_karari("jz") == 1,
                 "xor eax,eax + jz → dal KANITLANIR (a^a=0 kimliği)");
    }
    // b) bilinmeyen operand → hüküm yok
    {
        Bytes kod = {0x03, 0xC1, 0x74, 0x05};  // add eax,ecx; jz
        auto tal = disasm::coz(kod, 0x1000);
        SabitYigin sy(4);
        for (size_t i = 0; i + 1 < tal.size(); ++i)
            sy.uygula(tal[i], tal[i + 1].va);
        TKONTROL(sy.dal_karari("jz") == -1, "bilinmeyen bayrak → -1");
    }
    // c) kısmi yazmaç birleştirme: mov eax,5; add eax,3 → bilinir
    {
        Bytes kod = {0xB8, 0x05, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x03, 0x74,
                     0x02};
        auto tal = disasm::coz(kod, 0x1000);
        SabitYigin sy(4);
        for (size_t i = 0; i + 1 < tal.size(); ++i)
            sy.uygula(tal[i], tal[i + 1].va);
        TKONTROL(sy.dal_karari("jz") == 0,
                 "mov 5 + add 3 → ZF=0 kanıtlanır (jz alınmaz)");
    }
    // d) yığın sabitleri + alias geçersizleştirme
    {
        Bytes kod = {0xC7, 0x04, 0x24, 0x2A, 0x00, 0x00, 0x00,  // mov [esp],42
                     0x8B, 0x04, 0x24,                          // mov eax,[esp]
                     0xC6, 0x00, 0x01,                          // mov [eax],1
                     0x8B, 0x04, 0x24};                         // mov eax,[esp]
        auto tal = disasm::coz(kod, 0x1000);
        SabitYigin sy(4);
        for (size_t i = 0; i + 1 < tal.size(); ++i)
            sy.uygula(tal[i], tal[i + 1].va);
        uint64_t v = 0;
        TKONTROL(!sy.oku(0, 4, v),
                 "alias bellek yazması yığın sabitlerini geçersiz kılar");
    }
    // e) yığın üstünde sabit aritmetik: mov [esp],1; inc dword [esp] → 2
    {
        Bytes kod = {0xC7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,  // mov [esp],1
                     0xFF, 0x04, 0x24};                         // inc [esp]
        auto tal = disasm::coz(kod, 0x1000);
        SabitYigin sy(4);
        for (const auto& t : tal) sy.uygula(t, t.va + t.boyut);
        uint64_t v = 0;
        TKONTROL(sy.oku(0, 4, v) && v == 2,
                 "yığın bayt modeli: mov 1 + inc → 2 kanıtlanır");
        TKONTROL(sy.zero == 0 && sy.sign == 0, "inc bayrakları güncellendi");
    }
    // f) sabit-kaydırma imzası (KozCRC constantShiftSign)
    {
        Bytes kod = {0xB8, 0x00, 0x00, 0x00, 0x80,  // mov eax, 0x80000000
                     0xD1, 0xF8,                    // sar eax, 1
                     0x78, 0x02};                   // js +2
        auto tal = disasm::coz(kod, 0x1000);
        TKONTROL(tal.size() == 3 && tal[1].mnemonik == "sar",
                 "mov+sar+js kodu doğru çözüldü");
        int isaret = sabit_kaydirma_isareti(tal[0], tal[1]);
        TKONTROL(isaret == 1,
                 "mov 0x80000000 + sar eax,1 → SF=1 (js KANITLANIR)");
        // shr varyantı → SF=0
        Bytes kod2 = {0xB8, 0xFF, 0x00, 0x00, 0x00,  // mov eax, 0xFF
                      0xD0, 0xE8,                    // shr al, 1
                      0x78, 0x02};
        auto tal2 = disasm::coz(kod2, 0x1000);
        TKONTROL(sabit_kaydirma_isareti(tal2[0], tal2[1]) == 0,
                 "shr → SF=0 kanıtlanır");
    }
}

// ── CrcLayout ────────────────────────────────────────────────────────────────
static void crc_layout_dongu(bool x64, bool awaiting) {
    auto tablo_yaz = [](Bytes& hedef, size_t konum, uint32_t& k,
                        const std::vector<std::array<uint32_t, 3>>& kayitlar) {
        for (const auto& kayit : kayitlar) {
            uint32_t s0 = kayit[0] ^ k; k = rol7(k) ^ kayit[0];
            uint32_t s1 = kayit[1] ^ k; k = rol7(k) ^ kayit[1];
            uint32_t s2 = kayit[2] ^ k; k = rol7(k) ^ kayit[2];
            memcpy(hedef.data() + konum, &s0, 4);
            memcpy(hedef.data() + konum + 4, &s1, 4);
            memcpy(hedef.data() + konum + 8, &s2, 4);
            konum += 12;
        }
        // sonlandırıcı: çözülen start=0, length=0
        uint32_t s0 = 0 ^ k;
        uint32_t s1 = rol7(k) ^ 0;
        memcpy(hedef.data() + konum, &s0, 4);
        memcpy(hedef.data() + konum + 4, &s1, 4);
        memcpy(hedef.data() + konum + 8, &s0, 4);
    };
    Bytes text_icerik(0x100, 0xCC);
    Bytes data_icerik(0x200, 0);
    auto p = tier_a_pe_uret(x64, text_icerik, data_icerik,
                            awaiting ? 0x2000u : 0u);
    const size_t co = p.checksum_ofset;
    uint32_t baslik_crc = crc32_reflected(p.dosya.data() + 1, co - 1);
    Bytes goruntu;
    size_t co2 = 0;
    TKONTROL(pe_goruntuye_esle(p.dosya, goruntu, co2) && co2 == co,
             "pe_goruntuye_esle mimari bağımsız çalışır");
    const uint32_t seed = 0xA1B2C3D4u;
    std::vector<std::array<uint32_t, 3>> disk_kayitlar = {
        {1, uint32_t(co - 1), baslik_crc},
        {p.text_ham, p.text_rsz,
         crc32_reflected(p.dosya.data() + p.text_ham, p.text_rsz)}};
    std::vector<std::array<uint32_t, 3>> img_kayitlar = {
        {p.text_rva, p.text_rsz,
         crc32_reflected(goruntu.data() + p.text_rva, p.text_rsz)}};
    Bytes data(p.data_rsz, 0);
    uint32_t k1 = seed; tablo_yaz(data, 0x00, k1, disk_kayitlar);
    uint32_t k2 = seed; tablo_yaz(data, 0x60, k2, img_kayitlar);
    uint32_t k3 = seed;
    if (!awaiting) tablo_yaz(data, 0xC0, k3, img_kayitlar);
    auto p2 = tier_a_pe_uret(x64, text_icerik, data, awaiting ? 0x2000u : 0u);
    CrcYerlesim y = crc_yerlesimi_kesfet(p2.dosya, false, nullptr, awaiting);
    if (awaiting) {
        TKONTROL(y.awaiting_image,
                 "paketli fixture: awaiting_image=true");
        TKONTROL(y.unpack_end_rva == p.bos_rva + p.bos_vsz - 1,
                 "unpackEndRva rsz=0 bölüm sonundan");
        CrcYerlesim y2 = crc_yerlesimi_kesfet(p2.dosya, false, nullptr, false);
        TKONTROL(!y2.awaiting_image && !y2.hata.empty(),
                 "bekleme izni yok → dürüst tablo-eksik hatası");
    } else {
        TKONTROL(y.hata.empty(), "3 tablo keşfi hatasız");
        TKONTROL(y.tablolar.size() == 3, "1 disk + 2 image tablosu");
        int disk_adet = 0;
        for (const auto& t : y.tablolar) disk_adet += t.disk;
        TKONTROL(disk_adet == 1, "disk tablosu tam 1");
        TKONTROL(y.tablolar[0].kayitlar.size() == 2,
                 "disk tablosu 2 kayıt (başlık çapası + .text)");
    }
}

static void test_crc_layout() {
    printf("[tier-a CrcLayout]\n");
    crc_layout_dongu(false, false);  // PE32 tam
    printf("  -- PE32+ tam\n");
    crc_layout_dongu(true, false);   // PE32+ tam
    printf("  -- PE32 paketli-bekleyen\n");
    crc_layout_dongu(false, true);   // PE32 awaitingImage
    // negatif: tablosuz dosya → çapa yok hatası
    {
        auto p = tier_a_pe_uret(false, Bytes(0x100, 0x90), Bytes(0x40, 0), 0);
        CrcYerlesim y = crc_yerlesimi_kesfet(p.dosya);
        TKONTROL(!y.hata.empty() && y.tablolar.empty(),
                 "tablosuz dosya → çapa-eksik dürüst hatası");
    }
}

// ── NativeCrc ────────────────────────────────────────────────────────────────
static void test_native_crc() {
    printf("[tier-a NativeCrc]\n");
    if (!disasm::hazir()) {
        printf("  SKIP: zydis yok\n");
        return;
    }
    const uint32_t MASK = 0xDEADBEEFu;
    uint32_t m = MASK;
    Bytes kanonik_tablo(0x400, 0);
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t x = i;
        for (int bit = 0; bit < 8; ++bit)
            x = (x >> 1) ^ ((x & 1) ? 0xEDB88320u : 0u);
        uint32_t sakli = x ^ MASK;
        memcpy(kanonik_tablo.data() + i * 4, &sakli, 4);
    }
    // a) x86 döngüsü
    {
        const uint32_t TAB_VA = 0x10000000u + 0x2000u + 0x400u;
        Bytes kod;
        auto b = [&](std::initializer_list<uint8_t> bs) {
            for (uint8_t x : bs) kod.push_back(x);
        };
        b({0x0F, 0xB6, 0x0E});                        // movzx ecx, byte [esi]
        b({0x31, 0xD1});                              // xor ecx, edx
        b({0x81, 0xE1, 0xFF, 0x00, 0x00, 0x00});      // and ecx, 0xFF
        uint8_t mov_ref[7] = {0x8B, 0x0C, 0x8D};  // SIB=0x8D: [ecx*4+disp32] (scale4+idx ecx+no base)
        uint32_t disp = TAB_VA;
        memcpy(mov_ref + 3, &disp, 4);
        for (uint8_t x : mov_ref) kod.push_back(x);   // mov ecx,[ecx*4+TAB]
        b({0xC1, 0xEA, 0x08});                        // shr edx, 8
        b({0x31, 0xCA});                              // xor edx, ecx
        uint8_t xm[6] = {0x81, 0xF2};
        memcpy(xm + 2, &m, 4);
        for (uint8_t x : xm) kod.push_back(x);        // xor edx, MASK
        b({0x4F});                                    // dec edi
        // jnz → döngü başı (rel8 = bas - (jnz_va+2))
        const int dongu_bas = 0;
        const int jnz_va = int(kod.size());
        int rel = int(dongu_bas) - (jnz_va + 2);
        b({0x75, uint8_t(rel)});
        kod.resize(0x200, 0x90);
        Bytes data(0x800, 0);
        memcpy(data.data() + 0x400, kanonik_tablo.data(), 0x400);
        auto p = tier_a_pe_uret(false, kod, data, 0);
        PE32 pe(p.dosya);
        Bytes goruntu;
        size_t co = 0;
        TKONTROL(pe_goruntuye_esle(p.dosya, goruntu, co), "görüntü eşlendi");
        auto tablolar = maskeli_crc_tablolari(goruntu);
        TKONTROL(tablolar.size() == 1 && tablolar.begin()->second == MASK,
                 "maskeli CRC32 tablosu bulundu (mask doğrulandı)");
        NativeCrcRapor rapor = native_crc_kesfet(pe, goruntu);
        TKONTROL(rapor.adaylar.size() == 1,
                 "x86 CRC döngüsü tam kanıtlandı");
        if (!rapor.adaylar.empty()) {
            const auto& a = rapor.adaylar[0];
            TKONTROL(a.maske == MASK, "aday maskesi doğru");
            TKONTROL(a.sonuc_kaydi == "edx", "CRC durum kaydı edx");
            TKONTROL(a.giris_kaydi == "esi", "giriş işaretçisi esi");
            TKONTROL(a.uzunluk_kaydi == "edi", "sayaç kaydı edi");
        }
    }
    // b) x64 lea-referanslı döngü
    {
        const uint32_t TAB_RVA = 0x2000 + 0x400;
        Bytes kod;
        auto b = [&](std::initializer_list<uint8_t> bs) {
            for (uint8_t x : bs) kod.push_back(x);
        };
        int32_t d = int32_t(TAB_RVA - (0x1000 + 7));
        kod.push_back(0x48); kod.push_back(0x8D); kod.push_back(0x1D);
        uint8_t dd[4];
        memcpy(dd, &d, 4);
        for (uint8_t x : dd) kod.push_back(x);        // lea rbx,[rip+disp32]
        const int dongu_bas = int(kod.size());
        b({0x0F, 0xB6, 0x06});                        // movzx eax, byte [rsi]
        b({0x31, 0xD0});                              // xor eax, edx
        b({0x25, 0xFF, 0x00, 0x00, 0x00});            // and eax, 0xFF
        b({0x8B, 0x04, 0x83});                        // mov eax,[rbx+rax*4]
        b({0xC1, 0xEA, 0x08});                        // shr edx, 8
        b({0x31, 0xC2});                              // xor edx, eax
        uint8_t xm[6] = {0x81, 0xF2};
        memcpy(xm + 2, &m, 4);
        for (uint8_t x : xm) kod.push_back(x);        // xor edx, MASK
        const int jne_va = int(kod.size());
        int rel = dongu_bas - (jne_va + 2);
        b({0x75, uint8_t(rel)});                      // jne dongu
        kod.resize(0x200, 0x90);
        Bytes data(0x800, 0);
        memcpy(data.data() + 0x400, kanonik_tablo.data(), 0x400);
        auto p = tier_a_pe_uret(true, kod, data, 0);
        PE32 pe(p.dosya);
        Bytes goruntu;
        size_t co = 0;
        TKONTROL(pe_goruntuye_esle(p.dosya, goruntu, co), "x64 görüntü eşlendi");
        NativeCrcRapor r = native_crc_kesfet(pe, goruntu);
        TKONTROL(r.adaylar.size() == 1,
                 "x64 lea-referanslı CRC döngüsü tam kanıtlandı");
        if (!r.adaylar.empty())
            TKONTROL(r.adaylar[0].sonuc_kaydi == "edx", "x64 durum kaydı edx");
    }
    // c) negatif: tablo var, döngü kanıtlanamaz
    {
        Bytes kod(0x200, 0x90);
        Bytes data(0x800, 0);
        memcpy(data.data() + 0x400, kanonik_tablo.data(), 0x400);
        auto p = tier_a_pe_uret(false, kod, data, 0);
        PE32 pe(p.dosya);
        Bytes goruntu;
        size_t co = 0;
        pe_goruntuye_esle(p.dosya, goruntu, co);
        NativeCrcRapor r = native_crc_kesfet(pe, goruntu);
        TKONTROL(r.adaylar.empty(),
                 "döngü kodu yoksa aday üretilmez (sıfır-sahte-çıktı)");
    }
}

// ── VmpProfiler ──────────────────────────────────────────────────────────────
static void test_vmp_profiler() {
    printf("[tier-a VmpProfiler]\n");
    // Faz-A (rakip-AI denetimi — fallback güvenilirliği): CPUID-slice
    // doğrulaması ve talimat kanıtları Zydis gerektirir; yoksa FAIL
    // yerine dürüst SKIP.
    if (!disasm::hazir()) {
        printf("  SKIP: zydis derlemeye dahil değil — VmpProfiler "
               "testleri atlandı\n");
        return;
    }
    // a) ClusteredSyscalls (3.6)
    {
        Bytes kod(0x800, 0x90);
        for (int i = 0; i < 5; ++i) {
            kod[size_t(i) * 0x40] = 0x0F;
            kod[size_t(i) * 0x40 + 1] = 0x05;
        }
        auto p = tier_a_pe_uret(false, kod, Bytes(0x40, 0), 0);
        PE32 pe(p.dosya);
        auto r = vmp_profili_cikar(pe);
        TKONTROL(r.syscall_sayisi == 5, "5 syscall sitesi sayıldı");
        TKONTROL(r.kumeleme, "kümelenme kanıtlandı (≥4 site ±0x400)");
        TKONTROL(r.motor == VmpMotor::KumeliSyscall, "motor=ClusteredSyscalls");
        TKONTROL(r.surum_araligi.find("3.6") != std::string::npos,
                 "sürüm aralığı 3.6");
    }
    // b) ScatteredSyscalls (3.8+)
    {
        Bytes kod(0x800, 0x90);
        for (int i = 0; i < 3; ++i) {
            size_t o = size_t(i) * 0x200;
            kod[o] = 0x0F; kod[o + 1] = 0x05;
            kod[o + 2] = 0x9C;  // pushfq devamlılığı
        }
        auto p = tier_a_pe_uret(false, kod, Bytes(0x40, 0), 0);
        PE32 pe(p.dosya);
        auto r = vmp_profili_cikar(pe);
        TKONTROL(r.syscall_sayisi == 3, "3 site (küme eşiği altında)");
        TKONTROL(!r.kumeleme, "küme YOK");
        TKONTROL(r.daginik_devamlilik && r.devamsiz_site == 0,
                 "pushfq devamlılığı kanıtlandı");
        TKONTROL(r.motor == VmpMotor::DaginikSyscall, "motor=ScatteredSyscalls");
    }
    // c) Api (3.3.1-3.5.x): VMP-paketçi kanıtı (rsz=0 bölge) + syscall yok
    {
        auto p = tier_a_pe_uret(false, Bytes(0x400, 0x90), Bytes(0x40, 0),
                                0x2000);
        PE32 pe(p.dosya);
        auto r = vmp_profili_cikar(pe);
        TKONTROL(r.motor == VmpMotor::Api,
                 "paketçi kanıtı + syscall yok → Api motoru (dürüst çıkarım)");
        TKONTROL(r.surum_araligi.find("3.3.1") != std::string::npos,
                 "sürüm aralığı 3.3.1-3.5.x");
        // paketçi kanıtı OLMADAN → Bilinmiyor (kanıt yoksa hüküm yok)
        auto p2 = tier_a_pe_uret(false, Bytes(0x400, 0x90), Bytes(0x40, 0), 0);
        PE32 pe2(p2.dosya);
        auto r2 = vmp_profili_cikar(pe2);
        TKONTROL(r2.motor == VmpMotor::Bilinmiyor,
                 "paketçi kanıtı yok + syscall yok → Bilinmiyor (uydurma yok)");
    }
    // d) yan kalıplar
    {
        Bytes kod(0x800, 0x90);
        kod[0x10] = 0x9D; kod[0x11] = 0x0F; kod[0x12] = 0x31; kod[0x13] = 0x90;
        kod[0x30] = 0xEA;
        uint32_t kap = 0xdeadbeef;
        memcpy(kod.data() + 0x31, &kap, 4);
        kod[0x35] = 0x33; kod[0x36] = 0x00;
        kod[0x50] = 0x81; kod[0x51] = 0xF8; kod[0x52] = 0x00;
        kod[0x53] = 0x00; kod[0x54] = 0x00; kod[0x55] = 0x01;
        kod[0x56] = 0x0F; kod[0x57] = 0xB6; kod[0x58] = 0x06;
        kod[0x59] = 0xC1; kod[0x5A] = 0xE0; kod[0x5B] = 0x08;  // shl eax, 8
        kod[0x5C] = 0x74; kod[0x5D] = 0x10;
        auto p = tier_a_pe_uret(false, kod, Bytes(0x40, 0), 0);
        PE32 pe(p.dosya);
        auto r = vmp_profili_cikar(pe);
        TKONTROL(r.tf_tuzagi, "TF-tuzağı (9D 0F 31 90)");
        TKONTROL(r.wow64_kapi, "WOW64 far-jump gate");
        TKONTROL(r.range_decoder_sayfasi, "range-decoder sayfası");
    }
    // e) CPUID slice doğrulaması (x64)
    {
        Bytes kod(0x400, 0x90);
        size_t o = 0;
        kod[o++] = 0x0F; kod[o++] = 0xA2;               // cpuid
        kod[o++] = 0x48; kod[o++] = 0x81; kod[o++] = 0xEC;
        kod[o++] = 0x0C; kod[o++] = 0x00; kod[o++] = 0x00; kod[o++] = 0x00;
        uint8_t storer[4][4] = {{0x89, 0x44, 0x24, 0x0C},
                                {0x89, 0x5C, 0x24, 0x08},
                                {0x89, 0x4C, 0x24, 0x04},
                                {0x89, 0x54, 0x24, 0x00}};
        for (auto& s : storer)
            for (uint8_t x : s) kod[o++] = x;
        kod[o++] = 0xC3;
        auto p = tier_a_pe_uret(true, kod, Bytes(0x40, 0), 0);
        PE32 pe(p.dosya);
        auto r = vmp_profili_cikar(pe);
        TKONTROL(r.cpuid_site_sayisi == 1, "1 CPUID sitesi");
        TKONTROL(r.dogrulanmis_cpuid_handler == 1,
                 "CPUID handler slice-DOĞRULANDI (4 çıktı store)");
    }
    // e2) yalancı CPUID (store yok) → doğrulanamaz
    {
        Bytes kod(0x400, 0x90);
        kod[0] = 0x0F; kod[1] = 0xA2;
        kod[2] = 0xC3;
        auto p = tier_a_pe_uret(true, kod, Bytes(0x40, 0), 0);
        PE32 pe(p.dosya);
        auto r = vmp_profili_cikar(pe);
        TKONTROL(r.cpuid_site_sayisi == 1 && r.dogrulanmis_cpuid_handler == 0,
                 "yalancı CPUID (store yok) doğrulanamaz");
    }
    // f) firmware tarayıcı (x64)
    {
        Bytes kod(0x1000, 0x90);
        size_t o = 0x40;
        const uint8_t prolog[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x45,
                                  0x33, 0xC0, 0x48, 0x85, 0xD2};
        for (uint8_t x : prolog) kod[o++] = x;
        const char* markerler[] = {"QEMU", "Oracle", "innotek", "VirtualBox",
                                   "Virtual Platform", "VMware", "Parallels",
                                   "777777"};
        for (const char* mk : markerler) {
            for (size_t i = 0; mk[i]; ++i) {
                if (i == 0) {
                    kod[o++] = 0x41; kod[o++] = 0x80; kod[o++] = 0x39;
                    kod[o++] = uint8_t(mk[0]);
                } else {
                    kod[o++] = 0x41; kod[o++] = 0x80; kod[o++] = 0x7C;
                    kod[o++] = 0x08; kod[o++] = uint8_t(i);
                    kod[o++] = uint8_t(mk[i]);
                }
            }
        }
        auto p = tier_a_pe_uret(true, kod, Bytes(0x40, 0), 0);
        PE32 pe(p.dosya);
        auto r = vmp_profili_cikar(pe);
        TKONTROL(r.firmware_tarayici, "8-vendor firmware bloğu bulundu");
        TKONTROL(r.firmware_prolog == "3.9.4+", "prolog tipi 3.9.4+");
        TKONTROL(r.vendor_zincirleri.size() == 8, "8 zincir doğrulandı");
    }
}

// ── StartupLayout ────────────────────────────────────────────────────────────
static void test_startup_layout() {
    printf("[tier-a StartupLayout]\n");
    // a) TLS yok → kabul
    {
        auto p = tier_a_pe_uret(false, Bytes(0x100, 0x90), Bytes(0x40, 0), 0);
        PE32 pe(p.dosya);
        auto s = startup_yerlesimi_dogrula(pe);
        TKONTROL(s.hata.empty() && !s.tls_var, "TLS yok → kabul");
        TKONTROL(s.ep_rva == 0x1000, "EP doğru");
    }
    // b) geçerli TLS + 1 callback
    {
        Bytes data(0x100, 0);
        const uint32_t image_base = 0x10000000u;
        uint32_t cb_va = image_base + 0x2000 + 0x80;
        memcpy(data.data() + 12, &cb_va, 4);
        uint32_t callback = image_base + 0x1080;
        memcpy(data.data() + 0x80, &callback, 4);
        uint32_t sifir = 0;
        memcpy(data.data() + 0x84, &sifir, 4);
        auto p = tier_a_pe_uret(false, Bytes(0x100, 0x90), data, 0, true);
        PE32 pe(p.dosya);
        auto s = startup_yerlesimi_dogrula(pe);
        TKONTROL(s.hata.empty(), "geçerli TLS kabul edilir");
        TKONTROL(s.tls_var && s.callbackler.size() == 1, "1 callback listelendi");
    }
    // c) callback == EP → RED
    {
        Bytes data(0x100, 0);
        const uint32_t image_base = 0x10000000u;
        uint32_t cb_va = image_base + 0x2000 + 0x80;
        memcpy(data.data() + 12, &cb_va, 4);
        uint32_t ep_va = image_base + 0x1000;
        memcpy(data.data() + 0x80, &ep_va, 4);
        uint32_t sifir = 0;
        memcpy(data.data() + 0x84, &sifir, 4);
        auto p = tier_a_pe_uret(false, Bytes(0x100, 0x90), data, 0, true);
        PE32 pe(p.dosya);
        auto s = startup_yerlesimi_dogrula(pe);
        TKONTROL(!s.hata.empty(), "callback==EP → belirsiz kontrol noktası");
    }
    // d) sonlandırılmamış dizge → RED
    {
        Bytes data(0x400, 0);
        const uint32_t image_base = 0x10000000u;
        uint32_t cb_va = image_base + 0x2000 + 0x80;
        memcpy(data.data() + 12, &cb_va, 4);
        for (size_t i = 0; i < 70; ++i) {
            uint32_t cb = image_base + 0x1080;
            memcpy(data.data() + 0x80 + i * 4, &cb, 4);
        }
        auto p = tier_a_pe_uret(false, Bytes(0x100, 0x90), data, 0, true);
        PE32 pe(p.dosya);
        auto s = startup_yerlesimi_dogrula(pe);
        TKONTROL(!s.hata.empty(), "sonlandırılmamış callback dizisi reddi");
    }
    // e) x64 TLS
    {
        Bytes data(0x100, 0);
        const uint64_t image_base = 0x140000000ull;
        uint64_t cb_va = image_base + 0x2000 + 0x80;
        memcpy(data.data() + 24, &cb_va, 8);
        uint64_t callback = image_base + 0x1080;
        memcpy(data.data() + 0x80, &callback, 8);
        uint64_t sifir = 0;
        memcpy(data.data() + 0x88, &sifir, 8);
        auto p = tier_a_pe_uret(true, Bytes(0x100, 0x90), data, 0, true);
        PE32 pe(p.dosya);
        auto s = startup_yerlesimi_dogrula(pe);
        TKONTROL(s.hata.empty(), "x64 TLS kabul edilir");
        TKONTROL(s.tls_var && s.callbackler.size() == 1, "x64: 1 callback");
    }
}

static void tier_a_tum_testler() {
    test_constant_stack();
    test_crc_layout();
    test_native_crc();
    test_vmp_profiler();
    test_startup_layout();
}

void tier_a_testleri() {
    printf("vmp-suite TIER-A test paketi\n");
    printf("==========================================\n");
    tier_a_tum_testler();
    printf("==========================================\n");
    printf("tier-a geçti: %d · kaldı: %d\n", gecen, kalan);
}
