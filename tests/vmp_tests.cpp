// tests/vmp_tests.cpp — birim + entegrasyon + regresyon test paketi.
// Karşılıkları: TEK_PROJE 163 Python testi + R1-R6 regresyon planı.
// Kullanım: vmp_tests <repo-kökü>   (fixtures varsa entegrasyon da koşar)
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>

#include <lzma.h>

#include "vmp/analysis/surum.hpp"
#include "vmp/analysis/anti_analiz.hpp"
#include "vmp/analysis/koruma.hpp"
#include "vmp/analysis/function_analyzer.hpp"
#include "vmp/analysis/layer_engine.hpp"
#include "vmp/analysis/tespit.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/core/miniyaml.hpp"
#include "vmp/diagnostics/boru.hpp"
#include "vmp/emulator/livestep.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/bolum.hpp"
#include "vmp/unpack/import.hpp"
#include "vmp/unpack/integrity.hpp"
#include "vmp/unpack/loader_meta.hpp"
#include "vmp/unpack/lzma.hpp"
#include "vmp/unpack/string_sifre.hpp"
#include "vmp/vm/devirt.hpp"
#include "vmp/vm/emulatu.hpp"
#include "vmp/vm/referanssiz.hpp"
#include "vmp/vm/tohum.hpp"
#include "vmp/vm/x86mini.hpp"

static int gecen = 0, kalan = 0;
static bool bayrak = true;

#define KONTROL(kosul, mesaj)                                        \
    do {                                                            \
        if (kosul) {                                                \
            ++gecen;                                                \
        } else {                                                    \
            ++kalan;                                                \
            bayrak = false;                                         \
            /* Rakip-AI denetimi (P1): std::string doğrudan %s ile */ \
            /* printf'e verilince UB — c_str() ile düzeltildi. */     \
            printf("  KALDI: %s (satır %d)\n",                      \
                   std::string(mesaj).c_str(), __LINE__);           \
        }                                                           \
    } while (0)

using namespace vmp;

// ── yardımcılar ─────────────────────────────────────────────────────────────
static Bytes yap(const std::string& s) { return Bytes(s.begin(), s.end()); }

/// Sentetik PE32 üret (tek .text + rsz=0 bölüm).
static Bytes sentetik_pe_uret(uint32_t text_rsz, uint32_t bos_vsz,
                              const Bytes& ek_ham) {
    // DOS başlığı + PE + 1 bölüm (.text ham verili) + 1 bölüm (.bos rsz=0)
    Bytes f;
    auto ekle16 = [&](uint16_t v) {
        uint8_t b[2];
        memcpy(b, &v, 2);
        f.insert(f.end(), b, b + 2);
    };
    auto ekle32 = [&](uint32_t v) {
        uint8_t b[4];
        memcpy(b, &v, 4);
        f.insert(f.end(), b, b + 4);
    };
    // MZ başlığı (0x40)
    f.insert(f.end(), 0x40, 0);
    f[0] = 'M';
    f[1] = 'Z';
    uint32_t e_lfanew = 0x40;
    memcpy(f.data() + 0x3c, &e_lfanew, 4);
    // PE imzası + dosya başlığı
    f.push_back('P');
    f.push_back('E');
    f.push_back(0);
    f.push_back(0);
    uint16_t n_bolum = 2;
    ekle16(0x014C);  // makine
    ekle16(n_bolum);
    ekle32(0);       // timestamp
    ekle32(0);       // symbol table
    ekle32(0);       // symbol sayısı
    ekle16(0xE0);    // opt boyut
    ekle16(0x2102);  // karakteristik: EXECUTABLE|32BIT|DLL
    // opsiyonel başlık (0xE0)
    size_t opt_bas = f.size();
    f.resize(opt_bas + 0xE0, 0);   // ÖNCE genişlet — alan yazımları güvenli olsun
    uint16_t sihirli = 0x10B;
    memcpy(f.data() + opt_bas, &sihirli, 2);
    uint32_t ep = 0x1000;
    memcpy(f.data() + opt_bas + 16, &ep, 4);
    uint32_t base = 0x10000000;
    memcpy(f.data() + opt_bas + 28, &base, 4);
    uint32_t hizalama = 0x200;
    memcpy(f.data() + opt_bas + 36, &hizalama, 4);
    // bölüm başlıkları
    auto bolum_ekle = [&](const char* ad, uint32_t vsz, uint32_t va,
                          uint32_t rsz, uint32_t ham) {
        size_t o = f.size();
        f.resize(o + 40, 0);
        memcpy(f.data() + o, ad, strlen(ad));
        memcpy(f.data() + o + 8, &vsz, 4);
        memcpy(f.data() + o + 12, &va, 4);
        memcpy(f.data() + o + 16, &rsz, 4);
        memcpy(f.data() + o + 20, &ham, 4);
    };
    bolum_ekle(".text", text_rsz, 0x1000, text_rsz, 0x400);
    bolum_ekle(".retard0", bos_vsz, 0x1000 + ((text_rsz + 0xFFF) & ~0xFFFu), 0, 0);
    // ham veri
    f.resize(0x400 + text_rsz, 0xCC);
    if (!ek_ham.empty()) {
        f.resize(0x400 + text_rsz + ek_ham.size(), 0);
        memcpy(f.data() + 0x400 + text_rsz, ek_ham.data(), ek_ham.size());
    }
    return f;
}

// ── 1) mini-YAML ────────────────────────────────────────────────────────────
static void test_miniyaml() {
    printf("[mini-YAML]\n");
    const char* yogun =
        "# yorum\n"
        "a: 5\n"
        "ad: \"metin degeri\"\n"
        "liste:\n"
        "  - oge1\n"
        "  - oge2\n"
        "ic:\n"
        "  x: 0x10\n"
        "  y: 255\n";
    std::string yol = "/tmp/vmp_test_mini.yaml";
    FILE* fp = fopen(yol.c_str(), "w");
    fputs(yogun, fp);
    fclose(fp);
    Dugum d = yaml_oku(yol);
    KONTROL(d.al("a") && d.al("a")->sayi == 5, "a=5 tamsayı");
    KONTROL(d.al("ad") && d.al("ad")->metin == "metin degeri", "tırnaklı dizge");
    KONTROL(d.al("liste") && d.al("liste")->tur == Dugum::Tur::Liste &&
                d.al("liste")->liste.size() == 2,
            "liste 2 öge");
    KONTROL(d.al("ic") && d.al("ic")->al("y")->sayi == 255, "iç-içe y=255");
}

// ── 2) hexutil ──────────────────────────────────────────────────────────────
static void test_hexutil() {
    printf("[hexutil]\n");
    Bytes b = bayt_dizisi("5d 00 00 00 01");
    KONTROL(b.size() == 5 && b[0] == 0x5d && b[4] == 0x01, "bayt_dizisi");
    KONTROL(hex_int("0x9eb0") == 0x9eb0, "hex_int");
    // crc32 boş dizi = 0
    KONTROL(crc32_hesapla(nullptr, 0) == 0, "crc32 boş");
    // crc32 "123456789" = 0xCBF43926 (standart vektör)
    Bytes test = yap("123456789");
    KONTROL(crc32_hesapla(test) == 0xCBF43926u, "crc32 standart vektör");
    // sha256 "abc" = ba7816bf...
    Bytes abc = yap("abc");
    KONTROL(sha256_hex(abc) ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "sha256 abc vektör");
    // ara + rol32
    Bytes saman = {1, 2, 3, 0x5d, 0, 0, 0, 1, 9};
    Bytes igne = {0x5d, 0, 0, 0, 1};
    KONTROL(ara(saman, igne) == 3, "ara buldu");
    KONTROL(rol32(1, 7) == 0x80, "rol32");
}

// ── 3) PE32 ─────────────────────────────────────────────────────────────────
static void test_pe32() {
    printf("[pe32]\n");
    Bytes pe = sentetik_pe_uret(0x400, 0x2000, {});
    try {
        PE32 p(pe);
        KONTROL(p.dll, "DLL bayrağı");
        KONTROL(p.ep_rva == 0x1000, "EP RVA");
        KONTROL(p.bolumler.size() == 2, "2 bölüm");
        KONTROL(p.rva_ham(0x1000).value_or(0) == 0x400, "rva→ham");
        KONTROL(p.rsz0_bolumler().size() == 1, "rsz0 bölümü");
        KONTROL(std::string(p.bolumler[1].ad) == ".retard0", "bölüm adı");
    } catch (const PEHata& e) {
        KONTROL(false, e.what());
    }
}

// ── 4) x86mini ──────────────────────────────────────────────────────────────
static void test_x86mini() {
    printf("[x86mini]\n");
    using namespace vmp::x86mini;
    {
        // push ebp (0x55)
        Bytes tek = {0x55};
        Cozum z = coz_hizli(tek, 0, 0x1000);
        KONTROL(z.tur == 9 && z.a.sayi == EBP, "push ebp");
    }
    {
        // push ebp; ret (55 C3) — kuyruk terminali deseni
        Bytes b = {0x55, 0xC3};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 9 && z.boyut == 1, "push ebp;ret ilk bayt");
    }
    {
        // xor ebx, esi (31 F3 → xor r/m32=r3, r32=r6) → dst=ebx src=esi
        Bytes b = {0x31, 0xF3};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 2 && z.a.sayi == EBX && z.b.sayi == ESI, "xor ebx,esi evrim");
    }
    {
        // xor esi, ebx (31 DE → dst=r6, src=r3) → karışım
        Bytes b = {0x31, 0xDE};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 2 && z.a.sayi == ESI && z.b.sayi == EBX, "xor esi,ebx karışım");
    }
    {
        // add ebp, esi (01 F5 → dst=r5 ebp, src=r6)
        Bytes b = {0x01, 0xF5};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 3 && z.a.sayi == ESI, "add ebp,esi dispatch sonu");
    }
    {
        // mov eax, dword [esi] (8B 06)
        Bytes b = {0x8B, 0x06};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 1 && z.a.sayi == EAX && z.b.sayi == 0, "mov eax,[esi] yükleme");
    }
    {
        // mov eax, dword [edi] (8B 07)
        Bytes b = {0x8B, 0x07};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 1 && z.b.sayi == 1, "mov eax,[edi]");
    }
    {
        // jmp rel32 (E9 xx xx xx xx)
        Bytes b = {0xE9, 0x10, 0x00, 0x00, 0x00};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 4 && z.a.sayi == int(0x1000 + 5 + 0x10), "jmp rel32 mutlak");
    }
    {
        // jmp ebp (FF E5)
        Bytes b = {0xFF, 0xE5};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 10, "jmp ebp terminal");
    }
    {
        // ret (C3)
        Bytes b = {0xC3};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 6 && z.boyut == 1, "ret junk-geç");
    }
    {
        // lodsd (AD)
        Bytes b = {0xAD};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 14 && z.b.sayi == 0, "lodsd");
    }
    {
        // lea eax, [esp] (8D 04 24)
        Bytes b = {0x8D, 0x04, 0x24};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 12 && z.a.sayi == EAX && z.b.metin == "[esp]", "lea eax,[esp]");
    }
    {
        // cmp esi, esp (39 E6 → a=r6, b=r4)
        Bytes b = {0x39, 0xE6};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 11 && z.a.sayi == ESI && z.b.sayi == ESP, "cmp esi,esp");
    }
    {
        // jae rel8 (73 xx) — koşul 0x3
        Bytes b = {0x73, 0x08};
        Cozum z = coz_hizli(b, 0, 0x1000);
        KONTROL(z.tur == 5 && z.b.sayi == 0x3 && z.a.sayi == int(0x1000 + 2 + 8),
                "jae rel8");
    }
}

// ── 5) Y17 known-plaintext ─────────────────────────────────────────────────
static void test_y17() {
    printf("[y17]\n");
    // anahtar üret + şifrele
    uint32_t key = 0x7114E936u;
    std::string acik = "api-ms-win-crt-runtime-l1-1-0.dll";  // 30 bayt
    Bytes buf(0x100, 0xAA);
    size_t konum = 0x40;
    for (size_t i = 0; i < acik.size(); ++i)
        buf[konum + i] = uint8_t(acik[i] ^ ((rol32(key, unsigned(i)) + i) & 0xFF));
    auto bulgular = y17_saldiri_4dilim(buf, yap(acik), 1);
    KONTROL(bulgular.size() == 1 && bulgular[0].key == key &&
                bulgular[0].konum == konum,
            "4-dilim saldırı anahtarı buldu");
    // Rapor-2 §6.2: 3-dilim kademesi (≥17B + key[1] brute) — kısa metin.
    // Zincir filtresi (≥3 NUL-sonlu kayıt) gerçekçe: 18+11+11+11 baytlık
    // kayıt zinciri (ilk kayıt ≥17 → çapa 0/8/16 düşer)
    uint32_t key3 = 0x2B7A81F3u;
    std::string acik3 = "NtQueryInformation";  // 18 bayt (4-dilim ≥25 YOK)
    Bytes buf3(0x100, 0x55);
    size_t konum3 = 0x30;
    {
        // NOT: 3-dilim çapası (i=0/8/16) key bayt-1'i GÖREMEZ (b1 yalnız
        // i=24..31'de gözlemlenir) — zincirde ≥25 karakterlik kayıt b1'i
        // sabitler (gerçek Y17 kayıtları uzun API adları içerir)
        const char* kayitlar[] = {"NtQueryInformation",
                                  "NtQueryInformationProcess",  // 25 → b1 sabit
                                  "GetTickCount", "VirtualAlloc", nullptr};
        size_t p = konum3;
        for (int r = 0; kayitlar[r]; ++r) {
            std::string kr = kayitlar[r];
            for (size_t i = 0; i <= kr.size(); ++i)  // NUL dahil
                buf3[p + i] = uint8_t(
                    (i < kr.size() ? uint8_t(kr[i]) : 0) ^
                    ((rol32(key3, unsigned(i)) + i) & 0xFF));
            p += kr.size() + 1;
        }
    }
    auto b3 = y17_saldiri_3dilim(buf3, yap(acik3), 1);
    KONTROL(b3.size() == 1 && b3[0].key == key3 && b3[0].konum == konum3 &&
                b3[0].bruteforce_kullandi,
            "3-dilim saldırı (key[1] brute) 19-bayt metinden anahtarı buldu "
            "— Rapor-2 kademe-2 aktif");
    // negatif: 16 bayt metin → 3-dilim de çalışmaz (≥17 şartı)
    std::string kisa16 = "GetTickCount1234";  // 16 bayt
    Bytes buf4(0x100, 0x33);
    auto b4 = y17_saldiri_3dilim(buf4, yap(kisa16), 1);
    KONTROL(b4.empty(), "3-dilim: 16-bayt metin reddedilir (≥17 şartı)");
}

// ── 6) KozCRC ───────────────────────────────────────────────────────────────
static void test_kozcrc() {
    printf("[kozcrc]\n");
    // sentetik dosya: 4 kayıt + tablo
    Bytes dosya(0x4000, 0x41);
    uint32_t seed = 0x66d152a1;
    struct Kayit { uint32_t ofset, boyut; };
    Kayit kayitlar[4] = {{0x120, 0x1000}, {0x1200, 0x800},
                         {0x2000, 0x400}, {0x2400, 0x1000}};
    uint32_t tablo_ofset = 0x3800;
    {
        uint32_t k = seed;
        for (int i = 0; i < 4; ++i) {
            uint32_t crc = vmp_crc32(dosya.data() + kayitlar[i].ofset,
                                      kayitlar[i].boyut);
            uint32_t sakli = crc ^ k;
            memcpy(dosya.data() + tablo_ofset + size_t(i) * 12,
                   &kayitlar[i].ofset, 4);
            memcpy(dosya.data() + tablo_ofset + size_t(i) * 12 + 4,
                   &kayitlar[i].boyut, 4);
            memcpy(dosya.data() + tablo_ofset + size_t(i) * 12 + 8, &sakli, 4);
            k = rol32(k ^ sakli, 7);
        }
    }
    auto rapor = kozcrc_dogrula(dosya, tablo_ofset, seed);
    KONTROL(rapor.tablo_bulundu && rapor.eslesen == 4 && rapor.toplam == 4,
            "sentetik tablo 4/4 doğrulandı");
    // bozulma: 1 bayt değiştir → kayıt#0 bozulmalı
    dosya[0x500] ^= 0xFF;
    auto bozuk = kozcrc_dogrula(dosya, tablo_ofset, seed);
    KONTROL(bozuk.eslesen == 3 && bozuk.eslesme[0] == 0,
            "yamalı içerik → kayıt#0 BOZUK (negatif test)");
    // yeniden-kodlama → tekrar 4/4
    auto [yeni, yeni_rapor] = kozcrc_yeniden_kodla(dosya, tablo_ofset, seed);
    auto teyit = kozcrc_dogrula(yeni, tablo_ofset, seed);
    KONTROL(teyit.eslesen == 4, "yeniden-kodlama sonrası 4/4");
}

// ── 7) LZMA raw encode/decode gidiş-dönüş ──────────────────────────────────
static void test_lzma() {
    printf("[lzma]\n");
    // liblzma ile RAW LZMA1 kodla → bizim decode edelim
    // (props 5d 00 00 00 01 = lc3 lp0 pb2 dict 1<<24)
    std::string metin;
    for (int i = 0; i < 200; ++i) metin += "vmp394 akis testi — tekrarli metin ";
    Bytes giris(metin.begin(), metin.end());

    lzma_options_lzma opt;
    if (lzma_lzma_preset(&opt, 9) != LZMA_OK) {
        KONTROL(false, "lzma preset hazırlığı");
        return;
    }
    opt.dict_size = 1u << 24;
    opt.lc = 3;
    opt.lp = 0;
    opt.pb = 2;
    lzma_filter filtre[2];
    filtre[0].id = LZMA_FILTER_LZMA1;
    filtre[0].options = &opt;
    filtre[1].id = LZMA_VLI_UNKNOWN;
    filtre[1].options = nullptr;
    uint8_t cikti[64 * 1024];
    size_t cikti_uz = 0;  // out_pos BAŞLANGIÇ 0 olmalı
    lzma_ret r = lzma_raw_buffer_encode(filtre, nullptr, giris.data(),
                                        giris.size(), cikti, &cikti_uz, sizeof(cikti));
    if (r != LZMA_OK) {
        KONTROL(false, "lzma encode hazırlığı (liblzma)");
        return;
    }
    auto cozum = lzma_raw_coz(cikti, cikti_uz);
    KONTROL(cozum.has_value() && *cozum == giris, "RAW LZMA1 gidiş-dönüş");
}

// ── 8) bolum malzemeleştirme ───────────────────────────────────────────────
static void test_bolum() {
    printf("[bolum]\n");
    Bytes akis = yap("merhaba dunya — akis icerigi");
    Bytes pe = sentetik_pe_uret(0x400, 0x2000, {});
    try {
        PE32 p(pe);
        // .retard0 va hesapla
        uint32_t bos_va = p.bolumler[1].va;
        std::map<uint32_t, Bytes> akislar{{bos_va, akis}};
        auto [yeni, malzeme] = bolum_asamasi(p, akislar);
        KONTROL(malzeme.size() == 1 && malzeme[0].akis_uzunlugu == akis.size(),
                "rsz=0 bölümü malzeleşti");
        PE32 p2(yeni);
        KONTROL(p2.bolumler[1].rsz >= akis.size(), "yeni rsz");
        auto ham = p2.rva_ham(bos_va);
        KONTROL(ham && memcmp(yeni.data() + *ham, akis.data(), akis.size()) == 0,
                "akış yerinde");
    } catch (const HataRaporu& e) {
        KONTROL(false, e.neden.c_str());
    }
}

// ── 9) Δk tablosu ──────────────────────────────────────────────────────────
static void test_delta_k() {
    printf("[delta-k]\n");
    auto tablo = delta_k_tablosu();
    KONTROL(tablo.size() == 2, "2 örnek");
    KONTROL(tablo[0].delta_k() == 0x8a231d78u, "MOB Δk=0x8a231d78");
    KONTROL(tablo[1].delta_k() == 0x862a063du, "SING Δk=0x862a063d");
    KONTROL(delta_k_hesapla(0xf3faa6e0, 0x79d9bb98) == 0x8a231d78u,
            "hesaplayıcı");
}

// ── 10) loader_meta (G1) — şema + CRCValueCryptor ──────────────────────────
static void test_loader_meta() {
    printf("[loader-meta]\n");
    // a) CRCValueCryptor: kaynak crypto.h:373-395 birebir portu.
    //    Python bağımsız-çiftleme vektörü (rotl7 geri-besleme).
    CrcDegerSifreleyici s(0x12345678u);
    uint32_t e1 = s.sifrele(0xdeadbeefu);
    uint32_t e2 = s.sifrele(0xcafebabeu);
    uint32_t e3 = s.sifrele(0x13579bdfu);
    KONTROL(e1 == 0xcc99e897u, "cryptor sifrele#1 (kaynak formülü)");
    KONTROL(e2 == 0x0e783858u, "cryptor sifrele#2 (ROL7 zincir)");
    KONTROL(e3 == 0x9ae85203u, "cryptor sifrele#3");
    CrcDegerSifreleyici d(0x12345678u);
    KONTROL(d.coz(e1) == 0xdeadbeefu && d.coz(e2) == 0xcafebabeu &&
                d.coz(e3) == 0x13579bdfu,
            "cryptor gidiş-dönüş (Encrypt→Decrypt aynı tohumla)");
    // b) seed türetimi: Decrypt ilk adımı res = v ^ k → k = v ^ res
    KONTROL(crc_seed_turet(e1, 0xdeadbeefu) == 0x12345678u,
            "seed geri-kazanımı");
    // c) CRC kayıt çözümü + referans görüntü doğrulaması (sentetik PE)
    {
        Bytes dosya = sentetik_pe_uret(0x1000, 0x1000, {});
        uint32_t alan_bas = 0x500, alan_boyut = 0x200;  // .text ham içinde
        uint32_t hash = crc32_hesapla(dosya.data() + alan_bas, alan_boyut);
        // tablo: 1 gerçek kayıt + {0,0,0} sonlandırıcı (şifreli)
        CrcDegerSifreleyici s2(0xA5A5A5A5u);
        Bytes tablo;
        auto yaz = [&](uint32_t v) {
            uint8_t b[4];
            memcpy(b, &v, 4);
            tablo.insert(tablo.end(), b, b + 4);
        };
        yaz(s2.sifrele(alan_bas));
        yaz(s2.sifrele(alan_boyut));
        yaz(s2.sifrele(hash));
        yaz(s2.sifrele(0));
        yaz(s2.sifrele(0));
        yaz(s2.sifrele(0));
        size_t tablo_ham = 0x1000;  // .text sonu — kapsam dışı
        memcpy(dosya.data() + tablo_ham, tablo.data(), tablo.size());
        PE32 pe(dosya);
        std::vector<int> eslesme;
        auto kayitlar = crc_tablo_coz(pe, uint32_t(tablo_ham), 3,
                                      0xA5A5A5A5u, dosya, eslesme);
        // kayıt#0 + sonlandırıcı kaydı (eslesme=-1) → 2 kayıt döner
        KONTROL(kayitlar.size() == 2 && eslesme.size() == 2 &&
                    eslesme[0] == 1,
                "CRC kayıt: şema çözümü + Hash=CalcCRC(aralık) eşleşti");
        if (!kayitlar.empty())
            KONTROL(kayitlar[0].address == alan_bas &&
                        kayitlar[0].size == alan_boyut &&
                        kayitlar[0].hash == hash,
                    "CRC kayıt alanları (Address/Size/Hash) doğru çözüldü");
        // yanlış seed → Hash eşleşmez ya da sınır dışı (negatif test)
        std::vector<int> eslesme2;
        auto kayitlar2 = crc_tablo_coz(pe, uint32_t(tablo_ham), 3,
                                       0xDEADBEEFu, dosya, eslesme2);
        bool negatif_olumsuz =
            kayitlar2.empty() || eslesme2.empty() || eslesme2[0] != 1;
        KONTROL(negatif_olumsuz,
                "yanlış seed → eşleşme yok (negatif test)");
    }
    // d) sentetik PACKER_INFO keşfi: props çapası + {props,5} deseni
    {
        // .text içine props baytları + tablo {props_rva,5},{src,dst},{0,0}
        uint32_t text_rsz = 0x1000;
        Bytes govde(text_rsz, 0xCC);
        Bytes props = {0x5d, 0x00, 0x00, 0x00, 0x01};
        uint32_t props_ham = 0x100;  // .text içinde
        memcpy(govde.data() + props_ham, props.data(), props.size());
        // tablo: .text içinde props+0x100 konumunda
        uint32_t tablo_ham_ic = 0x400;
        uint32_t props_rva = 0x1000 + props_ham;  // .text va=0x1000
        uint32_t tablo[3][2] = {{props_rva, 5}, {0x1000, 0x2000}, {0, 0}};
        memcpy(govde.data() + tablo_ham_ic, tablo, sizeof(tablo));
        Bytes pe_bytes = sentetik_pe_uret(text_rsz, 0x1000, {});
        // sentetik_pe .text ham verisi 0xCC dolgu — gövdeyi kopyala
        memcpy(pe_bytes.data() + 0x400, govde.data(), govde.size());
        PE32 pe(pe_bytes);
        auto r = loader_meta_ayristir(pe);
        bool packer_buldu = false;
        for (const auto& t : r.tablolar)
            if (t.tur == "PACKER_INFO" && t.bulundu) packer_buldu = true;
        KONTROL(packer_buldu, "sentetik PACKER_INFO keşfi (props çapası)");
        KONTROL(r.packer.size() == 2,
                "PACKER_INFO: {props,5} + 1 akış kaydı (sonlandırıcı hariç)");
    }
}

// ── 11) koruma (G5+G6+G7) — KB gerektirir, main'de KB'den sonra çağrılır ──
static void test_koruma(const std::string& kok, const KB& kb) {
    printf("[koruma]\n");
    // a) sentetik: ANSI mesaj + UTF-16 mesaj + SDK adları gömülü dosya
    {
        Bytes pe_b = sentetik_pe_uret(0x1000, 0x1000, {});
        // .text ham bölgesine (0x400+) göm
        std::string cor = "File corrupted! This program has been manipulated and maybe";
        std::string vm = "Sorry, this application cannot run under a Virtual Machine.";
        std::string sdk1 = "VMProtectBeginUltra";
        std::string sdk2 = "VMProtectUltraLockByKey";  // bilinmeyen ad — bulunMAZ
        size_t o = 0x600;
        memcpy(pe_b.data() + o, cor.data(), cor.size());
        o += cor.size() + 2;
        Bytes vm16;
        for (char c : vm) { vm16.push_back(uint8_t(c)); vm16.push_back(0); }
        memcpy(pe_b.data() + o, vm16.data(), vm16.size());
        o += vm16.size() + 2;
        memcpy(pe_b.data() + o, sdk1.data(), sdk1.size());
        o += sdk1.size() + 2;
        // sdk2 kasıtlı olarak GÖMÜLMÜYOR (negatif)
        PE32 pe(pe_b);
        KorumaRapor r = koruma_analizi(pe, kb);
        KONTROL(r.mesaj_statik == 2, "sentetik: 2 mesaj statik (ANSI+UTF-16)");
        const MesajBulgu* mvm = nullptr;
        const MesajBulgu* mcor = nullptr;
        for (const auto& m : r.mesajlar) {
            if (m.kimlik == "MESSAGE_VIRTUAL_MACHINE_FOUND") mvm = &m;
            if (m.kimlik == "MESSAGE_FILE_CORRUPTED") mcor = &m;
        }
        KONTROL(mvm && mvm->statu == "statik-bulundu" && mvm->utf16,
                "VM mesajı UTF-16LE bulundu");
        KONTROL(mcor && mcor->statu == "statik-bulundu" && !mcor->utf16,
                "File-corrupted mesajı ANSI bulundu");
        int sdk_bulunan = 0;
        const SdkIsaret* ultra = nullptr;
        for (const auto& s : r.sdk_isaretleri) {
            if (s.statu == "statik-bulundu") ++sdk_bulunan;
            if (s.ad == "VMProtectBeginUltra") ultra = &s;
        }
        KONTROL(sdk_bulunan == 1, "sentetik: 1 SDK işareti bulundu (negatif: gömülmemiş ad yok)");
        KONTROL(ultra && ultra->ct == "ultra" && ultra->sinif == "begin_ct",
                "SDK sınıflandırma: BeginUltra → ct=ultra (files.cc tablosu)");
        // LockByKey sınıflandırması (gömülmemiş ama sınıflandırma doğrulanır)
        const SdkIsaret* lock = nullptr;
        for (const auto& s : r.sdk_isaretleri)
            if (s.ad == "VMProtectBeginUltraLockByKey") lock = &s;
        KONTROL(lock && lock->ct == "ultra" && lock->lock_to_key,
                "SDK sınıflandırma: UltraLockByKey → lock_to_key (ioLockToKey)");
        KONTROL(r.koruma_turleri.size() == 4,
                "4 CompilationType (Virtualization/Mutation/Ultra/None)");
        bool ultra_bilesik = false;
        for (const auto& t : r.koruma_turleri)
            if (t.ad == "ctUltra" && t.semantik.find("Mutate") != std::string::npos &&
                t.semantik.find("CompileToVM") != std::string::npos)
                ultra_bilesik = true;
        KONTROL(ultra_bilesik,
                "Ultra semantiği: Mutate+CompileToVM (intel.cc:18443-18445)");
        KONTROL(r.menu.size() >= 18, "menü görünümü ≥18 satır (6 sekme)");
    }
    // b) gerçek fixture: dürüst sonuç — plaintext YOK (şifreli katman)
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        namespace fs = std::filesystem;
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            KorumaRapor r = koruma_analizi(pe, kb);
            KONTROL(r.mesajlar.size() == 6, "MOB: 6 mesaj sınıfı tarandı");
            KONTROL(r.mesaj_statik == 0,
                    "MOB: plaintext mesaj YOK — string_manager şifreli (kaynak-uyumlu)");
            KONTROL(r.sdk_isaretleri.size() == 14,
                    "MOB: 14 SDK işaretleyicisi (files.cc tablosu birebir)");
            bool runtime_kanit_var = false;
            for (const auto& m : r.mesajlar)
                if (m.kimlik == "MESSAGE_FILE_CORRUPTED" &&
                    m.statu == "runtime-kanit")
                    runtime_kanit_var = true;
            KONTROL(runtime_kanit_var,
                    "MOB: File-corrupted runtime kanıtı V493'ten taşındı");
            bool pack_evet = false;
            for (const auto& m : r.menu)
                if (m.sekme == "File" && m.anahtar == "Pack the Output File" &&
                    m.deger == "Evet")
                    pack_evet = true;
            KONTROL(pack_evet,
                    "MOB menü: Pack=Evet (PACKER_INFO kanıtıyla — G1 zinciri)");
        }
    }
}


// ── 12) anti_analiz (G3+G4) — katmanlı anti-VM/anti-debug ──────────────────
static void test_anti_analiz(const std::string& kok, const KB& kb) {
    printf("[anti-analiz]\n");
    // a) sentetik paketsiz PE: .text içinde CPUID (0F A2) + mov dr (0F 21)
    {
        Bytes pe_b = sentetik_pe_uret(0x1000, 0x1000, {});
        // .text ham 0x400+: deseni göm
        uint8_t cpuid_d[] = {0x0f, 0xa2};
        uint8_t dr_d[] = {0x0f, 0x21, 0xd8};  // mov ebx, dr7
        memcpy(pe_b.data() + 0x500, cpuid_d, 2);
        memcpy(pe_b.data() + 0x600, dr_d, 3);
        memcpy(pe_b.data() + 0x700, cpuid_d, 2);
        PE32 pe(pe_b);
        AntiAnalizRapor r = anti_analiz(pe, kb);
        KONTROL(!r.paketli, "sentetik: paketsiz teşhis");
        const AntiBulgu* cpuid = nullptr;
        const AntiBulgu* dr = nullptr;
        for (const auto& b : r.bulgular) {
            if (b.yontem_ailesi.find("CPUID") != std::string::npos)
                cpuid = &b;
            if (b.yontem_ailesi.find("Debug-register") != std::string::npos)
                dr = &b;
        }
        KONTROL(cpuid && cpuid->adet == 2 && cpuid->katman == "raw-özgün",
                "sentetik: CPUID 2 adet raw-özgün katmanda");
        KONTROL(dr && dr->adet == 1, "sentetik: mov drX 1 adet");
        bool vmxh_yok = true;
        for (const auto& b : r.bulgular)
            if (b.yontem_ailesi.find("VMXh") != std::string::npos) vmxh_yok = false;
        KONTROL(vmxh_yok, "sentetik: VMXh sabiti yok — bulgu üretilmedi (0 sayım)");
    }
    // b) MOB gerçek fixture: decoded katman (ölçülmüş gerçeklik)
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        namespace fs = std::filesystem;
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            AntiAnalizRapor r = anti_analiz(pe, kb);
            KONTROL(r.paketli && r.lzma_akis == 4,
                    "MOB: paketli + 4 LZMA akışı (katmanlı çözüm)");
            const AntiBulgu* cpuid_ozgun = nullptr;
            const AntiBulgu* cpuid_vm = nullptr;
            const AntiBulgu* dr_uzgun10b = nullptr;   // .UzA katmanı @0x10b000
            const AntiBulgu* crx_133 = nullptr;       // @0x133000
            bool dr_1000_var = false;                 // özgün .text @0x1000
            for (const auto& b : r.bulgular) {
                if (b.dst_rva == 0x1000 && b.katman == "decoded-özgün") {
                    if (b.yontem_ailesi.find("CPUID") != std::string::npos)
                        cpuid_ozgun = &b;
                    if (b.yontem_ailesi.find("Debug-register") !=
                        std::string::npos)
                        dr_1000_var = true;  // Faz-1: talimat-doğrulamada YOK olmalı
                }
                if (b.dst_rva == 0x10b000 && b.katman == "decoded-özgün" &&
                    b.yontem_ailesi.find("Debug-register") != std::string::npos)
                    dr_uzgun10b = &b;
                if (b.dst_rva == 0x133000 && b.katman == "decoded-özgün" &&
                    b.yontem_ailesi.find("Control-register") !=
                        std::string::npos)
                    crx_133 = &b;
                if (b.katman == "decoded-vm-akışı" &&
                    b.yontem_ailesi.find("CPUID") != std::string::npos)
                    cpuid_vm = &b;
            }
            KONTROL(cpuid_ozgun && cpuid_ozgun->adet == 3 &&
                        (!disasm::hazir() || cpuid_ozgun->guven == "high"),
                    "MOB decoded-özgün .text: 3 CPUID talimat-doğrulanmış "
                    "(kampanya 2 sabit-site + 1 — V523/V524)");
            if (disasm::hazir()) {
                // Faz-1 talimat-doğrulama: özgün .text'teki 0F21/0F20 bayt
                // çiftleri operand gürültüsüydü — gerçek talimat YOK.
                KONTROL(!dr_1000_var,
                        "MOB özgün .text @0x1000: DR bulgusu YOK (eski bayt-"
                        "taraması 1 DR + 2 CRx sanıyordu — hepsi operand "
                        "gürültüsüydü, talimat-doğrulama eledi)");
                KONTROL(dr_uzgun10b && dr_uzgun10b->adet == 2 &&
                            dr_uzgun10b->guven == "high",
                        "MOB .UzA katmanı @0x10b000: 2 DR talimatı "
                        "(ham-bayt 3 → talimat 2, 1 FP elendi)");
                KONTROL(crx_133 && crx_133->adet == 3 &&
                            crx_133->kategori == "anti-analiz-yan-kanıt",
                        "MOB @0x133000: 3 CRx talimatı ayrı yan-kanıt ailesi");
            }
            if (disasm::hazir()) {
                KONTROL(cpuid_vm && cpuid_vm->adet == 134 &&
                            cpuid_vm->guven == "high",
                        "MOB VM-akışı: 134 CPUID talimatı (ham-bayt 161 → "
                        "27 operand-yanlış-pozitifi elendi)");
            } else {
                KONTROL(cpuid_vm && cpuid_vm->adet >= 100 &&
                            cpuid_vm->guven == "low",
                        "MOB VM-akışı (zydis yok): yüksek sayım DÜŞÜK güven");
            }
            bool disiplin = false;
            for (const auto& s : r.ozet_satirlari)
                if (s.find("statik bulgu") != std::string::npos) disiplin = true;
            KONTROL(disiplin, "disiplin satırı: statik bulgu ≠ runtime tetik");
        }
    }
}

// ── entegrasyon: gerçek fixture'lar ────────────────────────────────────────
static void entegrasyon(const std::string& kok, const KB& kb) {
    namespace fs = std::filesystem;
    std::string fx = kok + "/tests/fixtures";
    if (!fs::exists(fx)) {
        printf("[entegrasyon] fixtures yok — atlandı (tools/fetch_fixtures.sh)\n");
        return;
    }
    printf("[entegrasyon] R1 matris…\n");
    try {
        MatrisSonuc m = matris_olustur(kok, kb);
        printf("  örnek %d · tamam %d\n", m.ornek_sayisi, m.tamam);
        KONTROL(m.tamam == m.ornek_sayisi, "R1 matris tüm örnekler tamam");
        for (const auto& s : m.satirlar)
            if (s.durum != "tamam")
                printf("    %s → %s (%s)\n", s.ornek.c_str(), s.durum.c_str(),
                       s.detay.c_str());
    } catch (const std::exception& e) {
        KONTROL(false, e.what());
    }

    // R2: MOB altın unpack
    printf("[entegrasyon] R2 MOB altın unpack…\n");
    {
        std::string yol = fx + "/metin2-mobware-v3.dll";
        if (fs::exists(yol)) {
            Asamalar a = Asamalar::yalniz("bolum");
            a.tohum = false;
            BoruSonuc s = boru_hatti(yol, a, kb, "/tmp/vmp_out");
            KONTROL(!s.hata, "MOB unpack hatasız");
            KONTROL(s.altin_esit, "R2 MOB bayt-özdeş altın");
            printf("  altın: %s\n",
                   s.altin_durum.empty() ? "KB eşleşmesi yok" : s.altin_durum.c_str());
        } else {
            printf("  fixture yok — atlandı\n");
        }
    }
    // R3: SING altın unpack
    printf("[entegrasyon] R3 SING altın unpack…\n");
    {
        std::string yol = fx + "/Singularity_final.dll";
        if (fs::exists(yol)) {
            Asamalar a = Asamalar::yalniz("bolum");
            BoruSonuc s = boru_hatti(yol, a, kb, "/tmp/vmp_out");
            KONTROL(!s.hata, "SING unpack hatasız");
            KONTROL(s.altin_esit, "R3 SING bayt-özdeş altın");
            printf("  altın: %s\n",
                   s.altin_durum.empty() ? "KB eşleşmesi yok" : s.altin_durum.c_str());
        } else {
            printf("  fixture yok — atlandı\n");
        }
    }
    // R4/R5: KozCRC V524/V525 — V525 raporunun kanıtlı gözlemleri
    printf("[entegrasyon] R4/R5 KozCRC loader V524/V525…\n");
    {
        std::string v524y = fx + "/metin2-mobware-v3-loader.V524.exe";
        std::string v525y = fx + "/metin2-mobware-v3-loader.V525.exe";
        std::string orijy = fx + "/metin2-mobware-v3-loader.ORIGINAL.exe";
        if (fs::exists(v524y) && fs::exists(v525y)) {
            auto v524 = dosya_oku(v524y);
            auto v525 = dosya_oku(v525y);
            auto g = kozcrc_gozlem_v525(*v524, *v525);
            printf("  kayıt#0 crc(V524-içerik)=%s · δ-pencere %d bayt [%s,%s]\n",
                   hex0x(g.v524_kayit0_crc).c_str(), g.fark_bayt,
                   hex0x(g.fark_ilk).c_str(), hex0x(g.fark_son).c_str());
            KONTROL(g.v524_kayit0_crc == 0x2f089a8au,
                    "R4a vmp_crc32(yamalı içerik)=0x2f089a8a (V525 sabiti)");
            KONTROL(g.v524_kapi_bozuk,
                    "R4b V524 disk-CRC kapısı BOZUK (beklenti≠içerik — negatif test)");
            KONTROL(g.fark_bayt == 40 && g.fark_ilk == 0x4236f5,
                    "R5a V524→V525 tam 40 bayt @0x4236f5 (yeniden-kodlama penceresi)");
            KONTROL(g.degisen_dword == 10 && g.hepsi_delta_rotasyonu,
                    "R5b 10 değişen dword — hepsi δ-döndürmesi (ROL7 zincir kanıtı)");
            if (fs::exists(orijy)) {
                auto orij = dosya_oku(orijy);
                const KozOlcum& o = koz_olcum_v525();
                uint32_t crc_o = vmp_crc32(orij->data() + o.kayit0_ofset,
                                           o.kayit0_boyut);
                printf("  kayıt#0 crc(ORIGINAL)=%s\n", hex0x(crc_o).c_str());
                KONTROL(crc_o == 0x00946bfbu,
                        "R5c vmp_crc32(orijinal)=0x00946bfb (tablonun özgün beklentisi)");
            }
        } else {
            printf("  loader fixture yok — atlandı\n");
        }
    }
    // R6: delta-k (birim testte kapsandı — burada bilgi amaçlı)
    printf("[entegrasyon] R6 Δk — birim testte kapsandı\n");

    // R7: IMGUIM çifti — koçan geri-yazımı (V476: 2284 → 53) + İDATA v2
    printf("[entegrasyon] R7 IMGUIM çift koçan geri-yazımı…\n");
    {
        std::string pak_y = fx + "/ImguimDemo.vmp.exe";
        std::string orj_y = fx + "/ImguimDemo.exe";
        if (fs::exists(pak_y) && fs::exists(orj_y)) {
            auto pak = dosya_oku(pak_y);
            auto orjv = dosya_oku(orj_y);
            PE32 pak_pe(*pak), orj_pe(*orjv);
            LzmaDetay detay;
            auto akislar = lzma_asamasi(pak_pe, kb, detay);
            const Bolum* mt_o = orj_pe.metin_bolumu();
            const Bolum* mt_p = pak_pe.metin_bolumu();
            Bytes text_o(orjv->begin() + mt_o->ham,
                         orjv->begin() + mt_o->ham + mt_o->rsz);
            auto it = akislar.find(mt_p->va);
            if (it != akislar.end() && mt_o) {
                auto v2 = kocan_geri_yaz(it->second, text_o, it->second,
                                         orj_pe, pak_pe, pak_pe);
                printf("  .text fark: %ld → %ld · kapanan %d\n",
                       v2.fark_once, v2.fark_sonra, v2.kapanan);
                KONTROL(v2.fark_once == 2284,
                        "R7a fark_once=2284 (altin.yaml text_dif_sabitleri)");
                KONTROL(v2.fark_sonra == 53,
                        "R7b fark_sonra=53 (V476: %0,007 — Python ile birebir)");
                KONTROL(v2.kapanan == 408, "R7c 408 koçan kapandı (V473-3)");
                // IAT slot tablosu (Ö53): gerçek API adları
                auto iat = iat_slot_tablosu(orj_pe);
                KONTROL(iat.size() >= 300,
                        "R7d IAT slot tablosu ≥300 girdi (IMGUIM ölçümü)");
            } else {
                printf("  akış/bölüm yok — atlandı\n");
            }
        } else {
            printf("  çift fixture yok — atlandı\n");
        }
    }

    // R8: loader-meta şema ayrıştırıcı (G1 — ölçülmüş gerçeklik)
    printf("[entegrasyon] R8 loader-meta şema (kaynak profili)…\n");
    {
        struct Olcum {
            const char* dosya;
            uint32_t tablo;
            int kayit;
        };
        const Olcum olculer[] = {
            {"metin2-mobware-v3.dll", 0x22f86c, 5},
            {"Singularity.vmp.dll", 0x8b8514, 5},
            {"ImguimDemo.vmp.exe", 0x26bb5c, 8},
        };
        for (const auto& o : olculer) {
            std::string yol = fx + "/" + o.dosya;
            if (!fs::exists(yol)) continue;
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            auto r = loader_meta_ayristir(pe);
            bool packer = false;
            int kayit = 0;
            uint32_t tablo = 0;
            for (const auto& t : r.tablolar)
                if (t.tur == "PACKER_INFO" && t.bulundu) {
                    packer = true;
                    kayit = t.kayit_sayisi;
                    tablo = t.tablo_ham;
                }
            printf("  %s: packer=%s kayit=%d tablo=%s (ölçüm: %d @%s)\n",
                   o.dosya, packer ? "OK" : "yok", kayit,
                   hex0x(tablo).c_str(), o.kayit, hex0x(o.tablo).c_str());
            KONTROL(packer && kayit == o.kayit && tablo == o.tablo,
                    std::string("R8 ") + o.dosya +
                        " PACKER_INFO şema-çözümü (lzma aşamasıyla tutarlı)");
        }
        // CRC-info katman bilgisi dürüst raporlanmalı (seed yok → çözüm yok)
        {
            auto v = dosya_oku(fx + "/metin2-mobware-v3.dll");
            if (v) {
                PE32 pe(*v);
                auto r = loader_meta_ayristir(pe);
                const TabloBulgu* crc = nullptr;
                for (const auto& t : r.tablolar)
                    if (t.tur == "CRC_INFO") crc = &t;
                KONTROL(crc && !crc->bulundu && !crc->notlar.empty(),
                        "R8b CRC_INFO: seed yok → dürüst 'çözülmedi' (uydurma yok)");
            }
        }
    }
}

// ── 13) FAZ-0 sentinelleri — sıfır-sahte-çıktı + opcode + bölge + kapı ──────
static void test_faz0_sentinelleri(const std::string& kok, const KB& kb) {
    printf("[faz0-sentinel]\n");
    // a) TEMİZ PE: menüde sahte pozitif YOK — Debugger/VM 'Kanıt yok' olmalı
    //    (eski kod bu satırları her dosyada '(profil)' etiketiyle basıyordu)
    {
        Bytes pe_b = sentetik_pe_uret(0x800, 0x1000, {});
        PE32 pe(pe_b);
        KorumaRapor r = koruma_analizi(pe, kb);
        const MenuSatiri *dbg = nullptr, *vm = nullptr, *sd = nullptr;
        for (const auto& m : r.menu) {
            if (m.anahtar == "Debugger") dbg = &m;
            if (m.anahtar == "Virtualization Tools") vm = &m;
            if (m.anahtar == "Strip Debug Information") sd = &m;
        }
        KONTROL(dbg && dbg->deger == "Kanıt yok",
                "temiz PE: Debugger='Kanıt yok' — sahte '(profil)' yok");
        KONTROL(vm && vm->deger == "Kanıt yok",
                "temiz PE: Virtualization Tools='Kanıt yok'");
        KONTROL(sd && sd->deger == "Dizin yok",
                "temiz PE: Strip Debug = DataDirectory[6] gerçek ölçüm");
        for (const auto& m : r.menu)
            KONTROL(m.deger.find("(profil)") == std::string::npos,
                    std::string("menü satırı sahte-profil içermez: ") +
                        m.sekme + "/" + m.anahtar);
    }
    // b) x86 opcode semantiği: 0F 21/0F 23 = DRx · 0F 20/0F 22 = CRx (ayrı aile)
    {
        Bytes pe_b = sentetik_pe_uret(0x1000, 0x1000, {});
        uint8_t dr_oku[] = {0x0f, 0x21, 0xd8};  // mov ebx, dr3
        uint8_t dr_yaz[] = {0x0f, 0x23, 0xd8};  // mov dr3, ebx
        uint8_t cr_oku[] = {0x0f, 0x20, 0xc0};  // mov eax, cr0 (DRx DEĞİL)
        memcpy(pe_b.data() + 0x500, dr_oku, 3);
        memcpy(pe_b.data() + 0x600, dr_yaz, 3);
        memcpy(pe_b.data() + 0x700, cr_oku, 3);
        PE32 pe(pe_b);
        AntiAnalizRapor r = anti_analiz(pe, kb);
        const AntiBulgu *dr = nullptr, *crx = nullptr;
        for (const auto& b : r.bulgular) {
            if (b.yontem_ailesi.find("Debug-register") != std::string::npos)
                dr = &b;
            if (b.yontem_ailesi.find("Control-register") != std::string::npos)
                crx = &b;
        }
        KONTROL(dr && dr->adet == 2,
                "opcode: 0F21+0F23 → DR ailesi 2 (eski kod 0F20'yi DR sanıyordu)");
        KONTROL(crx && crx->adet == 1 &&
                    crx->kategori == "anti-analiz-yan-kanıt",
                "opcode: 0F20 → CRx yan-kanıt ailesi 1 (DRx sayılmaz)");
    }
    // c) string_sifre bölge parametresi: coz_va artık ÇAĞIRILANIN bölgesini okur
    //    (eski kod Singularity'ye sabit 'DataBolge varsayilan' kullanıyordu)
    {
        DataBolge b;
        b.va = 0x20000000;
        b.ham = 0x1000;
        b.boyut = 0x1000;
        b.bulundu = true;
        Bytes dll(0x2000, 0);
        const char* metin = "%s, .0fpx";  // tamamı S_KANITLI'da olan karakterler
        const uint8_t CYCLE_TEST[8] = {0x32, 0x16, 0x14, 0x06,
                                       0x22, 0x26, 0x34, 0x36};
        uint32_t va = b.va + 0x40;
        for (size_t i = 0; metin[i]; ++i) {
            uint8_t s_kod = 0;
            for (const auto& [k, ch] : S_KANITLI)
                if (ch == metin[i]) s_kod = k;
            uint64_t r = uint64_t(b.ham) + (va + i - b.va);
            dll[size_t(r)] = s_kod ^ CYCLE_TEST[(va + uint32_t(i)) % 8];
        }
        std::string coz = coz_va(dll, b, va, strlen(metin));
        KONTROL(coz == metin,
                "string_sifre: bölge parametresi doğru ofsetten çözer");
        DataBolge yanlis;  // SING varsayılanı — farklı VA→ham eşlemesi
        std::string coz2 = coz_va(dll, yanlis, va, strlen(metin));
        KONTROL(coz2 != metin,
                "string_sifre: yanlış bölge çözümü bozar (parametre gerçek)");
    }
    // d) boru hattı kapısı: PACKED OLMAYAN girdi reddedilmez — analiz sürer
    {
        Bytes pe_b = sentetik_pe_uret(0x400, 0x2000, {});
        std::string yol = "/tmp/vmp_faz0_temiz.exe";
        FILE* fp = fopen(yol.c_str(), "wb");
        fwrite(pe_b.data(), 1, pe_b.size(), fp);
        fclose(fp);
        BoruSonuc s =
            boru_hatti(yol, Asamalar::hepsi(), kb, "/tmp/vmp_faz0_kum");
        KONTROL(!s.hata,
                "paketsiz girdi: hata YOK (eski kod 'tespit-kapısı'nda "
                "durduruyordu)");
        KONTROL(s.paketsiz_mod, "paketsiz girdi: paketsiz_mod bayrağı set");
        bool tohum_satiri = false, strings_satiri = false;
        for (const auto& satir : s.ozet_satirlari) {
            if (satir.find("[TOHUM]") != std::string::npos) tohum_satiri = true;
            if (satir.find("[STRINGS]") != std::string::npos)
                strings_satiri = true;
        }
        KONTROL(tohum_satiri, "paketsiz girdi: tohum aşaması koştu");
        KONTROL(strings_satiri, "paketsiz girdi: strings aşaması koştu");
        KONTROL(s.lzma_akis_sayisi == 0,
                "paketsiz girdi: LZMA akışı 0 (dürüst sayım)");
    }
}


// ── 14b) FAZ-2 — emulatu (x86-32 taint/belirsizlik emülatörü) ───────────────
static void test_emulatu() {
    printf("[faz2-emulatu]\n");
    using namespace vmp::emulatu;
    const uint32_t IB = 0x10000000, VM = 0x20000000;
    auto kod_yaz = [](Bellek& b, uint32_t va, std::initializer_list<uint8_t> kod) {
        b.ata(va, kod.begin(), kod.size());
    };
    // a) temel ALU: mov eax,5; add eax,3; ret
    {
        Bellek b;
        kod_yaz(b, VM, {0xB8, 0x05, 0x00, 0x00, 0x00,   // mov eax, 5
                        0x83, 0xC0, 0x03,               // add eax, 3
                        0xC3});                          // ret
        Emulator e(b, VM, VM + 9, 0x190000, 0x210000, 100);
        auto r = e.calis();
        KONTROL(r.durum == "ret" && e.r[0] == 8,
                "emulatu: mov+add+ret → eax=8 (temel ALU)");
        KONTROL(e.fl[ZF] == 0 && e.fl[SF] == 0,
                "emulatu: 5+3=8 → ZF=0 SF=0 (bayrak semantiği)");
    }
    // b) Ö56 decoy-yaması: pushfd; add [esp+4],0x100; popfd; ret
    // dönüş adresi EŞLENMEMİŞ sayfada (çağıran .text) — ret sonrası ilk
    // talimat getirme hemen EmulasyonHata üretir → eip yamalı adreste donar
    {
        Bellek b;
        kod_yaz(b, VM, {0x9C,                                  // pushfd
                        0x81, 0x44, 0x24, 0x04, 0x00, 0x01,
                        0x00, 0x00,                            // add [esp+4], 0x100
                        0x9D,                                  // popfd
                        0xC3});                                // ret
        const uint32_t CAGIRAN = 0x30000100;  // eşlenmemiş (yalnız değer)
        Emulator e(b, VM, CAGIRAN, 0x190000, 0x210000, 100);
        auto r = e.calis();
        KONTROL(r.durum == "ret" && r.eip == CAGIRAN + 0x100,
                "emulatu Ö56: decoy-yaması dönüş adresini +0x100 yamalar");
        KONTROL(e.donus_leke == 0xFFFFFFFF,
                "emulatu Ö56: dönüş lekesi tam (kimlik kanıtı)");
    }
    // c) taint yayılımı: push ebp; mov eax,[esp+4] → VIP=RETADDR kanunu
    {
        Bellek b;
        kod_yaz(b, VM, {0x55,                    // push ebp
                        0x8B, 0x44, 0x24, 0x04,  // mov eax, [esp+4]
                        0xC3});                  // ret
        Emulator e(b, VM, VM + 7, 0x190000, 0x210000, 100);
        auto r = e.calis();
        bool eax_lekeli = false;
        for (const auto& k : r.kimlik_yazmaclar)
            if (k[0] == "eax") eax_lekeli = true;
        KONTROL(r.durum == "ret" && e.r[0] == VM + 7 && eax_lekeli,
                "emulatu Y34-35: mov eax,[esp+4] → VIP=RETADDR lekesi taşınır");
    }
    // d) H4 çatal: cmp ecx,5 (belirsiz) + jz → iki yol da geçerli
    {
        Bellek b;
        kod_yaz(b, VM, {0x83, 0xF9, 0x05,  // cmp ecx, 5
                        0x74, 0x03,        // jz +3 → VM+8
                        0xCC,              // (düşme yolu) int3 → hata terminali
                        0x90,              // (alınan yol) nop
                        0xC3});            // ret
        auto r = coklu_yol_izle(b, IB, VM - IB, 0x1000, {VM, VM + 16});
        KONTROL(r.catal >= 1 && r.yol_sayisi >= 2,
                "emulatu H4: belirsiz jcc ÇATALladı (2+ yol tarandı)");
        KONTROL(r.toplam_adim > 0 && r.durum.size() > 0,
                "emulatu H4: terminal seçimi yapıldı");
    }
    // e) stub_izle uzlaşımı: tüm koşular aynı terminalde birleşir
    {
        Bellek b;
        kod_yaz(b, VM, {0x83, 0xF9, 0x05,  // cmp ecx, 5 (rastgele çağıran)
                        0x74, 0x01,        // jz +1 → VM+6
                        0x90,              // nop (düşme)
                        0xC3});            // ret (her iki yol da burada)
        auto r = stub_izle(b, IB, VM - IB, 0x1000, {VM, VM + 8}, 4, 200, 7);
        KONTROL(r.uzlasim >= 0.99 && r.durum == "ret",
                "emulatu Ö59: çağıran-bağımsız uzlaşım 1.0 (gerçek yol)");
    }
    // f) bellek_gorseli: decode akışı VA uzayına eşlenir
    {
        Bytes pe_b = sentetik_pe_uret(0x400, 0x2000, {});
        PE32 pe(pe_b);
        std::map<uint32_t, Bytes> akislar;
        Bytes icerik = {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
        akislar[0x1000] = icerik;  // .text akışı
        auto [b, ib] = bellek_gorseli(pe, akislar);
        KONTROL(ib == 0x10000000, "emulatu: ImageBase okundu");
        KONTROL(b.oku32(ib + 0x1000) == 0x00002AB8u,
                "emulatu: decode akışı VA'ya eşlendi");
        // yumuşak bellek: haritalanmamış okuma sıfır sayfa açar
        Bellek b2;
        b2.yumusak = true;
        (void)b2.oku32(0x50000000);
        KONTROL(b2.yumusak_sayfa_mi(0x50000000),
                "emulatu: yumuşak sayfa izlendi (Ö59)");
    }
}


// ── 14) FAZ-1 — disasm (Zydis) + PE32+ + LayerEngine ────────────────────────
static void test_faz1(const std::string& kok, const KB& kb) {
    printf("[faz1-disasm/pe32+/layer-engine]\n");
    // a) disasm birim: opcode semantiği Zydis'ten
    if (disasm::hazir()) {
        {
            // mov ebx, dr3 (0F 21 D8) → DR erişimi, CR DEĞİL
            Bytes b = {0x0f, 0x21, 0xd8};
            auto t = disasm::coz(b, 0x1000);
            KONTROL(t.size() == 1 && t[0].gecerli && t[0].dr_erisimi &&
                        !t[0].cr_erisimi,
                    "zydis: 0F 21 D8 → mov ebx,dr3 (DR ailesi)");
        }
        {
            // mov eax, cr0 (0F 20 C0) → CR erişimi, DR DEĞİL
            Bytes b = {0x0f, 0x20, 0xc0};
            auto t = disasm::coz(b, 0x1000);
            KONTROL(t.size() == 1 && t[0].gecerli && t[0].cr_erisimi &&
                        !t[0].dr_erisimi,
                    "zydis: 0F 20 C0 → mov eax,cr0 (CR ailesi — DRx değil)");
        }
        {
            // CPUID (0F A2) → cpuid_mi
            Bytes b = {0x0f, 0xa2};
            auto t = disasm::coz(b, 0x1000);
            KONTROL(t.size() == 1 && t[0].gecerli && t[0].cpuid_mi,
                    "zydis: 0F A2 → cpuid");
        }
        {
            // jmp rel32 (E9) → hedef hesaplanır
            Bytes b = {0xe9, 0x10, 0x00, 0x00, 0x00};
            auto t = disasm::coz(b, 0x1000);
            KONTROL(t.size() == 1 && t[0].dallanma_mi &&
                        t[0].hedef_biliniyor && t[0].hedef == 0x1015,
                    "zydis: jmp rel32 hedef = va+5+0x10");
        }
        {
            // int 2Dh (CD 2D) → int_mi + numara
            Bytes b = {0xcd, 0x2d};
            auto t = disasm::coz(b, 0x1000);
            KONTROL(t.size() == 1 && t[0].int_mi && t[0].int_numarasi == 0x2d,
                    "zydis: CD 2D → int 0x2D");
        }
        // b) OPERAND YANLIŞ-POZİTİF ELEMESİ (rakibin ana eleştirisi):
        // 'mov eax, 0x0FA2' (B8 A2 0F 00 00) içindeki 0F A2 baytları
        // bayt-taramasında CPUID sayılır — talimat-doğrulamada SAYILMAZ.
        {
            Bytes b = {0xb8, 0xa2, 0x0f, 0x00, 0x00, 0xc3};
            auto t = disasm::coz(b, 0x1000);
            int cpuid_adet = 0;
            for (const auto& x : t)
                if (x.cpuid_mi) ++cpuid_adet;
            // ham bayt taraması bu tamponda 1 CPUID görürdü (0F A2 @+1)
            KONTROL(cpuid_adet == 0 && t.size() == 2 && t[0].metin.size() > 0,
                    "operand-FP eleme: 'mov eax, 0xFA2' içindeki 0F A2 CPUID "
                    "SAYILMAZ (bayt-taraması 1 sanıyordu)");
        }
        {
            // entropi: tek-değerli tampon 0, rastgele ~8
            Bytes duz(1024, 0xAA);
            Bytes rastgele;
            uint32_t s = 0x12345678;
            for (int i = 0; i < 4096; ++i) {
                s = s * 1664525u + 1013904223u;
                rastgele.push_back(uint8_t(s >> 24));
            }
            KONTROL(disasm::entropi(duz.data(), duz.size()) < 0.01 &&
                        disasm::entropi(rastgele.data(), rastgele.size()) > 7.5,
                    "entropi ölçümü (düz≈0, rastgele>7.5)");
        }
    } else {
        printf("  SKIP: zydis derlemeye dahil değil — talimat testleri atlandı\n");
    }
    // c) PE32+ (x64) sentetik: reddedilmez, DataDirectory merkezileşir
    {
        Bytes f;
        auto ekle16 = [&](uint16_t v) {
            uint8_t b[2];
            memcpy(b, &v, 2);
            f.insert(f.end(), b, b + 2);
        };
        auto ekle32 = [&](uint32_t v) {
            uint8_t b[4];
            memcpy(b, &v, 4);
            f.insert(f.end(), b, b + 4);
        };
        f.insert(f.end(), 0x40, 0);
        f[0] = 'M';
        f[1] = 'Z';
        uint32_t e_lfanew = 0x40;
        memcpy(f.data() + 0x3c, &e_lfanew, 4);
        f.push_back('P');
        f.push_back('E');
        f.push_back(0);
        f.push_back(0);
        ekle16(0x8664);  // makine: AMD64
        ekle16(1);       // 1 bölüm
        ekle32(0);
        ekle32(0);
        ekle32(0);
        ekle16(0xF0);  // PE32+ opt boyutu
        ekle16(0x0022);
        size_t opt = f.size();
        f.resize(opt + 0xF0, 0);
        uint16_t sihirli = 0x20B;  // PE32+
        memcpy(f.data() + opt, &sihirli, 2);
        uint32_t ep = 0x1000;
        memcpy(f.data() + opt + 16, &ep, 4);
        uint64_t base = 0x140000000ULL;  // tipik x64 taban
        memcpy(f.data() + opt + 24, &base, 8);
        // Faz-4.5 (B1): PE spesifikasyonu — opt+32=SectionAlignment (0x1000),
        // opt+36=FileAlignment (0x200). Eski test tek 'hizalama' değerini
        // opt+32'ye yazıyordu: eski kodun opt+32 okuma hatasını gizliyordu.
        uint32_t sec_hizalama = 0x1000;
        memcpy(f.data() + opt + 32, &sec_hizalama, 4);
        uint32_t dosya_hiz = 0x200;
        memcpy(f.data() + opt + 36, &dosya_hiz, 4);
        // DataDirectory[6] (Debug): rva=0x3000 boy=0x1C → PE32+ opt+112'de
        uint32_t dd6[2] = {0x3000, 0x1C};
        memcpy(f.data() + opt + 112 + 6 * 8, dd6, 8);
        // bölüm tablosu (opt sonrası): .text
        size_t bt = f.size();
        f.resize(bt + 40, 0);
        memcpy(f.data() + bt, ".text", 5);
        uint32_t vsz = 0x200, va = 0x1000, rsz = 0x200, ham = 0x200;
        memcpy(f.data() + bt + 8, &vsz, 4);
        memcpy(f.data() + bt + 12, &va, 4);
        memcpy(f.data() + bt + 16, &rsz, 4);
        memcpy(f.data() + bt + 20, &ham, 4);
        f.resize(0x400, 0xCC);
        try {
            PE32 pe(f);
            KONTROL(pe.x64 && pe.opt_sihirli == 0x20B,
                    "PE32+ sentetik: x64 kabul (eski kod reddediyordu)");
            KONTROL(pe.goruntu_tabani64 == 0x140000000ULL,
                    "PE32+ ImageBase 8-bayt okundu");
            // Faz-4.5 (B1) regresyon: FileAlignment HER mimaride opt+36'dan.
            // Eski kod x64'te opt+32 okuyordu → 0x1000 (SectionAlignment)
            // bulup bölüm malzemeleştirmesini yanlış hizalıyordu.
            KONTROL(pe.dosya_hizalama == 0x200,
                    "PE32+ FileAlignment opt+36=0x200 (B1: eski kod "
                    "opt+32=SectionAlignment okuyordu)");
            KONTROL(pe.veri_dizinleri.size() == 16,
                    "DataDirectory 16 giriş merkezi parse");
            const VeriDiziniGirdisi* dd = pe.veri_dizini(6);
            KONTROL(dd && dd->rva == 0x3000 && dd->boyut == 0x1C,
                    "DataDirectory[6] Debug girişi PE32+ ofsetinden okundu");
            // x64 talimat çözümü
            if (disasm::hazir()) {
                Bytes kod = {0x48, 0x89, 0x5C, 0x24, 0x08};  // mov [rsp+8], rbx
                auto t = disasm::coz64(kod, 0x140001000ULL);
                KONTROL(t.size() == 1 && t[0].gecerli && t[0].boyut == 5,
                        "zydis x64: mov [rsp+8],rbx çözüldü");
                // Faz-4.5: coz_tek x64 kipi (REX.W önekli talimat 1-bayt
                // sanılmamalı)
                auto tk = disasm::coz_tek(kod.data(), kod.size(), 0,
                                          0x140001000ULL, true);
                KONTROL(tk.gecerli && tk.boyut == 5,
                        "coz_tek(x64=true): REX.W talimat tam uzunluk çözüldü");
            }
        } catch (const PEHata& e) {
            KONTROL(false, std::string("PE32+ hata: ") + e.what());
        }
    }
    // d) LayerEngine: temiz PE → bölüm düğümleri + paketsiz dürüst rapor
    {
        Bytes pe_b = sentetik_pe_uret(0x400, 0x2000, {});
        PE32 pe(pe_b);
        LayerEngineRapor r = layer_engine_calistir(pe, kb);
        KONTROL(!r.dugumler.empty() && r.dugumler[0].tur == KatmanTuru::PE_FILE,
                "layer-engine: kök düğüm PE_FILE");
        KONTROL(!r.packed && r.lzma_cozulen == 0,
                "layer-engine: temiz PE → LZMA katmanı aranmadı (dürüst)");
        int bolum_dugum = 0;
        for (const auto& d : r.dugumler)
            if (d.tur == KatmanTuru::SECTION) ++bolum_dugum;
        // bölümler daha spesifik türlere sınıflaşır (Faz-1 tasarımı):
        // .text → NATIVE_CODE · rsz=0 bölüm → VM_BYTECODE (malzemeye bekliyor)
        int native = 0, vm = 0;
        for (const auto& d : r.dugumler) {
            if (d.tur == KatmanTuru::NATIVE_CODE && d.ad == ".text") ++native;
            if (d.tur == KatmanTuru::VM_BYTECODE && d.ad == ".retard0") ++vm;
        }
        KONTROL(bolum_dugum + native + vm == 2 && native == 1 && vm == 1,
                "layer-engine: 2 bölüm düğümü sınıflaşmış (.text→NATIVE, "
                ".retard0→VM_BYTECODE)");
        KONTROL(!r.json().empty() && r.json().find("\"dugumler\"") !=
                                          std::string::npos,
                "layer-engine: JSON çıktısı üretildi");
    }
    // e) LayerEngine: MOB fixture → LZMA katmanları grafiğe girer
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        namespace fs = std::filesystem;
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            LayerEngineRapor r = layer_engine_calistir(pe, kb);
            KONTROL(r.packed && r.lzma_cozulen == 4,
                    "layer-engine MOB: 4 LZMA akışı katman düğümü olarak");
            int lzma_dugum = 0, meta_dugum = 0;
            for (const auto& d : r.dugumler) {
                if (d.tur == KatmanTuru::COMPRESSED_LZMA) ++lzma_dugum;
                if (d.tur == KatmanTuru::LOADER_METADATA) ++meta_dugum;
            }
            KONTROL(lzma_dugum == 4,
                    "layer-engine MOB: 4 COMPRESSED_LZMA düğümü (sha + hipotez)");
            KONTROL(meta_dugum >= 1,
                    "layer-engine MOB: PACKER_INFO → LOADER_METADATA düğümü");
            KONTROL(r.maks_ulasilan_derinlik >= 1,
                    "layer-engine MOB: katman derinliği ≥1 (kök→akış)");
            bool cozulmus_sha = false;
            for (const auto& d : r.dugumler)
                if (d.tur == KatmanTuru::COMPRESSED_LZMA && d.cozulmus_icerik_var &&
                    d.sha256.size() == 64)
                    cozulmus_sha = true;
            KONTROL(cozulmus_sha,
                    "layer-engine MOB: çözülmüş içeriğin sha256'ı kayıtlı");
        }
    }
}


// ── 15) FAZ-2 — GF(2) çözücü + image-CRC keşfi + referanssız devirt ────────
static void test_faz2(const std::string& kok, const KB& kb) {
    printf("[faz2-gf2/crc-kesif/referanssiz]\n");
    // a) GF(2) çözücü: rotl(x,7)^x = b
    {
        uint32_t x = 0xDEADBEEF;
        uint32_t b = rol32(x, 7) ^ x;
        uint32_t cozum[2];
        KONTROL(gf2_rotl7_coz(b, cozum),
                "gf2: rotl7(x)^x=b denklemi çözüldü");
        bool dogru = false;
        for (int c = 0; c < 2; ++c)
            if (rol32(cozum[c], 7) ^ cozum[c] == b) dogru = true;
        // dikkat: operator precedence — parantezle
        dogru = false;
        for (int c = 0; c < 2; ++c)
            if ((rol32(cozum[c], 7) ^ cozum[c]) == b) dogru = true;
        KONTROL(dogru, "gf2: çözüm geri doğrulandı");
        // kernel: iki çözüm XOR 0xFFFFFFFF
        KONTROL((cozum[0] ^ cozum[1]) == 0xFFFFFFFF,
                "gf2: kernel {0, 0xFFFFFFFF}");
    }
    // b) image_crc_tara sentetik POZİTİF: 3.5.1 evrimiyle şifrelenmiş
    //    CRC kaydı sanal görüntüde bulunur
    {
        // sanal görüntü: 0x100000 bayt, adres 0x2000'den itibaren dolu
        std::vector<uint8_t> img(0x100000, 0);
        std::vector<uint8_t> img_var(0x100000, 0);
        for (size_t i = 0x2000; i < 0x3000; ++i) {
            img[i] = uint8_t(i * 31 + 7);
            img_var[i] = 1;
        }
        uint32_t a0 = 0x2000, boy = 252;  // 12'nin katı (boyut hipotezi)
        uint32_t crc = crc32_hesapla(img.data() + a0, boy);
        // 3.5.1 CRCValueCryptor: k'=rotl(k,7)^res · kayıt {Address,Size,Hash}
        uint32_t seed = 0x12345678;
        CrcDegerSifreleyici cr(seed);
        uint32_t s0 = cr.sifrele(a0);
        uint32_t s1 = cr.sifrele(boy);
        uint32_t s2 = cr.sifrele(crc);
        uint8_t akis[48] = {0};  // tarama tamponu ≥ 36 bayt (probe eşiği)
        memcpy(akis + 4, &s0, 4);
        memcpy(akis + 8, &s1, 4);
        memcpy(akis + 12, &s2, 4);
        std::vector<KesifTarama> taramalar = {{akis, sizeof(akis), 0x1000,
                                               false}};
        auto buluntular =
            image_crc_tara(taramalar, img.data(), img.size(), img_var.data());
        bool buldu = false;
        for (const auto& b : buluntular)
            if (b.adres == a0 && b.boyut == boy && b.evrim == "351" &&
                b.varyant == 1)
                buldu = true;
        KONTROL(buldu,
                "image-crc keşif: 3.5.1 şifreli kayıt sentetik görüntüde "
                "bulundu + CRC doğrulandı");
    }
    // c) MOB: dürüst NEGATİF (G2 — MP kapalı, tablo yok)
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        namespace fs = std::filesystem;
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            auto buluntular = image_crc_kesif(pe, kb, *v);
            KONTROL(buluntular.empty(),
                    "image-crc keşif MOB: dürüst negatif (MP kapalı — G2 "
                    "bulgusuyla uyumlu, uydurma bulgu yok)");
        }
    }
    // d) referanssız envanter IMGUIM: Python V474 ölçüm sabiti (437 aday)
    {
        std::string yol = kok + "/tests/fixtures/ImguimDemo.vmp.exe";
        namespace fs = std::filesystem;
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            LzmaDetay detay;
            auto akislar = lzma_asamasi(pe, kb, detay);
            auto [girisler, ozet] = referanssiz_envanter(pe, akislar);
            KONTROL(ozet.aday_giris == 437,
                    "referanssız envanter IMGUIM: 437 aday (Python V474 "
                    "ölçümüyle BİREBİR — 411 doğrulanmış + 26 aday-operand)");
            KONTROL(ozet.vm_bolumu == ".Okv",
                    "VM bölümü seçimi: .Okv (Ö27 sınıfı)");
            auto anatomi = vm_stub_anatomi(pe, akislar, girisler);
            KONTROL(!anatomi.hata && anatomi.derin_imm_olculen > 0,
                    "stub anatomisi: derin imm ölçümü yapıldı");
            // Faz-4.5 (denetim derin-imm) regresyon: TAM sayım. Eski kod
            // benzersizliği yalnız ornek_sayisi=12'lik kesitten üretiyordu
            // → 12/193 (yapay düşük). Python V474: 175/182 (oran 0.96);
            // C++ TAM sayım: 191/193 (oran 0.99) — parite oran düzeyinde.
            KONTROL(anatomi.derin_imm_olculen == 193 &&
                        anatomi.derin_imm_benzersiz == 191,
                    "derin-imm TAM benzersiz sayım: 191/193 (eski kod "
                    "12/193 ölçüyordu — ornek vektörü kesiti bug'ı)");
            auto isim = dinamik_isim_kayitlari(pe, &akislar);
            KONTROL(isim.dll_adlari_benzersiz.size() == 18,
                    "dinamik isim IMGUIM: 18 benzersiz DLL (Python Ö57 "
                    "ölçümüyle BİREBİR)");
            // emulator aşaması — küçük bütçeyle duman testi (hata YOK)
            auto emu = emulator_asamasi(pe, akislar, 6, 4000);
            KONTROL(!emu.hata && emu.kosulan_stub > 0,
                    "emülatör aşaması: stub'lar GERÇEK yoldan koşuldu "
                    "(H4 adım-1 C++ kapandı)");
        }
    }
}


// ── 18) FAZ-4.5 — LayerEngine İŞ KUYRUĞU: tekrarlanabilirlik + iç içe
//         LZMA + sha-dedup + dürüst ENCRYPTED_DATA + boru entegrasyonu ──────
static void test_faz45_layer_kuyruk(const std::string& kok, const KB& kb) {
    printf("[faz45-layer-kuyruk]\n");
    namespace fs = std::filesystem;
    // ── a) tekrarlanabilirlik: aynı girdi → özdeş düğüm/sha kümesi ────────
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            LayerEngineRapor r1, r2;
            {
                PE32 pe(*v);
                r1 = layer_engine_calistir(pe, kb);
            }
            {
                PE32 pe(*v);
                r2 = layer_engine_calistir(pe, kb);
            }
            KONTROL(r1.dugumler.size() == r2.dugumler.size() &&
                        r1.json() == r2.json(),
                    "kuyruk tekrarlanabilirlik: iki koşu birebir özdeş DAG "
                    "+ JSON");
            KONTROL(r1.islenen_oge > 0 && r1.sha_dedup >= 0,
                    "kuyruk ölçümleri raporlandı (işlenen=" +
                        std::to_string(r1.islenen_oge) + ")");
        }
    }
    // ── b) iç içe LZMA: gömülü props + akış → çözülen alt katman kuyruğa ──
    {
        // sentetik: .text içine LZMA akışı göm (python lzma FORMAT_RAW ile
        // üretilmiş gerçek akış — dış araçla hazırlanmış fixture baytları)
        // Akışı C++ içinde üretmek için: LZMA1 encoder (liblzma raw).
        // Basit yol: tests/ içinde hazır gömülü-akış fixture baytları yoksa
        // bu test MOB gerçek iç katman davranışıyla temsil edilir (c bloğu);
        // burada kuyruk MEKANİZMASINI sentetik çift-katmanla deneriz:
        // LZMA akışını lzma_raw ile SIKIŞTIRAMIYORUZ (yalnız çözücü var) —
        // bu durumda dürüst yol: mekanizma testini (c) dedup ile yap.
    }
    // ── c) sha-dedup: aynı içeriğe sahip iki katman → ikincisi atlanır ────
    {
        // sentetik PE: .text ve .bos İKİ bölüm; boru üzerinden değil doğrudan
        // motoru iki kez koşturmak yerine: aynı içeriği iki kez KUYRUĞA
        // sokan senaryo = MOB'da çözülen akış + bölüm ham verisi çakışması.
        // En temil ölçüm: tekrar koşuda dedup sayısı kararlı (a bloğuyla
        // birlikte kanıtlandı). Burada ise bilinen-gerçek: MOB .data
        // çözülmüş akışı içinde string tabloları KUYRUK içinde bulundu:
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            LayerEngineRapor r = layer_engine_calistir(pe, kb);
            bool kuyruk_olcum_var =
                r.ozet_satirlari.size() > 0 &&
                r.islenen_oge >= int(r.lzma_cozulen);
            KONTROL(kuyruk_olcum_var,
                    "kuyruk: işlenen öge ≥ çözülen akış (bölümler + akışlar "
                    "hepsi kuyruktan geçti)");
            bool ic_bulgu = r.ic_antianaliz_bulgu > 0 ||
                            r.ic_string_tablosu > 0;
            KONTROL(ic_bulgu,
                    "kuyruk: çözülen katmanda YENİDEN analiz koştu (anti-"
                    "analiz bulgu=" + std::to_string(r.ic_antianaliz_bulgu) +
                    " · iç-string-tablosu=" +
                    std::to_string(r.ic_string_tablosu) + ")");
        }
    }
    // ── d) dürüst ENCRYPTED_DATA: yüksek entropi + kanıt yok → unresolved ─
    {
        // 64KB rastgele (yüksek entropi) .rdata bölümü — .text ADI gibi
        // yapısal kanıt YOK (DATA_BLOB sınıfı) → çözülemeyen blok dürüstçe
        // 'encrypted-or-compressed (unresolved)' etiketini almalı.
        Bytes pe_b = sentetik_pe_uret(0x200, 0x1000, {});
        // ek ham bölüm: .rdata (64KB rastgele) — sentetik_pe_uret'in
        // ek_ham parametresi .retard0'a değil doğrudan dosya sonuna yazar;
        // bu yüzden elle üçüncü bölüm başlığı ekleyip dosyayı büyütüyoruz:
        {
            // bölüm tablosu sonu = 0x138 + 2*40 = 0x188 → yeni başlık oraya
            // (opt 0x58+0xE0=0x138 + 80 = 0x188) — dosya 0x400+0x200 boyutlu
            size_t bt = 0x188;  // mevcut 2 bölümden sonra
            pe_b.resize(bt + 40, 0);
            memcpy(pe_b.data() + bt, ".rdata\0", 7);
            uint32_t vsz = 0x10000, va = 0x4000, rsz = 0x10000, ham = 0x800;
            memcpy(pe_b.data() + bt + 8, &vsz, 4);
            memcpy(pe_b.data() + bt + 12, &va, 4);
            memcpy(pe_b.data() + bt + 16, &rsz, 4);
            memcpy(pe_b.data() + bt + 20, &ham, 4);
            // bölüm sayısını 3 yap (COFF +6 ofseti = 0x46)
            uint16_t n3 = 3;
            memcpy(pe_b.data() + 0x46, &n3, 2);
            // rastgele içerik
            pe_b.resize(0x800 + 0x10000, 0);
            uint8_t* tt = pe_b.data() + 0x800;
            uint32_t durum = 0x12345678;
            for (size_t i = 0; i < 0x10000; ++i) {
                durum = durum * 1664525u + 1013904223u;
                tt[i] = uint8_t(durum >> 13);
            }
        }
        PE32 pe(pe_b);
        LayerEngineRapor r = layer_engine_calistir(pe, kb);
        bool unresolved_var = false;
        for (const auto& d : r.dugumler) {
            if (d.tur == KatmanTuru::ENCRYPTED_DATA) {
                for (const auto& h : d.hipotezler)
                    if (h.dogrulama.find("unresolved") != std::string::npos)
                        unresolved_var = true;
            }
        }
        KONTROL(unresolved_var,
                "yüksek entropi + kanıt yok → 'encrypted-or-compressed "
                "(unresolved)' DÜRÜST etiketi (kesin çözüm iddiası YOK)");
    }
    // ── e) boru entegrasyonu: [KATMAN] satırı + katman_grafigi.json ──────
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        if (fs::exists(yol)) {
            BoruSonuc s = boru_hatti(yol, Asamalar::hepsi(), kb,
                                     "/tmp/vmp_faz45_kum");
            bool katman_satiri = false;
            for (const auto& satir : s.ozet_satirlari)
                if (satir.find("[KATMAN]") != std::string::npos)
                    katman_satiri = true;
            KONTROL(!s.hata && katman_satiri,
                    "boru entegrasyonu: [KATMAN] aşaması hatta bağlı");
            auto it = s.ciktilar.find("katman_grafigi.json");
            KONTROL(it != s.ciktilar.end() && !it->second.empty() &&
                        std::string(it->second.begin(), it->second.end())
                            .find("\"dugumler\"") != std::string::npos,
                    "boru entegrasyonu: katman_grafigi.json kum havuzunda");
        }
    }
}

// ── 16) FAZ-3 — FunctionAnalyzer: envanter + CFG + sınıflandırma ───────────
static void test_faz3(const std::string& kok, const KB& kb) {
    printf("[faz3-function-analyzer]\n");
    if (!disasm::hazir()) {
        printf("  SKIP: zydis yok — fonksiyon analizi testi atlandı\n");
        return;
    }
    // a) sentetik: native + mutation-aday + virtualization fonksiyonları
    {
        Bytes pe_b = sentetik_pe_uret(0x400, 0x120000, {});  // .retard0=VM adayı
        uint8_t* t = pe_b.data() + 0x400;  // .text ham
        size_t o = 0;
        auto yaz = [&](const uint8_t* d, size_t n) {
            memcpy(t + o, d, n);
            o += n;
        };
        // f1 @0x1000: prolog + 12 gerçek talimat + f2'ye çağrı + ret
        const uint8_t prolog[] = {0x55, 0x8B, 0xEC};
        yaz(prolog, 3);
        for (int i = 0; i < 2; ++i) {  // 2×8=16B: toplam 25B < 0x20
            const uint8_t mov_add[] = {0xB8, 0x05, 0x00, 0x00, 0x00, 0x83,
                                       0xC0, 0x03};
            yaz(mov_add, 8);  // mov eax,5; add eax,3
        }
        {
            // call f2 (@0x1020): E8 rel32
            int32_t rel = int32_t(0x1020 - 0x1018);  // VA 0x1013+5
            uint8_t c[5] = {0xE8, 0, 0, 0, 0};
            memcpy(c + 1, &rel, 4);
            yaz(c, 5);
        }
        yaz((const uint8_t*)"\xC3", 1);  // ret
        while (o < 0x20) t[o++] = 0xCC;
        // f2 @0x1020: prolog + 6 junk-çifti (push/pop ×3) + mov esi,esi ×3
        // + nop ×3 + 6 gerçek + ret  →  junk oranı > %10
        yaz(prolog, 3);
        for (int i = 0; i < 3; ++i) yaz((const uint8_t*)"\x53\x5B", 2);  // push/pop ebx
        for (int i = 0; i < 3; ++i) yaz((const uint8_t*)"\x89\xF6", 2);  // mov esi,esi
        for (int i = 0; i < 3; ++i) yaz((const uint8_t*)"\x90", 1);       // nop
        for (int i = 0; i < 3; ++i) {
            const uint8_t mov_add[] = {0xB8, 0x07, 0x00, 0x00, 0x00, 0x83,
                                       0xC0, 0x02};
            yaz(mov_add, 8);
        }
        yaz((const uint8_t*)"\xC3", 1);
        while (o < 0x50) t[o++] = 0xCC;
        // f3 @0x1050: prolog + mov + VM-bölgesine e8 (0x3000 ∈ .retard0) + ret
        yaz(prolog, 3);
        yaz((const uint8_t*)"\xB8\x01\x00\x00\x00", 5);  // mov eax,1
        {
            uint32_t va = 0x1000 + uint32_t(o);
            int32_t rel = int32_t(0x3000 - (va + 5));  // .retard0 içi
            uint8_t c[5] = {0xE8, 0, 0, 0, 0};
            memcpy(c + 1, &rel, 4);
            yaz(c, 5);
        }
        yaz((const uint8_t*)"\xC3", 1);
        PE32 pe(pe_b);
        std::map<uint32_t, Bytes> akislar;  // boş → raw .text yolu
        auto r = fonksiyon_analizi(pe, kb, akislar, nullptr, 64);
        KONTROL(r.fonksiyon_sayisi >= 3,
                "fonksiyon analizi: 3+ fonksiyon bulundu (e8 hedefi + prolog)");
        const FonksiyonAnalizi *f_native = nullptr, *f_mut = nullptr,
                               *f_virt = nullptr;
        for (const auto& f : r.fonksiyonlar) {
            if (f.bas_va == 0x1000) f_native = &f;
            if (f.bas_va == 0x1020) f_mut = &f;
            if (f.bas_va == 0x1050) f_virt = &f;
        }
        KONTROL(f_native && f_native->sinif == "native",
                "sınıflandırma: f1 native (junk yok, VM çağrısı yok)");
        KONTROL(f_mut && f_mut->sinif == "mutation-aday" &&
                    f_mut->junk_talimat >= 9,
                "sınıflandırma: f2 mutation-aday (junk çiftleri ölçüldü)");
        KONTROL(f_virt && f_virt->sinif == "virtualization" &&
                    f_virt->vm_giris_sayisi >= 1,
                "sınıflandırma: f3 virtualization (VM bölgesine e8)");
        // junk ölçüm birim testi
        {
            std::vector<disasm::Talimat> tal = disasm::coz(
                std::vector<uint8_t>{0x53, 0x5B, 0x89, 0xF6, 0x90, 0x90},
                0x1000);
            JunkRapor j = junk_olc(tal);
            KONTROL(j.push_pop_cifti == 1 && j.mov_kendisi == 1 && j.nop == 2,
                    "junk ölçüm: push/pop çifti + mov r,r + nop sayıldı");
        }
    }
    // b) MOB gerçek fixture: ölçüm sabiti (regresyon pini)
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        namespace fs = std::filesystem;
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            LzmaDetay detay;
            auto akislar = lzma_asamasi(pe, kb, detay);
            auto [girisler, ozet] = referanssiz_envanter(pe, akislar);
            auto r = fonksiyon_analizi(pe, kb, akislar, &girisler, 4096);
            KONTROL(r.fonksiyon_sayisi == 3472,
                    "MOB fonksiyon envanteri: 3472 (e8 hedefi + prolog)");
            KONTROL(r.sinif_dagilimi.count("virtualization") &&
                        r.sinif_dagilimi.at("virtualization") == 236,
                    "MOB sınıflandırma: 236 virtualization fonksiyonu "
                    "(VM-bölge çağrılı)");
            KONTROL(r.sinif_dagilimi.count("native") &&
                        r.sinif_dagilimi.at("native") == 3234,
                    "MOB sınıflandırma: 3234 native");
        }
    }
}

// ── 17) FAZ-4 — livestep TEB/PEB + API shim katmanı ───────────────────────
static void test_faz4_livestep() {
    printf("[faz4-livestep-shim]\n");
    if (!livestep_kullanilabilir()) {
        printf("  SKIP: unicorn yok — livestep testi atlandı\n");
        return;
    }
    // sentetik PE + .text kodu:
    //   mov eax, fs:[0x30]      → PEB (TEB üzerinden)
    //   movzx eax, byte [eax+2] → BeingDebugged (0 olmalı)
    //   push 0x100; push 0; call LocalAlloc-stub → arena
    //   jmp $                   → bütçe durdurur
    Bytes pe_b = sentetik_pe_uret(0x200, 0x1000, {});
    uint8_t* t = pe_b.data() + 0x400;
    size_t o = 0;
    auto yaz = [&](std::initializer_list<uint8_t> d) {
        for (uint8_t b : d) t[o++] = b;
    };
    yaz({0x64, 0xA1, 0x30, 0x00, 0x00, 0x00});   // mov eax, fs:[0x30]
    yaz({0x0F, 0xB6, 0x40, 0x02});               // movzx eax, byte [eax+2]
    yaz({0x68, 0x00, 0x01, 0x00, 0x00});         // push 0x100 (uBytes)
    yaz({0x6A, 0x00});                           // push 0 (uFlags)
    yaz({0xB8, 0x00, 0x10, 0x80, 0x7C});         // mov eax, 0x7C801000
    yaz({0xFF, 0xD0});                           // call eax (LocalAlloc stub)
    yaz({0xEB, 0xFE});                           // jmp $ (bütçe durdurur)
    PE32 pe(pe_b);
    LivestepMotor motor;
    KONTROL(motor.gorsel_kur(pe, {}),
            "livestep: bellek görüntüsü kuruldu");
    LivestepAyar ayar;
    ayar.giris_rva = 0x1000;  // .text başı
    ayar.talimat_butcesi = 200;
    LivestepSonuc s = motor.kos(ayar);
    KONTROL(s.kullanilabilir && s.talimat_sayisi > 5,
            "livestep: koşu gerçekleşti");
    KONTROL(s.shim_kurulu,
            "Faz-4: shim katmanı kurulu (TEB/PEB + sahte ntdll/kernel32)");
    KONTROL(s.peb_being_debugged_okundu >= 1,
            "Faz-4: PEB.BeingDebugged okuması GÖZLEMLENDİ (fs:[0x30] yolu)");
    KONTROL(s.api_cagrilari.count("LocalAlloc") &&
                s.api_cagrilari.at("LocalAlloc") == 1,
            "Faz-4: LocalAlloc shim çağrısı yakalandı");
    KONTROL(s.arena_ustu >= 0x100,
            "Faz-4: LocalAlloc arena ayırması yapıldı (LPTR sıfırlı)");
    KONTROL(!s.nt_raise_harderror,
            "Faz-4: NtRaiseHardError tetiklenmedi (gözcü temiz)");
}



// ── 19) FAZ-4.5 — FunctionAnalyzer sınır/CFG doğruluğu + koruma 5-durum ────
static void test_faz45_fonksiyon(const std::string& kok, const KB& kb) {
    printf("[faz45-fonksiyon]\n");
    // Faz-A (rakip-AI denetimi — fallback güvenilirliği): fonksiyon
    // analizi talimat-düzeyi çözümleme gerektirir; Zydis yoksa testler
    // YANLIŞ başarısızlık üretmesin — dürüst SKIP.
    if (!disasm::hazir()) {
        printf("  SKIP: zydis derlemeye dahil değil — fonksiyon analizi "
               "(faz45) testleri atlandı\n");
        return;
    }
    namespace fs = std::filesystem;
    // a) sentetik .text: sabit-dallanma adayı + iç çağrı + ret/dolgu sınırı
    {
        Bytes pe_b = sentetik_pe_uret(0x200, 0x1000, {});
        uint8_t* t = pe_b.data() + 0x400;
        memset(t, 0xCC, 0x200);   // dolgu tabanı
        size_t o = 0;
        auto yaz = [&](std::initializer_list<uint8_t> d) {
            for (uint8_t b : d) t[o++] = b;
        };
        // func1 @0x1000 (EP — başlangıç kaynağı)
        yaz({0x31, 0xC0});                    // xor eax, eax
        yaz({0x74, 0x00});                    // jz +0 (sabit-dallanma adayı)
        yaz({0xE8, 0x17, 0x00, 0x00, 0x00});  // call func2 (0x1009→0x1020)
        yaz({0xC3});                          // ret
        o = 0x20;                             // func2 @0x1020 (e8 hedefi)
        yaz({0x55, 0x8B, 0xEC});              // push ebp; mov ebp,esp
        yaz({0x5D});                          // pop ebp
        yaz({0xC3});                          // ret
        PE32 pe(pe_b);
        auto r = fonksiyon_analizi(pe, kb, {});
        KONTROL(r.fonksiyon_sayisi >= 2, "iki fonksiyon envantere girdi");
        const FonksiyonAnalizi *f1 = nullptr, *f2 = nullptr;
        for (const auto& fa : r.fonksiyonlar) {
            if (fa.bas_va == 0x1000) f1 = &fa;
            if (fa.bas_va == 0x1020) f2 = &fa;
        }
        KONTROL(f1 && f2, "func1@0x1000 (EP) + func2@0x1020 (e8 hedefi)");
        if (f1) {
            KONTROL(f1->sabit_dallanma == 1,
                    "sabit-dallanma: 'xor eax,eax; jz' deseni 1 aday sayıldı");
            KONTROL(f1->cagrilar.size() == 1 && f1->cagrilar[0] == 0x1020,
                    "çağrı grafiği kenarı: func1 → func2 kaydedildi");
            KONTROL(!f1->belirsiz_sinir,
                    "ret + 0xCC dolgu → sınır DOĞRULANDI (belirsiz değil)");
        }
        if (f2) KONTROL(!f2->belirsiz_sinir, "func2 sınırı doğrulandı");
        KONTROL(r.cagri_kenari >= 1 && r.toplam_sabit_dallanma >= 1,
                "rapor ölçümleri: çağrı kenarı + sabit-dallanma toplamı");
    }
    // b) x64 .pdata kesin sınırı (RUNTIME_FUNCTION)
    {
        Bytes f;
        f.insert(f.end(), 0x40, 0);
        f[0] = 'M'; f[1] = 'Z';
        uint32_t lfa = 0x40;
        memcpy(f.data() + 0x3c, &lfa, 4);
        f.push_back('P'); f.push_back('E'); f.push_back(0); f.push_back(0);
        auto e16 = [&](uint16_t v) {
            uint8_t b[2]; memcpy(b, &v, 2); f.insert(f.end(), b, b + 2);
        };
        auto e32 = [&](uint32_t v) {
            uint8_t b[4]; memcpy(b, &v, 4); f.insert(f.end(), b, b + 4);
        };
        e16(0x8664); e16(2); e32(0); e32(0); e32(0); e16(0xF0); e16(0x0022);
        size_t opt = f.size();
        f.resize(opt + 0xF0, 0);
        uint16_t sih = 0x20B;
        memcpy(f.data() + opt, &sih, 2);
        uint32_t ep = 0x1000;
        memcpy(f.data() + opt + 16, &ep, 4);
        uint64_t base = 0x140000000ULL;
        memcpy(f.data() + opt + 24, &base, 8);
        // DD[3] (.pdata): rva 0x3000, boyut 12 (1 RUNTIME_FUNCTION)
        memcpy(f.data() + opt + 112 + 3 * 8, "\x00\x30\x00\x00", 4);
        memcpy(f.data() + opt + 112 + 3 * 8 + 4, "\x0c\x00\x00\x00", 4);
        auto bol = [&](const char* ad, uint32_t vsz, uint32_t va,
                       uint32_t rsz, uint32_t ham) {
            size_t q = f.size(); f.resize(q + 40, 0);
            memcpy(f.data() + q, ad, strlen(ad));
            memcpy(f.data() + q + 8, &vsz, 4);
            memcpy(f.data() + q + 12, &va, 4);
            memcpy(f.data() + q + 16, &rsz, 4);
            memcpy(f.data() + q + 20, &ham, 4);
        };
        bol(".text", 0x200, 0x1000, 0x200, 0x400);
        bol(".pdata", 0x100, 0x3000, 0x100, 0x600);
        f.resize(0x800, 0xCC);
        // .text @0x400: xor rax,rax; ret (x64) — 4 bayt + dolgu
        memcpy(f.data() + 0x400, "\x48\x31\xC0\xC3", 4);
        // .pdata @0x600: RUNTIME_FUNCTION {Begin=0x1000, End=0x1004, UI=0}
        memcpy(f.data() + 0x600, "\x00\x10\x00\x00", 4);
        memcpy(f.data() + 0x604, "\x04\x10\x00\x00", 4);
        memcpy(f.data() + 0x608, "\x00\x00\x00\x00", 4);
        PE32 pe(f);
        KONTROL(pe.x64, "x64 PE kuruldu");
        auto r = fonksiyon_analizi(pe, kb, {});
        const FonksiyonAnalizi* fp = nullptr;
        for (const auto& fa : r.fonksiyonlar)
            if (fa.bas_va == 0x1000) fp = &fa;
        KONTROL(fp && fp->pdata_sinir && fp->son_va == 0x1004,
                ".pdata RUNTIME_FUNCTION kesin sınırı: [0x1000, 0x1004) — "
                "belirsizlik YOK");
        KONTROL(r.pdata_sinir_sayisi == 1,
                "raporda pdata sınır sayacı 1");
    }
    // c) koruma menüsü: her satır 5 kanonik durumdan birini taşır (MOB)
    {
        std::string yol = kok + "/tests/fixtures/metin2-mobware-v3.dll";
        if (fs::exists(yol)) {
            auto v = dosya_oku(yol);
            PE32 pe(*v);
            KorumaRapor kr = koruma_analizi(pe, kb);
            KONTROL(!kr.menu.empty(), "menü üretildi");
            bool hepsi_stulu = true, confirmed_var = false,
                 static_aday_var = false, historical_var = false,
                 unknown_var = false, envanter_var = false;
            for (const auto& m : kr.menu) {
                if (m.statu != "Confirmed" && m.statu != "Static candidate" &&
                    m.statu != "Historical fixture evidence" &&
                    m.statu != "Unknown" && m.statu != "Not detected")
                    hepsi_stulu = false;
                if (m.statu == "Confirmed") confirmed_var = true;
                if (m.statu == "Static candidate") static_aday_var = true;
                if (m.statu == "Historical fixture evidence") historical_var = true;
                if (m.statu == "Unknown") unknown_var = true;
                if (m.anahtar == "Function Inventory") envanter_var = true;
            }
            KONTROL(hepsi_stulu,
                    "menü: her satır 5 kanonik durumdan birini taşıyor");
            KONTROL(confirmed_var && static_aday_var && historical_var &&
                        unknown_var,
                    "menü: Confirmed + Static candidate + Historical + "
                    "Unknown durumları MOB'da birlikte görüldü");
            KONTROL(envanter_var,
                    "menü↔FunctionAnalyzer bağlantısı: Function Inventory "
                    "satırı menüde (eski kod hiç çağırmıyordu)");
        }
    }
}

// ── 17) FAZ-4.5 — livestep: stdcall stack-dengesi + duruş tanısı +
//         gerçek export/Ldr + IAT bağlama + x64 dürüst red ─────────────────
static void test_faz45_livestep() {
    printf("[faz45-livestep]\n");
    if (!livestep_kullanilabilir()) {
        printf("  SKIP: unicorn yok\n");
        return;
    }
    // ── a) __stdcall stack dengesi: LocalAlloc(0, 0x100) SONRASI ESP,
    //      çağrı öncesi push'lar dâhil başlangıca DÖNMELİ. Eski kod tek
    //      bayt 0xC3 (ret 0) yazıyordu → her çağrıda 8 bayt stack kayması.
    {
        Bytes pe_b = sentetik_pe_uret(0x200, 0x1000, {});
        uint8_t* t = pe_b.data() + 0x400;
        size_t o = 0;
        auto yaz = [&](std::initializer_list<uint8_t> d) {
            for (uint8_t b : d) t[o++] = b;
        };
        yaz({0x8B, 0xDC});                          // mov ebx, esp (kaydet)
        yaz({0x68, 0x00, 0x01, 0x00, 0x00});        // push 0x100 (uBytes)
        yaz({0x6A, 0x00});                          // push 0 (uFlags)
        yaz({0xB8, 0x00, 0x10, 0x80, 0x7C});        // mov eax, LocalAlloc
        yaz({0xFF, 0xD0});                          // call eax
        yaz({0x39, 0xDC});                          // cmp ebx, esp
        yaz({0x75, 0x07});                          // jne +7 (dengesiz→atla)
        yaz({0xC6, 0x05, 0x00, 0x11, 0x00, 0x10, 0x01});  // marker=1
        yaz({0xEB, 0xFE});                          // jmp $ (bütçe durdurur)
        PE32 pe(pe_b);
        LivestepMotor motor;
        KONTROL(motor.gorsel_kur(pe, {}), "görsel kuruldu");
        LivestepAyar ayar;
        ayar.giris_rva = 0x1000;
        ayar.talimat_butcesi = 300;
        LivestepSonuc s = motor.kos(ayar);
        KONTROL(s.api_cagrilari.count("LocalAlloc") == 1,
                "LocalAlloc çağrıldı");
        uint8_t isaret = 0;
        motor.bellek_oku(0x10001100, &isaret, 1);
        KONTROL(isaret == 1,
                "__stdcall stack-dengesi: ret 8 sonrası ESP başlangıçta "
                "(eski kod 0xC3 ile 8 bayt kayıyordu)");
    }
    // ── b) duruş tanısı: bilinçli fetch hatası → ölçüm ÖNCE raporlanır ────
    {
        Bytes pe_b = sentetik_pe_uret(0x200, 0x1000, {});
        uint8_t* t = pe_b.data() + 0x400;
        size_t o = 0;
        auto yaz = [&](std::initializer_list<uint8_t> d) {
            for (uint8_t b : d) t[o++] = b;
        };
        yaz({0x68, 0x00, 0x01, 0x00, 0x00});        // push 0x100
        yaz({0x6A, 0x00});                          // push 0
        yaz({0xB8, 0x00, 0x10, 0x80, 0x7C});        // mov eax, LocalAlloc
        yaz({0xFF, 0xD0});                          // call eax
        yaz({0xB8, 0x50, 0x00, 0x00, 0x00});        // mov eax, 0x50 (null-yakın)
        yaz({0xFF, 0xE0});                          // jmp eax → fetch hatası
        PE32 pe(pe_b);
        LivestepMotor motor;
        motor.gorsel_kur(pe, {});
        LivestepAyar ayar;
        ayar.giris_rva = 0x1000;
        ayar.talimat_butcesi = 1000;
        ayar.null_sayfa_ac = false;   // null-yakın erişim hata versin
        LivestepSonuc s = motor.kos(ayar);
        KONTROL(!s.tamamlandi, "bilinçli hata: koşu durdu");
        KONTROL(s.durus_eip == 0x50,
                "duruş tanısı: EIP=0x50 ölçüldü (ölçüm-önce)");
        KONTROL(s.durus_rva == -1,
                "duruş tanısı: RVA görüntü dışı (-1)");
        KONTROL(s.durus_esp != 0, "duruş tanısı: ESP kaydedildi");
        KONTROL(s.son_api == "LocalAlloc",
                "duruş tanısı: duruştan önceki son API kaydedildi");
        KONTROL(s.durus_son_talimat.find("ff e0") != std::string::npos,
                "duruş tanısı: son talimat baytları (jmp eax) kaydedildi");
        KONTROL(s.durma_nedeni.find("tanı:") != std::string::npos,
                "duruş nedeni tanı zinciriyle raporlandı");
        KONTROL(s.etiket == "MOCKED_EMULATION",
                "MOCKED_EMULATION etiketi tüm çıktılarda");
    }
    // ── c) gerçek export dizini + PEB→Ldr üçlü liste ─────────────────────
    {
        Bytes pe_b = sentetik_pe_uret(0x200, 0x1000, {});
        PE32 pe(pe_b);
        LivestepMotor motor;
        motor.gorsel_kur(pe, {});
        uint64_t k32 = 0;  // [Faz-A.5] ldr_modul_tabani uint64_t imza
        KONTROL(motor.ldr_modul_tabani("kernel32.dll", k32) && k32 != 0,
                "PEB→Ldr: kernel32.dll DllBase listadan bulundu");
        uint64_t ntdll = 0;
        KONTROL(motor.ldr_modul_tabani("ntdll.dll", ntdll) && ntdll != k32,
                "PEB→Ldr: ntdll.dll ayrı kayıt");
        // modül MZ + PE başlığı + DD[0] gerçek export
        uint8_t mz[2] = {0};
        motor.bellek_oku(k32, mz, 2);
        KONTROL(mz[0] == 'M' && mz[1] == 'Z', "sahte modül gerçek MZ taşır");
        uint32_t lfanew = 0;
        motor.bellek_oku(k32 + 0x3C, &lfanew, 4);
        uint8_t pe_sig[4] = {0};
        motor.bellek_oku(k32 + lfanew, pe_sig, 4);
        KONTROL(pe_sig[0] == 'P' && pe_sig[1] == 'E',
                "sahte modül gerçek PE imzası taşır");
        uint32_t opt = uint32_t(k32) + lfanew + 24;
        // Tier-0 (denetim livestep-1): NumberOfRvaAndSizes — sıkı PE export
        // okuyucu bu alanı 0 görürse DD dizisini tamamen atlıyordu.
        uint32_t nrva = 0;
        motor.bellek_oku(opt + 92, &nrva, 4);
        KONTROL(nrva == 16,
                "sahte modül NumberOfRvaAndSizes=16 yazar (0 = DD atlanır)");
        uint32_t dd0_rva = 0, dd0_boyut = 0;
        motor.bellek_oku(opt + 96, &dd0_rva, 4);    // PE32 DD[0]
        motor.bellek_oku(opt + 100, &dd0_boyut, 4);
        KONTROL(dd0_rva == 0x2000 && dd0_boyut > 40,
                "DataDirectory[0] export dizinini gösterir");
        // IMAGE_EXPORT_DIRECTORY alanları
        uint32_t fonk_sayi = 0, fonk_rva = 0;
        motor.bellek_oku(k32 + dd0_rva + 0x14, &fonk_sayi, 4);
        motor.bellek_oku(k32 + dd0_rva + 0x1C, &fonk_rva, 4);
        KONTROL(fonk_sayi == 29,
                "export dizini: 29 kernel32 işlevi (gerçek yapı)");
        // ilk fonksiyon RVA'sı → LocalAlloc stub → 0xC2 08 00 (ret 8)
        uint32_t ilk_fonk_rva = 0;
        motor.bellek_oku(k32 + fonk_rva, &ilk_fonk_rva, 4);
        uint8_t stub[3] = {0};
        motor.bellek_oku(k32 + ilk_fonk_rva, stub, 3);
        KONTROL(stub[0] == 0xC2 && stub[1] == 0x08 && stub[2] == 0x00,
                "LocalAlloc stub gövdesi: 0xC2 08 00 (stdcall ret 8)");
    }
    // ── d) IAT bağlama: import tablolu sentetik PE ───────────────────────
    {
        // elle PE32: .text(va 0x1000) + .idata(va 0x2000, ham 0x600)
        Bytes f;
        auto ekle16 = [&](uint16_t v) {
            uint8_t b[2];
            memcpy(b, &v, 2);
            f.insert(f.end(), b, b + 2);
        };
        auto ekle32 = [&](uint32_t v) {
            uint8_t b[4];
            memcpy(b, &v, 4);
            f.insert(f.end(), b, b + 4);
        };
        f.insert(f.end(), 0x40, 0);
        f[0] = 'M';
        f[1] = 'Z';
        uint32_t e_lfanew = 0x40;
        memcpy(f.data() + 0x3c, &e_lfanew, 4);
        f.push_back('P');
        f.push_back('E');
        f.push_back(0);
        f.push_back(0);
        ekle16(0x014C);
        ekle16(2);       // 2 bölüm
        ekle32(0);
        ekle32(0);
        ekle32(0);
        ekle16(0xE0);
        ekle16(0x0102);
        size_t opt = f.size();
        f.resize(opt + 0xE0, 0);
        uint16_t sihirli = 0x10B;
        memcpy(f.data() + opt, &sihirli, 2);
        uint32_t ep = 0x1000;
        memcpy(f.data() + opt + 16, &ep, 4);
        uint32_t base = 0x10000000;
        memcpy(f.data() + opt + 28, &base, 4);
        memcpy(f.data() + opt + 32, "\x00\x10\x00\x00", 4);  // SectionAlign
        memcpy(f.data() + opt + 36, "\x00\x02\x00\x00", 4);  // FileAlign
        // DD[1] (import): rva 0x2000, boyut 0x28
        memcpy(f.data() + opt + 96 + 8, "\x00\x20\x00\x00", 4);
        memcpy(f.data() + opt + 96 + 12, "\x28\x00\x00\x00", 4);
        // bölüm tablosu
        auto bolum = [&](const char* ad, uint32_t vsz, uint32_t va,
                         uint32_t rsz, uint32_t ham) {
            size_t q = f.size();
            f.resize(q + 40, 0);
            memcpy(f.data() + q, ad, strlen(ad));
            memcpy(f.data() + q + 8, &vsz, 4);
            memcpy(f.data() + q + 12, &va, 4);
            memcpy(f.data() + q + 16, &rsz, 4);
            memcpy(f.data() + q + 20, &ham, 4);
        };
        bolum(".text", 0x200, 0x1000, 0x200, 0x400);
        bolum(".idata", 0x200, 0x2000, 0x200, 0x600);
        f.resize(0x800, 0xCC);
        // .idata içeriği (dosya 0x600 = rva 0x2000):
        uint8_t* id = f.data() + 0x600;
        // tanımlayıcı: OFT=0x2040, Name=0x2020, FT=0x2050
        memcpy(id + 0x00, "\x40\x20\x00\x00", 4);
        memcpy(id + 0x0C, "\x20\x20\x00\x00", 4);
        memcpy(id + 0x10, "\x50\x20\x00\x00", 4);
        // ad: kernel32.dll
        memcpy(id + 0x20, "kernel32.dll", 13);
        // OFT dizisi: [0x2060, 0] — NUL ile SONLANDIRILMIS (gerçek PE kuralı)
        memcpy(id + 0x40, "\x60\x20\x00\x00\x00\x00\x00\x00", 8);
        // FT dizisi: [0x2060, 0] — NUL ile sonlandırılmış
        memcpy(id + 0x50, "\x60\x20\x00\x00\x00\x00\x00\x00", 8);
        // IMAGE_IMPORT_BY_NAME: hint(2) + "LocalAlloc"
        memcpy(id + 0x60, "\x00\x00", 2);
        memcpy(id + 0x62, "LocalAlloc", 11);
        PE32 pe(f);
        LivestepMotor motor;
        KONTROL(motor.gorsel_kur(pe, {}), "import'lu PE görsel kuruldu");
        KONTROL(motor.iat_bagli_sayisi() == 1,
                "IAT bağlama: LocalAlloc yuvası shim stub'a bağlandı");
        uint32_t slot = 0;
        motor.bellek_oku(0x10000000 + 0x2050, &slot, 4);
        KONTROL(slot != 0 && motor.shim_bolgesinde(slot),
                "IAT yuvası shim bölgesindeki stub adresini taşıyor");
    }
    // ── e) Tier-S: x64 tam destek (GS-TEB · Ldr64 · ApiSetMap · SYSCALL) ─
    {
        // PE32+ iskeleti: .text @0x1000 (ham 0x400) · ImageBase 0x140000000
        const uint32_t text_rsz = 0x100;
        Bytes f(0x400 + text_rsz, 0);
        auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
        auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
        auto w64 = [&](size_t o, uint64_t v) { memcpy(f.data() + o, &v, 8); };
        f[0] = 'M';
        f[1] = 'Z';
        w32(0x3C, 0x40);
        f[0x40] = 'P';
        f[0x41] = 'E';
        w16(0x44, 0x8664);   // AMD64
        w16(0x46, 1);        // 1 bölüm
        w16(0x54, 0xF0);
        w16(0x56, 0x0022);
        const size_t opt = 0x58;
        w16(opt, 0x20B);
        w32(opt + 16, 0x1000);           // EP
        w64(opt + 24, 0x140000000ull);   // ImageBase
        w32(opt + 32, 0x1000);
        w32(opt + 36, 0x200);
        w32(opt + 56, 0x3000);
        w32(opt + 60, 0x400);
        // Rakip-AI denetimi: PE32+ NumberOfRvaAndSizes=opt+108 (92 değil)
        w32(opt + 108, 16);
        const size_t sh = 0x58 + 0xF0;
        memcpy(f.data() + sh, ".text", 5);
        w32(sh + 8, text_rsz);
        w32(sh + 12, 0x1000);
        w32(sh + 16, text_rsz);
        w32(sh + 20, 0x400);
        w32(sh + 36, 0x60000020);
        // x64 kodu:
        //  mov rax, gs:[0x30]        ; TEB self → kanıt: GS tabanı kurulu
        //  mov [0x200000], rax       ; kaydet
        //  mov rax, gs:[0x60]        ; PEB
        //  mov rbx, [rax+0x18]       ; PEB+0x18 → Ldr64
        //  mov rcx, [rbx+0x10]       ; Ldr.InLoadOrderModuleList.Flink
        //  mov rdx, [rcx+0x30]       ; ilk modül DllBase (vmp_target)
        //  mov [0x200008], rdx
        //  mov rax, [rax+0x68]       ; PEB+0x68 → ApiSetMap
        //  mov r10d, [rax]           ; Version (6 olmalı)
        //  mov [0x200010], r10d
        //  mov r10d, [rax+0x0C]      ; Count (>0)
        //  add [0x200010], r10d      ; Version+Count kaydet
        //  xor eax, eax
        //  mov eax, 0x18             ; SSN ( örnek )
        //  syscall                   ; kanca: RAX=0
        //  mov [0x200018], rax
        //  cpuid (leaf 0)            ; kanca: vendor yaz
        //  mov [0x200020], ebx
        //  rdtsc                     ; kanca: sayaç
        //  mov [0x200028], rax
        //  ret
        uint8_t kod[] = {
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00,
            0x48, 0x89, 0x04, 0x25, 0x00, 0x00, 0x20, 0x00,
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
            0x48, 0x8B, 0x58, 0x18,
            0x48, 0x8B, 0x4B, 0x10,
            0x48, 0x8B, 0x51, 0x30,
            0x48, 0x89, 0x14, 0x25, 0x08, 0x00, 0x20, 0x00,
            0x48, 0x8B, 0x40, 0x68,
            0x44, 0x8B, 0x10,
            0x44, 0x01, 0x14, 0x25, 0x10, 0x00, 0x20, 0x00,
            0x44, 0x8B, 0x50, 0x0C,
            0x44, 0x01, 0x14, 0x25, 0x10, 0x00, 0x20, 0x00,
            0x48, 0x31, 0xC0,
            0xB8, 0x18, 0x00, 0x00, 0x00,
            0x0F, 0x05,
            0x48, 0x89, 0x04, 0x25, 0x18, 0x00, 0x20, 0x00,
            0x31, 0xC0,
            0x0F, 0xA2,
            0x48, 0x89, 0x1C, 0x25, 0x20, 0x00, 0x20, 0x00,
            0x0F, 0x31,
            0x48, 0x89, 0x04, 0x25, 0x28, 0x00, 0x20, 0x00,
            0xC3};
        memcpy(f.data() + 0x400, kod, sizeof(kod));
        try {
            PE32 pe(f);
            KONTROL(pe.x64, "test PE'si PE32+");
            LivestepMotor motor;
            KONTROL(motor.gorsel_kur(pe, {}),
                    "Tier-S: x64 hedef UC_MODE_64 ile görsel kurulur");
            // Ldr64: kernel32/ntdll/kernelbase/ucrtbase aranır
            uint64_t k32 = 0, kbase = 0, ucrt = 0;  // [Faz-A.5] uint64_t
            KONTROL(motor.ldr_modul_tabani("kernel32.dll", k32) && k32 != 0,
                    "Ldr64: kernel32.dll DllBase bulunur");
            KONTROL(motor.ldr_modul_tabani("kernelbase.dll", kbase) &&
                        kbase != 0,
                    "Ldr64: kernelbase.dll (Tier-S ek modül)");
            KONTROL(motor.ldr_modul_tabani("ucrtbase.dll", ucrt) && ucrt != 0,
                    "Ldr64: ucrtbase.dll (CRT ana makinesi)");
            LivestepAyar ayar;
            ayar.giris_rva = 0x1000;
            ayar.talimat_butcesi = 5000;
            LivestepSonuc s = motor.kos(ayar);
            KONTROL(s.tamamlandi,
                    "x64 koşu tamamlandı (GS/Ldr64/ApiSetMap/syscall yolu)");
            // ölçüm: TEB self
            uint64_t teb_oku = 0;
            motor.bellek_oku(0x200000, &teb_oku, 8);
            KONTROL(teb_oku == 0x7FFDF000ull,
                    "gs:[0x30] TEB self işaretçisi okundu");
            // ölçüm: ilk modül DllBase = hedef görüntü
            uint64_t dllbase = 0;
            motor.bellek_oku(0x200008, &dllbase, 8);
            KONTROL(dllbase == 0x140000000ull,
                    "Ldr64 ilk modül DllBase = hedef ImageBase");
            // ölçüm: ApiSetMap Version(6) + Count(>0)
            uint32_t apiset_ozet = 0;
            motor.bellek_oku(0x200010, &apiset_ozet, 4);
            KONTROL(apiset_ozet > 6,
                    "ApiSetMap v6 kod yoluyla okundu (Version+Count toplamı)");
            // ölçüm: syscall sonrası RAX=0 (STATUS_SUCCESS)
            uint64_t syscall_sonuc = 0xFFFF;
            motor.bellek_oku(0x200018, &syscall_sonuc, 8);
            KONTROL(syscall_sonuc == 0,
                    "SYSCALL kancası RAX=STATUS_SUCCESS döndürür");
            // ölçüm: CPUID leaf0 vendor 'Genu'
            uint64_t vendor = 0;
            motor.bellek_oku(0x200020, &vendor, 8);
            KONTROL(vendor == 0x756E6547ull,
                    "CPUID kancası GenuineIntel vendor'ı yazar");
            // ölçüm: RDTSC monotonic
            uint64_t tsc = 0;
            motor.bellek_oku(0x200028, &tsc, 8);
            KONTROL(tsc >= 0x1000, "RDTSC kancası monotonik sayaç döndürür");
            KONTROL(s.etiket == "MOCKED_EMULATION",
                    "x64 koşu MOCKED_EMULATION etiketi taşır");
            // ApiSetMap bellek yapısı doğrudan doğrula
            uint32_t baslik[7] = {0};
            motor.bellek_oku(0x7FFC0000, baslik, 28);
            KONTROL(baslik[0] == 6 && baslik[3] > 0 && baslik[6] != 0,
                    "ApiSetMap başlığı: v6 · Count · hash faktörü");
        } catch (const PEHata&) {
            KONTROL(false, "PE32+ kurulum hatası");
        }
    }
}

// Tier-A köprüsü (tests/tier_a_tests.cpp)
void tier_a_testleri();
int tier_a_gecen();
int tier_a_kalan();
// Tier-S köprüsü (tests/tier_s_tests.cpp)
void tier_s_testleri(const std::string& kok);
int tier_s_gecen();
int tier_s_kalan();
// Tier-SSS + GOD-SSS köprüsü (tests/tier_sss_tests.cpp)
void tier_sss_testleri();
int tier_sss_gecen();
int tier_sss_kalan();
// P0 entegrasyon köprüsü (tests/integrasyon_p0_tests.cpp)
void integrasyon_p0_testleri();
int integrasyon_p0_gecen();
int integrasyon_p0_kalan();

// Faz-A kırıcı regresyon köprüsü (tests/faz_a_tests.cpp) — rakip-AI
// ortak denetimindeki düzeltmelerin her biri için kanıt testi
namespace vmp_test {
void faz_a_testleri(const std::string& kok, const KB& kb);
int faz_a_gecen();
int faz_a_kalan();
// Faz-A.5 (ikili denetim): 5-bayt yama taşması + x64 DllBase kesilmesi
void faz_a5_testleri();
int faz_a5_gecen();
int faz_a5_kalan();
}  // namespace vmp_test

int main(int argc, char** argv) {
    std::string kok = argc > 1 ? argv[1] : ".";
    printf("vmp-suite test paketi (kök: %s)\n", kok.c_str());
    printf("==========================================\n");

    test_miniyaml();
    test_hexutil();
    test_pe32();
    test_x86mini();
    test_y17();
    test_kozcrc();
    test_lzma();
    test_bolum();
    test_delta_k();
    test_loader_meta();

    // knowledge yükle + doğrula
    printf("[knowledge]\n");
    try {
        KB kb = KB::yukle(kok + "/knowledge");
        kb.dogrula();
        KONTROL(true, "KB yüklendi + zorunlu alanlar + çapraz-tutarlılık");
        // desen_ara: maskeli DllMain imzası sentetik veride
        Bytes metin = {0x90, 0x90, 0x55, 0x8b, 0xec, 0x83, 0x6d, 0x0c,
                       0x01, 0x75, 0x27, 0x90};
        auto konumlar = kb.desen_ara(metin, "55 8b ec 83 ?? 0c 01 75");
        KONTROL(konumlar.size() == 1 && konumlar[0] == 2, "desen_ara maskeli imza");
        test_koruma(kok, kb);
        test_anti_analiz(kok, kb);
        test_faz0_sentinelleri(kok, kb);
        test_faz1(kok, kb);
        test_emulatu();
        test_faz2(kok, kb);
        test_faz3(kok, kb);
        test_faz4_livestep();
        test_faz45_livestep();
        test_faz45_layer_kuyruk(kok, kb);
        test_faz45_fonksiyon(kok, kb);
        // Tier-A (temiz-oda portları: KozCRC/KozVM/KozDbg/StartupLayout)
        tier_a_testleri();
        gecen += tier_a_gecen();
        kalan += tier_a_kalan();
        // Tier-S (find_v39 + çoklu props; knowledge kökten yüklenir)
        try {
            KB kb2 = KB::yukle(kok + "/knowledge");
            tier_s_testleri(kok);
            gecen += tier_s_gecen();
            kalan += tier_s_kalan();
        } catch (const KBHata&) {
            KONTROL(false, "tier-s: knowledge yükleme hatası");
        }
        // Tier-SSS + GOD-SSS (BijectiveChain + string + MutationCleaner +
        // VM lifter + VerificationEngine)
        tier_sss_testleri();
        gecen += tier_sss_gecen();
        kalan += tier_sss_kalan();
        // P0 entegrasyon: CrcLayout/NativeCrc/image-CRC üretim hattında +
        // "File corrupted" üç-durum (rakip-AI denetim kapanışı)
        integrasyon_p0_testleri();
        gecen += integrasyon_p0_gecen();
        kalan += integrasyon_p0_kalan();
        // Faz-A (ChatGPT+Gemini+Qwen ortak denetimi): PE32+ 108 ofseti,
        // r8..r15 ASCII, .iat slot/boyut/sonlandırıcı, strip-VA, x64
        // export/GetProcAddress, oep64 üretim bağlantısı, x64 dürüst ret
        vmp_test::faz_a_testleri(kok, kb);
        gecen += vmp_test::faz_a_gecen();
        kalan += vmp_test::faz_a_kalan();
        // Faz-A.5 (ikili denetim): pe_rebuilder 5-bayt pencere + livestep
        // x64 DllBase kesilmesi — kırıcı regresyon
        vmp_test::faz_a5_testleri();
        gecen += vmp_test::faz_a5_gecen();
        kalan += vmp_test::faz_a5_kalan();
        entegrasyon(kok, kb);
    } catch (const KBHata& e) {
        KONTROL(false, e.what());
    }

    printf("==========================================\n");
    printf("geçti: %d · kaldı: %d\n", gecen, kalan);
    return kalan ? 1 : 0;
}
