// tests/tier_s_tests.cpp — Tier-S testleri (find_v39 şifreli PACKER_INFO +
// çoklu LZMA props + x64 OEP motoru).
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <lzma.h>

#include "vmp/core/kb.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/lzma.hpp"
#include "vmp/emulator/livestep.hpp"
#include <memory>

namespace {

int gecen = 0, kalan = 0;

#define SKONTROL(kosul, mesaj)                                     \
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

/// LZMA1 FORMAT_RAW sıkıştırma (test fixture üretimi; dict 64MB props
/// 5d 00 00 00 04).
Bytes lzma1_sikistir(const Bytes& giris, uint32_t dict_size) {
    lzma_options_lzma opt;
    if (lzma_lzma_preset(&opt, 9 /* extreme olmayan */)) return {};
    opt.dict_size = dict_size;
    opt.lc = 3;
    opt.lp = 0;
    opt.pb = 2;
    lzma_filter filtre[2];
    filtre[0].id = LZMA_FILTER_LZMA1;
    filtre[0].options = &opt;
    filtre[1].id = LZMA_VLI_UNKNOWN;
    filtre[1].options = nullptr;
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_raw_encoder(&strm, filtre) != LZMA_OK) return {};
    Bytes out;
    out.reserve(giris.size() / 2 + 64);
    strm.next_in = giris.data();
    strm.avail_in = giris.size();
    uint8_t tampon[16 * 1024];
    lzma_ret ret = LZMA_OK;
    while (ret != LZMA_STREAM_END) {
        strm.next_out = tampon;
        strm.avail_out = sizeof(tampon);
        ret = lzma_code(&strm, LZMA_FINISH);
        if (ret != LZMA_OK && ret != LZMA_STREAM_END) {
            lzma_end(&strm);
            return {};
        }
        out.insert(out.end(), tampon, tampon + (sizeof(tampon) - strm.avail_out));
    }
    lzma_end(&strm);
    return out;
}

/// Sentetik VMP-3.9-benzeri paketli PE: .text(raw) + .data(raw: akışlar +
/// ŞİFRELİ packer_info) + 2 rsz=0 hedef bölüm.
struct V39Paket {
    Bytes dosya;
    uint32_t anahtar = 0;
    std::vector<uint32_t> dest_rvalar;
    std::map<uint32_t, Bytes> akis_icerikleri;  // dst_rva → orijinal içerik
};

V39Paket v39_paket_uret(uint32_t anahtar, uint32_t dict_boyutu,
                        bool stok_props_gom) {
    V39Paket paket;
    paket.anahtar = anahtar;
    // hedef bölümler: rsz=0, ham=0, UNINITIALIZED DEĞİL (karakteristik 0x60000020)
    paket.dest_rvalar = {0x4000, 0x5000};
    std::map<uint32_t, Bytes> icerikler;
    for (size_t i = 0; i < paket.dest_rvalar.size(); ++i) {
        Bytes icerik(0x800, 0);
        // içerik: tanınabilir desen + PE-benzeri başlık
        icerik[0] = 'M';
        icerik[1] = 'Z';
        for (size_t j = 2; j < icerik.size(); ++j)
            icerik[j] = uint8_t((j * 7 + i * 13) & 0xFF);
        icerikler[paket.dest_rvalar[i]] = icerik;
    }
    // .data: akışlar + (opsiyonel) stok props + şifreli tablo
    Bytes data;
    std::vector<uint32_t> src_rvalar;
    for (auto& [dst, icerik] : icerikler) {
        Bytes sik = lzma1_sikistir(icerik, dict_boyutu);
        // akış RVA'sı = data_rva + data_içi_ofset
        uint32_t akis_rva = 0x2000 + uint32_t(data.size());
        src_rvalar.push_back(akis_rva);
        data.insert(data.end(), sik.begin(), sik.end());
        // hizala
        while (data.size() % 16) data.push_back(0xCC);
    }
    (void)stok_props_gom;  // props akışların içinde kendiliğinden olabilir;
                           // kasıtlı ekleme yapılmaz (sınama find_v39 yolunu
                           // zorlar)
    // şifreli tablo: <src_rva düz><dst ^ rol32(key,7k)>
    auto rol32 = [](uint32_t v, unsigned n) {
        n &= 31;
        return n ? ((v << n) | (v >> (32 - n))) : v;
    };
    for (size_t k = 0; k < src_rvalar.size(); ++k) {
        uint32_t src = src_rvalar[k];
        uint32_t dst_sakli =
            paket.dest_rvalar[k] ^ rol32(anahtar, unsigned(7 * k));
        uint8_t e[8];
        memcpy(e, &src, 4);
        memcpy(e + 4, &dst_sakli, 4);
        data.insert(data.end(), e, e + 8);
    }
    // PE iskeleti: 2 ham bölüm (.text @0x400, .data @0x600) + 2 bos bölüm
    const uint32_t text_rsz = 0x200, data_ham = 0x400 + 0x200;
    Bytes f(data_ham + data.size(), 0);
    auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
    f[0] = 'M';
    f[1] = 'Z';
    w32(0x3C, 0x40);
    f[0x40] = 'P';
    f[0x41] = 'E';
    w16(0x44, 0x014C);
    w16(0x46, 4);
    w16(0x54, 0xE0);
    w16(0x56, 0x22);
    const size_t opt = 0x58;
    w16(opt, 0x10B);
    w32(opt + 16, 0x1000);
    w32(opt + 28, 0x10000000);
    w32(opt + 32, 0x1000);
    w32(opt + 36, 0x200);
    w32(opt + 56, 0x6000);
    w32(opt + 60, 0x400);
    w32(opt + 92, 16);
    const size_t sh = 0x58 + 0xE0;
    auto bolum = [&](size_t i, const char* ad, uint32_t vsz, uint32_t va,
                     uint32_t rsz, uint32_t ham, uint32_t kr) {
        size_t o = sh + i * 40;
        memcpy(f.data() + o, ad, strlen(ad));
        w32(o + 8, vsz);
        w32(o + 12, va);
        w32(o + 16, rsz);
        w32(o + 20, ham);
        w32(o + 36, kr);
    };
    // .text yürütülebilir (EP içerir)
    bolum(0, ".text", text_rsz, 0x1000, text_rsz, 0x400, 0x60000020);
    // .data: akışlar + tablo
    bolum(1, ".data", uint32_t(data.size()), 0x2000, uint32_t(data.size()),
          data_ham, 0x40000040);  // INITIALIZED_DATA|READ
    // hedefler: rsz=0, ham=0, UNINITIALIZED DEĞİL (0x60000020)
    bolum(2, ".dst0", 0x1000, 0x4000, 0, 0, 0x60000020);
    bolum(3, ".dst1", 0x1000, 0x5000, 0, 0, 0x60000020);
    memcpy(f.data() + 0x400, Bytes(text_rsz, 0x90).data(), text_rsz);
    memcpy(f.data() + data_ham, data.data(), data.size());
    paket.dosya = std::move(f);
    paket.akis_icerikleri = std::move(icerikler);
    return paket;
}

}  // namespace

// ── find_v39 + çoklu props ───────────────────────────────────────────────────
static void test_find_v39(const std::string& kok) {
    printf("[tier-s find_v39]\n");
    // a) lzma1_sikistir + lzma_raw_coz gidiş-dönüş (dict 64MB)
    {
        Bytes giris(0x1000, 0);
        for (size_t i = 0; i < giris.size(); ++i)
            giris[i] = uint8_t((i * 31 + i / 256) & 0xFF);
        Bytes sik = lzma1_sikistir(giris, 0x04000000);
        SKONTROL(!sik.empty() && sik[0] == 0,
                 "LZMA1 64MB sıkıştırma üretildi (ilk bayt 0x00)");
        auto coz = lzma_raw_coz(sik.data(), sik.size(), 0x04000000, 3, 0, 2);
        SKONTROL(coz && *coz == giris, "gidiş-dönüş birebir");
        // sonda doğrulaması
        SKONTROL(lzma_sonda(sik.data(), sik.size(), 0x04000000, 3, 0, 2),
                 "lzma_sonda canlı akışı onaylar");
        Bytes cop(64, 0xAB);
        SKONTROL(!lzma_sonda(cop.data(), cop.size(), 0x04000000, 3, 0, 2),
                 "lzma_sonda çöp akışı reddeder");
    }
    // b) props ayrıştırma
    {
        uint32_t d, lc, lp, pb;
        const uint8_t p1[5] = {0x5D, 0x00, 0x00, 0x00, 0x01};
        const uint8_t p4[5] = {0x5D, 0x00, 0x00, 0x00, 0x04};
        SKONTROL(lzma_props_ayristir(p1, d, lc, lp, pb) && lc == 3 &&
                     lp == 0 && pb == 2,
                 "props 5d/01 → lc3 lp0 pb2");
        SKONTROL(lzma_props_ayristir(p4, d, lc, lp, pb) && d == 0x04000000,
                 "props 5d/04 → dict 64MB");
    }
    // c) find_v39 tam zincir (klasik tablo YOK → şifreli yol)
    KB kb;
    try {
        kb = KB::yukle(kok + "/knowledge");
    } catch (...) {
        printf("  SKIP: knowledge yok\n");
        return;
    }
    {
        auto paket = v39_paket_uret(0x13579BDFu, 0x04000000, true);
        PE32 pe(paket.dosya);
        LzmaDetay detay;
        bool oldu = false;
        std::map<uint32_t, Bytes> akislar;
        try {
            akislar = lzma_asamasi(pe, kb, detay);
            oldu = true;
        } catch (const HataRaporu&) {
            oldu = false;
        }
        SKONTROL(oldu, "find_v39: şifreli PACKER_INFO açıldı");
        SKONTROL(detay.v39_sifreli, "detay.v39_sifreli etiketi taşınır");
        SKONTROL(detay.v39_anahtar == 0x13579BDFu, "anahtar doğru çözüldü");
        SKONTROL(akislar.size() == 2, "2 akış decode edildi");
        int eslesen = 0;
        for (const auto& [dst, icerik] : akislar) {
            auto it = paket.akis_icerikleri.find(dst);
            if (it != paket.akis_icerikleri.end() && it->second == icerik)
                ++eslesen;
        }
        SKONTROL(eslesen == 2, "her iki akış içeriği birebir doğrulandı");
        SKONTROL(detay.src_yorumu == "v39-rol32",
                 "src_yorumu v39-rol32 (kanıt zinciri)");
    }
    // d) farklı anahtar + farklı dict (16MB stok dışı) — evrensellik
    {
        auto paket = v39_paket_uret(0xCAFEBABEu, 0x01000000, false);
        PE32 pe(paket.dosya);
        LzmaDetay detay;
        bool oldu = false;
        std::map<uint32_t, Bytes> akislar;
        try {
            akislar = lzma_asamasi(pe, kb, detay);
            oldu = true;
        } catch (const HataRaporu&) {
            oldu = false;
        }
        // 16MB dict: props 5d 00 00 00 01 stok DEĞİL ama dosya-içi tarama
        // props'u bulmalı → klasik yol da denebilir; her yoldan açılmalı
        SKONTROL(oldu, "16MB varyantı da açılır (stok/dosya-içi props)");
        if (oldu) {
            int eslesen = 0;
            for (const auto& [dst, icerik] : akislar) {
                auto it = paket.akis_icerikleri.find(dst);
                if (it != paket.akis_icerikleri.end() && it->second == icerik)
                    ++eslesen;
            }
            SKONTROL(eslesen == 2, "16MB varyantı içerik birebir");
        }
    }
    // e) negatif: tablo yapısı BOZUK (src geçersiz) → dürüst hata
    {
        auto paket = v39_paket_uret(0x11111111u, 0x04000000, true);
        Bytes& f = paket.dosya;
        // tablo konumu: data sonunda — dosya sonundaki 16 bayt.
        // 0. girdinin src RVA'sını geçersiz kıl (0) → makulilik kapısı
        // reddeder; dst'ler tutarlı kalsa bile tablo KANITLANAMAZ.
        size_t tablo = f.size() - 16;
        uint32_t gecersiz_src = 0;
        memcpy(f.data() + tablo, &gecersiz_src, 4);
        PE32 pe(f);
        LzmaDetay detay;
        bool hata_atti = false;
        try {
            lzma_asamasi(pe, kb, detay);
        } catch (const HataRaporu&) {
            hata_atti = true;
        }
        SKONTROL(hata_atti,
                 "bozuk-src tablo → dürüst hata (sahte akış yok)");
        // e2) dst'yi geçersiz kıl (dest kümesi dışına) → anahtar zinciri
        // çöker, hiçbir seed eşleşemez
        auto paket2 = v39_paket_uret(0x22222222u, 0x04000000, true);
        size_t tablo2 = paket2.dosya.size() - 16;
        uint32_t cop_dst = 0xdeadbee0;  // dest kümesi dışında
        memcpy(paket2.dosya.data() + tablo2 + 4, &cop_dst, 4);
        PE32 pe2(paket2.dosya);
        LzmaDetay detay2;
        bool hata2 = false;
        try {
            lzma_asamasi(pe2, kb, detay2);
        } catch (const HataRaporu&) {
            hata2 = true;
        }
        SKONTROL(hata2, "dest-dışı dst → dürüst hata");
    }
}


// ── x64 OEP motoru (Tier-S-2) ────────────────────────────────────────────────
#include "vmp/unpack/oep64.hpp"
#include "vmp/unpack/crc_layout.hpp"  // pe_goruntuye_esle

namespace {

/// x64 sentetik görüntü: .text içinde desenler.
struct X64Goruntu {
    Bytes goruntu;
    std::shared_ptr<PE32> pe;
};

/// __scrt_common_main_seh gövdesi üret (byte akışı — skor >= 16).
Bytes scrt_seh64_govde_uret(bool rsi_kaydet, bool durum_yaz) {
    Bytes b;
    auto ekle = [&](std::initializer_list<uint8_t> xs) {
        for (uint8_t x : xs) b.push_back(x);
    };
    ekle({0x48, 0x89, 0x5C, 0x24, 0x08});               // mov [rsp+8], rbx
    if (rsi_kaydet) ekle({0x48, 0x89, 0x74, 0x24, 0x10});  // mov [rsp+10], rsi
    ekle({0x57});                                        // push rdi
    ekle({0x48, 0x83, 0xEC, 0x28});                      // sub rsp, 28
    ekle({0xB9, 0x01, 0x00, 0x00, 0x00});                // mov ecx, 1
    ekle({0xE8, 0x00, 0x00, 0x00, 0x00});                // call init_crt
    ekle({0x84, 0xC0});                                  // test al, al
    if (durum_yaz) {
        ekle({0xC7, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00});  // mov [rip+d],1
        ekle({0x48, 0x8D, 0x15, 0x00, 0x00, 0x00, 0x00});  // lea rdx, [rip+d]
        ekle({0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00});  // lea rcx, [rip+d]
        ekle({0xE8, 0x00, 0x00, 0x00, 0x00});              // call _initterm
        ekle({0xB8, 0xFF, 0x00, 0x00, 0x00});              // mov eax, 0FFh
    }
    for (int i = 0; i < 8; ++i) b.push_back(0x90);
    return b;
}

/// _DllMainCRTStartup gövdesi üret.
Bytes dll_crt64_govde_uret() {
    Bytes b;
    auto ekle = [&](std::initializer_list<uint8_t> xs) {
        for (uint8_t x : xs) b.push_back(x);
    };
    ekle({0x48, 0x89, 0x5C, 0x24, 0x08});   // mov [rsp+8], rbx
    ekle({0x48, 0x89, 0x74, 0x24, 0x10});   // mov [rsp+10], rsi
    ekle({0x57});                            // push rdi
    ekle({0x48, 0x83, 0xEC, 0x20});          // sub rsp, 20
    ekle({0x49, 0x8B, 0xF8});                // mov rdi, r8
    ekle({0x8B, 0xDA});                      // mov ebx, edx
    ekle({0x48, 0x8B, 0xF1});                // mov rsi, rcx
    ekle({0x83, 0xFA, 0x01});                // cmp edx, 1
    ekle({0x75, 0x05});                      // jne +5
    ekle({0xE8, 0x00, 0x00, 0x00, 0x00});    // call __security_init_cookie
    ekle({0x4C, 0x8B, 0xC7});                // mov r8, rdi
    ekle({0x8B, 0xD3});                      // mov edx, ebx
    ekle({0x48, 0x8B, 0xCE});                // mov rcx, rsi
    ekle({0x48, 0x8B, 0x5C, 0x24, 0x30});    // mov rbx, [rsp+30]
    ekle({0x48, 0x8B, 0x74, 0x24, 0x38});    // mov rsi, [rsp+38]
    ekle({0x48, 0x83, 0xC4, 0x20});          // add rsp, 20
    ekle({0x5F});                            // pop rdi
    ekle({0xE9, 0x00, 0x00, 0x00, 0x00});    // jmp dispatch
    return b;
}

/// __security_init_cookie gövdesi (64-bit sabit içerir).
Bytes cerez64_govde_uret() {
    Bytes b(32, 0x90);
    uint64_t cerez = 0x00002B992DDFA232ull;
    memcpy(b.data() + 8, &cerez, 8);
    return b;
}

/// x64 PE + görüntü üret: .text (kod) + .data.
X64Goruntu x64_goruntu_uret(const Bytes& text_icerik, uint32_t ep_uzunluk_ici,
                            bool dll) {
    // iskelet: DOS+PE32+ + .text @0x1000 (ham 0x400) + .data @0x2000
    const uint32_t text_rsz = uint32_t(text_icerik.size());
    const uint32_t data_ham = 0x400 + ((text_rsz + 0x1FF) & ~0x1FFu);
    Bytes f(data_ham + 0x100, 0);
    auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
    auto w64 = [&](size_t o, uint64_t v) { memcpy(f.data() + o, &v, 8); };
    f[0] = 'M'; f[1] = 'Z';
    w32(0x3C, 0x40);
    f[0x40] = 'P'; f[0x41] = 'E';
    w16(0x44, 0x8664);
    w16(0x46, 2);
    w16(0x54, 0xF0);
    w16(0x56, dll ? 0x2022 : 0x0022);  // DLL bayrağı
    const size_t opt = 0x58;
    w16(opt, 0x20B);
    w32(opt + 16, 0x1000 + ep_uzunluk_ici);  // EP
    w64(opt + 24, 0x140000000ull);
    w32(opt + 32, 0x1000);
    w32(opt + 36, 0x200);
    w32(opt + 56, 0x3000);
    w32(opt + 60, 0x400);
    // Rakip-AI denetimi: PE32+ NumberOfRvaAndSizes opt+108'dir (92 x86
    // ofsetidir — PE32+ düzeninde yığın alanlarının ortasına düşer)
    w32(opt + 108, 16);
    const size_t sh = 0x58 + 0xF0;
    auto bolum = [&](size_t i, const char* ad, uint32_t vsz, uint32_t va,
                     uint32_t rsz, uint32_t ham, uint32_t kr) {
        size_t o = sh + i * 40;
        memcpy(f.data() + o, ad, strlen(ad));
        w32(o + 8, vsz);
        w32(o + 12, va);
        w32(o + 16, rsz);
        w32(o + 20, ham);
        w32(o + 36, kr);
    };
    bolum(0, ".text", text_rsz, 0x1000, text_rsz, 0x400, 0x60000020);
    bolum(1, ".data", 0x100, 0x2000, 0x100, data_ham, 0xC0000040);
    memcpy(f.data() + 0x400, text_icerik.data(), text_icerik.size());
    X64Goruntu x;
    x.pe = std::make_shared<PE32>(f);
    size_t co = 0;
    pe_goruntuye_esle(f, x.goruntu, co);
    return x;
}

}  // namespace

static void test_oep64() {
    printf("[tier-s x64-OEP]\n");
    // a) __scrt_common_main_seh doğrudan EP'de
    {
        Bytes text;
        Bytes seh = scrt_seh64_govde_uret(true, true);
        text.insert(text.end(), seh.begin(), seh.end());
        auto x = x64_goruntu_uret(text, 0, false);
        Oep64Sonuc s = oep64_bul(*x.pe, x.goruntu, false);
        SKONTROL(s.oep_rva == 0x1000, "EP = __scrt_common_main_seh bulunur");
        SKONTROL(s.giris_turu.find("scrt-seh64") != std::string::npos,
                 "giriş türü scrt-seh64");
        SKONTROL(s.skor >= 16, "skor eşiği geçilir");
    }
    // b) _DllMainCRTStartup EP'de (DLL tercihi)
    {
        Bytes text;
        Bytes dll = dll_crt64_govde_uret();
        text.insert(text.end(), dll.begin(), dll.end());
        auto x = x64_goruntu_uret(text, 0, true);
        Oep64Sonuc s = oep64_bul(*x.pe, x.goruntu, true);
        SKONTROL(s.oep_rva == 0x1000, "EP = _DllMainCRTStartup bulunur");
        SKONTROL(s.giris_turu.find("dll-crt64") != std::string::npos,
                 "giriş türü dll-crt64");
    }
    // c) mainCRTStartup stub: EP → jmp → stub → call cookie + jmp seh
    {
        Bytes text;
        // 0x1000: jmp stub (0x1040)
        text.push_back(0xE9);
        int32_t rel1 = int32_t(0x1040 - 0x1005);
        uint8_t r1[4]; memcpy(r1, &rel1, 4);
        for (uint8_t b : r1) text.push_back(b);
        text.resize(0x40, 0x90);  // dolgu
        // 0x1040: stub: sub rsp,28; call cookie(0x10A0); add rsp,28; jmp seh(0x10E0)
        Bytes stub;
        auto ekle = [&](std::initializer_list<uint8_t> xs) {
            for (uint8_t b : xs) stub.push_back(b);
        };
        ekle({0x48, 0x83, 0xEC, 0x28});
        ekle({0xE8});
        int32_t rel_cookie = int32_t(0x10A0 - (0x1040 + 4 + 5));
        uint8_t rc[4]; memcpy(rc, &rel_cookie, 4);
        for (uint8_t b : rc) stub.push_back(b);
        ekle({0x48, 0x83, 0xC4, 0x28});
        ekle({0xE9});
        int32_t rel_seh = int32_t(0x10E0 - (0x1040 + 13 + 5));
        uint8_t rs[4]; memcpy(rs, &rel_seh, 4);
        for (uint8_t b : rs) stub.push_back(b);
        ekle({0x90});
        text.insert(text.end(), stub.begin(), stub.end());
        text.resize(0xA0, 0x90);
        // 0x10A0: __security_init_cookie (sabitli)
        Bytes cerez = cerez64_govde_uret();
        text.insert(text.end(), cerez.begin(), cerez.end());
        text.resize(0xE0, 0x90);
        // 0x10E0: __scrt_common_main_seh (tam gövde — skor >= 16 gerekir)
        Bytes seh = scrt_seh64_govde_uret(true, true);
        text.insert(text.end(), seh.begin(), seh.end());
        auto x = x64_goruntu_uret(text, 0, false);
        Oep64Sonuc s = oep64_bul(*x.pe, x.goruntu, false);
        SKONTROL(s.oep_rva == 0x1040, "EP→jmp→mainCRTStartup-stub zinciri (inen adres)");
        SKONTROL(s.giris_turu.find("stub64") != std::string::npos,
                 "giriş türü main-crt-stub64");
    }
    // d) desen yok → dürüst mevcut-EP
    {
        Bytes text(0x100, 0x90);
        auto x = x64_goruntu_uret(text, 0, false);
        Oep64Sonuc s = oep64_bul(*x.pe, x.goruntu, false);
        SKONTROL(s.oep_rva == 0x1000 && s.giris_turu.find("mevcut") != std::string::npos,
                 "kanıt yoksa EP dokunulmaz (dürüst dönüş)");
    }
    // e) jmp-zinciri takibi: EP 90-dolgulu jmp'lerle hedefe iner
    {
        Bytes text(0x100, 0x90);
        // 0x1000: 90 90, 0x1002: jmp +0x10 (0x1015)
        text[2] = 0xEB;
        text[3] = 0x11;  // 0x1002+2+0x11 = 0x1015
        // 0x1015: seh başlangıcı
        Bytes seh = scrt_seh64_govde_uret(true, true);
        memcpy(text.data() + 0x15, seh.data(), seh.size());
        auto x = x64_goruntu_uret(text, 0, false);
        uint32_t inen = jmp_zinciri_takip(x.goruntu, 0x1000);
        SKONTROL(inen == 0x1015, "90/CC atlamalı jmp-zinciri hedefe iner");
        Oep64Sonuc s = oep64_bul(*x.pe, x.goruntu, false);
        SKONTROL(s.oep_rva == 0x1015 && s.giris_turu.find("scrt-seh64") != std::string::npos,
                 "zincir-sonu seh deseni bulunur");
    }
}


// ── Tier-S-4: find_xfers + StubEmulator + .iat + strip-vmp ───────────────────
#include "vmp/vm/xfers.hpp"
#include "vmp/unpack/pe_rebuilder.hpp"

static void test_s4_zincir() {
    printf("[tier-s xfers+stub+iat+strip]\n");
    if (!disasm::hazir()) {
        printf("  SKIP: zydis yok\n");
        return;
    }
    // sentetik paketli PE32: .text (koçanlı kod) + .data + .vmp (VM bölümü,
    // rsz'li — basit stub gövdeleri)
    const uint32_t text_rva = 0x1000, vmp_rva = 0x4000;
    Bytes text(0x400, 0x90);
    // koçan 1 (call @0x1010): push eax; call VM_stub1 (0x4010)
    text[0x10] = 0x50;
    {
        uint8_t call[5] = {0xE8};
        int32_t rel = int32_t(0x4010 - (0x1000 + 0x11 + 5));
        memcpy(call + 1, &rel, 4);
        memcpy(text.data() + 0x11, call, 5);
    }
    // koçan 2 (jmp @0x1030): jmp VM_stub2 (0x4030) — k_vm_jmp adayı
    {
        uint8_t jmp[5] = {0xE9};
        int32_t rel = int32_t(0x4030 - (0x1000 + 0x30 + 5));
        memcpy(jmp + 1, &rel, 4);
        memcpy(text.data() + 0x30, jmp, 5);
    }
    // [Faz-A.5] koçan sonrası GERÇEK talimatlar (NOP dolgusu DEĞİL — eski
    // 6-bayt taşması 0x90 dolgusunda görünmezdi; gerçek talimat ilk baytı
    // ezilirse test KIRILIR)
    // 0x1016: mov eax, 0x11223344 (koçan 1'in hemen sonrası — resume)
    text[0x16] = 0xB8;
    text[0x17] = 0x44; text[0x18] = 0x33; text[0x19] = 0x22; text[0x1A] = 0x11;
    // 0x1035: mov ecx, 0x55667788 (koçan 2'nin hemen sonrası)
    text[0x35] = 0xB9;
    text[0x36] = 0x88; text[0x37] = 0x77; text[0x38] = 0x66; text[0x39] = 0x55;
    // ölü-veri bölgesi: içinde e8 baytı VAR ama talimat değil (operand içi)
    // 0x50: mov eax, imm32 (içinde e8 geçer) → doğrusal tarama bulur ama
    // talimat sınırında DEĞİL (CFG reddetmeli; doğrusal FP kaydı taşır)
    text[0x50] = 0xB8;
    text[0x51] = 0xE8;
    text[0x52] = 0x00;
    text[0x53] = 0x00;
    text[0x54] = 0x00;
    // VM bölümü (ham): stub1 = ret (düz dönüş) · stub2 = jmp geri .text+0x40
    Bytes vmp(0x200, 0xCC);
    vmp[0x10] = 0xC3;                      // stub1: ret → k_vm_call adayı
    vmp[0x30] = 0xE9;                      // stub2: jmp 0x1040
    {
        int32_t rel = int32_t(0x1040 - (0x4030 + 5));
        memcpy(vmp.data() + 0x31, &rel, 4);
    }
    // PE iskeleti (2 ham bölüm)
    Bytes f(0x400 + 0x400 + 0x200 + 0x400, 0);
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
    bolum(0, ".text", 0x400, 0x1000, 0x400, 0x400, 0x60000020);
    bolum(1, ".vmp", 0x200, 0x4000, 0x200, 0x800, 0x60000020);
    memcpy(f.data() + 0x400, text.data(), text.size());
    memcpy(f.data() + 0x800, vmp.data(), vmp.size());
    PE32 pe(f);

    // ── a) find_xfers ────────────────────────────────────────────────────
    auto xr = find_xfers(pe, text, text_rva, {{vmp_rva, vmp_rva + 0x200}});
    int cfg_olan = 0, lineer_olan = 0;
    for (const auto& x : xr.aktarimlar)
        if (x.kok == "cfg") ++cfg_olan;
        else ++lineer_olan;
    SKONTROL(cfg_olan == 2, "CFG yürüyüşü 2 gerçek koçanı bulur (call+jmp)");
    // FP koçan (0xB8 imm'si): doğrusal tarama bunu da aday sayar —
    // talimat sınırı doğrulaması olmadığı için DÜRÜST kayıt:
    SKONTROL(xr.aktarimlar.size() >= 2, "aktarım listesi en az 2 gerçek");
    bool call_var = false, jmp_var = false;
    for (const auto& x : xr.aktarimlar) {
        if (x.kok != "cfg") continue;
        if (!x.jmp_mi && x.rva == 0x1011) call_var = true;
        if (x.jmp_mi && x.rva == 0x1030) jmp_var = true;
    }
    SKONTROL(call_var, "call koçanı (0x1011) doğru sınıflandı");
    SKONTROL(jmp_var, "jmp koçanı (0x1030) doğru sınıflandı");

    // ── b) StubEmulator (write-rollback sınıflandırma) ──────────────────
    if (livestep_kullanilabilir()) {
        std::map<uint32_t, Bytes> harita;
        harita[text_rva] = text;          // RVA-keyed
        harita[vmp_rva] = vmp;
        // VM bölümü .text'ten YÜKSEK RVA'da; harita RVA=adres olarak
        // kullanılır (taban 0 varsayımı — stublar bağıl koşar)
        StubEmulatorRapor sr = stublari_siniflandir(pe, harita,
                                                    xr.aktarimlar, false, 768);
        SKONTROL(sr.sonuclar.size() == xr.aktarimlar.size(),
                 "her aktarım için stub koşusu yapıldı");
        int call_sinifi = 0, jmp_sinifi = 0;
        for (const auto& s : sr.sonuclar) {
            if (s.sinif == StubSinif::KVmCall) ++call_sinifi;
            if (s.sinif == StubSinif::KVmJmp) ++jmp_sinifi;
        }
        SKONTROL(call_sinifi >= 1, "ret-dönen stub → k_vm_call sınıflandı");
        SKONTROL(jmp_sinifi >= 1, "geri-dallanan stub → k_vm_jmp sınıflandı");
    } else {
        printf("  SKIP: unicorn yok — stub koşusu atlandı\n");
    }

    // ── c) referanssız .iat inşası + yama ────────────────────────────────
    std::vector<CozulmusKocan> cozulen;
    {
        CozulmusKocan k1;
        k1.xfer_rva = 0x1011;
        k1.uzunluk = 5;          // [Faz-A.5] kanıtlı E8 uzunluğu
        k1.resume_rva = 0x1016;  // call 5 bayt (push'tan sonra)
        k1.jmp_mi = false;
        k1.dll = "kernel32.dll";
        k1.api = "LocalAlloc";
        cozulen.push_back(k1);
        CozulmusKocan k2;
        k2.xfer_rva = 0x1030;
        k2.uzunluk = 5;          // [Faz-A.5] kanıtlı E9 uzunluğu
        k2.resume_rva = 0x1035;
        k2.jmp_mi = true;
        k2.dll = "kernel32.dll";
        k2.api = "VirtualAlloc";
        cozulen.push_back(k2);
    }
    IatInsaaSonuc ins = iat_insaa_ve_yama(pe, cozulen);
    SKONTROL(!ins.hata, ".iat inşası hatasız");
    if (!ins.hata) {
        SKONTROL(ins.slot_sayisi == 2, "2 API yuvası");
        SKONTROL(ins.yamanan_kocan == 2, "2 koçan yamalandı");
        SKONTROL(ins.trambolin_kocan == 2,
                 "iki 5-bayt koçan da E8/E9→trambolin ile yamandı");
        SKONTROL(ins.atlanan_kocan == 0, "atlanan koçan yok");
        // çıktı PE olarak yeniden çözülür
        try {
            PE32 yeni(ins.cikti);
            SKONTROL(yeni.bolumler.size() == 4,
                     "yeni PE 4 bölümlü (.iat + .tramp eklendi)");
            const Bolum* iat = yeni.bolum(".iat");
            SKONTROL(iat != nullptr, ".iat bölümü mevcut");
            const Bolum* tramp = yeni.bolum(".tramp");
            SKONTROL(tramp != nullptr, ".tramp bölümü mevcut");
            if (tramp) {
                SKONTROL((tramp->karakteristik & 0x20000000) != 0,
                         ".tramp YÜRÜTÜLEBİLİR (IMAGE_SCN_MEM_EXECUTE)");
                SKONTROL(tramp->vsz == 16, "2 trambolin girdisi (2×8 bayt)");
            }
            if (iat) {
                SKONTROL(iat->rsz > 0 && iat->ham > 0, ".iat bölümü içerikli");
                // descriptor dizisi: 2 DLL? — tek dll (kernel32) → 1+1 kayıt
                auto d0 = yeni.rva_ham(iat->va);
                SKONTROL(d0.has_value(), ".iat RVA'ya eşlenir");
                if (d0) {
                    uint32_t oft = 0, name_rva = 0, ft = 0;
                    memcpy(&oft, ins.cikti.data() + *d0, 4);
                    memcpy(&name_rva, ins.cikti.data() + *d0 + 12, 4);
                    memcpy(&ft, ins.cikti.data() + *d0 + 16, 4);
                    SKONTROL(oft != 0 && name_rva != 0 && ft != 0,
                             "descriptor alanları dolu");
                    // DLL adı okunabilir
                    auto no = yeni.rva_ham(name_rva);
                    if (no) {
                        std::string ad(reinterpret_cast<const char*>(
                                           ins.cikti.data() + *no));
                        SKONTROL(ad == "kernel32.dll",
                                 "descriptor DLL adı doğru");
                    }
                }
            }
            // [Faz-A.5] KIRICI: 5 baytlık koçan → E8/E9 rel32 → trambolin.
            // Eski kod burada 6 bayt FF15/FF25 yazıyordu → 0x1016/0x1035'teki
            // GERÇEK talimatın ilk baytı eziliyordu.
            auto h1 = yeni.rva_ham(0x1011);
            if (h1) {
                SKONTROL(ins.cikti[*h1] == 0xE8,
                         "call koçanı 5-bayt E8 ile yamalandı (FF15 değil)");
                int32_t rel = 0;
                memcpy(&rel, ins.cikti.data() + *h1 + 1, 4);
                const uint32_t hedef = 0x1011 + 5 + uint32_t(rel);
                SKONTROL(tramp && hedef >= tramp->va &&
                             hedef < tramp->va + tramp->vsz,
                         "E8 hedefi .tramp içinde (trambolin girdisi)");
                // trambolin gövdesi: FF 25 <slot VA> — slot .iat IAT-dizisinde
                auto th = yeni.rva_ham(hedef);
                if (th && tramp) {
                    SKONTROL(ins.cikti[*th] == 0xFF &&
                                 ins.cikti[*th + 1] == 0x25,
                             "trambolin gövdesi FF 25 [slot VA]");
                    uint32_t slot_va = 0;
                    memcpy(&slot_va, ins.cikti.data() + *th + 2, 4);
                    SKONTROL(slot_va >= yeni.goruntu_tabani + ins.iat_bolum_rva,
                             "trambolin slot VA'sı .iat bölgesinde");
                }
                // SONRAKİ TALİMAT DOKUNULMADI (0x1016: B8 44 33 22 11)
                SKONTROL(ins.cikti[*h1 + 5] == 0xB8 &&
                             ins.cikti[*h1 + 6] == 0x44 &&
                             ins.cikti[*h1 + 7] == 0x33 &&
                             ins.cikti[*h1 + 8] == 0x22 &&
                             ins.cikti[*h1 + 9] == 0x11,
                         "koçan sonrası mov eax,imm32 talimatı BOZULMADI");
            }
            auto h2 = yeni.rva_ham(0x1030);
            if (h2) {
                SKONTROL(ins.cikti[*h2] == 0xE9,
                         "jmp koçanı 5-bayt E9 ile yamalandı (FF25 değil)");
                SKONTROL(ins.cikti[*h2 + 5] == 0xB9,
                         "jmp sonrası mov ecx,imm32 ilk baytı BOZULMADI");
            }
        } catch (const PEHata&) {
            SKONTROL(false, "yamalı çıktı PE olarak çözülemedi");
        }
    }

    // ── d) strip-vmp ─────────────────────────────────────────────────────
    StripVmpSonuc st = strip_vmp(pe, 0x1000, {".vmp"});
    SKONTROL(!st.hata, "strip-vmp hatasız");
    SKONTROL(st.atilan_bolumler.size() == 1 && st.atilan_bolumler[0] == ".vmp",
             ".vmp bölümü atıldı");
    try {
        PE32 yeni(st.cikti);
        SKONTROL(yeni.bolumler.size() == 1, "çıktı tek bölümlü (.text)");
        SKONTROL(yeni.ep_rva == 0x1000, "OEP güncellendi");
        SKONTROL(yeni.bolum(".vmp") == nullptr, ".vmp yok");
        SKONTROL(yeni.bolum(".text") != nullptr, ".text korundu");
    } catch (const PEHata&) {
        SKONTROL(false, "strip çıktısı PE olarak çözülemedi");
    }
    // boş ad listesi + rsz=0 vsz>=1MB sezgisi
    {
        Bytes f2 = f;
        // .vmp'yi rsz=0 vsz=2MB yap (ham bölge kalsın — parse rsz=0 ister)
        const size_t sh2 = 0x58 + 0xE0;
        uint32_t vsz2 = 0x200000, rsz2 = 0;
        memcpy(f2.data() + sh2 + 40 + 8, &vsz2, 4);
        memcpy(f2.data() + sh2 + 40 + 16, &rsz2, 4);
        PE32 pe2(f2);
        StripVmpSonuc st2 = strip_vmp(pe2, 0x1000, {});
        SKONTROL(st2.atilan_bolumler.size() == 1,
                 "sezgisel mod: rsz=0 vsz>=1MB bölümü atıldı");
    }
}

int tier_s_gecen() { return gecen; }
int tier_s_kalan() { return kalan; }

void tier_s_testleri(const std::string& kok);
void tier_s_testleri(const std::string& kok) {
    printf("vmp-suite TIER-S test paketi\n");
    printf("==========================================\n");
    test_find_v39(kok);
    test_oep64();
    test_s4_zincir();
    printf("==========================================\n");
    printf("tier-s geçti: %d · kaldı: %d\n", gecen, kalan);
}
