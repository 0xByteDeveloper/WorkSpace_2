// tests/integrasyon_p0_tests.cpp — P0 entegrasyon testleri: bütünlük
// envanteri (CrcLayout/NativeCrc/image-CRC üretim hattında) + "File
// corrupted" üç-durum raporu (statik / CRC kapısı / emülasyon birleştirme).
#include <array>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "vmp/analysis/analiz_envanter.hpp"
#include "vmp/analysis/anti_analiz.hpp"
#include "vmp/analysis/butunluk.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/kb.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/diagnostics/boru.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/crc_layout.hpp"
#include "vmp/unpack/integrity.hpp"

namespace {

int gecen = 0, kalan = 0;

#define PKONTROL(kosul, mesaj)                                     \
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

int integrasyon_p0_gecen() { return gecen; }
int integrasyon_p0_kalan() { return kalan; }
void integrasyon_p0_testleri();

using namespace vmp;

// ── kendi sentetik PE üreticimiz (tier_a ile aynı yapı — bağımsız) ──────────
struct P0Pe {
    Bytes dosya;
    uint64_t image_base = 0x10000000u;
    uint32_t text_rva = 0x1000, text_ham = 0x400, text_rsz = 0;
    uint32_t data_rva = 0x2000, data_ham = 0, data_rsz = 0;
    uint32_t checksum_ofset = 0;
    uint32_t size_of_image = 0;
};

static P0Pe p0_pe_uret(const Bytes& text_icerik, const Bytes& data_icerik) {
    P0Pe p;
    p.text_rsz = uint32_t(text_icerik.size());
    p.data_rsz = uint32_t(data_icerik.size());
    p.data_ham = p.text_ham + ((p.text_rsz + 0x1FF) & ~0x1FFu);
    p.size_of_image = p.data_rva + 0x1000;
    constexpr uint16_t opt_boyut = 0xE0;
    const size_t bolum_tablo = 0x40 + 4 + 20 + opt_boyut;
    const size_t ham_son = p.data_ham + p.data_rsz;
    Bytes f(ham_son, 0);
    auto w16 = [&](size_t o, uint16_t v) { memcpy(f.data() + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(f.data() + o, &v, 4); };
    f[0] = 'M'; f[1] = 'Z';
    w32(0x3C, 0x40);
    f[0x40] = 'P'; f[0x41] = 'E';
    w16(0x44, 0x014C);           // i386 (COFF+0)
    w16(0x46, 2);                // NumberOfSections: .text + .data
    w16(0x48, 0);                // TimeDateStamp
    w16(0x54, opt_boyut);        // SizeOfOptionalHeader (COFF+16)
    w16(0x56, 0x0102);           // Characteristics: EXECUTABLE|32BIT
    // opsiyonel başlık @0x58 (lfanew+24)
    w16(0x58, 0x10B);            // Magic PE32 (opt+0)
    w32(0x74, uint32_t(p.image_base));  // ImageBase (opt+28)
    w32(0x78, 0x1000);           // SectionAlignment (opt+32)
    w32(0x7C, 0x200);            // FileAlignment (opt+36)
    w32(0x90, p.size_of_image);  // SizeOfImage (opt+56)
    w32(0x94, bolum_tablo);      // SizeOfHeaders (opt+60)
    memcpy(f.data() + bolum_tablo, ".text", 5);
    w32(bolum_tablo + 8, p.text_rsz);
    w32(bolum_tablo + 12, p.text_rva);
    w32(bolum_tablo + 16, p.text_rsz);
    w32(bolum_tablo + 20, p.text_ham);
    w32(bolum_tablo + 36, 0x60000020);
    // .data bölümü (CRC tabloları / mesajlar görüntüye eşlenir)
    memcpy(f.data() + bolum_tablo + 40, ".data", 5);
    w32(bolum_tablo + 48, p.data_rsz);
    w32(bolum_tablo + 52, p.data_rva);
    w32(bolum_tablo + 56, p.data_rsz);
    w32(bolum_tablo + 60, p.data_ham);
    w32(bolum_tablo + 76, 0xC0000040);
    memcpy(f.data() + p.text_ham, text_icerik.data(), text_icerik.size());
    memcpy(f.data() + p.data_ham, data_icerik.data(), data_icerik.size());
    p.checksum_ofset = 0x40 + 4 + 20 + 64;
    p.dosya = std::move(f);
    return p;
}

/// ROL7 sarmal-anahtarlı CRC tablosu yaz (tier_a tablo_yaz ile aynı şema).
static void p0_tablo_yaz(Bytes& hedef, size_t konum, uint32_t& k,
                         const std::vector<std::array<uint32_t, 3>>& kayitlar) {
    for (const auto& kayit : kayitlar) {
        uint32_t s0 = kayit[0] ^ k; k = crc_rol7(k) ^ kayit[0];
        uint32_t s1 = kayit[1] ^ k; k = crc_rol7(k) ^ kayit[1];
        uint32_t s2 = kayit[2] ^ k; k = crc_rol7(k) ^ kayit[2];
        memcpy(hedef.data() + konum, &s0, 4);
        memcpy(hedef.data() + konum + 4, &s1, 4);
        memcpy(hedef.data() + konum + 8, &s2, 4);
        konum += 12;
    }
    uint32_t s0 = 0 ^ k;
    uint32_t s1 = crc_rol7(k) ^ 0;
    memcpy(hedef.data() + konum, &s0, 4);
    memcpy(hedef.data() + konum + 4, &s1, 4);
    memcpy(hedef.data() + konum + 8, &s0, 4);
}

/// Geçerli CRC tabloları içeren fixture üret (1 disk + 2 image).
static Bytes p0_crc_fixture() {
    Bytes text_icerik(0x100, 0xCC);
    Bytes data_icerik(0x200, 0);
    auto p = p0_pe_uret(text_icerik, data_icerik);
    const size_t co = p.checksum_ofset;
    uint32_t baslik_crc = crc32_reflected(p.dosya.data() + 1, co - 1);
    Bytes goruntu;
    size_t co2 = 0;
    pe_goruntuye_esle(p.dosya, goruntu, co2);
    const uint32_t seed = 0xA1B2C3D4u;
    std::vector<std::array<uint32_t, 3>> disk_kayitlar = {
        {1, uint32_t(co - 1), baslik_crc},
        {p.text_ham, p.text_rsz,
         crc32_reflected(p.dosya.data() + p.text_ham, p.text_rsz)}};
    std::vector<std::array<uint32_t, 3>> img_kayitlar = {
        {p.text_rva, p.text_rsz,
         crc32_reflected(goruntu.data() + p.text_rva, p.text_rsz)}};
    Bytes data(p.data_rsz, 0);
    uint32_t k1 = seed; p0_tablo_yaz(data, 0x00, k1, disk_kayitlar);
    uint32_t k2 = seed; p0_tablo_yaz(data, 0x60, k2, img_kayitlar);
    uint32_t k3 = seed; p0_tablo_yaz(data, 0xC0, k3, img_kayitlar);
    auto p2 = p0_pe_uret(text_icerik, data);
    return p2.dosya;
}

// ── P0-a: butunluk_envanteri üretim entegrasyonu ────────────────────────────

static void test_butunluk_envanteri() {
    printf("[P0-a bütünlük envanteri]\n");
    // 1) geçerli tablolu fixture → tablo bulunur, kayıtlar eşleşir
    {
        Bytes dosya = p0_crc_fixture();
        PE32 pe(dosya);
        ButunlukRapor bt = butunluk_envanteri(pe, {});
        PKONTROL(bt.tablo_bulundu, "geçerli fixture: tablo keşfi");
        int es = 0, uy = 0;
        for (const auto& t : bt.tablolar) {
            es += t.eslesen();
            uy += t.uyusmayan();
        }
        PKONTROL(es >= 4 && uy == 0,
                 "tüm kayıtlar bağımsız yeniden-hesaplamayla eşleşir "
                 "(disk 2 + image 2)");
        PKONTROL(bt.tablolar.size() == 3, "1 disk + 2 image tablosu");
        bool disk_var = false;
        for (const auto& t : bt.tablolar) disk_var = disk_var || t.disk;
        PKONTROL(disk_var, "disk tablosu işaretlendi");
        // JSON çıktısı makine-okur
        PKONTROL(bt.json().find("\"tablo_bulundu\": true") != std::string::npos,
                 "butunluk.json üretimi");
        // özet satırları rapor akışına uygun
        PKONTROL(!bt.ozet_satirlari.empty(), "özet satırları dolu");
    }
    // 2) tablosuz dosya → dürüst negatif
    {
        auto p = p0_pe_uret(Bytes(0x100, 0x90), Bytes(0x40, 0));
        PE32 pe(p.dosya);
        ButunlukRapor bt = butunluk_envanteri(pe, {});
        PKONTROL(!bt.tablo_bulundu && !bt.kesif_hata.empty(),
                 "tablosuz dosya: dürüst keşif hatası (kanıt uydurma YOK)");
    }
    // 3) DEĞİŞTİRİLMİŞ dosya: .text baytı çevrilir → disk kaydı#1 BOZUK.
    //    İzinli kip kısmi keşifle tabloyu tutar; uyuşmazlık DÜRÜST raporlanır
    //    (asla gizlenmez — 'checksum mismatch must be reported').
    {
        Bytes dosya = p0_crc_fixture();
        // .text içeriğinin ortasındaki baytı çevir (başlık çapası bozulmaz)
        auto p = p0_pe_uret(Bytes(0x100, 0xCC), Bytes(0x200, 0));
        dosya[p.text_ham + 0x80] ^= 0xFF;
        PE32 pe(dosya);
        ButunlukRapor bt = butunluk_envanteri(pe, {});
        PKONTROL(bt.tablo_bulundu,
                 "izinli kip: değiştirilmiş dosyada tablo TUTULDU (kısmi)");
        int uy = 0;
        for (const auto& t : bt.tablolar) uy += t.uyusmayan();
        PKONTROL(uy >= 1, "bozuk kayıt UYUŞMAZ olarak raporlandı (gizlenmez)");
        // üç-durum CRC bölümü uyuşmazlığı taşır
        FileCorruptedUcDurum fc = file_corrupted_ucdurum(pe, bt);
        PKONTROL(fc.crc_kayit_uyusmazligi && fc.crc_uyusmayan >= 1,
                 "üç-durum: CRC kapısı uyuşmazlığı taşır");
        bool satirda_var = false;
        for (const auto& s : fc.rapor_satirlari)
            if (s.find("UYUŞMUYOR") != std::string::npos) satirda_var = true;
        PKONTROL(satirda_var, "üç-durum rapor satırı UYUŞMAZ içerir");
    }
}

// ── P0-b: File-corrupted üç-durum ───────────────────────────────────────────

static void test_file_corrupted_ucdurum() {
    printf("[P0-b File-corrupted üç-durum]\n");
    // 1) mesaj içeren fixture (UTF-16LE — Windows L"" makrosu modeli)
    {
        const char* mesaj =
            "File corrupted!\n\nThis program has been manipulated and "
            "maybe it's infected by a Virus or cracked.";
        Bytes u16;
        for (const char* q = mesaj; *q; ++q) {
            u16.push_back(uint8_t(*q));
            u16.push_back(0);
            if (*q == '\n') {  // sadece ilk satır yeter
                break;
            }
        }
        // .data içine yerleştir (ilk 0x80 bayt mesaj, kalanı tablo alanı)
        Bytes data(0x200, 0);
        memcpy(data.data(), u16.data(), u16.size());
        auto p = p0_pe_uret(Bytes(0x100, 0xCC), data);
        PE32 pe(p.dosya);
        FileCorruptedStatik st = file_corrupted_statik(pe);
        PKONTROL(st.bulundu, "UTF-16LE mesaj statik bulundu");
        PKONTROL(st.utf16, "UTF-16LE olarak sınıflandı");
        PKONTROL(!st.ham_konumlar.empty() &&
                     st.ham_konumlar[0] == p.data_ham,
                 "konum .data başlangıcı (ham ofset doğru)");
        PKONTROL(!st.rva_konumlar.empty() &&
                     st.rva_konumlar[0] == p.data_rva,
                 "ham→RVA eşlemesi doğru");
        PKONTROL(!st.va_konumlar.empty() &&
                     st.va_konumlar[0] ==
                         uint32_t(pe.goruntu_tabani64 + p.data_rva),
                 "RVA→VA eşlemesi doğru (gözcü kurulumunun temeli)");
        // gözcü VA listesi üretilir
        auto gozlec = file_corrupted_gozlec_va(st);
        PKONTROL(!gozlec.empty() &&
                     gozlec[0].second.find("File corrupted") !=
                         std::string::npos,
                 "gozlec_va listesi üretilir (livestep gözcüsü)");
        // üç-durum: statik bulundu + CRC taranmadı (tablosuz) + dürüstlük
        ButunlukRapor bt = butunluk_envanteri(pe, {});
        FileCorruptedUcDurum fc = file_corrupted_ucdurum(pe, bt);
        PKONTROL(fc.statik.bulundu, "üç-durum statik: BULUNDU");
        PKONTROL(fc.crc_kapisi_taranmadi,
                 "üç-durum CRC: tablosuz → BİLİNMİYOR (uydurma YOK)");
        bool dort_satir = fc.rapor_satirlari.size() >= 4;
        PKONTROL(dort_satir, "üç-durum 3 durum + dürüstlük satırı üretir");
        bool durustluk_var = false;
        for (const auto& s : fc.rapor_satirlari)
            if (s.find("GARANTİ EDİLEMEZ") != std::string::npos)
                durustluk_var = true;
        PKONTROL(durustluk_var,
                 "dürüstlük çerçevesi: 'garanti edilmez' satırı mevcut");
    }
    // 2) mesajsız dosya → statik yok + yokluk-kanıt-değil notu
    {
        auto p = p0_pe_uret(Bytes(0x100, 0x90), Bytes(0x40, 0));
        PE32 pe(p.dosya);
        FileCorruptedStatik st = file_corrupted_statik(pe);
        PKONTROL(!st.bulundu && st.va_konumlar.empty(),
                 "mesajsız dosya: statik negatif");
        PKONTROL(st.notlar.find("KANITI DEĞİL") != std::string::npos,
                 "yokluk = kanıt-değil notu (şifreli olabilir)");
        auto gozlec = file_corrupted_gozlec_va(st);
        PKONTROL(gozlec.empty(), "mesaj yok → gözcü listesi boş");
    }
    // 3) emülasyon birleştirme (üç-durum 3. satır güncellenir)
    {
        auto p = p0_pe_uret(Bytes(0x100, 0x90), Bytes(0x40, 0));
        PE32 pe(p.dosya);
        ButunlukRapor bt = butunluk_envanteri(pe, {});
        FileCorruptedUcDurum fc = file_corrupted_ucdurum(pe, bt);
        size_t once = fc.rapor_satirlari.size();
        emulasyon_birlestir(fc, true, true, false, "test koşusu");
        PKONTROL(fc.emulasyon_kosuldu && fc.emulasyon_erisildi,
                 "emülasyon durum alanları birleşti");
        bool satir_guncel = false;
        for (const auto& s : fc.rapor_satirlari)
            if (s.find("ERİŞİLDİ") != std::string::npos &&
                s.find("test koşusu") != std::string::npos)
                satir_guncel = true;
        PKONTROL(satir_guncel && fc.rapor_satirlari.size() == once,
                 "emülasyon satırı YERİNE yazılır (satır sayısı sabit)");
        // JSON bütünlüğü
        PKONTROL(fc.json().find("\"emulasyon\"") != std::string::npos,
                 "üç-durum JSON üretimi");
    }
    // 4) ANSI mesaj da bulunur (GNU tarafı modeli)
    {
        Bytes data(0x100, 0);
        const char* m = "File corrupted!";
        memcpy(data.data(), m, strlen(m));
        auto p = p0_pe_uret(Bytes(0x80, 0x90), data);
        PE32 pe(p.dosya);
        FileCorruptedStatik st = file_corrupted_statik(pe);
        PKONTROL(st.bulundu && !st.utf16, "ANSI mesaj da statik bulunur");
    }
}

// file_corrupted_gozlec_va sarmalayıcı — VA doğruluğu için (test 3'te
// çağrılır; tanım kullanımdan ÖNCE olmalı)
static std::vector<std::pair<uint32_t, std::string>>
file_corrupted_gozlec_kontrol(const FileCorruptedStatik& st) {
    return file_corrupted_gozlec_va(st);
}

// ── P0: boru hattı aşama bayrağı + verify gözcü otomasyonu ──────────────────

static void test_boru_asama_ve_verify() {
    printf("[P0 boru + verify entegrasyon]\n");
    // Asamalar::yalniz("butunluk") → butunluk+aşamaları açar
    {
        Asamalar a = Asamalar::yalniz("butunluk");
        PKONTROL(a.butunluk && a.tespit && a.lzma && !a.okv,
                 "yalniz(\"butunluk\") aşama bayrakları");
        PKONTROL(a.etiketler().find("butunluk") != std::string::npos,
                 "etiketler butunluk taşır");
    }
    // hepsi() → butunluk varsayılan açık
    {
        Asamalar a = Asamalar::hepsi();
        PKONTROL(a.butunluk, "varsayılan boru: butunluk AÇIK (P0 entegrasyon)");
        PKONTROL(a.iat, "varsayılan boru: iat zinciri AÇIK (P1-c)");
        PKONTROL(a.katman, "varsayılan boru: katman motoru AÇIK");
    }
    // yalniz("iat") → iat + önkoşul aşamaları
    {
        Asamalar a = Asamalar::yalniz("iat");
        PKONTROL(a.iat && a.tespit && a.lzma && a.bolum && a.okv &&
                     !a.strings && !a.katman,
                 "yalniz(\"iat\") aşama bayrakları (yalnız-bölge izolasyonu)");
        PKONTROL(a.etiketler().find("iat") != std::string::npos,
                 "etiketler iat taşır");
    }
    // yalnız-bölge izolasyonu (düzeltme denetimi): '--stage strings' katman
    // motorunu GİZLİCE çalıştırmamalı
    {
        Asamalar a = Asamalar::yalniz("strings");
        PKONTROL(!a.katman && !a.butunluk && !a.iat,
                 "yalniz(\"strings\") diğer aşamaları KAPALI bırakır "
                 "(eski gizli-katman bug'ı düzeltildi)");
    }
    // verify gözcü otomasyonu: mesajlı PE → gozlec_va otomatik dolar.
    // (verify_pe'in kendisi Unicorn gerektirir; gözcü üretim zinciri
    // file_corrupted_gozlec_va ile test edilir — verify_pe bunu çağırır.)
    {
        Bytes data(0x100, 0);
        const char* m = "File corrupted!";
        memcpy(data.data(), m, strlen(m));
        auto p = p0_pe_uret(Bytes(0x80, 0x90), data);
        PE32 pe(p.dosya);
        FileCorruptedStatik st = file_corrupted_statik(pe);
        auto gozlec = file_corrupted_gozlec_kontrol(st);
        PKONTROL(gozlec.size() >= 1 &&
                     gozlec[0].first == st.va_konumlar[0],
                 "gözcü VA = statik mesaj VA (verify otomasyon zinciri)");
    }
}

// ── P1-a: analiz envanteri (13 kontrol + 5 bacak) ────────────────────────────

static void test_analiz_envanteri() {
    printf("[P1-a analiz envanteri 13+5]\n");
    // Faz-A (rakip-AI denetimi — fallback güvenilirliği): desen
    // kanıtlaması Zydis talimat doğrulaması gerektirir; yoksa FAIL
    // yerine dürüst SKIP (bağımlılık yokluğu ≠ algoritma hatası).
    if (!disasm::hazir()) {
        printf("  SKIP: zydis derlemeye dahil değil — analiz envanteri "
               "(13+5) testleri atlandı\n");
        return;
    }
    // 1) PEB BeingDebugged + NtGlobalFlag desenleri (x86 .text, paketsiz)
    {
        // mov eax, fs:[0x30] ; movzx ecx, byte [eax+2] ; mov edx, [eax+0x68]
        Bytes kod = {0x64, 0xA1, 0x30, 0x00, 0x00, 0x00,   // mov eax, fs:[30]
                     0x0F, 0xB6, 0x48, 0x02,               // movzx ecx,[eax+2]
                     0x8B, 0x50, 0x68,                     // mov edx,[eax+68]
                     0xC3};                                // ret
        auto p = p0_pe_uret(kod, Bytes(0x40, 0));
        PE32 pe(p.dosya);
        AnalizEnvanter env =
            analiz_envanteri_cikar(pe, {}, nullptr, nullptr, nullptr);
        PKONTROL(env.kontrol_13.size() == 13 && env.bacak_5.size() == 5,
                 "envanter tam: 13 kontrol + 5 bacak");
        PKONTROL(env.kontrol_13[0].durum == EnvDurum::BULUNDU &&
                     env.kontrol_13[0].adet >= 1,
                 "PEB BeingDebugged 2-adım deseni BULUNDU");
        PKONTROL(env.kontrol_13[1].durum == EnvDurum::BULUNDU &&
                     env.kontrol_13[1].adet >= 1,
                 "PEB NtGlobalFlag [reg+0x68] BULUNDU");
        // fs:[0x30] PEB yüklemesi (gözcü) kaydedildi
        bool peb_goruldu = false;
        for (const auto& k2 : env.kontrol_13)
            if (k2.ad == "PEB BeingDebugged" && k2.kanit.find("fs:0x30") !=
                                                    std::string::npos)
                peb_goruldu = true;
        PKONTROL(peb_goruldu, "kanıt metni fs:0x30 desenini belgeler");
    }
    // 3) NT API adı → BULUNDU; CloseHandle → ALGILAMA-SINIRLI
    {
        Bytes data(0x200, 0);
        const char* api = "NtQueryInformationProcess";
        memcpy(data.data(), api, strlen(api));
        memcpy(data.data() + 0x100, "CloseHandle", 11);
        memcpy(data.data() + 0x180, "OutputDebugStringA", 18);
        auto p = p0_pe_uret(Bytes(0x40, 0x90), data);
        PE32 pe(p.dosya);
        AnalizEnvanter env =
            analiz_envanteri_cikar(pe, {}, nullptr, nullptr, nullptr);
        // DebugObjectHandle: API adı bulundu ama 0xC0000353 yok → SINIRLI
        PKONTROL(env.kontrol_13[5].durum == EnvDurum::ALGILAMA_SINIRLI,
                 "NtQueryInformationProcess adı → sınırlı (sabit yok)");
        // CloseHandle yaygın API → SINIRLI
        bool close_sinirli = false;
        for (const auto& k2 : env.kontrol_13)
            if (k2.ad.find("CloseHandle") != std::string::npos &&
                k2.durum == EnvDurum::ALGILAMA_SINIRLI)
                close_sinirli = true;
        PKONTROL(close_sinirli, "CloseHandle → ALGILAMA-SINIRLI (dürüst)");
        // OutputDebugString adı → BULUNDU
        bool ods_bulundu = false;
        for (const auto& k2 : env.kontrol_13)
            if (k2.ad.find("OutputDebugString") != std::string::npos &&
                k2.durum == EnvDurum::BULUNDU)
                ods_bulundu = true;
        PKONTROL(ods_bulundu, "OutputDebugStringA adı → BULUNDU");
    }
    // 4) 0xC0000353 sabiti → DebugObjectHandle BULUNDU
    {
        Bytes data(0x100, 0);
        uint32_t durum_kodu = 0xC0000353u;
        memcpy(data.data() + 0x20, &durum_kodu, 4);
        auto p = p0_pe_uret(Bytes(0x40, 0x90), data);
        PE32 pe(p.dosya);
        AnalizEnvanter env =
            analiz_envanteri_cikar(pe, {}, nullptr, nullptr, nullptr);
        PKONTROL(env.kontrol_13[5].durum == EnvDurum::BULUNDU &&
                     env.kontrol_13[5].adet == 1,
                 "STATUS_DEBUGGER_INACTIVE sabiti → BULUNDU");
    }
    // 5) INT2D talimatı + VMXh sabiti + RSMB → bacak-5/bacak-3 BULUNDU
    {
        Bytes kod = {0x90, 0xCD, 0x2D, 0xC3};  // nop; int 2d; ret
        Bytes data(0x100, 0);
        const uint8_t vmxh[] = {0x68, 0x58, 0x4D, 0x56, 0x68};  // push 0x564D5868
        memcpy(data.data() + 0x10, vmxh, 5);
        uint32_t rsmb = 0x52534D42u;  // 'RSMB'
        memcpy(data.data() + 0x50, &rsmb, 4);
        auto p = p0_pe_uret(kod, data);
        PE32 pe(p.dosya);
        // aa olmadan: INT2D sayımı aile_adet'ten gelmez → envanter kendi
        // taraması VMXh/RSMB/sabitleri bulur; INT2D için anti_analiz gerek
        AnalizEnvanter env =
            analiz_envanteri_cikar(pe, {}, nullptr, nullptr, nullptr);
        PKONTROL(env.bacak_5[4].durum == EnvDurum::BULUNDU,
                 "bacak-5 VMXh sabiti BULUNDU");
        PKONTROL(env.bacak_5[2].durum == EnvDurum::BULUNDU,
                 "bacak-3 RSMB sabiti BULUNDU");
    }
    // 6) temiz dosya → tümü BULUNAMADI (yokluk-kanıtı değil notuyla)
    {
        auto p = p0_pe_uret(Bytes(0x40, 0x90), Bytes(0x40, 0));
        PE32 pe(p.dosya);
        AnalizEnvanter env =
            analiz_envanteri_cikar(pe, {}, nullptr, nullptr, nullptr);
        int bulundu = 0;
        for (const auto& k2 : env.kontrol_13)
            if (k2.durum == EnvDurum::BULUNDU) ++bulundu;
        for (const auto& b : env.bacak_5)
            if (b.durum == EnvDurum::BULUNDU) ++bulundu;
        PKONTROL(bulundu == 0,
                 "temiz dosya: hiçbir kontrol BULUNDU değil (dürüst negatif)");
        bool not_var = false;
        for (const auto& s2 : env.ozet_satirlari)
            if (s2.find("yokluk-kanıtı DEĞİL") != std::string::npos)
                not_var = true;
        PKONTROL(not_var, "özette yokluk-kanıtı-değil disiplini");
    }
    // 7) SSN komşuluk deseni (KozDbg temiz-oda portu — eklentisizleştirme):
    //    mov eax,0x19; mov edx,7; syscall → DebugPort(7) sınıf kanıtı
    {
        Bytes kod = {0xB8, 0x19, 0x00, 0x00, 0x00,   // mov eax, 0x19 (SSN)
                     0xBA, 0x07, 0x00, 0x00, 0x00,   // mov edx, 7 (class)
                     0x0F, 0x05,                      // syscall
                     0xC3};                           // ret
        auto p = p0_pe_uret(kod, Bytes(0x40, 0));
        PE32 pe(p.dosya);
        AnalizEnvanter env =
            analiz_envanteri_cikar(pe, {}, nullptr, nullptr, nullptr);
        bool debugport_bulundu = false;
        for (const auto& k2 : env.kontrol_13)
            if (k2.ad.find("ProcessDebugPort") != std::string::npos &&
                k2.durum == EnvDurum::BULUNDU &&
                k2.kanit.find("syscall-site sınıf imm'i") !=
                    std::string::npos)
                debugport_bulundu = true;
        PKONTROL(debugport_bulundu,
                 "SSN deseni: mov edx,7 + syscall → DebugPort BULUNDU "
                 "(KozDbg eklentisizleştirme kanıtı)");
        bool ssn_ozet = false;
        for (const auto& satir : env.ozet_satirlari)
            if (satir.find("SSN deseni: 1 syscall-site") != std::string::npos)
                ssn_ozet = true;
        PKONTROL(ssn_ozet, "SSN site sayımı özette raporlanır");
    }
    // 8) INT3-yalnız → ALGILAMA-SINIRLI
    {
        Bytes kod = {0x90, 0xCC, 0xC3};  // nop; int3; ret
        auto p = p0_pe_uret(kod, Bytes(0x40, 0));
        PE32 pe(p.dosya);
        AnalizEnvanter env =
            analiz_envanteri_cikar(pe, {}, nullptr, nullptr, nullptr);
        bool int3_sinirli = false;
        for (const auto& k2 : env.kontrol_13)
            if (k2.ad.find("int 2d") == 0 &&
                k2.durum == EnvDurum::ALGILAMA_SINIRLI)
                int3_sinirli = true;
        PKONTROL(int3_sinirli, "yalnız-INT3 → ALGILAMA-SINIRLI");
    }
}

void integrasyon_p0_testleri() {
    printf("vmp-suite P0 ENTEGRASYON test paketi\n");
    printf("==========================================\n");
    test_butunluk_envanteri();
    test_file_corrupted_ucdurum();
    test_boru_asama_ve_verify();
    test_analiz_envanteri();
    printf("==========================================\n");
    printf("P0 entegrasyon geçti: %d · kaldı: %d\n", gecen, kalan);
}
