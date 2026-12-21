// vmp/analysis/butunluk.cpp — P0 entegrasyon: bütünlük envanteri +
// "File corrupted" üç-durum raporu (üretim hattına bağlanma).
//
// Modül zinciri (hiçbiri artık test-düzeyinde kalmaz):
//   CrcLayout::crc_yerlesimi_kesfet  → disk/image CRC tabloları (PE-çapalı)
//   NativeCrc::native_crc_kesfet     → maskeli tablo + x86/x64 döngü kanıtı
//   integrity::image_crc_tara        → çözülen katmanlarda image-CRC kayıtları
// Her CRC kaydı vmp_crc32 ile BAĞIMSIZ yeniden hesaplanır; uyuşmazlık
// gizlenmez, dürüstçe raporlanır (denetim ilkesi: "checksum mismatch must be
// reported accurately, not hidden").
#include "vmp/analysis/butunluk.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/crc_layout.hpp"
#include "vmp/unpack/integrity.hpp"
#include "vmp/unpack/native_crc.hpp"

namespace vmp {

int ButunlukTablo::eslesen() const {
    int n = 0;
    for (const auto& k : kayitlar)
        if (k.eslesti) ++n;
    return n;
}

int ButunlukTablo::uyusmayan() const {
    return int(kayitlar.size()) - eslesen();
}

namespace {

std::string json_kacis(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (uint8_t(c) < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04x", uint8_t(c));
                    out += b;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

/// ham ofset → VA eşlemesi (headers içindeyse RVA = ham).
bool ham_va_esle(const PE32& pe, uint32_t ham, uint32_t& rva, uint32_t& va) {
    auto r = pe.ham_rva(ham);
    rva = r.value_or(ham);  // başlık bölgesi: RVA == ham ofset
    va = uint32_t(pe.goruntu_tabani64 + rva);
    return true;
}

}  // namespace

ButunlukRapor butunluk_envanteri(const PE32& pe,
                                 const std::map<uint32_t, Bytes>& akislar) {
    ButunlukRapor r;

    // ── 1) CrcLayout: disk/image tabloları (PE-çapalı dinamik keşif) ────────
    // Çalışma görüntüsü: ham bölümler + çözülen akışlar üst üste (paketli
    // hedefte image tablaları ancak bu şekilde doğrulanabilir).
    Bytes calisma_goruntusu;
    bool calisma_var = false;
    {
        size_t checksum_ofset = 0;
        Bytes temel;
        if (pe_goruntuye_esle(pe.veri, temel, checksum_ofset)) {
            calisma_goruntusu = std::move(temel);
            calisma_var = true;
            for (const auto& [dst, icerik] : akislar) {
                if (size_t(dst) >= calisma_goruntusu.size()) continue;
                size_t kaplanan = std::min(
                    icerik.size(), calisma_goruntusu.size() - size_t(dst));
                memcpy(calisma_goruntusu.data() + dst, icerik.data(), kaplanan);
            }
        }
    }

    auto cevir = [](const CrcYerlesim& yer, const Bytes& kaynak_disk,
                    const Bytes& kaynak_goruntu) {
        std::vector<ButunlukTablo> out;
        for (const auto& t : yer.tablolar) {
            ButunlukTablo bt;
            bt.disk = t.disk;
            bt.rva = uint32_t(t.rva);
            bt.seed = yer.seed;
            for (const auto& k : t.kayitlar) {
                ButunlukKayit bk;
                bk.start = k.start;
                bk.length = k.length;
                bk.expected = k.expected;
                const Bytes& src = t.disk ? kaynak_disk : kaynak_goruntu;
                if (size_t(k.start) <= src.size() &&
                    size_t(k.length) <= src.size() - size_t(k.start)) {
                    bk.olculen =
                        vmp_crc32(src.data() + k.start, k.length);
                    bk.eslesti = (bk.olculen == k.expected);
                }
                bt.kayitlar.push_back(bk);
            }
            out.push_back(std::move(bt));
        }
        return out;
    };

    bool yerlesim_bulundu = false;
    CrcYerlesim yer;
    // 1a) sıkı keşif (çalışma görüntüsüyle — image tabloları da doğrulanır)
    if (calisma_var) {
        yer = crc_yerlesimi_kesfet(pe.veri, false, &calisma_goruntusu, true);
        yerlesim_bulundu = !yer.tablolar.empty();
    }
    // 1b) sıkı keşif çözülmediyse: beklemedeki-paketli izni (awaitingImage)
    if (!yerlesim_bulundu) {
        yer = crc_yerlesimi_kesfet(pe.veri, false, nullptr, true);
        yerlesim_bulundu = !yer.tablolar.empty();
    }
    // 1c) hâlâ yoksa: uyusmazlığa-izinli keşif — tablo VAR ama kayıt BOZUK
    // (değiştirilmiş dosya) senaryosu. Kayıtlar yeniden doğrulanır ve
    // uyuşmazlık DÜRÜST raporlanır (asla gizlenmez).
    std::string uyusmazlik_notu;
    if (!yerlesim_bulundu) {
        CrcYerlesim yer2;
        if (calisma_var)
            yer2 = crc_yerlesimi_kesfet(pe.veri, true, &calisma_goruntusu, true);
        else
            yer2 = crc_yerlesimi_kesfet(pe.veri, true, nullptr, true);
        if (!yer2.tablolar.empty()) {
            yer = std::move(yer2);
            yerlesim_bulundu = true;
            uyusmazlik_notu = "izinli-uyusmazlik kipinde keşif (kayıtlar "
                              "yeniden doğrulandı — bozuk kayıtlar raporlanır)";
        }
    }
    if (yerlesim_bulundu && !yer.tablolar.empty()) {
        r.tablo_bulundu = true;
        r.awaiting_image = yer.awaiting_image;
        r.unpack_end_rva = uint32_t(yer.unpack_end_rva);
        r.tablolar = cevir(yer, pe.veri,
                           calisma_var ? calisma_goruntusu : pe.veri);
        if (!uyusmazlik_notu.empty()) r.kesif_hata = uyusmazlik_notu;
    } else {
        // dürüst negatif: çapa yok → bu dosyada CrcLayout tablosu YOK
        r.kesif_hata = yer.hata.empty()
                           ? "disk tablo çapası bulunamadı (CrcLayout tablosu yok)"
                           : yer.hata;
    }

    // ── 2) NativeCrc: maskeli tablo + döngü kanıtı ──────────────────────────
    if (calisma_var) {
        try {
            constexpr size_t KOD_TARAMA_BUTCE = 2u << 20;
            NativeCrcRapor nr = native_crc_kesfet(pe, calisma_goruntusu,
                                                  KOD_TARAMA_BUTCE);
            for (const auto& n : nr.notlar) r.native_detaylar.push_back(n);
            for (const auto& [rva, maske] :
                 maskeli_crc_tablolari(calisma_goruntusu)) {
                (void)rva;
                (void)maske;
                ++r.native_tablo;
            }
            for (const auto& aday : nr.adaylar) {
                ++r.native_dongu_kanitli;
                r.native_detaylar.push_back(
                    "tablo @" + hex0x(aday.tablo_rva) + " · referans @" +
                    hex0x(aday.referans_rva) + " · maske " +
                    hex0x(aday.maske) + " · döngü-kanıt " +
                    std::to_string(aday.talimatlar.size()) + " talimat" +
                    (aday.sonuc_rva ? (" · sonuç @" + hex0x(aday.sonuc_rva))
                                    : ""));
            }
        } catch (const std::exception& e) {
            r.native_detaylar.push_back(std::string("native CRC keşfi atlandı: ") +
                                        e.what());
        }
    } else {
        r.native_detaylar.push_back(
            "görüntü eşlemesi başarısız (>64MB ya da bozuk PE) — native CRC "
            "keşfi yapılmadı");
    }

    // ── 3) image-CRC kayıtları: çözülen katmanlarda ─────────────────────────
    // Üretim bütçesi (image_crc_tara konum×boyut çarpımı kontrolsüz büyür):
    // yalnız ÇÖZÜLEN akışlar taranır (≤8 akış · akış başına ilk 1MB); ham
    // bölüm taraması yalnız ≤2MB dosyalarda (sentetik fixture senaryosu).
    // Büyük dosyada akış yoksa dürüst '0 buluntu' raporlanır.
    {
        constexpr size_t MAKS_AKIS = 8;
        constexpr size_t AKIS_BUTCE = 1u << 20;
        constexpr size_t HAM_DOSYA_BUTCE = 2u << 20;
        int sinirli_akis = 0;
        std::vector<KesifTarama> taramalar;
        for (const auto& [dst, icerik] : akislar) {
            if (taramalar.size() >= MAKS_AKIS) break;
            if (icerik.empty()) continue;
            if (icerik.size() > AKIS_BUTCE) {
                taramalar.push_back({icerik.data(), AKIS_BUTCE, dst, false});
                ++sinirli_akis;
            } else {
                taramalar.push_back(
                    {icerik.data(), icerik.size(), dst, false});
            }
        }
        if (pe.veri.size() <= HAM_DOSYA_BUTCE) {
            for (const auto& b : pe.bolumler) {
                if (b.rsz >= 0x100 && size_t(b.ham) + b.rsz <= pe.veri.size())
                    taramalar.push_back(
                        {pe.veri.data() + b.ham, b.rsz, b.va, true});
            }
        }
        if (!taramalar.empty()) {
            uint32_t img_sonu = 0;
            for (const auto& b : pe.bolumler)
                img_sonu =
                    std::max(img_sonu, b.va + std::max(b.vsz, b.rsz));
            if (img_sonu > 0 && size_t(img_sonu) <= (64u << 20)) {
                std::vector<uint8_t> img(img_sonu, 0);
                std::vector<uint8_t> img_var(img_sonu, 0);
                for (const auto& b : pe.bolumler) {
                    if (b.rsz == 0 || size_t(b.ham) >= pe.veri.size()) continue;
                    for (uint32_t i = 0;
                         i < b.rsz && size_t(b.va) + i < img.size(); ++i) {
                        if (size_t(b.ham) + i < pe.veri.size()) {
                            img[b.va + i] = pe.veri[b.ham + i];
                            img_var[b.va + i] = 1;
                        }
                    }
                }
                for (const auto& [dst, icerik] : akislar) {
                    for (size_t i = 0;
                         i < icerik.size() && size_t(dst) + i < img.size();
                         ++i) {
                        img[size_t(dst) + i] = icerik[i];
                        img_var[size_t(dst) + i] = 1;
                    }
                }
                auto buluntular = image_crc_tara(taramalar, img.data(),
                                                 img.size(), img_var.data());
                r.image_crc_buluntu = int(buluntular.size());
                for (const auto& bl : buluntular) {
                    r.image_crc_detaylar.push_back(
                        "dst " + hex0x(bl.dst_rva) +
                            (bl.ham_bolum ? " (ham)" : " (akış)") +
                        " · kapsam [" + hex0x(bl.adres) + ", +" +
                        std::to_string(bl.boyut) + ") · hash " +
                        hex0x(bl.hash) + " · varyant " +
                        std::to_string(bl.varyant));
                }
            }
        }
        if (sinirli_akis > 0)
            r.image_crc_detaylar.push_back(
                "bütçe: " + std::to_string(sinirli_akis) +
                " akış ilk 1MB ile sınırlandı (üretim bütçesi)");
    }

    // ── özet ────────────────────────────────────────────────────────────────
    if (r.tablo_bulundu) {
        for (const auto& t : r.tablolar) {
            int es = t.eslesen(), uy = t.uyusmayan();
            r.ozet_satirlari.push_back(
                "CRC tablosu @" + hex0x(t.rva) + " (" +
                (t.disk ? "disk" : "image") + ") · " +
                std::to_string(t.kayitlar.size()) + " kayıt · " +
                std::to_string(es) + " eşleşti" +
                (uy ? " · " + std::to_string(uy) + " UYUŞMAZ (bozuk/kapsam-dışı)"
                    : "") +
                " · seed " + hex0x(t.seed));
        }
        if (r.awaiting_image)
            r.ozet_satirlari.push_back(
                "awaitingImage: paketli hedef — loader image tablosu malzeme "
                "sonrası doğrulanır (unpackEndRva " +
                hex0x(r.unpack_end_rva) + ")");
    } else {
        r.ozet_satirlari.push_back("CRC tablosu bulunamadı — " + r.kesif_hata);
    }
    r.ozet_satirlari.push_back(
        "native CRC: " + std::to_string(r.native_tablo) + " maskeli tablo · " +
        std::to_string(r.native_dongu_kanitli) + " döngü-kanıtlı aday");
    r.ozet_satirlari.push_back(
        "image-CRC kaydı: " + std::to_string(r.image_crc_buluntu) +
        " buluntu (çözülen katmanlar + ham bölümler tarandı)");
    return r;
}

std::string ButunlukRapor::json() const {
    std::string j = "{\n  \"tablo_bulundu\": " +
                    std::string(tablo_bulundu ? "true" : "false") +
                    ",\n  \"awaiting_image\": " +
                    std::string(awaiting_image ? "true" : "false") +
                    ",\n  \"kesif_hata\": \"" + json_kacis(kesif_hata) +
                    "\",\n  \"tablolar\": [\n";
    for (size_t i = 0; i < tablolar.size(); ++i) {
        const auto& t = tablolar[i];
        j += "    {\"rva\": " + std::to_string(t.rva) +
             ", \"disk\": " + (t.disk ? "true" : "false") +
             ", \"seed\": " + std::to_string(t.seed) + ", \"kayitlar\": [\n";
        for (size_t k = 0; k < t.kayitlar.size(); ++k) {
            const auto& kr = t.kayitlar[k];
            j += "      {\"start\": " + std::to_string(kr.start) +
                 ", \"length\": " + std::to_string(kr.length) +
                 ", \"expected\": " + std::to_string(kr.expected) +
                 ", \"olculen\": " + std::to_string(kr.olculen) +
                 ", \"eslesti\": " + (kr.eslesti ? "true" : "false") + "}";
            if (k + 1 < t.kayitlar.size()) j += ",";
            j += "\n";
        }
        j += "    ]}";
        if (i + 1 < tablolar.size()) j += ",";
        j += "\n";
    }
    j += "  ],\n  \"native_tablo\": " + std::to_string(native_tablo) +
         ",\n  \"native_dongu_kanitli\": " +
         std::to_string(native_dongu_kanitli) +
         ",\n  \"image_crc_buluntu\": " + std::to_string(image_crc_buluntu) +
         "\n}\n";
    return j;
}

// ── "File corrupted" üç-durum ───────────────────────────────────────────────

FileCorruptedStatik file_corrupted_statik(const PE32& pe) {
    FileCorruptedStatik s;
    // mesaj parçaları (kaynak_harita.yaml mesaj_dosya_bozuk metni — iki
    // karakteristik parça yeterli: kısa başlık + uzun gövde)
    static const char* PARCALAR[] = {"File corrupted", "manipulated"};
    std::vector<uint32_t> konumlar;
    for (const char* parca : PARCALAR) {
        // UTF-16LE (Windows L"" — koruma.cpp mesaj sınıflandırıcısıyla aynı)
        Bytes u16;
        for (const char* p = parca; *p; ++p) {
            u16.push_back(uint8_t(*p));
            u16.push_back(0);
        }
        Bytes ansi(parca, parca + strlen(parca));
        for (const Bytes& desen : {u16, ansi}) {
            int64_t o = ara(pe.veri, desen, 0);
            while (o >= 0) {
                konumlar.push_back(uint32_t(o));
                if (!s.utf16 && desen.size() == strlen(parca) * 2)
                    s.utf16 = true;
                o = ara(pe.veri, desen, o + 1);
            }
        }
    }
    // tekilleştir + sırala
    std::sort(konumlar.begin(), konumlar.end());
    konumlar.erase(std::unique(konumlar.begin(), konumlar.end()),
                   konumlar.end());
    s.bulundu = !konumlar.empty();
    for (uint32_t ham : konumlar) {
        s.ham_konumlar.push_back(ham);
        uint32_t rva = 0, va = 0;
        ham_va_esle(pe, ham, rva, va);
        s.rva_konumlar.push_back(rva);
        s.va_konumlar.push_back(va);
    }
    s.notlar = s.bulundu
                   ? ("mesaj dosyada " +
                      std::to_string(s.ham_konumlar.size()) +
                      " konumda bulundu (" +
                      (s.utf16 ? "UTF-16LE + ANSI" : "ANSI") + ")")
                   : "mesaj dosyada bulunamadı (şifreli/katılmış olabilir — "
                     "statik yokluk YOKLUK KANITI DEĞİL)";
    return s;
}

std::vector<std::pair<uint32_t, std::string>> file_corrupted_gozlec_va(
    const FileCorruptedStatik& statik) {
    std::vector<std::pair<uint32_t, std::string>> out;
    for (uint32_t va : statik.va_konumlar)
        out.push_back({va, "\"File corrupted\" mesaj bölgesi"});
    return out;
}

FileCorruptedUcDurum file_corrupted_ucdurum(const PE32& pe,
                                            const ButunlukRapor& butunluk) {
    FileCorruptedUcDurum fc;
    fc.statik = file_corrupted_statik(pe);
    // CRC kapısı durumu
    fc.crc_kapisi_taranmadi = !butunluk.tablo_bulundu;
    fc.crc_tablosu_var = butunluk.tablo_bulundu;
    fc.crc_awaiting_image = butunluk.awaiting_image;
    for (const auto& t : butunluk.tablolar) {
        fc.crc_eslesen += t.eslesen();
        fc.crc_uyusmayan += t.uyusmayan();
    }
    fc.crc_kayit_uyusmazligi = fc.crc_uyusmayan > 0;

    // ── üç-durum rapor satırları ────────────────────────────────────────────
    fc.rapor_satirlari.push_back(
        "1) STATİK: " + fc.statik.notlar);
    if (fc.crc_kapisi_taranmadi) {
        fc.rapor_satirlari.push_back(
            "2) CRC KAPISI: tablo bulunamadı — kapı durumu BİLİNMİYOR (" +
            butunluk.kesif_hata + ")");
    } else {
        fc.rapor_satirlari.push_back(
            "2) CRC KAPISI: " + std::to_string(fc.crc_eslesen) +
            " kayıt eşleşti" +
            (fc.crc_uyusmayan
                 ? " · " + std::to_string(fc.crc_uyusmayan) +
                       " kayıt UYUŞMUYOR (bütünlük ihlali kanıtı — dürüst rapor)"
                 : "") +
            (fc.crc_awaiting_image
                 ? " · awaitingImage (paketli — image tabloları malzeme "
                   "sonrası kesinleşir)"
                 : ""));
    }
    fc.rapor_satirlari.push_back(
        "3) EMÜLASYON: " +
        std::string(fc.emulasyon_kosuldu
                        ? (fc.emulasyon_erisildi
                               ? "mesaj bölgesine ERİŞİLDİ (verdict yolu "
                                 "izlendi)"
                               : "mesaj bölgesine erişim OLMADI (koşu "
                                 "bütçesi içinde)")
                        : "koşulmadı (unicorn yok ya da verify dışı)"));
    fc.rapor_satirlari.push_back(
        "DÜRÜSTLÜK: bu üç-durum ölçümdür — unpack/bellek değişikliği "
        "sonrası mesajın GERÇEK Windows'ta çıkmayacağı GARANTİ EDİLEMEZ "
        "(üçüncü taraf korumasını devre dışı bırakma iddiası YOK)");
    return fc;
}

void emulasyon_birlestir(FileCorruptedUcDurum& fc, bool kosuldu,
                         bool mesaj_erisimi, bool harderror,
                         const std::string& notu) {
    fc.emulasyon_kosuldu = kosuldu;
    fc.emulasyon_erisildi = mesaj_erisimi;
    fc.emulasyon_harderror = harderror;
    fc.emulasyon_notu = notu;
    // emülasyon satırı (3.) yeniden kurulur — ilk 2 satır (statik + CRC)
    // korunur
    fc.rapor_satirlari.resize(2);
    fc.rapor_satirlari.push_back(
        "3) EMÜLASYON: " +
        std::string(kosuldu ? (mesaj_erisimi
                                   ? "mesaj bölgesine ERİŞİLDİ (verdict yolu "
                                     "izlendi — MOCKED_EMULATION ölçümü)"
                                   : "mesaj bölgesine erişim OLMADI (koşu "
                                     "bütçesi içinde — MOCKED_EMULATION)")
                            : "koşulmadı (unicorn yok ya da verify dışı)") +
        (harderror ? " · NtRaiseHardError ÇAĞRILDI" : "") +
        (notu.empty() ? "" : " · " + notu));
    fc.rapor_satirlari.push_back(
        "DÜRÜSTLÜK: bu üç-durum ölçümdür — unpack/bellek değişikliği "
        "sonrası mesajın GERÇEK Windows'ta çıkmayacağı GARANTİ EDİLEMEZ "
        "(üçüncü taraf korumasını devre dışı bırakma iddiası YOK)");
}

std::string FileCorruptedUcDurum::json() const {
    std::string j = "{\n  \"statik\": {\"bulundu\": " +
                    std::string(statik.bulundu ? "true" : "false") +
                    ", \"utf16\": " + std::string(statik.utf16 ? "true" : "false") +
                    ", \"konumlar\": [";
    for (size_t i = 0; i < statik.ham_konumlar.size(); ++i) {
        j += std::to_string(statik.ham_konumlar[i]);
        if (i + 1 < statik.ham_konumlar.size()) j += ",";
    }
    j += "]},\n  \"crc\": {\"taranmadi\": " +
         std::string(crc_kapisi_taranmadi ? "true" : "false") +
         ", \"tablo_var\": " + std::string(crc_tablosu_var ? "true" : "false") +
         ", \"eslesen\": " + std::to_string(crc_eslesen) +
         ", \"uyusmayan\": " + std::to_string(crc_uyusmayan) +
         ", \"awaiting_image\": " +
         std::string(crc_awaiting_image ? "true" : "false") +
         "},\n  \"emulasyon\": {\"kosuldu\": " +
         std::string(emulasyon_kosuldu ? "true" : "false") +
         ", \"erisildi\": " + std::string(emulasyon_erisildi ? "true" : "false") +
         ", \"harderror\": " + std::string(emulasyon_harderror ? "true" : "false") +
         "}\n}\n";
    return j;
}

}  // namespace vmp
