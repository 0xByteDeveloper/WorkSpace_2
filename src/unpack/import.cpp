// vmp/unpack/import.cpp — asama_import.py çevirisi.
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/import.hpp"

#include <cctype>
#include <cstring>
#include <set>

namespace vmp {

// ── Y17 çekirdeği ───────────────────────────────────────────────────────────

static uint8_t y1_bayt(uint32_t key, unsigned i) {
    return uint8_t((rol32(key, i) + i) & 0xFF);
}

std::vector<Y17Bulgu> y17_saldiri_4dilim(const Bytes& buf, const Bytes& pt,
                                         size_t sinir) {
    std::vector<Y17Bulgu> sonuc;
    size_t n = buf.size(), m = pt.size();
    if (m < 25 || n < m) return sonuc;
    for (size_t k = 0; k + m <= n; ++k) {
        uint8_t b0 = buf[k] ^ pt[0];
        uint8_t b8 = uint8_t((buf[k + 8] ^ pt[8]) - 8);
        uint8_t b16 = uint8_t((buf[k + 16] ^ pt[16]) - 16);
        uint8_t b24 = uint8_t((buf[k + 24] ^ pt[24]) - 24);
        uint32_t key = uint32_t(b0) | (uint32_t(b24) << 8) | (uint32_t(b16) << 16) |
                       (uint32_t(b8) << 24);
        if (uint8_t(buf[k + 1] ^ y1_bayt(key, 1)) != pt[1]) continue;
        bool tamam = true;
        for (size_t i = 2; i < m; ++i) {
            if (i % 8 == 0 && i <= 24) continue;
            if (uint8_t(buf[k + i] ^ y1_bayt(key, unsigned(i))) != pt[i]) {
                tamam = false;
                break;
            }
        }
        if (tamam) {
            Y17Bulgu b;
            b.konum = k;
            b.key = key;
            b.metin.assign(reinterpret_cast<const char*>(pt.data()), pt.size());
            sonuc.push_back(std::move(b));
            if (sonuc.size() >= sinir) break;
        }
    }
    return sonuc;
}

std::optional<std::pair<Bytes, size_t>> y17_kayit_coz(const Bytes& buf,
                                                      size_t konum,
                                                      uint32_t key) {
    Bytes out;
    for (size_t j = 0; j < 64; ++j) {
        if (konum + j >= buf.size()) return std::nullopt;
        uint8_t b = uint8_t(buf[konum + j] ^ y1_bayt(key, unsigned(j)));
        if (b == 0) {
            if (out.size() < 6) return std::nullopt;
            return std::make_pair(out, j + 1);
        }
        if (b < 0x20 || b >= 0x7F) return std::nullopt;
        out.push_back(b);
    }
    return std::nullopt;
}

int y17_zincir_say(const Bytes& buf, size_t konum, uint32_t key,
                   int en_az_kayit, int en_az_uzunluk) {
    size_t p = konum;
    int say = 0;
    while (p < buf.size()) {
        auto r = y17_kayit_coz(buf, p, key);
        if (!r) break;
        if (int(r->first.size()) < en_az_uzunluk) break;  // kayıt çözüldü ama kısa → zincir kesildi
        p += r->second;
        ++say;
        if (say >= en_az_kayit) break;
    }
    return say;
}

std::vector<Y17Bulgu> y17_saldiri_3dilim(const Bytes& buf, const Bytes& pt,
                                         size_t sinir) {
    std::vector<Y17Bulgu> sonuc;
    size_t n = buf.size(), m = pt.size();
    if (m < 17 || n < m) return sonuc;
    for (size_t k = 0; k + m <= n; ++k) {
        uint8_t b0 = buf[k] ^ pt[0];
        uint8_t b8 = uint8_t((buf[k + 8] ^ pt[8]) - 8);
        uint8_t b16 = uint8_t((buf[k + 16] ^ pt[16]) - 16);
        std::vector<uint32_t> adaylar;
        for (int k1 = 0; k1 < 256; ++k1) {
            uint32_t key = uint32_t(b0) | (uint32_t(k1) << 8) |
                           (uint32_t(b16) << 16) | (uint32_t(b8) << 24);
            bool tamam = true;
            for (size_t i = 1; i < m; ++i) {
                if (i == 8 || i == 16) continue;
                if (uint8_t(buf[k + i] ^ y1_bayt(key, unsigned(i))) != pt[i]) {
                    tamam = false;
                    break;
                }
            }
            if (tamam) adaylar.push_back(key);
        }
        for (uint32_t key : adaylar) {
            if (y17_zincir_say(buf, k, key) >= 3) {
                Y17Bulgu b;
                b.konum = k;
                b.key = key;
                b.key1_brute = uint8_t((key >> 8) & 0xFF);
                b.bruteforce_kullandi = true;
                b.metin.assign(reinterpret_cast<const char*>(pt.data()), pt.size());
                sonuc.push_back(std::move(b));
                break;
            }
        }
        if (sonuc.size() >= sinir) break;
    }
    return sonuc;
}

// ── aşama ───────────────────────────────────────────────────────────────────

static bool dll_ismi_mi(uint8_t c) {
    return std::isalnum(c) || c == '_' || c == '.' || c == '-';
}

static std::map<std::string, std::vector<std::string>> duzmetin_dll_bul(
    const std::map<uint32_t, Bytes>& akislar) {
    std::map<std::string, std::vector<std::string>> bulgu;
    for (const auto& [dst, icerik] : akislar) {
        std::set<std::string> isimler;
        for (size_t i = 0; i + 4 < icerik.size(); ++i) {
            // [A-Za-z0-9_.\-]{4,60}\.dll (case-insensitive)
            size_t bas = i;
            size_t j = i;
            while (j < icerik.size() && dll_ismi_mi(icerik[j]) &&
                   j - bas < 60 + 4)
                ++j;
            if (j > i) {
                // son 4 karakter ".dll" mi?
                if (j - bas >= 4) {
                    std::string ad(reinterpret_cast<const char*>(&icerik[i]),
                                   j - i);
                    std::string kucuk = kucrelt(ad);
                    if (ile_biter(kucuk, ".dll") && ad.size() >= 4 + 4) {
                        // önek 4-60 karakter + ".dll"
                        isimler.insert(ad.substr(0, j - i));
                    }
                }
                i = j - 1;
            }
        }
        if (!isimler.empty()) {
            std::vector<std::string> liste(isimler.begin(), isimler.end());
            bulgu[hex0x(dst)] = std::move(liste);
        }
    }
    return bulgu;
}

ImportRapor import_asamasi(const PE32& pe,
                           const std::map<uint32_t, Bytes>& akislar,
                           const KB& kb) {
    ImportRapor rapor;
    rapor.duzmetin_dll = duzmetin_dll_bul(akislar);
    if (!rapor.duzmetin_dll.empty()) {
        rapor.mod = "A — akış-içi düzmetin";
    } else {
        // Mod B: Y17 fallback
        const Dugum* imp = kb.dosya("import");
        if (imp) {
            const Dugum* y17kb = imp->al("mod_b_sifreli_y17");
            if (y17kb) {
                if (const Dugum* liste = y17kb->al("bilinen_metin_listesi")) {
                    std::vector<Bytes> metinler;
                    for (const auto& o : liste->liste)
                        if (o.metin.size() >= 25)
                            metinler.push_back(
                                Bytes(o.metin.begin(), o.metin.end()));
                    // hedefler: ham dosya + akışlar
                    std::vector<std::pair<std::string, const Bytes*>> hedefler;
                    hedefler.emplace_back("ham_dosya", &pe.veri);
                    for (const auto& [dst, icerik] : akislar)
                        hedefler.emplace_back("akis_" + hex0x(dst), &icerik);
                    for (auto& [etiket, buf] : hedefler) {
                        for (const auto& pt : metinler) {
                            for (auto& b : y17_saldiri_4dilim(*buf, pt, 1)) {
                                b.kaynak = etiket;
                                rapor.y17.push_back(std::move(b));
                            }
                        }
                        if (rapor.y17.size() >= 2) break;
                    }
                    // Rapor-2 §6.2 KADEME 2: 4-dilim (≥25B) bulamadıysa
                    // 3-dilim (≥17B, key[1] 256-değer brute + V334 zincir
                    // filtresi ≥3) — kısa kayıt/dar pencere senaryoları.
                    // (Eski kodda y17_saldiri_3dilim ÖLÜ KODTU — hiç
                    // çağrılmıyordu.)
                    if (rapor.y17.empty()) {
                        for (auto& [etiket, buf] : hedefler) {
                            for (const auto& pt : metinler) {
                                if (pt.size() < 17) continue;
                                Bytes kisa(pt.begin(),
                                           pt.begin() +
                                               std::min<size_t>(pt.size(), 20));
                                for (auto& b :
                                     y17_saldiri_3dilim(*buf, kisa, 1)) {
                                    b.kaynak = etiket + " (3-dilim kademeli)";
                                    rapor.y17.push_back(std::move(b));
                                }
                            }
                            if (rapor.y17.size() >= 2) break;
                        }
                    }
                }
            }
        }
        if (!rapor.y17.empty()) rapor.mod = "B — Y17 known-plaintext";
    }

    // IAT düzeni
    for (const auto& b : pe.bolumler) {
        if (0x400 <= b.rsz && b.rsz <= 0x2000 && b.rsz > 0 && b.vsz < 0x2000 &&
            b.ad != ".reloc" && b.ad != ".rsrc") {
            int gecerli = 0;
            for (size_t o = 0; o + 4 <= b.rsz && o + 4 <= pe.veri.size(); o += 4) {
                uint32_t d;
                memcpy(&d, pe.veri.data() + b.ham + o, 4);
                if (d && pe.rva_ham(d)) ++gecerli;
            }
            rapor.iat_bolum = b.ad;
            rapor.iat_gecerli_rva_dword = gecerli;
            rapor.iat_duzen =
                gecerli > 0
                    ? "SING tipi — kalıcı IAT işaretçi tablosu"
                    : "aday — dword'lar RVA değil";
            break;
        }
    }
    if (rapor.iat_bolum.empty())
        rapor.iat_duzen =
            "MOB tipi — kalıcı IAT yok, çağrı-başına çözümleme "
            "(tam inşa devirt hattı ister — V469+)";
    rapor.kanit = "V468-0c (Mod A canlı) · Y17/V333 (Mod B) · doc/BL_03";
    return rapor;
}

}  // namespace vmp
