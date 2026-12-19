// vmp/unpack/loader_meta.cpp — G1: şema-doğrulamalı loader-meta ayrıştırıcı.
// Kaynak şema: runtime/loader.h:6-113 (d93ef6fa… arşivi, sed-doğrulanmış).
// Keşif stratejisi: PACKER_INFO çapası (Y22, kanıtlı) → aynı bölümde şema
// taraması → her tablo alan-bazlı doğrulama. Salt-okur, sınır kontrollü.
#include "vmp/unpack/loader_meta.hpp"

#include <algorithm>
#include <cstring>

namespace vmp {

namespace {

// PE bölüm bayrakları — VMP çıktısında görünen küme (pefile.cc:5295
// section->flags() kanıtı + PE/COFF spec). Bu maskenin dışındaki bit →
// SECTION_INFO kaydı GEÇERSİZ sayılır (yanlış-pozitif filtresi).
constexpr uint32_t BOLUM_FLAGS_MASK = 0xFE0000E0u;  // EXEC|READ|WRITE|SHARED|
                                                     // DISCARDABLE|NOT_CACHED|
                                                     // NOT_PAGED|CODE|DATA…

bool rva_gecerli(const PE32& pe, uint32_t rva) {
    if (rva == 0) return false;
    return pe.rva_ham(rva).has_value();
}

uint32_t goruntu_sonu(const PE32& pe) {
    uint32_t son = 0;
    for (const auto& b : pe.bolumler)
        son = std::max(son, b.va + std::max(b.vsz, b.rsz));
    return son;
}

bool ascii_ad(const Bytes& veri, size_t ham, size_t maks) {
    // RVA→ham hedefi okunabilir ASCII ad mı (DLL/API ismi heuristiği)
    size_t n = 0;
    while (ham + n < veri.size() && n < maks) {
        uint8_t c = veri[ham + n];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7e) return false;
        ++n;
    }
    return n >= 3;  // en kısa gerçekçi ad
}

uint32_t oku32(const Bytes& v, size_t konum) {
    uint32_t x;
    memcpy(&x, v.data() + konum, 4);
    return x;
}

struct Bolge {  // bulunan tablo kapsamı (sonraki taramalar atlar)
    size_t bas, son;
};

bool kapisi(const std::vector<Bolge>& kapali, size_t o) {
    for (const auto& b : kapali)
        if (o >= b.bas && o < b.son) return true;
    return false;
}

// ── PACKER_INFO çapa keşfi (lzma.cpp algoritması — tablo türetme) ──────────
std::optional<uint32_t> packer_tablo_bul(const PE32& pe, const Bytes& props) {
    const Bytes& veri = pe.veri;
    std::vector<int64_t> props_konumlar;
    int64_t k = ara(veri, props, 0);
    while (k >= 0 && props_konumlar.size() < 64) {
        props_konumlar.push_back(k);
        k = ara(veri, props, k + 1);
    }
    // RVA yorumu önce (Y22: Src=RVA uzayı), ham yedek
    for (int yorum = 0; yorum < 2; ++yorum) {
        for (int64_t p : props_konumlar) {
            uint32_t src = 0;
            if (yorum == 0) {
                auto r = pe.ham_rva(uint32_t(p));
                if (!r) continue;
                src = *r;
            } else {
                src = uint32_t(p);
            }
            uint8_t desen[8];
            memcpy(desen, &src, 4);
            uint32_t bes = 5;
            memcpy(desen + 4, &bes, 4);
            int64_t t = ara(veri, Bytes(desen, desen + 8), 0);
            while (t >= 0) {
                // tablo adayı: ilk kayıt {props,5}; en az 1 akış kaydı olmalı
                if (size_t(t) + 16 <= veri.size()) {
                    uint32_t s1 = oku32(veri, size_t(t) + 8);
                    uint32_t d1 = oku32(veri, size_t(t) + 12);
                    if (s1 != 0 && d1 != 0) return uint32_t(t);
                }
                t = ara(veri, Bytes(desen, desen + 8), t + 1);
            }
        }
    }
    return std::nullopt;
}

}  // namespace

// ── CRC yardımcıları ────────────────────────────────────────────────────────
std::vector<CrcKayit> crc_tablo_coz(const PE32& pe, uint32_t tablo_ham,
                                    int kayit_sayisi, uint32_t seed,
                                    const Bytes& referans_goruntu,
                                    std::vector<int>& eslesme) {
    std::vector<CrcKayit> kayitlar;
    eslesme.clear();
    CrcDegerSifreleyici sifre(seed);
    const Bytes& v = pe.veri;
    for (int i = 0; i < kayit_sayisi; ++i) {
        size_t konum = size_t(tablo_ham) + size_t(i) * 12;
        if (konum + 12 > v.size()) break;
        CrcKayit c;
        c.address = sifre.coz(oku32(v, konum));
        c.size = sifre.coz(oku32(v, konum + 4));
        c.hash = sifre.coz(oku32(v, konum + 8));
        // şema sınırı: RVA görüntü içinde + makul boyut
        if (c.address == 0 && c.size == 0) {
            eslesme.push_back(-1);  // sonlandırıcı
            kayitlar.push_back(c);
            break;
        }
        if (c.address >= goruntu_sonu(pe) || c.size == 0 ||
            c.size > 0x2000000) {
            eslesme.push_back(-2);  // sınır dışı → seed/tablo yanlış
            kayitlar.push_back(c);
            break;
        }
        // Hash doğrulaması: referans görüntü (altın/orijinal) verildiyse
        if (!referans_goruntu.empty() &&
            size_t(c.address) + c.size <= referans_goruntu.size()) {
            uint32_t hesap = crc32_hesapla(referans_goruntu.data() + c.address,
                                            c.size);
            eslesme.push_back(hesap == c.hash ? 1 : 0);
        } else {
            eslesme.push_back(0);  // doğrulanamadı (referans yok)
        }
        kayitlar.push_back(c);
    }
    return kayitlar;
}

uint32_t crc_seed_turet(uint32_t sakli_adres, uint32_t beklenen_adres) {
    return sakli_adres ^ beklenen_adres;  // Decrypt ilk adımı (crypto.h:380)
}

// ── Ana keşif ───────────────────────────────────────────────────────────────
LoaderMetaRapor loader_meta_ayristir(const PE32& pe, uint32_t packer_tablo_hint,
                                     const Bytes& props) {
    LoaderMetaRapor r;
    const Bytes& veri = pe.veri;
    const uint32_t img_sonu = goruntu_sonu(pe);

    // 0) Tarama bölgesi: PACKER_INFO'un bulunduğu bölümün ham aralığı.
    auto packer_aday = packer_tablo_hint ? std::optional<uint32_t>(packer_tablo_hint)
                                         : packer_tablo_bul(pe, props);
    size_t tara_bas = 0, tara_son = veri.size();
    std::vector<Bolge> kapali;
    if (packer_aday) {
        const Bolum* b = nullptr;
        for (const auto& x : pe.bolumler) {
            if (size_t(x.ham) <= *packer_aday &&
                *packer_aday < size_t(x.ham) + x.rsz) {
                b = &x;
                break;
            }
        }
        if (b) {
            tara_bas = b->ham;
            tara_son = std::min<size_t>(veri.size(), size_t(b->ham) + b->rsz);
        }
    }

    // ── 1) PACKER_INFO {Src,Dst}[] — loader.cc:2286-2310 şeması ────────────
    {
        TabloBulgu t;
        t.tur = "PACKER_INFO";
        t.kanit = "runtime/loader.h:22-24 + loader.cc:2286-2310 (LzmaDecode)";
        if (packer_aday) {
            int n = 0;
            for (int i = 0; i < 256; ++i) {
                size_t konum = size_t(*packer_aday) + size_t(i) * 8;
                if (konum + 8 > veri.size()) break;
                PackerKayit p{oku32(veri, konum), oku32(veri, konum + 4)};
                if (i > 0 && p.src == 0 && p.dst == 0) break;  // dizi sonu
                if (i > 0 && !rva_gecerli(pe, p.src)) break;
                if (i > 0 && (p.dst == 0 || p.dst >= img_sonu)) break;
                r.packer.push_back(p);
                ++n;
            }
            if (n >= 2) {  // {props,5} + ≥1 akış
                t.bulundu = true;
                t.tablo_ham = *packer_aday;
                t.kayit_sayisi = n;
                t.dogrulama =
                    "çapa: {props_RVA,5} deseni (Y22) · kayıt: Src RVA-çözümlü,"
                    " Dst görüntü-içi · dizi-sonu {0,0}";
                kapali.push_back({size_t(*packer_aday),
                                  size_t(*packer_aday) + size_t(n) * 8});
            }
        }
        if (!t.bulundu)
            t.notlar.push_back("props çapası bulunamadı — aile dışı dosya "
                               "olabilir (lzma aşaması kanıtıyla çelişir)");
        r.tablolar.push_back(t);
    }

    // ── 2) SECTION_INFO {Address,Size,Type}[] — loader.cc:2182-2286 ────────
    {
        TabloBulgu t;
        t.tur = "SECTION_INFO";
        t.kanit = "runtime/loader.h:26-30 + loader.cc:2182-2286 (Type=PE bayrakları — pefile.cc:5295)";
        // Kaynak: diziler FACE_*_SIZE ile sınırlanır — sonlandırıcı YOKTUR
        // (loader.cc:2185 döngüsü). Yanlış-pozitif filtresi: ya açık
        // {0,0,0} sonlandırıcı ya da ≥3 kayıt + PE bölüm-VA çapraz-çapası
        // (gerçek SECTION_INFO kayıtları bölüm başlangıçlarına denk gelir).
        auto bolum_capası = [&](uint32_t addr) {
            for (const auto& b : pe.bolumler)
                if (addr == b.va || (addr & ~0xfffu) == b.va) return true;
            return false;
        };
        auto section_yuruyus = [&](size_t bas, int mak_kayit,
                                   bool& capa_var) {
            int n = 0;
            capa_var = false;
            for (int i = 0; i < mak_kayit; ++i) {
                size_t konum = bas + size_t(i) * 12;
                if (konum + 12 > tara_son) return -1;
                uint32_t a = oku32(veri, konum), s = oku32(veri, konum + 4),
                         ty = oku32(veri, konum + 8);
                if (a == 0 && s == 0 && ty == 0) return n;  // açık sonlandırıcı
                if (!rva_gecerli(pe, a) || s == 0 || s > 0x2000000 ||
                    a + s > img_sonu)
                    return -1;
                if (ty != 0 && (ty & ~BOLUM_FLAGS_MASK)) return -1;
                if (bolum_capası(a)) capa_var = true;
                ++n;
            }
            return -1;  // tablo sonu belirsiz — çapa olmadan kabul edilmez
        };
        int en_iyi_n = 0;
        uint32_t en_iyi_of = 0;
        for (size_t o = tara_bas; o + 12 <= tara_son; o += 4) {
            if (kapisi(kapali, o)) continue;
            bool capa = false;
            int n = section_yuruyus(o, 32, capa);
            if (n == 1 && !capa) {
                // tek kayıt: Type anlamlı PE bayrağı taşımalı VE çapa şart
                uint32_t ty = oku32(veri, o + 8);
                if (!(ty & 0x2E000000)) n = -1;
            } else if (n >= 2 && !capa && n < 3) {
                n = -1;  // 2 kayıt + çapa yok → yetersiz kanıt
            }
            if (n >= 1 && n > en_iyi_n) {
                en_iyi_n = n;
                en_iyi_of = uint32_t(o);
            }
            if (en_iyi_n >= 4) break;  // yeterince güçlü aday — dur
        }
        if (en_iyi_n >= 1) {
            for (int i = 0; i < en_iyi_n; ++i) {
                size_t konum = size_t(en_iyi_of) + size_t(i) * 12;
                r.sections.push_back({oku32(veri, konum),
                                      oku32(veri, konum + 4),
                                      oku32(veri, konum + 8)});
            }
            t.bulundu = true;
            t.tablo_ham = en_iyi_of;
            t.kayit_sayisi = en_iyi_n;
            t.dogrulama =
                "şema: Address RVA-çözümlü · 0<Size≤32MB · Address+Size≤görüntü"
                " · Type PE-bayrak maskesi (0xFE0000E0) içinde";
            kapali.push_back({size_t(en_iyi_of),
                              size_t(en_iyi_of) + size_t(en_iyi_n) * 12});
        }
        if (!t.bulundu)
            t.notlar.push_back("tarama bölgesinde geçerli SECTION_INFO dizisi"
                               " yok (şema: loader.h:26-30)");
        r.tablolar.push_back(t);
    }

    // ── 3) IAT_INFO {Src,Dst,Size}[] — loader.cc:2329-2331 ─────────────────
    {
        TabloBulgu t;
        t.tur = "IAT_INFO";
        t.kanit = "runtime/loader.h:32-36 + loader.cc:2329-2331 (__movsb)";
        int en_iyi_n = 0;
        uint32_t en_iyi_of = 0;
        for (size_t o = tara_bas; o + 12 <= tara_son; o += 4) {
            if (kapisi(kapali, o)) continue;
            int n = 0;
            for (int i = 0; i < 64; ++i) {
                size_t konum = o + size_t(i) * 12;
                if (konum + 12 > tara_son) break;
                uint32_t s = oku32(veri, konum), d = oku32(veri, konum + 4),
                         boy = oku32(veri, konum + 8);
                if (s == 0 && d == 0 && boy == 0) break;
                if (!rva_gecerli(pe, s) || d == 0 || d >= img_sonu) break;
                if (boy == 0 || boy > 0x10000 || (boy & 3)) break;
                ++n;
            }
            if (n > en_iyi_n) {
                en_iyi_n = n;
                en_iyi_of = uint32_t(o);
            }
            if (en_iyi_n >= 4) break;
        }
        if (en_iyi_n >= 1) {
            for (int i = 0; i < en_iyi_n; ++i) {
                size_t konum = size_t(en_iyi_of) + size_t(i) * 12;
                r.iat.push_back({oku32(veri, konum), oku32(veri, konum + 4),
                                 oku32(veri, konum + 8)});
            }
            t.bulundu = true;
            t.tablo_ham = en_iyi_of;
            t.kayit_sayisi = en_iyi_n;
            t.dogrulama =
                "şema: Src RVA-çözümlü · Dst görüntü-içi · Size 4'e hizalı,"
                " ≤64KB (loader.cc __movsb kopyası)";
            kapali.push_back({size_t(en_iyi_of),
                              size_t(en_iyi_of) + size_t(en_iyi_n) * 12});
        }
        if (!t.bulundu)
            t.notlar.push_back("geçerli IAT_INFO dizisi yok (şema: loader.h:32-36)");
        r.tablolar.push_back(t);
    }

    // ── 4) DLL_INFO + IMPORT_INFO[] — loader.cc:2334-2355 ──────────────────
    {
        TabloBulgu t;
        t.tur = "DLL_INFO/IMPORT_INFO";
        t.kanit = "runtime/loader.h:38-49 + loader.cc:2334-2355";
        int toplam_import = 0;
        uint32_t ilk_zincir_of = 0;
        for (size_t o = tara_bas; o + 4 <= tara_son && r.dlls.size() < 16; ++o) {
            if (kapisi(kapali, o)) continue;
            uint32_t ad_rva = oku32(veri, o);
            auto ham = pe.rva_ham(ad_rva);
            if (!ham) continue;
            // DLL adı heuristiği: ASCII, ≥3, nokta ya da dll uzantısı
            if (!ascii_ad(veri, *ham, 32)) continue;
            bool nokta = false;
            for (size_t i = *ham; i < veri.size() && veri[i]; ++i)
                if (veri[i] == '.') { nokta = true; break; }
            if (!nokta) continue;
            DllKayit dll;
            dll.name_rva = ad_rva;
            for (size_t i = *ham; i < veri.size() && veri[i] && dll.ad.size() < 32; ++i)
                dll.ad += char(veri[i]);
            // import zinciri: 12-bayt kayıtlar, Name==0 sonlandırır
            size_t konum = o + 4;
            for (int i = 0; i < 4096 && konum + 12 <= veri.size(); ++i) {
                ImportKayit imp{oku32(veri, konum), oku32(veri, konum + 4),
                                int32_t(oku32(veri, konum + 8))};
                if (imp.name == 0) break;  // zincir sonu
                bool gecerli = (imp.name & 0x80000000u) != 0;  // ordinal
                if (!gecerli) {
                    auto nham = pe.rva_ham(imp.name);
                    gecerli = nham && ascii_ad(veri, *nham, 64);
                }
                if (!gecerli || imp.address == 0 || imp.address >= img_sonu)
                    break;
                dll.imports.push_back(imp);
                konum += 12;
            }
            if (dll.imports.size() >= 2) {  // anlamlı zincir
                toplam_import += int(dll.imports.size());
                if (r.dlls.empty()) ilk_zincir_of = uint32_t(o);
                r.dlls.push_back(std::move(dll));
                kapali.push_back({o, konum});
                o = konum;  // zincirin ötesinden devam
            }
        }
        if (!r.dlls.empty()) {
            t.bulundu = true;
            t.tablo_ham = ilk_zincir_of;  // ilk DLL adı alanının ofseti
            t.kayit_sayisi = toplam_import;
            t.dogrulama =
                "şema: DLL adı RVA→ASCII · IMPORT {Name RVA→ASCII | ordinal"
                " 0x80000000} · Address IAT-yuvası · {0,*,*} sonlandırıcı";
            std::string adlar;
            for (const auto& d : r.dlls) {
                if (!adlar.empty()) adlar += ", ";
                adlar += d.ad + "(" + std::to_string(d.imports.size()) + ")";
            }
            t.notlar.push_back("DLL'ler: " + adlar);
        } else {
            t.notlar.push_back("DLL/IMPORT zinciri bulunamadı — import çözümü"
                               " Y17/OKV aşamalarında (ampirik kanıt zinciri)");
        }
        r.tablolar.push_back(t);
    }

    // ── 5) FIXUP_INFO {Address,BlockSize} — loader.cc:840-865 ──────────────
    {
        TabloBulgu t;
        t.tur = "FIXUP_INFO";
        t.kanit = "runtime/loader.h:51-55 + loader.cc:840-865";
        // Blok yürüyüşü: her blok {Address,BlockSize} + (BlockSize-8)/2 kelime.
        // Aday ofsette blokları sonuna kadar yürü; geçerli blok sayısı skoru.
        auto fixup_yuruyus = [&](size_t bas, int mak_blok) -> int {
            int n = 0;
            size_t konum = bas;
            while (konum + 8 <= tara_son && n < mak_blok) {
                uint32_t a = oku32(veri, konum), bs = oku32(veri, konum + 4);
                if (a == 0 && bs == 0) break;
                if ((a & 0xfff) || bs < 8 || bs > 0x1008 || (bs & 3)) break;
                if (!rva_gecerli(pe, a)) break;
                // type_offset kelimesi: yüksek nibble PE-reloc tipi (≤10)
                if (konum + 10 > veri.size()) break;
                uint16_t kelime;
                memcpy(&kelime, veri.data() + konum + 8, 2);
                if ((kelime >> 12) > 10) break;
                ++n;
                konum += bs;
            }
            return n;
        };
        int en_iyi_n = 0;
        uint32_t en_iyi_of = 0;
        for (size_t o = tara_bas; o + 8 <= tara_son; o += 4) {
            if (kapisi(kapali, o)) continue;
            int n = fixup_yuruyus(o, 64);
            if (n > en_iyi_n) {
                en_iyi_n = n;
                en_iyi_of = uint32_t(o);
            }
            if (en_iyi_n >= 2) break;
        }
        if (en_iyi_n >= 1) {
            size_t konum = size_t(en_iyi_of);
            for (int i = 0; i < 64; ++i) {
                uint32_t a = oku32(veri, konum), bs = oku32(veri, konum + 4);
                if (a == 0 && bs == 0) break;
                if ((a & 0xfff) || bs < 8 || bs > 0x1008 || (bs & 3)) break;
                if (!rva_gecerli(pe, a)) break;
                r.fixups.push_back({a, bs});
                konum += bs;
                if (konum + 8 > tara_son) break;
            }
            t.bulundu = true;
            t.tablo_ham = en_iyi_of;
            t.kayit_sayisi = int(r.fixups.size());
            t.dogrulama =
                "şema: Address sayfa-hizalı (0x1000) · 8≤BlockSize≤0x1008 ·"
                " BlockSize%4==0 · type_offset yüksek-nibble PE-reloc tipi ≤10"
                " (loader.cc:840-865 yürüyüş kuralı)";
        }
        if (!t.bulundu)
            t.notlar.push_back("geçerli FIXUP bloğu yok (şema: loader.h:51-55)");
        r.tablolar.push_back(t);
    }

    // ── 6) RELOCATION_INFO {Address,Source,Type}[] — loader.cc:2378-2423 ───
    {
        TabloBulgu t;
        t.tur = "RELOCATION_INFO";
        t.kanit = "runtime/loader.h:57-61 + loader.cc:2378-2423 (unix: 0=IRELATIVE, 1=PC32)";
        // Aday ofsette diziyi yürüt: kayıtlar + {0,0,0} sonlandırıcı ARANIR
        // (sonlandırıcı olmadan aday kabul edilmez — sıkıştırılmış-veri
        // yanlış-pozitif filtresi).
        auto reloc_yuruyus = [&](size_t bas, int mak_kayit) -> std::pair<int, size_t> {
            int n = 0;
            for (int i = 0; i < mak_kayit; ++i) {
                size_t konum = bas + size_t(i) * 12;
                if (konum + 12 > tara_son) return {-1, 0};
                uint32_t a = oku32(veri, konum), s = oku32(veri, konum + 4),
                         ty = oku32(veri, konum + 8);
                if (a == 0 && s == 0 && ty == 0) return {n, konum + 12};
                if (!rva_gecerli(pe, a) || !rva_gecerli(pe, s) || ty > 8)
                    return {-1, 0};
                ++n;
            }
            return {-1, 0};  // sonlandırıcı yok → geçersiz
        };
        int en_iyi_n = 0;
        uint32_t en_iyi_of = 0;
        for (size_t o = tara_bas; o + 12 <= tara_son; o += 4) {
            if (kapisi(kapali, o)) continue;
            auto [n, _son] = reloc_yuruyus(o, 128);
            if (n >= 3 && n > en_iyi_n) {  // ≥3 kayıt + sonlandırıcı zorunlu
                en_iyi_n = n;
                en_iyi_of = uint32_t(o);
            }
            if (en_iyi_n >= 4) break;
        }
        if (en_iyi_n >= 3) {
            for (int i = 0; i < en_iyi_n; ++i) {
                size_t konum = size_t(en_iyi_of) + size_t(i) * 12;
                r.relocations.push_back({oku32(veri, konum),
                                         oku32(veri, konum + 4),
                                         oku32(veri, konum + 8)});
            }
            t.bulundu = true;
            t.tablo_ham = en_iyi_of;
            t.kayit_sayisi = en_iyi_n;
            t.dogrulama =
                "şema: Address+Source RVA-çözümlü · Type ≤8 (unix 0/1 kaynak-"
                "doğrulandı) · {0,0,0} sonlandırıcı";
            kapali.push_back({size_t(en_iyi_of),
                              size_t(en_iyi_of) + size_t(en_iyi_n) * 12});
        }
        if (!t.bulundu)
            t.notlar.push_back("geçerli RELOCATION dizisi yok (şema: loader.h:57-61)");
        r.tablolar.push_back(t);
    }

    // ── 7) CRC_INFO (image tablosu) — şema + cryptor hazır, seed gerekli ───
    {
        TabloBulgu t;
        t.tur = "CRC_INFO";
        t.kanit =
            "runtime/loader.h:6-10 + core.cc:168-262 + crypto.h:373-395 "
            "(CRCValueCryptor ROL7 · tablo-hash ham tablo üzerinden)";
        t.notlar.push_back(
            "kayıtlar CRCValueCryptor ile saklanır (Address→Size→Hash sıralı "
            "ROL7 geri-besleme) · seed = FACE_CRC_INFO_SALT derleme-başı "
            "rastgele → seed bilinmeden statik çözüm yapılmaz (uydurma yok)");
        t.notlar.push_back(
            "çözüm API'si hazır: crc_tablo_coz(pe, tablo, n, seed, altın-görüntü)"
            " · seed geri-kazanımı: crc_seed_turet (ilk kayıt düz-metininden)");
        t.notlar.push_back(
            "disk-CRC katmanı (FILE_CRC_INFO) KozCRC modülünde — integrity.cpp"
            " (V525, 4/4 kanıtlı) — ikinci implementasyon YASAK (tek ağaç)");
        r.tablolar.push_back(t);
    }

    // ── özet ────────────────────────────────────────────────────────────────
    int bulunan = 0;
    for (const auto& t : r.tablolar) {
        if (t.bulundu) ++bulunan;
        std::string satir = t.tur + ": ";
        satir += t.bulundu
                     ? ("BULUNDU · " + std::to_string(t.kayit_sayisi) +
                        " kayıt · tablo " + hex0x(t.tablo_ham))
                     : "yok";
        r.ozet_satirlari.push_back(satir);
    }
    r.ozet_satirlari.push_back("toplam: " + std::to_string(bulunan) + "/" +
                                std::to_string(r.tablolar.size()) +
                                " tablo (şema: runtime/loader.h:6-113)");
    return r;
}

}  // namespace vmp
