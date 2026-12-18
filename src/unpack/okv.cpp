// vmp/unpack/okv.cpp — asama_okv.py çevirisi.
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/okv.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <set>

#include "vmp/unpack/lzma.hpp"
#include "vmp/unpack/oep.hpp"

namespace vmp {

namespace {

const std::set<uint8_t> KARAKTER_KUMESI = [] {
    std::set<uint8_t> s;
    const char* kume =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@?$";
    while (*kume) s.insert(uint8_t(*kume++));
    return s;
}();
constexpr int KAYIT_ALT_SINIR = 50;
constexpr int TEMIZ_COZUM_ALT_SINIR = 20;

/// EP'yi içeren HAM-verili bölüm (IMGUIM '.]9M' sınıfı).
const Bolum* ep_bolumu_bul(const PE32& pak_pe) {
    for (const auto& b : pak_pe.bolumler)
        if (b.va <= pak_pe.ep_rva &&
            pak_pe.ep_rva < b.va + std::max(b.vsz, uint32_t(1)) && b.rsz > 0)
            return &b;
    return nullptr;
}

/// VM bölümünün çözülmüş içeriği: rsz=0 ise decode akışı, değilse ham.
std::pair<const Bolum*, const Bytes*> vm_akisi_al(
    const PE32& pak_pe, const Bytes& pak_veri,
    const std::map<uint32_t, Bytes>& akislar) {
    const Bolum* vm = vm_bolumu_bul(pak_pe, akislar);
    if (!vm) return {nullptr, nullptr};
    if (vm->rsz == 0) {
        auto it = akislar.find(vm->va);
        if (it == akislar.end()) return {vm, nullptr};
        return {vm, &it->second};
    }
    // ham içerik: pak_veri'den dilim al (statik ömür: arayan tutar)
    static Bytes tampon;
    tampon.assign(pak_veri.begin() + vm->ham,
                  pak_veri.begin() + std::min<size_t>(vm->ham + vm->rsz,
                                                      pak_veri.size()));
    return {vm, &tampon};
}

struct Adaylar {
    std::set<Bytes> isimler;
    std::set<Bytes> dll_adlari;
};

/// Paketli dosyanın KENDİ düzmetinleri (Y464).
Adaylar duzmetin_adaylari(const Bytes& okv, const Bytes& ham) {
    Adaylar a;
    // ([A-Za-z_][A-Za-z0-9_@]{5,40})\x00 — okv içinde
    for (size_t i = 0; i + 6 < okv.size(); ++i) {
        if (!(std::isalpha(okv[i]) || okv[i] == '_')) continue;
        size_t j = i + 1;
        while (j < okv.size() && j - i <= 40 &&
               (std::isalnum(okv[j]) || okv[j] == '_' || okv[j] == '@'))
            ++j;
        if (j - i >= 6 && j < okv.size() && okv[j] == 0)
            a.isimler.insert(Bytes(okv.begin() + i, okv.begin() + j));
        i = j;
    }
    // ([a-z0-9_\-\.]{3,40}\.dll)\x00 — ham içinde (case-insensitive)
    for (size_t i = 0; i + 8 < ham.size(); ++i) {
        uint8_t c = ham[i];
        if (!(std::islower(c) || std::isdigit(c) || c == '_' || c == '-' ||
              c == '.'))
            continue;
        size_t j = i + 1;
        while (j < ham.size() && j - i <= 40 &&
               (std::islower(ham[j]) || std::isdigit(ham[j]) ||
                ham[j] == '_' || ham[j] == '-' || ham[j] == '.'))
            ++j;
        // ".dll" ile bitiyor mu?
        if (j - i >= 8 && j + 4 <= ham.size() &&
            ham[j - 4] == '.' && ham[j - 3] == 'd' && ham[j - 2] == 'l' &&
            ham[j - 1] == 'l' && ham[j] == 0)
            a.dll_adlari.insert(Bytes(ham.begin() + i, ham.begin() + j));
        i = j;
    }
    // \x00\x00(isim)\x00 — ham içinde hint/name
    for (size_t i = 0; i + 7 < ham.size(); ++i) {
        if (ham[i] != 0 || ham[i + 1] != 0) continue;
        uint8_t c = ham[i + 2];
        if (!(std::isalpha(c) || c == '_' || c == '?' || c == '@')) continue;
        size_t j = i + 3;
        while (j < ham.size() && j - i <= 44 &&
               (std::isalnum(ham[j]) || ham[j] == '_' || ham[j] == '@' ||
                ham[j] == '<' || ham[j] == '>' || ham[j] == '.' ||
                ham[j] == '?'))
            ++j;
        if (j - i >= 7 && j < ham.size() && ham[j] == 0)
            a.isimler.insert(Bytes(ham.begin() + i + 2, ham.begin() + j));
        i = j > i ? j - 1 : i;
    }
    return a;
}

/// Bu K önekiyle toplam geçerli isim KARAKTERİ (min 4 uzunluk).
long temiz_sayisi(const std::vector<OkvKayit>& kayitlar, const Bytes& ham,
                  uint32_t b9_lo, const Bytes& k_on) {
    long toplam = 0;
    for (const auto& k : kayitlar) {
        size_t bas = size_t(k.dw2) - b9_lo;
        if (bas >= ham.size()) continue;
        size_t son = std::min(bas + 24, ham.size());
        int n = 0;
        bool ok = true;
        for (size_t j = bas; j < son; ++j) {
            uint8_t p = ham[j] ^ (j - bas < k_on.size() ? k_on[j - bas] : 0);
            if (p == 0) break;
            if (!KARAKTER_KUMESI.count(p)) {
                ok = false;
                break;
            }
            ++n;
        }
        if (ok && n >= 4) toplam += n;
    }
    return toplam;
}

bool on_ek_gecerli(const OkvKayit& k, const Bytes& ham, uint32_t b9_lo,
                   const Bytes& k_on) {
    size_t bas = size_t(k.dw2) - b9_lo;
    if (bas + k_on.size() > ham.size()) return false;
    for (size_t j = 0; j < k_on.size(); ++j) {
        uint8_t p = ham[bas + j] ^ k_on[j];
        if (p == 0 || !KARAKTER_KUMESI.count(p)) return false;
    }
    return true;
}

/// RVA'daki isim-blob'ı K ile çöz → (baytlar, tamam mı).
std::pair<Bytes, bool> coz_rva(const Bytes& ham, uint32_t rva, uint32_t b9_lo,
                               const Bytes& k_anahtari, size_t maks = 64) {
    size_t bas = size_t(rva) - b9_lo;
    Bytes out;
    if (bas >= ham.size()) return {out, false};
    size_t son = std::min(bas + maks, ham.size());
    for (size_t j = bas; j < son; ++j) {
        uint8_t p = ham[j] ^ (j - bas < k_anahtari.size() ? k_anahtari[j - bas]
                                                          : 0);
        if (p == 0) return {out, true};
        if (p < 0x20 || p >= 0x7F) return {out, false};
        out.push_back(p);
    }
    return {out, false};
}

}  // namespace

std::vector<OkvKayit> kayit_dizisi_bul(const PE32& pak_pe, const Bytes& pak_veri,
                                       const std::map<uint32_t, Bytes>& akislar) {
    std::vector<OkvKayit> kayitlar;
    const Bolum* b9 = ep_bolumu_bul(pak_pe);
    auto [vm, okv_p] = vm_akisi_al(pak_pe, pak_veri, akislar);
    if (!b9 || !vm || !okv_p) return kayitlar;
    const Bytes& okv = *okv_p;
    size_t ham_bas = std::min<size_t>(b9->ham, pak_veri.size());
    size_t ham_uz = std::min<size_t>(b9->rsz, pak_veri.size() - ham_bas);
    const uint8_t* ham = pak_veri.data() + ham_bas;

    uint32_t vm_lo = vm->va, vm_hi = vm->va + vm->vsz;
    uint32_t b9_lo = b9->va, b9_hi = b9->va + b9->rsz;

    size_t i = 0;
    while (i + 12 < ham_uz) {
        uint32_t dw1, dw2, t;
        memcpy(&dw1, ham + i, 4);
        memcpy(&dw2, ham + i + 4, 4);
        memcpy(&t, ham + i + 8, 4);
        if (vm_lo <= t && t < vm_hi && b9_lo <= dw2 && dw2 < b9_hi) {
            OkvKayit k;
            k.konum = b9_lo + uint32_t(i);
            k.dw1 = dw1;
            k.dw2 = dw2;
            k.T = t;
            kayitlar.push_back(k);
            i += 12;
        } else {
            ++i;
        }
    }
    return kayitlar;
}

std::optional<Bytes> k_onyukle(const std::vector<OkvKayit>& kayitlar,
                               const Bytes& ham, uint32_t b9_lo,
                               const Bytes& okv, OkvRapor& detay) {
    Adaylar adaylar = duzmetin_adaylari(okv, ham);
    detay.duzmetin_isim = int(adaylar.isimler.size());
    detay.dll_adi = int(adaylar.dll_adlari.size());
    if (adaylar.isimler.empty() || kayitlar.empty()) {
        detay.neden = "düzmetin isim ya da kayıt yok";
        return std::nullopt;
    }

    // aday K önekleri: (kayıt, isim) çiftleri — dw2×isim VE dw1×dll-adı
    struct Destek {
        uint32_t T, dw;
        const Bytes* isim;
    };
    std::map<Bytes, std::vector<Destek>> k_oy;
    for (const auto& k : kayitlar) {
        size_t b2 = size_t(k.dw2) - b9_lo;
        if (b2 < ham.size()) {
            size_t b2_uz = std::min<size_t>(32, ham.size() - b2);
            for (const auto& isim : adaylar.isimler) {
                size_t n = std::min({isim.size(), b2_uz, size_t(25)});
                if (n == 0) continue;
                Bytes aday(n);
                for (size_t j = 0; j < n; ++j) aday[j] = ham[b2 + j] ^ isim[j];
                Bytes on12(aday.begin(), aday.begin() + std::min<size_t>(12, n));
                k_oy[on12].push_back({k.T, k.dw2, &isim});
            }
        }
        if (b9_lo <= k.dw1 && size_t(k.dw1) - b9_lo < ham.size()) {
            size_t b1 = size_t(k.dw1) - b9_lo;
            size_t b1_uz = std::min<size_t>(32, ham.size() - b1);
            for (const auto& dll : adaylar.dll_adlari) {
                size_t n = std::min({dll.size(), b1_uz, size_t(25)});
                if (n == 0) continue;
                Bytes aday(n);
                for (size_t j = 0; j < n; ++j) aday[j] = ham[b1 + j] ^ dll[j];
                Bytes on12(aday.begin(), aday.begin() + std::min<size_t>(12, n));
                k_oy[on12].push_back({k.T, k.dw1, &dll});
            }
        }
    }

    // kazanıcı: ≥2 FARKLI isim VE ≥2 FARKLI blob (Y464 çapraz destek şartı)
    std::vector<Bytes> aday_onler;
    for (const auto& [on_12, destek] : k_oy) {
        std::set<const Bytes*> isim_kumesi;
        std::set<uint32_t> blob_kumesi;
        for (const auto& d : destek) {
            isim_kumesi.insert(d.isim);
            blob_kumesi.insert(d.dw);
        }
        if (isim_kumesi.size() >= 2 && blob_kumesi.size() >= 2)
            aday_onler.push_back(on_12);
    }
    detay.capraz_destekli_aday = int(aday_onler.size());
    if (aday_onler.empty()) {
        detay.neden = "≥2-farklı-isim/destek çapraz adayı yok";
        return std::nullopt;
    }

    // en yüksek temiz çözüm skoru
    std::vector<std::pair<long, const Bytes*>> puanlar;
    for (const auto& on : aday_onler)
        puanlar.push_back({temiz_sayisi(kayitlar, ham, b9_lo, on), &on});
    std::sort(puanlar.begin(), puanlar.end(),
              [](auto& a, auto& b) { return a.first > b.first; });
    if (puanlar[0].first < TEMIZ_COZUM_ALT_SINIR) {
        detay.neden = "temiz çözüm eşiği altı (" +
                      std::to_string(puanlar[0].first) + " < " +
                      std::to_string(TEMIZ_COZUM_ALT_SINIR) + ")";
        return std::nullopt;
    }
    Bytes k_anahtari = *puanlar[0].second;

    // çapa-oylamasıyla uzatma (Y464 + V477 beraberlik çözücüsü)
    const std::vector<Destek>& destek = k_oy[k_anahtari];
    {
        // konum → (değer → oy)
        std::map<size_t, std::map<uint8_t, int>> konum_oylama;
        for (const auto& d : destek) {
            size_t bas = size_t(d.dw) - b9_lo;
            if (bas >= ham.size()) continue;
            size_t n = std::min({d.isim->size(), ham.size() - bas, size_t(44)});
            for (size_t j = 0; j < n; ++j)
                ++konum_oylama[j][ham[bas + j] ^ (*d.isim)[j]];
        }
        for (const auto& [j, oylar] : konum_oylama) {
            if (j < k_anahtari.size()) continue;
            std::vector<std::pair<uint8_t, int>> sirali(oylar.begin(),
                                                        oylar.end());
            std::sort(sirali.begin(), sirali.end(),
                      [](auto& a, auto& b) { return a.second > b.second; });
            uint8_t deger = sirali[0].first;
            int oy = sirali[0].second;
            if (oy < 2) break;
            if (sirali.size() > 1 && sirali[1].second == oy) {
                // BERABERLİK ÇÖZÜCÜ (IMGUIM konum 30): öneki TAM-GEÇERLİ
                // çözen kayıt sayısıyla ayırt edilir (deterministik Y465).
                std::vector<uint8_t> esitler;
                for (auto& [d, o] : sirali)
                    if (o == oy) esitler.push_back(d);
                uint8_t en_iyi = deger;
                int en_iyi_skor = -1;
                for (uint8_t d : esitler) {
                    Bytes kd = k_anahtari;
                    kd.push_back(d);
                    int skor = 0;
                    for (const auto& k : kayitlar)
                        if (on_ek_gecerli(k, ham, b9_lo, kd)) ++skor;
                    if (skor > en_iyi_skor) {
                        en_iyi_skor = skor;
                        en_iyi = d;
                    }
                }
                deger = en_iyi;
            }
            k_anahtari.push_back(deger);
        }
    }
    detay.k_capa_oylamasi_boyut = int(k_anahtari.size());

    // istatistiksel kuyruk (Y465): TÜM aday baytlar geçerli karakter olmalı
    for (int tur = 0; tur < 30 && k_anahtari.size() < 56; ++tur) {
        std::vector<uint8_t> aday_baytlar;
        for (const auto& k : kayitlar) {
            size_t bas = size_t(k.dw2) - b9_lo;
            if (bas + k_anahtari.size() + 2 > ham.size()) continue;
            bool gecerli = true;
            for (size_t j = 0; j < k_anahtari.size(); ++j) {
                uint8_t p = ham[bas + j] ^ k_anahtari[j];
                if (p == 0 || !KARAKTER_KUMESI.count(p)) {
                    gecerli = false;
                    break;
                }
            }
            if (gecerli && bas + k_anahtari.size() < ham.size())
                aday_baytlar.push_back(ham[bas + k_anahtari.size()]);
        }
        if (aday_baytlar.size() < 2) break;
        int en_iyi_skor = -1;
        int en_iyi_deger = -1;
        for (int k_cand = 0; k_cand < 256; ++k_cand) {
            int skor = 0;
            for (uint8_t ab : aday_baytlar)
                if (KARAKTER_KUMESI.count(uint8_t(ab ^ k_cand))) ++skor;
            if (skor > en_iyi_skor) {
                en_iyi_skor = skor;
                en_iyi_deger = k_cand;
            }
        }
        if (en_iyi_skor == int(aday_baytlar.size()))
            k_anahtari.push_back(uint8_t(en_iyi_deger));
        else
            break;
    }
    detay.k_boyut = int(k_anahtari.size());
    return k_anahtari;
}

const Bolum* vm_bolumu_bul(const PE32& pak_pe,
                           const std::map<uint32_t, Bytes>& akislar) {
    // Ö27 sınıfı: IMGUIM .Okv · SING2 .fyb0 · MOB .retard0 · SING .UzA0.
    // V474 düzeltmesi: rsz=0/decode-hedefi bölümler arasından EN YÜKSEK VA
    // (VMP VM bölümünü özgün bölümlerin SONUNA ekler).
    std::vector<const Bolum*> adaylar;
    for (const auto& b : pak_pe.bolumler)
        if (b.vsz >= 0x100000) adaylar.push_back(&b);
    if (adaylar.empty()) return nullptr;
    std::vector<const Bolum*> eslesen;
    for (const auto* b : adaylar) {
        bool decode = b->rsz == 0;
        if (!decode && akislar.count(b->va)) {
            const auto& s = akislar.at(b->va);
            if (s.size() >= 0x100000) decode = true;
        }
        if (decode) eslesen.push_back(b);
    }
    const std::vector<const Bolum*>& havuz = eslesen.empty() ? adaylar : eslesen;
    const Bolum* en_iyi = havuz[0];
    for (const auto* b : havuz)
        if (b->va > en_iyi->va) en_iyi = b;
    return en_iyi;
}

int oep_yapisal_puanla(const Bytes& mat_veri, const Bolum& mt, uint32_t rva) {
    size_t off = size_t(mt.ham) + (rva - mt.va);
    if (off < 4 || off + 24 > mat_veri.size()) return 0;
    const uint8_t* blok = mat_veri.data() + off - 4;
    int p = 0;
    if (memcmp(blok, "\xcc\xcc\xcc\xcc", 4) == 0) p += 2;
    for (size_t i = 8; i + 3 <= 20; ++i)
        if (memcmp(blok + i, "\x55\x8b\xec", 3) == 0) {
            p += 2;
            break;
        }
    for (size_t i = 0; i + 5 <= 24; ++i) {
        if (blok[i] == 0xe8 || blok[i] == 0xe9) {
            int32_t rel;
            memcpy(&rel, blok + i + 1, 4);
            if ((rel > 0 && rel < 0x10) || (rel < 0 && rel > -0x10)) p -= 3;
            if (rel > 0x1000000 || rel < -0x1000000) p -= 1;
            break;
        }
    }
    return p;
}

Bytes fullunpack_uret(const Bytes& mat_veri, const PE32& mat_pe,
                      const std::map<uint32_t, Bytes>& akislar, const KB& kb,
                      const std::string& girdi_sha, uint32_t& secilen,
                      std::string& secim_modu) {
    OepRapor oep = oep_asamasi(mat_pe, akislar, kb, girdi_sha);
    const Bolum* mt = mat_pe.metin_bolumu();
    if (oep.adaylar.empty() || !mt) {
        secilen = 0;
        return mat_veri;
    }
    if (oep.bilinen_adayda && oep.bilinen_dosya &&
        oep.bilinen_dosya->crt_rva) {
        secilen = *oep.bilinen_dosya->crt_rva;
        secim_modu = "kb-bilinen CRT (B6 + V476-4 kuralı)";
    } else if (oep.bilinen_adayda && oep.aile_bilinen_oep) {
        secilen = *oep.aile_bilinen_oep;
        secim_modu = "kb-bilinen OEP (B6)";
    } else {
        uint32_t en_iyi = oep.adaylar[0];
        int en_iyi_puan = INT_MIN;
        for (uint32_t a : oep.adaylar) {
            int p = oep_yapisal_puanla(mat_veri, *mt, a);
            if (p > en_iyi_puan) {
                en_iyi_puan = p;
                en_iyi = a;
            }
        }
        secilen = en_iyi;
        secim_modu = "yapısal ayırtıcı (Y456)";
    }
    Bytes tam = mat_veri;
    uint32_t e;
    memcpy(&e, tam.data() + 0x3c, 4);
    uint32_t ep_alan = e + 24 + 16;
    memcpy(tam.data() + ep_alan, &secilen, 4);
    return tam;
}

OkvRapor okv_asamasi(const PE32& pak_pe, const Bytes& pak_veri,
                     const std::map<uint32_t, Bytes>& akislar, const KB& kb,
                     const PE32* mat_pe, const Bytes* mat_veri,
                     const std::string& girdi_sha,
                     std::optional<Bytes>* fu_cikti) {
    OkvRapor sonuc;
    auto kayitlar = kayit_dizisi_bul(pak_pe, pak_veri, akislar);
    const Bolum* b9 = ep_bolumu_bul(pak_pe);
    if (b9) sonuc.ep_bolumu = b9->ad;
    auto [vm, okv_p] = vm_akisi_al(pak_pe, pak_veri, akislar);
    if (vm) sonuc.vm_bolumu = vm->ad;

    if (int(kayitlar.size()) < KAYIT_ALT_SINIR) {
        sonuc.kayit_sayisi = int(kayitlar.size());
        sonuc.neden =
            kayitlar.empty()
                ? "kayıt dizisi bulunamadı (0) — bu profil OKV-import-"
                  "koruması sınıfında değil (MOB/SING/SING2: isim-KDF ya "
                  "da düzmetin modu; asama_import)"
                : "kayıt sayısı gürültü eşiği altında (" +
                      std::to_string(kayitlar.size()) + ")";
        return sonuc;
    }
    sonuc.kayit_sayisi = int(kayitlar.size());
    {
        std::set<uint32_t> tekil;
        for (const auto& k : kayitlar) tekil.insert(k.T);
        sonuc.tekil_T = int(tekil.size());
    }
    if (!b9 || !okv_p) {
        sonuc.neden = "VM bölümü/çözülen akışı yok";
        return sonuc;
    }

    Bytes ham(pak_veri.begin() + b9->ham,
              pak_veri.begin() +
                  std::min<size_t>(b9->ham + b9->rsz, pak_veri.size()));

    auto k_opt = k_onyukle(kayitlar, ham, b9->va, *okv_p, sonuc);
    if (!k_opt) {
        sonuc.neden = "K önyüklemesi başarısız: " + sonuc.neden;
        return sonuc;
    }
    const Bytes& K = *k_opt;
    sonuc.durum = "tamam";
    sonuc.K_hex = hex_yaz(K, false);
    sonuc.k_boyut = int(K.size());

    // referanssız import tablosu
    std::string aktif_dll = "?";
    std::map<std::string, int> dll_grup;
    for (const auto& k : kayitlar) {
        if (b9->va <= k.dw1 && k.dw1 < b9->va + b9->rsz) {
            auto [ad, tk] = coz_rva(ham, k.dw1, b9->va, K, 32);
            if (tk && ad.size() >= 4) {
                std::string s(ad.begin(), ad.end());
                if (ile_biter(s, ".dll") || ile_biter(s, ".DLL")) {
                    aktif_dll = s;
                    ++dll_grup[s];
                }
            }
        }
        auto [ad, tk] = coz_rva(ham, k.dw2, b9->va, K, 64);
        if (tk && ad.size() >= 3 && ad.size() <= 48) {
            bool hepsi_gecerli = true;
            for (uint8_t c : ad)
                if (!KARAKTER_KUMESI.count(c)) {
                    hepsi_gecerli = false;
                    break;
                }
            if (hepsi_gecerli)
                sonuc.referanssiz_import[k.T] =
                    aktif_dll + "!" + std::string(ad.begin(), ad.end());
        }
    }
    sonuc.import_girdi_sayisi = int(sonuc.referanssiz_import.size());
    sonuc.dll_grup_sayisi = int(dll_grup.size());

    // FULLUNPACK
    if (mat_veri && mat_pe && !girdi_sha.empty()) {
        uint32_t secilen = 0;
        std::string secim_modu;
        Bytes fu = fullunpack_uret(*mat_veri, *mat_pe, akislar, kb, girdi_sha,
                                   secilen, secim_modu);
        sonuc.fullunpack_uretildi = secilen != 0;
        sonuc.oep_secilen = secilen;
        sonuc.oep_secim_modu = secim_modu;
        if (fu_cikti && secilen) *fu_cikti = std::move(fu);
    }
    return sonuc;
}

}  // namespace vmp
