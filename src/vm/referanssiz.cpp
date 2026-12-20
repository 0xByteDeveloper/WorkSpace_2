// vmp/vm/referanssiz.cpp — referanssız devirt bloğu (Faz-2 portu).
// Kaynak: legacy/python/vmp394/asama_devirt.py (V474/V475 · Ö54-Ö64).
#include "vmp/vm/referanssiz.hpp"

#include <cstring>
#include <set>

#include "vmp/core/hexutil.hpp"
#include "vmp/vm/emulatu.hpp"
#include "vmp/vm/x86mini.hpp"

namespace vmp {

const Bolum* vm_bolumu_bul(const PE32& pak_pe,
                           const std::map<uint32_t, Bytes>* akislar) {
    std::vector<const Bolum*> adaylar;
    for (const auto& b : pak_pe.bolumler)
        if (b.vsz >= 0x100000) adaylar.push_back(&b);
    if (adaylar.empty()) return nullptr;
    std::vector<const Bolum*> eslesen;
    for (const Bolum* b : adaylar) {
        bool decode_hedef = false;
        if (akislar) {
            auto it = akislar->find(b->va);
            if (it != akislar->end() && it->second.size() >= 0x100000)
                decode_hedef = true;
        }
        if (b->rsz == 0 || decode_hedef) eslesen.push_back(b);
    }
    const std::vector<const Bolum*>& havuz = eslesen.empty() ? adaylar : eslesen;
    const Bolum* en_iyi = nullptr;
    for (const Bolum* b : havuz)
        if (!en_iyi || b->va > en_iyi->va) en_iyi = b;
    return en_iyi;
}

std::pair<std::vector<VmGirisRef>, ReferanssizOzet> referanssiz_envanter(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>& akislar) {
    std::vector<VmGirisRef> girisler;
    ReferanssizOzet ozet;
    const Bolum* mt = pak_pe.metin_bolumu();
    const Bolum* vm = vm_bolumu_bul(pak_pe, &akislar);
    if (!mt || !vm) {
        ozet.notlar = "VM bölümü ya da .text akışı yok";
        return {girisler, ozet};
    }
    auto it = akislar.find(mt->va);
    if (it == akislar.end()) {
        ozet.notlar = "decode .text akışı yok (lzma aşaması gerekir)";
        return {girisler, ozet};
    }
    const Bytes& text = it->second;
    uint32_t lo = vm->va, hi = vm->va + vm->vsz;
    for (size_t i = 0; i + 5 <= text.size(); ++i) {
        if (text[i] != 0xe8) continue;
        int32_t rel;
        memcpy(&rel, text.data() + i + 1, 4);
        uint32_t hedef = uint32_t(int64_t(mt->va) + int64_t(i) + 5 + rel);
        if (hedef < lo || hedef >= hi) continue;
        VmGirisRef g;
        g.e8_rva = mt->va + uint32_t(i);
        g.vm_rva = hedef;
        g.kocan_tarzi = i > 0 && text[i - 1] >= 0x50 && text[i - 1] <= 0x57;
        girisler.push_back(g);
    }
    std::set<uint32_t> benzersiz;
    for (const auto& g : girisler) {
        benzersiz.insert(g.vm_rva);
        if (g.kocan_tarzi) ++ozet.kocan_tarzi_push_e8;
        else ++ozet.duz_e8;
    }
    ozet.aday_giris = int(girisler.size());
    ozet.benzersiz_hedef = int(benzersiz.size());
    ozet.vm_bolumu = vm->ad;
    ozet.notlar =
        "aday-operand filtresi her-hiza doğrulaması ister; IMGUIM ölçümünde "
        "26/437 aday-operand çıktı (Ö58) — gerçek oran referansla doğrulanır";
    return {girisler, ozet};
}

namespace {

/// Doğrusal yürüyüşle ilk e8/e9-rel32 hedefi (x86mini uzunlukları).
std::optional<uint32_t> e8_hedef(const Bytes& okv, uint32_t taban,
                                 uint32_t rva, uint32_t pencere = 64,
                                 int adim = 12,
                                 std::optional<uint32_t> ust = std::nullopt) {
    int64_t offt = int64_t(rva) - int64_t(taban);
    if (offt < 0) return std::nullopt;
    size_t off = size_t(offt);
    size_t i = 0;
    int n = 0;
    size_t sinir = std::min<size_t>(pencere, okv.size() >= off + 5
                                               ? okv.size() - off - 5
                                               : 0);
    while (i < sinir && n < adim) {
        uint8_t b = okv[off + i];
        if (b == 0xe8 || b == 0xe9) {
            int32_t rel;
            memcpy(&rel, okv.data() + off + i + 1, 4);
            uint32_t h = uint32_t(int64_t(rva) + int64_t(i) + 5 + rel);
            if (!ust || (int64_t(h) >= int64_t(taban) && h < *ust)) return h;
        }
        auto c = x86mini::coz_hizli(okv, off + i, rva + uint32_t(i));
        i += c.boyut ? size_t(c.boyut) : 1;
        ++n;
    }
    return std::nullopt;
}

/// İlk B8+r (mov reg,imm32) değeri → (imm, reg_idx).
std::pair<std::optional<uint32_t>, int> ilk_b8_imm(const Bytes& okv,
                                                   uint32_t taban, uint32_t rva,
                                                   uint32_t pencere = 80,
                                                   int adim = 14) {
    int64_t offt = int64_t(rva) - int64_t(taban);
    if (offt < 0) return {std::nullopt, -1};
    size_t off = size_t(offt);
    size_t i = 0;
    int n = 0;
    size_t sinir = std::min<size_t>(pencere, okv.size() >= off + 5
                                               ? okv.size() - off - 5
                                               : 0);
    while (i < sinir && n < adim) {
        uint8_t b = okv[off + i];
        if (b >= 0xb8 && b <= 0xbf) {
            uint32_t imm;
            memcpy(&imm, okv.data() + off + i + 1, 4);
            return {imm, int(b - 0xb8)};
        }
        auto c = x86mini::coz_hizli(okv, off + i, rva + uint32_t(i));
        i += c.boyut ? size_t(c.boyut) : 1;
        ++n;
    }
    return {std::nullopt, -1};
}

const Bytes DECOY_DESEN = {0x9c, 0x81, 0x44, 0x24, 0x04};

bool desen_icerir(const Bytes& v, const Bytes& d, size_t bas,
                  size_t son) {
    if (v.size() < d.size()) return false;
    if (son > v.size()) son = v.size();
    if (bas >= son || son - bas < d.size()) return false;
    for (size_t i = bas; i + d.size() <= son; ++i) {
        if (memcmp(v.data() + i, d.data(), d.size()) == 0) return true;
    }
    return false;
}

bool tanimlayici_mi(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

}  // namespace

StubAnatomi vm_stub_anatomi(const PE32& pak_pe,
                            const std::map<uint32_t, Bytes>& akislar,
                            const std::vector<VmGirisRef>& girisler,
                            int ornek_sayisi) {
    StubAnatomi r;
    const Bolum* vm = vm_bolumu_bul(pak_pe, &akislar);
    if (!vm) {
        r.hata = true;
        r.hata_mesaji = "VM bölümü yok";
        return r;
    }
    auto it = akislar.find(vm->va);
    if (it == akislar.end()) {
        r.hata = true;
        r.hata_mesaji = "decode VM akışı yok";
        return r;
    }
    const Bytes& okv = it->second;
    // Faz-4.5 (denetim derin-imm): benzersizlik ÖRNEK vektöründen değil,
    // ölçülen TÜM imm'lerden hesaplanır. Eski kod yalnızca ornek_sayisi
    // (12) ile kırpılmış r.ornekler üzerinden set kuruyordu → 12/193 gibi
    // yapay düşük oran (Python V474 paritesi hedefi ~175/182).
    std::set<uint32_t> tum_benzersiz_imm;
    for (const auto& g : girisler) {
        int64_t offt = int64_t(g.vm_rva) - int64_t(vm->va);
        if (offt < 0 || size_t(offt) + 8 > okv.size()) continue;
        size_t off = size_t(offt);
        size_t son = std::min<size_t>(off + 96, okv.size());
        uint8_t b0 = okv[off], b1 = off + 1 < okv.size() ? okv[off + 1] : 0;
        if (b0 == 0x90 && b1 == 0xe9) ++r.prolog_dagilimi["nop_jmp"];
        else if (b0 == 0x90) ++r.prolog_dagilimi["nop_diger"];
        else if (b0 >= 0x50 && b0 <= 0x57 && b1 == 0xe8)
            ++r.prolog_dagilimi["push_reg_e8"];
        else if (b1 == 0xe8) ++r.prolog_dagilimi["e8"];
        else if (b0 >= 0x50 && b0 <= 0x5f)
            ++r.prolog_dagilimi["push_pop_dizisi"];
        else ++r.prolog_dagilimi["diger"];
        // VIP=RETADDR kanıtı: 8b 5c 24 04 (mov ebx,[esp+4]) deseni
        {
            const Bytes vip_desen = {0x8b, 0x5c, 0x24, 0x04};
            if (desen_icerir(okv, vip_desen, off, std::min(off + 12, son)))
                ++r.vip_retaddr_giris;
        }
        // okunabilir API adı (hash-çözücü kanıtı: ~0 beklenir)
        // Python regex: [A-Za-z_?@][A-Za-z0-9_@<>.?]{2,60}
        {
            size_t ust = std::min(off + 64, son);
            auto ilk_mi = [](uint8_t c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       c == '_' || c == '?' || c == '@';
            };
            auto devam_mi = [](uint8_t c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       (c >= '0' && c <= '9') || c == '_' || c == '@' ||
                       c == '<' || c == '>' || c == '.' || c == '?';
            };
            for (size_t i = off; i < ust; ++i) {
                if (!ilk_mi(okv[i])) continue;
                size_t j = i + 1;
                while (j < ust && devam_mi(okv[j]) && j - (i + 1) <= 60) ++j;
                size_t uzunluk = j - i;
                if (uzunluk >= 3 && uzunluk <= 61) {
                    ++r.ascii_ad_sayisi;
                    i = j;
                }
            }
        }
        // sev-1: ilk e8/e9 hedefi; decoy-yama kanıtı
        auto t1 = e8_hedef(okv, vm->va, g.vm_rva, 64, 12, vm->va + vm->vsz);
        bool yama = false;
        if (t1) {
            int64_t t1_off = int64_t(*t1) - int64_t(vm->va);
            if (t1_off >= 0 && size_t(t1_off) <= okv.size()) {
                size_t parca_son =
                    std::min<size_t>(size_t(t1_off) + 12, okv.size());
                if (desen_icerir(okv, DECOY_DESEN, size_t(t1_off), parca_son)) {
                    ++r.decoy_yamali_giris;
                    yama = true;
                }
            }
            // sev-2 + derin imm
            auto t2 = e8_hedef(okv, vm->va, *t1, 64, 12, vm->va + vm->vsz);
            if (t2) {
                auto [imm, reg] = ilk_b8_imm(okv, vm->va, *t2);
                if (imm) {
                    ++r.derin_imm_olculen;
                    tum_benzersiz_imm.insert(*imm);  // TAM sayım (Faz-4.5)
                    if (int(r.ornekler.size()) < ornek_sayisi)
                        r.ornekler.push_back(
                            {g.vm_rva, *t1, *t2, yama, *imm, reg});
                }
            }
        }
    }
    // Faz-4.5: TÜM ölçülen imm'lerden benzersizlik (eski kod burada
    // r.ornekler'in 12 elemanlı kesiti üzerinden set kuruyordu).
    r.derin_imm_benzersiz = int(tum_benzersiz_imm.size());
    r.derin_imm_benzersiz_orani =
        r.derin_imm_olculen
            ? double(int(double(r.derin_imm_benzersiz) /
                         r.derin_imm_olculen * 1000.0)) / 1000.0
            : 0.0;
    r.ders =
        "derin imm32 kopya-başına benzersiz → kimlik aritmetik zincirle "
        "üretiliyor; çözüm emülatör (Y73 handler çözümü) — hash doğrudan "
        "gömülmez (Ö59)";
    return r;
}

DinamikIsimRapor dinamik_isim_kayitlari(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>* akislar) {
    DinamikIsimRapor r;
    std::set<std::string> dll_kumesi;
    auto isim_karakteri = [](uint8_t c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_' || c == '@' || c == '<' ||
               c == '>' || c == '.' || c == '?';
    };
    for (const auto& b : pak_pe.bolumler) {
        if (b.rsz == 0 || b.ham >= pak_pe.veri.size()) continue;
        if (akislar && akislar->count(b.va)) continue;  // decode hedefi — atla
        size_t son = std::min<size_t>(size_t(b.ham) + b.rsz, pak_pe.veri.size());
        const uint8_t* ham = pak_pe.veri.data() + b.ham;
        size_t uz = son - size_t(b.ham);
        // \x00\x00İsim\x00 hint/name kayıtları
        for (size_t i = 0; i + 4 < uz; ++i) {
            if (ham[i] != 0 || ham[i + 1] != 0) continue;
            uint8_t c0 = ham[i + 2];
            if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') ||
                  c0 == '_' || c0 == '?' || c0 == '@'))
                continue;
            size_t j = i + 3;
            while (j < uz && isim_karakteri(ham[j]) && j - (i + 2) <= 60)
                ++j;
            size_t uzunluk = j - (i + 2);
            if (uzunluk >= 3 && uzunluk <= 61 && j < uz && ham[j] == 0) {
                ++r.hint_name_kayit_sayisi;
                if (r.hint_name_ornekler.size() < 24)
                    r.hint_name_ornekler.push_back(
                        {b.ad, hex0x(b.va + uint32_t(i + 2)),
                         std::string(reinterpret_cast<const char*>(ham + i + 2),
                                     uzunluk)});
                i = j;
            }
        }
        // DLL adları düz tarama: '(?i)([a-z0-9_\-.]{3,40})\.dll\0'
        // '.dll\0' ankrajını bul, ismi GERİYE doğru tara (daha sağlam)
        auto dll_isim_mi = [](uint8_t c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        };
        if (uz >= 8) {
            for (size_t i = 0; i + 4 < uz; ++i) {
                // case-insensitive ".dll" + NUL
                uint8_t c0 = ham[i], c1 = ham[i + 1], c2 = ham[i + 2],
                        c3 = ham[i + 3];
                auto kucuk = [](uint8_t c) {
                    return (c >= 'A' && c <= 'Z') ? uint8_t(c + 32) : c;
                };
                if (c0 != '.' || kucuk(c1) != 'd' || kucuk(c2) != 'l' ||
                    kucuk(c3) != 'l')
                    continue;
                if (i + 4 >= uz || ham[i + 4] != 0) continue;
                // geriye: isim [i-40, i)
                size_t bas = i >= 40 ? i - 40 : 0;
                size_t j = i;
                while (j > bas && dll_isim_mi(ham[j - 1])) --j;
                if (i - j >= 3) {
                    dll_kumesi.insert(std::string(
                        reinterpret_cast<const char*>(ham + j), i - j));
                }
            }
        }
    }
    r.dll_adlari_benzersiz.assign(dll_kumesi.begin(), dll_kumesi.end());
    r.ders =
        "dinamik çözüm kümesi İSİMLİ (LoadLibrary+GetProcAddress yolu); "
        "statik import kümesi isimsiz → hash-çözücü (Ö57)";
    return r;
}

EmulatorAsamaRapor emulator_asamasi(const PE32& pak_pe,
                                    const std::map<uint32_t, Bytes>& akislar,
                                    int ornek_sayisi, uint32_t kosu_butce) {
    EmulatorAsamaRapor r;
    auto [girisler, ozet] = referanssiz_envanter(pak_pe, akislar);
    (void)ozet;
    const Bolum* vm = vm_bolumu_bul(pak_pe, &akislar);
    if (!vm || girisler.empty()) {
        r.hata = true;
        r.hata_mesaji = "VM bölümü ya da envanter yok";
        return r;
    }
    auto [b, IB] = emulatu::bellek_gorseli(pak_pe, akislar);
    std::pair<uint32_t, uint32_t> kod_alani = {IB + vm->va,
                                               IB + vm->va + vm->vsz};
    std::vector<const VmGirisRef*> kt;
    for (const auto& g : girisler)
        if (g.kocan_tarzi) kt.push_back(&g);
    int kosulan = 0;
    long toplam_catal = 0;
    int deterministik = 0;
    for (size_t n = 0; n < kt.size() && int(n) < ornek_sayisi; ++n) {
        const VmGirisRef* g = kt[n];
        auto s = emulatu::coklu_yol_izle(b, IB, g->vm_rva, g->e8_rva,
                                         kod_alani, 3000, kosu_butce, 400);
        ++kosulan;
        ++r.durum_dagilimi[s.durum];
        toplam_catal += s.catal;
        bool dolayli =
            s.durum == "dolaylı-call" || s.durum == "dolaylı-jmp";
        if (dolayli && s.vip_belirsiz && !*s.vip_belirsiz) ++deterministik;
        if (r.terminal_ornekleri.size() < 12)
            r.terminal_ornekleri.push_back(
                {g->e8_rva, s.durum, s.vip_aday, s.vip_slot,
                 s.vip_belirsiz ? int(*s.vip_belirsiz) : -1, s.yol_sayisi,
                 s.catal});
    }
    r.kosulan_stub = kosulan;
    r.deterministik_terminal = deterministik;
    r.deterministik_oran =
        kosulan ? double(int(double(deterministik) / kosulan * 1000)) / 1000
                : 0.0;
    r.ortalama_catal =
        kosulan ? double(long(double(toplam_catal) / kosulan * 10)) / 10 : 0.0;
    return r;
}

ReferanssizDevirtRapor referanssiz_devirt(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>& akislar) {
    ReferanssizDevirtRapor r;
    auto [girisler, ozet] = referanssiz_envanter(pak_pe, akislar);
    r.envanter_ozet = ozet;
    if (!girisler.empty()) {
        r.anatomi = vm_stub_anatomi(pak_pe, akislar, girisler);
        r.anatomi_var = !r.anatomi.hata;
    }
    r.dinamik_isimler = dinamik_isim_kayitlari(pak_pe, &akislar);
    try {
        r.emulator = emulator_asamasi(pak_pe, akislar);
        r.emulator_var = !r.emulator.hata;
    } catch (const std::exception& e) {
        r.emulator.hata = true;
        r.emulator.hata_mesaji = e.what();
    }
    r.kalan_halka =
        "H4 adım-1 kapandı (emülatör + çoklu-yol izleme araçta); kalan: "
        "kimlik→API ADI bağlama = çalışma-zamanı tablo çözümü (H4 adım-2)";
    return r;
}

}  // namespace vmp
