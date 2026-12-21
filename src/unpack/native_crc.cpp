// vmp/unpack/native_crc.cpp — Tier-A: native CRC keşfi (temiz-oda portu).
// Kaynak algoritma: KozCRC/src/NativeCrcDiscovery.h. Atıf:
// docs/TEMIZ_ODA_ATIFLARI.md.
#include "vmp/unpack/native_crc.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>

#include "vmp/analysis/constant_stack.hpp"
#include "vmp/core/disasm.hpp"

namespace vmp {

// ── maskeli tablo keşfi ──────────────────────────────────────────────────────

std::map<size_t, uint32_t> maskeli_crc_tablolari(const Bytes& goruntu) {
    std::map<size_t, uint32_t> tablolar;
    static const auto kanonik = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            auto x = i;
            for (int b = 0; b < 8; ++b) x = (x >> 1) ^ ((x & 1) ? 0xEDB88320u : 0u);
            t[i] = x;
        }
        return t;
    }();
    auto rd32 = [&](size_t o) -> uint32_t {
        uint32_t v = 0;
        if (o + 4 > goruntu.size()) return 0;
        memcpy(&v, goruntu.data() + o, 4);
        return v;
    };
    for (size_t i = 0; i + 1024 <= goruntu.size(); ++i) {
        const uint32_t maske = rd32(i);
        if ((rd32(i + 4) ^ maske) != kanonik[1]) continue;
        bool tamam = true;
        for (size_t j = 2; j < kanonik.size(); ++j)
            if ((rd32(i + 4 * j) ^ maske) != kanonik[j]) {
                tamam = false;
                break;
            }
        if (tamam) tablolar.emplace(i, maske);
    }
    return tablolar;
}

// ── durum koruma ─────────────────────────────────────────────────────────────

bool crc_durumunu_korur(const disasm::Talimat& t, const std::string& kayit) {
    const std::string& mn = t.mnemonik;
    if (mn == "cmp" || mn == "test" || mn == "bt" || mn == "nop" ||
        mn == "clc" || mn == "stc" || mn == "cmc")
        return true;
    static const std::set<std::string> acik_yazmalar{
        "mov", "movzx", "movsx", "movsxd", "lea", "add", "sub", "xor", "or",
        "and", "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror",
        "rcl", "rcr", "adc", "sbb", "xchg", "bswap", "push", "pop"};
    if (!acik_yazmalar.count(mn) && mn.rfind("set", 0) != 0 &&
        mn.rfind("cmov", 0) != 0)
        return false;
    if (t.op[0].tip == disasm::Operand::Tip::YOK) return false;
    const std::string aile = kayit_ailesi(kayit);
    if (mn == "push") return aile != kayit_ailesi("esp") && aile != kayit_ailesi("rsp");
    const std::string dst_aile =
        t.op[0].tip == disasm::Operand::Tip::KAYIT
            ? kayit_ailesi(t.op[0].kayit)
            : std::string();
    if (dst_aile == aile) return false;
    if (mn == "pop" &&
        (aile == kayit_ailesi("esp") || aile == kayit_ailesi("rsp")))
        return false;
    if (mn == "xchg" && t.op[1].tip == disasm::Operand::Tip::KAYIT &&
        kayit_ailesi(t.op[1].kayit) == aile)
        return false;
    return true;
}

namespace {

/// RVA → çözülmüş talimat (kod aralığı içinde; başarısızsa gecerli=false).
disasm::Talimat talimat_coz(const PE32& pe, uint32_t rva, bool x64) {
    auto ham = pe.rva_ham(rva);
    if (!ham) return {};
    size_t kalan = pe.veri.size() - *ham;
    if (kalan > 32) kalan = 32;
    auto t = disasm::coz_tek(pe.veri.data() + *ham, kalan, 0, rva, x64);
    // ofset alanını RVA-tabanlılaştır
    t.ofset = rva;
    return t;
}

/// CRC döngü düğüm listesi (yürüyüş kaydı).
struct Dugum {
    disasm::Talimat t;
    std::string mn, dst_kayit, src_kayit;
    bool kaynak_imm = false;
    uint64_t imm = 0;
    bool hedef_bellek = false;
    std::string bellek_ifade;  // "taban+indeks*4" gibi
};

/// Talimattan düüm çıkar (yapılandırılmış operandlardan).
Dugum dugum_yap(const disasm::Talimat& t) {
    Dugum d;
    d.t = t;
    d.mn = t.mnemonik;
    if (t.op[0].tip == disasm::Operand::Tip::KAYIT)
        d.dst_kayit = t.op[0].kayit;
    if (t.op[1].tip == disasm::Operand::Tip::KAYIT)
        d.src_kayit = t.op[1].kayit;
    if (t.op[1].tip == disasm::Operand::Tip::IMM) {
        d.kaynak_imm = true;
        d.imm = t.op[1].imm;
    }
    if (t.op[1].tip == disasm::Operand::Tip::BELLEK) {
        d.hedef_bellek = true;
        d.bellek_ifade = t.op[1].taban;
        if (!t.op[1].indeks.empty())
            d.bellek_ifade += "+" + t.op[1].indeks +
                              (t.op[1].olcek > 1
                                   ? "*" + std::to_string(t.op[1].olcek)
                                   : "");
    }
    return d;
}

}  // namespace

// ── x64 döngü kanıtı ─────────────────────────────────────────────────────────

bool crc_dongusu_kanitla(const PE32& pe, size_t kod_bas, size_t kod_son,
                         NativeCrcAday& aday) {
    std::vector<Dugum> dugumler;
    std::set<size_t> gorulen;
    SabitYigin sabitler(8);
    size_t at = aday.referans_rva, dongu_bas = 0, cikis = 0;
    for (size_t butce = 0; butce < 256; ++butce) {
        if (at < kod_bas || at >= kod_son || !gorulen.insert(at).second)
            return false;
        auto t = talimat_coz(pe, uint32_t(at), true);
        if (!t.gecerli || t.boyut == 0 || at + t.boyut > kod_son) return false;
        dugumler.push_back(dugum_yap(t));
        sabitler.uygula(t, at + t.boyut);
        if ((t.dallanma_mi || t.cagri_mi) && !t.ret_mi) {
            if (!t.hedef_biliniyor ||
                t.hedef < kod_bas || t.hedef >= kod_son)
                return false;
            const auto hedef = size_t(t.hedef);
            if (t.cagri_mi || t.mnemonik == "jmp") {
                at = hedef;
                continue;
            }
            if (hedef == at + t.boyut) {
                at = hedef;
                continue;
            }
            const int karar = sabitler.dal_karari(t.mnemonik);
            if (karar >= 0) {
                at = karar ? hedef : at + t.boyut;
                continue;
            }
            if ((t.mnemonik != "jne" && t.mnemonik != "jnz") ||
                !gorulen.count(hedef))
                return false;
            dongu_bas = hedef;
            cikis = at + t.boyut;
            break;
        }
        if (t.mnemonik.rfind("ret", 0) == 0 || t.mnemonik.rfind("int", 0) == 0)
            return false;
        at += t.boyut;
    }
    if (!cikis || dugumler.empty()) return false;
    // ilk talimat: lea tablo_kaydı, [...]
    const auto tablo_aile =
        dugumler.front().dst_kayit.empty()
            ? std::string()
            : kayit_ailesi(dugumler.front().dst_kayit);
    if (dugumler.front().mn != "lea" || tablo_aile.empty()) return false;
    // döngü içinde bayt okuma (mov/movzx ... byte ptr)
    size_t ilk = 0;
    while (ilk < dugumler.size() && dugumler[ilk].t.va != dongu_bas) ++ilk;
    size_t okuma = dugumler.size();
    for (size_t i = ilk; i + 1 < dugumler.size(); ++i) {
        const auto& n = dugumler[i];
        if ((n.mn == "mov" || n.mn == "movzx") && n.hedef_bellek &&
            dugumler[i].t.op[1].bitler == 8) {
            if (okuma != dugumler.size() ||
                kayit_ailesi(n.dst_kayit).empty())
                return false;
            okuma = i;
        }
    }
    if (okuma == dugumler.size()) return false;
    const auto indeks_aile = kayit_ailesi(dugumler[okuma].dst_kayit);
    std::string durum, indeks_dword;
    size_t indeks_xor = 0, indeks_maske = 0, arama = 0, kaydir = 0, karistir = 0, maske_kaldir = 0;
    for (size_t i = okuma + 1; i + 1 < dugumler.size(); ++i) {
        const auto& n = dugumler[i];
        if (n.mn == "xor" && dword_kaydi(n.dst_kayit) &&
            kayit_ailesi(n.dst_kayit) == indeks_aile &&
            dword_kaydi(n.src_kayit) && n.src_kayit != n.dst_kayit &&
            !indeks_xor) {
            indeks_xor = i;
            indeks_dword = n.dst_kayit;
            durum = n.src_kayit;
        }
        if (!indeks_xor) continue;
        if (n.mn == "and" && n.dst_kayit == indeks_dword && n.kaynak_imm &&
            n.imm == 0xFF)
            indeks_maske = i;
        if (n.mn == "mov" && n.dst_kayit == indeks_dword && n.hedef_bellek &&
            n.t.op[1].taban == dugumler.front().dst_kayit &&
            kayit_ailesi(n.t.op[1].indeks) == indeks_aile &&
            n.t.op[1].olcek == 4)
            arama = i;
        if (n.mn == "shr" && n.dst_kayit == durum && n.kaynak_imm &&
            n.imm == 8)
            kaydir = i;
        if (n.mn == "xor" && n.dst_kayit == durum && n.src_kayit == indeks_dword)
            karistir = i;
        if (n.mn == "xor" && n.dst_kayit == durum && n.kaynak_imm &&
            uint32_t(n.imm) == aday.maske)
            maske_kaldir = i;
    }
    if (!(okuma < indeks_xor && indeks_xor < indeks_maske && indeks_maske < arama &&
          arama < karistir && kaydir > okuma && kaydir < karistir &&
          karistir < maske_kaldir))
        return false;
    // diğer talimatlar CRC durumunu ve tablo kaydını korumalı
    for (size_t i = okuma; i + 1 < dugumler.size(); ++i) {
        const auto& n = dugumler[i];
        if ((n.t.dallanma_mi || n.t.cagri_mi) && !n.t.ret_mi) continue;
        if (i != kaydir && i != karistir && i != maske_kaldir &&
            !crc_durumunu_korur(n.t, durum))
            return false;
        if (!crc_durumunu_korur(n.t, tablo_aile)) return false;
    }
    // giriş yazmaçları: bayt okumanın bellek ifadesinden
    const auto& okuma_dugum = dugumler[okuma];
    std::set<std::string> girisler;
    {
        const auto& m = okuma_dugum.t.op[1];
        if (!m.taban.empty()) girisler.insert(m.taban);
        if (!m.indeks.empty()) girisler.insert(m.indeks);
    }
    if (girisler.empty()) return false;
    aday.sonuc_rva = cikis;
    aday.sonuc_kaydi = durum;
    aday.okuma_girisleri[okuma_dugum.t.va + okuma_dugum.t.boyut] = girisler;
    if (girisler.size() == 1) aday.giris_kaydi = *girisler.begin();
    for (const auto& n : dugumler) aday.talimatlar.insert(size_t(n.t.va));
    return true;
}

// ── x86 döngü kanıtı ─────────────────────────────────────────────────────────

bool crc_dongusu_kanitla_x86(const PE32& pe, size_t kod_bas, size_t kod_son,
                             size_t dongu_bas, NativeCrcAday& aday) {
    std::vector<Dugum> dugumler;
    std::set<size_t> gorulen;
    SabitYigin sabitler(4);
    size_t at = dongu_bas, cikis = 0, kosul = 0;
    for (size_t butce = 0; butce < 256; ++butce) {
        if (at == dongu_bas && !dugumler.empty()) break;
        if (at < kod_bas || at >= kod_son || !gorulen.insert(at).second)
            return false;
        auto t = talimat_coz(pe, uint32_t(at), false);
        if (!t.gecerli || t.boyut == 0 || at + t.boyut > kod_son) return false;
        dugumler.push_back(dugum_yap(t));
        sabitler.uygula(t, at + t.boyut);
        if ((t.dallanma_mi || t.cagri_mi) && !t.ret_mi) {
            if (!t.hedef_biliniyor || t.hedef < kod_bas || t.hedef >= kod_son)
                return false;
            const size_t hedef = size_t(t.hedef);
            if (t.cagri_mi || t.mnemonik == "jmp") {
                at = hedef;
                continue;
            }
            if (hedef == at + t.boyut) {
                at = hedef;
                continue;
            }
            const int karar = sabitler.dal_karari(t.mnemonik);
            if (karar >= 0) {
                at = karar ? hedef : at + t.boyut;
                continue;
            }
            // js/jns + komşu sabit-kaydırma imzası (opaque predicate)
            if ((t.mnemonik == "js" || t.mnemonik == "jns") &&
                dugumler.size() >= 3) {
                const auto& atama = dugumler[dugumler.size() - 3];
                const auto& kaydirma = dugumler[dugumler.size() - 2];
                const int isaret =
                    (atama.t.va + atama.t.boyut == kaydirma.t.va &&
                     kaydirma.t.va + kaydirma.t.boyut == at)
                        ? sabit_kaydirma_isareti(atama.t, kaydirma.t)
                        : -1;
                if (isaret >= 0) {
                    at = (t.mnemonik == "js" ? isaret != 0 : isaret == 0)
                             ? hedef
                             : at + t.boyut;
                    continue;
                }
            }
            if ((t.mnemonik != "jnz" && t.mnemonik != "jne") || cikis)
                return false;
            kosul = dugumler.size() - 1;
            cikis = at + t.boyut;
            at = hedef;
            continue;
        }
        if (t.mnemonik.rfind("ret", 0) == 0 || t.mnemonik.rfind("int", 0) == 0)
            return false;
        at += t.boyut;
    }
    if (at != dongu_bas || !cikis || dugumler.empty()) return false;
    // bayt okuma (döngü içinde tek)
    size_t okuma = dugumler.size();
    for (size_t i = 0; i < dugumler.size(); ++i) {
        if ((dugumler[i].mn == "mov" || dugumler[i].mn == "movzx") &&
            dugumler[i].hedef_bellek && dugumler[i].t.op[1].bitler == 8) {
            if (okuma != dugumler.size()) return false;
            okuma = i;
        }
    }
    if (okuma == dugumler.size()) return false;
    const auto& okuma_dugum = dugumler[okuma];
    const std::string indeks = okuma_dugum.dst_kayit;
    if (!dword_kaydi(indeks)) return false;
    std::string durum;
    size_t indeks_xor = 0, indeks_maske = 0, arama = 0, kaydir = 0,
           karistir = 0, maske_kaldir = 0;
    for (size_t i = okuma + 1; i < dugumler.size(); ++i) {
        const auto& n = dugumler[i];
        if (n.mn == "xor" && n.dst_kayit == indeks &&
            dword_kaydi(n.src_kayit) && n.src_kayit != indeks && !indeks_xor) {
            indeks_xor = i;
            durum = n.src_kayit;
        }
        if (!indeks_xor) continue;
        if (n.mn == "and" && n.dst_kayit == indeks && n.kaynak_imm &&
            n.imm == 0xFF)
            indeks_maske = i;
        if (size_t(n.t.va) == aday.referans_rva && n.mn == "mov" &&
            n.dst_kayit == indeks)
            arama = i;
        if (n.mn == "shr" && n.dst_kayit == durum && n.kaynak_imm && n.imm == 8)
            kaydir = i;
        if (n.mn == "xor" && n.dst_kayit == durum && n.src_kayit == indeks)
            karistir = i;
        if (n.mn == "xor" && n.dst_kayit == durum && n.kaynak_imm &&
            uint32_t(n.imm) == aday.maske)
            maske_kaldir = i;
    }
    if (!(indeks_xor && indeks_xor < indeks_maske && indeks_maske < arama &&
          arama < karistir && kaydir && kaydir < karistir && karistir < maske_kaldir &&
          maske_kaldir < kosul))
        return false;
    for (size_t i = 0; i < dugumler.size(); ++i) {
        const auto& n = dugumler[i];
        if ((n.t.dallanma_mi || n.t.cagri_mi) && !n.t.ret_mi) continue;
        if (i != kaydir && i != karistir && i != maske_kaldir &&
            !crc_durumunu_korur(n.t, durum))
            return false;
    }
    std::set<std::string> girisler;
    {
        const auto& m = okuma_dugum.t.op[1];
        if (!m.taban.empty()) girisler.insert(m.taban);
        if (!m.indeks.empty()) girisler.insert(m.indeks);
    }
    if (girisler.empty()) return false;
    // sayaç: kosuldan geriye 'dec r32'
    std::string sayac;
    for (size_t i = kosul; i-- > 0;) {
        const auto& n = dugumler[i];
        if (n.mn == "dec" && dword_kaydi(n.dst_kayit)) {
            sayac = n.dst_kayit;
            break;
        }
        if (n.mn != "push" && n.mn != "pop" && n.mn != "lea" && n.mn != "mov" &&
            n.mn != "not" && n.mn != "movzx" && n.mn != "movsx" &&
            n.mn != "xchg" && n.mn != "bswap" && !n.t.cagri_mi && n.mn != "jmp")
            return false;
    }
    if (sayac.empty() || sayac == durum || sayac == indeks) return false;
    aday.sonuc_rva = cikis;
    aday.sonuc_kaydi = durum;
    aday.uzunluk_kaydi = sayac;
    aday.okuma_girisleri.clear();
    aday.okuma_girisleri[okuma_dugum.t.va + okuma_dugum.t.boyut] = girisler;
    aday.talimatlar = std::move(gorulen);
    if (girisler.size() == 1) aday.giris_kaydi = *girisler.begin();
    return true;
}

// ── tam keşif hattı ──────────────────────────────────────────────────────────

NativeCrcRapor native_crc_kesfet(const PE32& pe, const Bytes& goruntu,
                                 size_t kod_tarama_siniri) {
    NativeCrcRapor rapor;
    if (!disasm::hazir()) {
        rapor.notlar.push_back("zydis yok — native CRC keşfi çalışmaz");
        return rapor;
    }
    // EP'yi içeren yürütülebilir bölüm = kod aralığı
    size_t kod_bas = 0, kod_son = 0;
    for (const auto& b : pe.bolumler) {
        const size_t uzunluk = std::max<size_t>(b.vsz, b.rsz);
        if (b.va <= pe.ep_rva && pe.ep_rva - b.va < uzunluk &&
            (b.karakteristik & 0x20000000) && b.va + uzunluk <= goruntu.size()) {
            kod_bas = b.va;
            kod_son = b.va + uzunluk;
        }
    }
    if (kod_son <= kod_bas) {
        rapor.notlar.push_back("yürütülebilir kod aralığı bulunamadı");
        return rapor;
    }
    // üretim bütçesi: dev EP bölümlerinde (18MB+ VMP paketleri) bayt-başına
    // tekil çözümleme maliyeti sınırlanır — dürüst not ile raporlanır
    if (kod_tarama_siniri > 0 && kod_son - kod_bas > kod_tarama_siniri) {
        rapor.notlar.push_back("kod taraması ilk " +
                               std::to_string(kod_tarama_siniri) +
                               " baytla sınırlandı (bölüm " +
                               std::to_string(kod_son - kod_bas) + " bayt)");
        kod_son = kod_bas + kod_tarama_siniri;
    }
    auto tablolar = maskeli_crc_tablolari(goruntu);
    rapor.notlar.push_back(std::to_string(tablolar.size()) +
                           " maskeli CRC32 tablosu bulundu");
    for (size_t i = kod_bas; i + 7 <= kod_son; ++i) {
        int64_t hedef = -1;
        if (pe.x64) {
            // lea reg,[rip+disp32] — hedef = i+7+disp32
            auto t = talimat_coz(pe, uint32_t(i), true);
            if (!t.gecerli || t.mnemonik != "lea" || t.boyut != 7) continue;
            if (t.op[1].tip != disasm::Operand::Tip::BELLEK ||
                !t.op[1].rip_goreli)
                continue;
            hedef = int64_t(i) + 7 + t.op[1].sapma;
        } else {
            // mov r32,[indeks*4+VA] (mutlak, tabansız SIB)
            auto t = talimat_coz(pe, uint32_t(i), false);
            if (!t.gecerli || t.mnemonik != "mov" || t.boyut != 7) continue;
            if (t.op[1].tip != disasm::Operand::Tip::BELLEK ||
                !t.op[1].taban.empty() || t.op[1].indeks.empty() ||
                t.op[1].olcek != 4)
                continue;
            const int64_t taban_va = int64_t(pe.goruntu_tabani64);
            hedef = int64_t(uint32_t(t.op[1].sapma)) - taban_va;
        }
        if (hedef < 0) continue;
        auto tablo = tablolar.find(size_t(hedef));
        if (tablo == tablolar.end()) continue;
        NativeCrcAday aday;
        aday.tablo_rva = tablo->first;
        aday.maske = tablo->second;
        aday.referans_rva = i;
        if (pe.x64) {
            if (crc_dongusu_kanitla(pe, kod_bas, kod_son, aday)) {
                rapor.adaylar.push_back(std::move(aday));
                continue;
            }
        } else {
            // x86: referans döngü içinde — bayt okuma/jne başlangıçlarından dene
            std::set<size_t> baslangiclar;
            for (size_t j = kod_bas; j + 6 < kod_son; ++j) {
                auto t = talimat_coz(pe, uint32_t(j), false);
                if (!t.gecerli) continue;
                if ((t.mnemonik == "mov" || t.mnemonik == "movzx") &&
                    t.op[1].tip == disasm::Operand::Tip::BELLEK &&
                    t.op[1].bitler == 8)
                    baslangiclar.insert(j);
                if (t.mnemonik == "jne" || t.mnemonik == "jnz")
                    baslangiclar.insert(j);
            }
            bool kanitlandi = false;
            for (size_t bas : baslangiclar) {
                NativeCrcAday deneme = aday;
                if (crc_dongusu_kanitla_x86(pe, kod_bas, kod_son, bas, deneme)) {
                    rapor.adaylar.push_back(std::move(deneme));
                    kanitlandi = true;
                    break;
                }
            }
            if (kanitlandi) continue;
        }
        // fallback: maskenin kod içinde geçmesi + graf tamamlanamadı notu
        rapor.notlar.push_back("tablo @" + std::to_string(tablo->first) +
                               " referansı @" + std::to_string(i) +
                               " — tam döngü kanıtı üretilemedi (dürüst not)");
    }
    return rapor;
}

}  // namespace vmp
