// vmp/analysis/constant_stack.cpp — ConstantStack temiz-oda portu (Tier-A).
// Kaynak algoritma: KozCRC/src/NativeCrcDiscovery.h::ConstantStack (MIT-ruhlu
// keşif mantığı; burada Zydis yapılandırılmış operandlarla yeniden yazıldı).
// Teknik atıf: docs/TEMIZ_ODA_ATIFLARI.md.
#include "vmp/analysis/constant_stack.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>

namespace vmp {

// ── kayıt aileleri ───────────────────────────────────────────────────────────

std::string kayit_ailesi(const std::string& kayit) {
    static const std::array<std::array<const char*, 6>, 8> aileler{{
        {{"rax", "eax", "ax", "al", "ah", ""}},
        {{"rbx", "ebx", "bx", "bl", "bh", ""}},
        {{"rcx", "ecx", "cx", "cl", "ch", ""}},
        {{"rdx", "edx", "dx", "dl", "dh", ""}},
        {{"rsi", "esi", "si", "sil", "", ""}},
        {{"rdi", "edi", "di", "dil", "", ""}},
        {{"rbp", "ebp", "bp", "bpl", "", ""}},
        {{"rsp", "esp", "sp", "spl", "", ""}},
    }};
    for (const auto& aile : aileler)
        for (const char* ad : aile)
            if (*ad && kayit == ad) return aile[0];
    // r8..r15 (+ d/w/b sonekleri) — rakip-AI denetimi: eski koşul
    // `kayit[1] >= '8' && kayit[1] <= '5'` ASCII'de ('8'=56 > '5'=53) HER
    // ZAMAN yanlıştı; r10..r15 ise 3 karakterlidir. Doğru çözüm: 'r'
    // sonrası 1-2 rakamı sayısal ayrıştır (8..15) + sonek doğrulaması.
    if (kayit.size() >= 2 && kayit[0] == 'r' &&
        isdigit(unsigned(kayit[1]))) {
        uint32_t no = 0;
        size_t i = 1;
        for (; i < kayit.size() && isdigit(unsigned(kayit[i])); ++i)
            no = no * 10 + uint32_t(kayit[i] - '0');
        if (no >= 8 && no <= 15 && i < kayit.size()) {
            const std::string kok = kayit.substr(0, i);
            const std::string sonek = kayit.substr(i);
            if (sonek == "d" || sonek == "w" || sonek == "b")
                return kok;
        } else if (no >= 8 && no <= 15 && i == kayit.size()) {
            return kayit;  // tam kök: "r8".."r15"
        }
    }
    return {};
}

unsigned kayit_bitleri(const std::string& kayit) {
    if (dword_kaydi(kayit)) return 32;
    const std::string aile = kayit_ailesi(kayit);
    if (aile.empty()) return 0;
    // 64-bit kök (rax/rbx/.../r15) → 64 bit
    if (kayit == aile) return 64;
    if (kayit == "ax" || kayit == "bx" || kayit == "cx" || kayit == "dx" ||
        kayit == "si" || kayit == "di" || kayit == "bp" || kayit == "sp" ||
        (!kayit.empty() && kayit.back() == 'w'))
        return 16;
    if (!kayit.empty() && (kayit.back() == 'l' || kayit.back() == 'h' ||
                           kayit.back() == 'b'))
        return 8;
    return 0;
}

bool yuksek_bayt_kaydi(const std::string& kayit) {
    return kayit == "ah" || kayit == "bh" || kayit == "ch" || kayit == "dh";
}

bool dword_kaydi(const std::string& kayit) {
    static const char* adlar[] = {"eax", "ebx", "ecx", "edx", "esi", "edi",
                                  "ebp", "esp", "r8d", "r9d", "r10d", "r11d",
                                  "r12d", "r13d", "r14d", "r15d"};
    for (const char* ad : adlar)
        if (kayit == ad) return true;
    return false;
}

// ── SabitYigin ───────────────────────────────────────────────────────────────

bool SabitYigin::yer_degistirme(const disasm::Operand& op,
                                int64_t& ofset) const {
    if (op.taban != yigin_kaydi_) return false;
    ofset = op.sapma;
    return true;
}

void SabitYigin::yaz(int64_t ofset, unsigned boyut, uint64_t deger,
                     bool biliniyor) {
    for (unsigned i = 0; i < boyut; ++i) {
        if (biliniyor)
            baytlar_[ofset + int64_t(i)] = uint8_t(deger >> (8 * i));
        else
            baytlar_.erase(ofset + int64_t(i));
    }
}

void SabitYigin::tekli_bayraklar(const std::string& mn, uint64_t orijinal,
                                 uint64_t deger, unsigned bitler) {
    const uint64_t maske =
        bitler == 64 ? ~uint64_t{0} : (uint64_t{1} << bitler) - 1;
    const uint64_t isaret_biti = uint64_t{1} << (bitler - 1);
    deger &= maske;
    zero = deger == 0;
    sign = (deger & isaret_biti) != 0;
    overflow = mn == "inc" ? int(orijinal == isaret_biti - 1)
                           : int(orijinal == isaret_biti);
    if (mn == "neg") carry = orijinal != 0;
}

int SabitYigin::dal_karari(const std::string& mn) const {
    if (mn == "jb" || mn == "jc" || mn == "jnae") return carry;
    if (mn == "jnb" || mn == "jnc" || mn == "jae")
        return carry < 0 ? -1 : !carry;
    if (mn == "js") return sign;
    if (mn == "jns") return sign < 0 ? -1 : !sign;
    if (mn == "jo") return overflow;
    if (mn == "jno") return overflow < 0 ? -1 : !overflow;
    if (mn == "jz" || mn == "je") return zero;
    if (mn == "jnz" || mn == "jne") return zero < 0 ? -1 : !zero;
    if (mn == "ja" || mn == "jnbe")
        return carry < 0 || zero < 0 ? -1 : (!carry && !zero);
    if (mn == "jbe" || mn == "jna")
        return carry < 0 || zero < 0 ? -1 : (carry || zero);
    return -1;
}

bool SabitYigin::oku(int64_t ofset, unsigned boyut, uint64_t& deger) const {
    deger = 0;
    for (unsigned i = 0; i < boyut; ++i) {
        auto it = baytlar_.find(ofset + int64_t(i));
        if (it == baytlar_.end()) return false;
        deger |= uint64_t(it->second) << (8 * i);
    }
    return true;
}

void SabitYigin::uygula(const disasm::Talimat& t, uint64_t sonraki_va) {
    const std::string& mn = t.mnemonik;
    const disasm::Operand& dst = t.op[0];
    const disasm::Operand& src = t.op[1];
    const bool imm_biliniyor = src.tip == disasm::Operand::Tip::IMM;
    const uint64_t imm = src.imm;
    int64_t ofset = 0;

    // ── kontrol akışı ────────────────────────────────────────────────────────
    if (t.cagri_mi) {
        sp_ -= int64_t(isaretci_bayti_);
        yaz(sp_, isaretci_bayti_, sonraki_va, true);
        return;
    }
    if (t.dallanma_mi && !t.ret_mi) return;  // dal: durum değişikliği yok
    if (t.ret_mi) return;

    if (mn == "push") {
        sp_ -= int64_t(isaretci_bayti_);
        yaz(sp_, isaretci_bayti_, imm, imm_biliniyor);
        return;
    }
    if (mn == "pop") {
        sp_ += int64_t(isaretci_bayti_);
        if (dst.tip == disasm::Operand::Tip::KAYIT) {
            kayitlar_.erase(kayit_ailesi(dst.kayit));
            if (kayit_ailesi(dst.kayit) == kayit_ailesi(yigin_kaydi_))
                gecerli_ = false;
        } else if (dst.tip == disasm::Operand::Tip::BELLEK) {
            baytlar_.clear();
        }
        return;
    }
    if (mn == "lea" && dst.tip == disasm::Operand::Tip::KAYIT &&
        dst.kayit == yigin_kaydi_) {
        if (src.tip == disasm::Operand::Tip::BELLEK &&
            src.taban == yigin_kaydi_) {
            sp_ += src.sapma;
        } else {
            gecerli_ = false;
        }
        return;
    }

    // ── kayıt hedefli işlemler ──────────────────────────────────────────────
    const bool dst_kayit = dst.tip == disasm::Operand::Tip::KAYIT;
    const std::string aile = dst_kayit ? kayit_ailesi(dst.kayit) : "";
    if (dst_kayit && !aile.empty()) {
        auto eski = kayitlar_.find(aile);
        const unsigned parca_bit = kayit_bitleri(dst.kayit);
        const unsigned kaydirma = yuksek_bayt_kaydi(dst.kayit) ? 8 : 0;
        // Aynı-kayıt kimlikleri (opaque predicate kanıtı): a^a=0, a-a=0 —
        // değeri BİLİNMESE BİLE sonuç sabittir (eski değere bakılmaz).
        if (parca_bit &&
            (mn == "xor" || mn == "sub") &&
            src.tip == disasm::Operand::Tip::KAYIT &&
            kayit_ailesi(src.kayit) == aile &&
            kayit_bitleri(src.kayit) == parca_bit) {
            // a^a=0 / a-a=0 — tam 32-bit yazmaç için değer 0 olarak kaydedilir
            // (model yalnız 32-bit okuma yolları kullanır)
            kayitlar_[aile] = 0;
            zero = 1;
            sign = 0;
            carry = 0;
            overflow = 0;
            return;
        }
        if (parca_bit && eski != kayitlar_.end()) {
            const uint32_t maske =
                uint32_t((uint64_t{1} << parca_bit) - 1);
            const uint32_t sol = (eski->second >> kaydirma) & maske;
            auto parca_yaz = [&](uint32_t deger) {
                eski->second = (eski->second & ~(maske << kaydirma)) |
                               ((deger & maske) << kaydirma);
            };
            uint32_t sag = 0;
            bool sag_biliniyor = false;
            if (src.tip == disasm::Operand::Tip::IMM) {
                sag = uint32_t(imm) & maske;
                sag_biliniyor = true;
            } else if (src.tip == disasm::Operand::Tip::KAYIT) {
                auto sv = kayitlar_.find(kayit_ailesi(src.kayit));
                if (kayit_bitleri(src.kayit) == parca_bit &&
                    sv != kayitlar_.end()) {
                    sag = (sv->second >>
                           (yuksek_bayt_kaydi(src.kayit) ? 8 : 0)) &
                          maske;
                    sag_biliniyor = true;
                }
            }
            if ((mn == "add" || mn == "sub") && sag_biliniyor) {
                const uint32_t deger =
                    (mn == "add" ? sol + sag : sol - sag) & maske;
                parca_yaz(deger);
                carry = mn == "add"
                            ? int(uint64_t(sol) + sag > maske)
                            : int(sol < sag);
                zero = int(deger == 0);
                sign = int(deger >> (parca_bit - 1));
                overflow = int(((mn == "add" ? ~(sol ^ sag) : (sol ^ sag)) &
                                (sol ^ deger)) >>
                               (parca_bit - 1)) &
                           1;
                return;
            }
            // Mantık op'ları (bilinen işlenenlerle): ZF/SF/CF hesaplanır —
            // test/cmp yazmaz, and/or/xor yazar. (KozCRC yalnız CF=0
            // koyuyordu; burada tam bayrak modeli — opaque predicate
            // kanıtı için gerekli.)
            if (sag_biliniyor &&
                (mn == "and" || mn == "or" || mn == "xor" ||
                 mn == "test" || mn == "cmp")) {
                uint32_t deger;
                if (mn == "and" || mn == "test") deger = (sol & sag) & maske;
                else if (mn == "or") deger = (sol | sag) & maske;
                else if (mn == "xor") deger = (sol ^ sag) & maske;
                else deger = (sol - sag) & maske;  // cmp
                if (mn != "cmp" && mn != "test") parca_yaz(deger);
                zero = int(deger == 0);
                sign = int(deger >> (parca_bit - 1));
                if (mn == "cmp") {
                    carry = int(sol < sag);
                    overflow = int(((sol ^ sag) & (sol ^ deger)) >>
                                   (parca_bit - 1)) &
                               1;
                } else {
                    carry = 0;
                    overflow = 0;
                }
                return;
            }
            if (mn == "inc" || mn == "dec" || mn == "neg") {
                const uint32_t deger = mn == "inc"   ? sol + 1
                                       : mn == "dec" ? sol - 1
                                                     : uint32_t{0} - sol;
                parca_yaz(deger);
                tekli_bayraklar(mn, sol, deger, parca_bit);
                return;
            }
        }
        // mov r32, imm → kayıt sabiti (dword hedef, imm kaynak)
        if (dword_kaydi(dst.kayit) && mn == "mov" && imm_biliniyor) {
            kayitlar_[aile] = uint32_t(imm);
        } else if (mn != "cmp" && mn != "test" && mn != "bt") {
            kayitlar_.erase(aile);
        }
    }
    if (mn == "xchg") {
        if (src.tip == disasm::Operand::Tip::KAYIT)
            kayitlar_.erase(kayit_ailesi(src.kayit));
        else if (src.tip == disasm::Operand::Tip::BELLEK)
            baytlar_.clear();
    }
    if (dst_kayit && kayit_ailesi(dst.kayit) == kayit_ailesi(yigin_kaydi_))
        gecerli_ = false;

    // ── bellek hedefli işlemler ─────────────────────────────────────────────
    const unsigned genislik =
        dst.tip == disasm::Operand::Tip::BELLEK ? dst.bitler / 8 : 0;
    bool yigin_hedefli =
        genislik && dst.tip == disasm::Operand::Tip::BELLEK &&
        yer_degistirme(dst, ofset);
    bool tasiyici_uretildi = false;
    if (yigin_hedefli && gecerli_) {
        ofset += sp_;
        if (mn == "mov") {
            yaz(ofset, genislik, imm, imm_biliniyor);
        } else if (((mn == "ror" || mn == "rol" || mn == "shl" ||
                     mn == "shr") &&
                    imm_biliniyor) ||
                   mn == "inc" || mn == "dec" || mn == "neg") {
            uint64_t deger = 0;
            bool biliniyor = true;
            biliniyor = oku(ofset, genislik, deger);
            const unsigned bitler = genislik * 8;
            if (mn == "inc" || mn == "dec" || mn == "neg") {
                if (biliniyor) {
                    const auto orijinal = deger;
                    deger = mn == "inc"   ? deger + 1
                            : mn == "dec" ? deger - 1
                                          : uint64_t{0} - deger;
                    yaz(ofset, genislik, deger, true);
                    tekli_bayraklar(mn, orijinal, deger, bitler);
                } else {
                    zero = sign = overflow = -1;
                    if (mn == "neg") carry = -1;
                }
                return;
            }
            const auto sayim = unsigned(imm & (bitler == 64 ? 63 : 31));
            if (mn == "shl" || mn == "shr") {
                if (!sayim) return;
                if (!biliniyor || sayim >= bitler) {
                    yaz(ofset, genislik, 0, false);
                    carry = zero = sign = overflow = -1;
                    return;
                }
                const uint64_t maske = bitler == 64
                                           ? ~uint64_t{0}
                                           : (uint64_t{1} << bitler) - 1;
                const uint64_t orijinal = deger;
                carry = int((deger >> (mn == "shl" ? bitler - sayim
                                                   : sayim - 1)) & 1);
                deger = mn == "shl" ? (deger << sayim) & maske
                                    : deger >> sayim;
                zero = int(deger == 0);
                sign = int(deger >> (bitler - 1));
                overflow = sayim == 1 ? int(mn == "shl"
                                                ? (sign ^ carry)
                                                : (orijinal >> (bitler - 1)))
                                      : -1;
                yaz(ofset, genislik, deger, true);
                return;
            }
            // rol / ror
            const auto n = sayim % bitler;
            if (biliniyor && sayim) {
                const uint64_t maske = bitler == 64
                                           ? ~uint64_t{0}
                                           : (uint64_t{1} << bitler) - 1;
                if (n)
                    deger = mn == "ror"
                                ? ((deger >> n) | (deger << (bitler - n))) &
                                      maske
                                : ((deger << n) | (deger >> (bitler - n))) &
                                      maske;
                carry = int(mn == "ror" ? deger >> (bitler - 1)
                                        : deger & 1);
                overflow =
                    sayim == 1
                        ? int(mn == "ror"
                                  ? ((deger >> (bitler - 1)) ^
                                     (deger >> (bitler - 2))) & 1
                                  : int(deger >> (bitler - 1)) ^ carry)
                        : -1;
                yaz(ofset, genislik, deger, true);
                tasiyici_uretildi = true;
            } else if (!biliniyor) {
                yaz(ofset, genislik, 0, false);
            } else {
                return;
            }
        } else if (mn != "cmp" && mn != "test") {
            yaz(ofset, genislik, 0, false);
        }
    } else if (dst.tip == disasm::Operand::Tip::BELLEK && mn != "cmp" &&
               mn != "test") {
        // Yığın-göreli olmayan bellek yazması sabit yığın baytlarına alias
        // olabilir → tüm yığın sabitleri geçersiz.
        baytlar_.clear();
    }
    if (tasiyici_uretildi) return;

    // ── baylak güncelleme ───────────────────────────────────────────────────
    const bool bayrak_korur =
        mn == "mov" || mn == "movzx" || mn == "movsx" || mn == "movsxd" ||
        mn == "lea" || mn == "not" || mn == "xchg" || mn == "bswap" ||
        mn == "nop" || mn.rfind("set", 0) == 0 || mn.rfind("cmov", 0) == 0;
    if (!bayrak_korur) zero = sign = overflow = -1;
    if (mn == "xor" || mn == "and" || mn == "or" || mn == "test")
        carry = 0;
    else if (mn != "mov" && mn != "movzx" && mn != "movsx" &&
             mn != "movsxd" && mn != "lea" && mn != "not" && mn != "inc" &&
             mn != "dec" && mn != "xchg" && mn != "bswap" && mn != "nop" &&
             mn.rfind("set", 0) != 0 && mn.rfind("cmov", 0) != 0)
        carry = -1;
}

// ── sabit kaydırma işareti ───────────────────────────────────────────────────

int sabit_kaydirma_isareti(const disasm::Talimat& atama,
                           const disasm::Talimat& kaydirma) {
    if (atama.mnemonik != "mov" || atama.op[0].tip != disasm::Operand::Tip::KAYIT ||
        atama.op[1].tip != disasm::Operand::Tip::IMM)
        return -1;
    if (kaydirma.mnemonik != "sar" && kaydirma.mnemonik != "shr")
        return -1;
    if (kaydirma.op[0].tip != disasm::Operand::Tip::KAYIT ||
        kaydirma.op[1].tip != disasm::Operand::Tip::IMM)
        return -1;
    const std::string tam = atama.op[0].kayit;
    const std::string parca = kaydirma.op[0].kayit;
    if (!dword_kaydi(tam) || kayit_ailesi(parca) != kayit_ailesi(tam))
        return -1;
    unsigned bitler = 0, ofset = 0;
    if (parca == tam) bitler = 32;
    else if (parca.size() == 2 && parca[1] == 'h') { bitler = 8; ofset = 8; }
    else if ((parca.size() == 2 && parca[1] == 'l') || parca == "sil" ||
             parca == "dil" || parca == "bpl" || parca == "spl")
        bitler = 8;
    else if (parca == "ax" || parca == "bx" || parca == "cx" ||
             parca == "dx" || parca == "si" || parca == "di" ||
             parca == "bp" || parca == "sp")
        bitler = 16;
    if (!bitler) return -1;
    const auto sayim = unsigned(kaydirma.op[1].imm & 31);
    if (!sayim || sayim >= bitler) return -1;
    if (kaydirma.mnemonik == "shr") return 0;
    // imm işaret-uzatmalı olabilir → atamanın imm operand genişliğiyle maskele
    const uint64_t imm_maske =
        atama.op[1].bitler >= 64
            ? ~uint64_t{0}
            : ((uint64_t{1} << atama.op[1].bitler) - 1);
    const uint64_t imm = atama.op[1].imm & imm_maske;
    return int((imm >> (ofset + bitler - 1)) & 1);
}

}  // namespace vmp
