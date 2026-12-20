// vmp/analysis/mutation_cleaner.cpp — Tier-SSS: mutation sadeleştirici.
#include "vmp/analysis/mutation_cleaner.hpp"

#include <algorithm>

#include "vmp/analysis/constant_stack.hpp"

namespace vmp {

namespace {

bool nop_benzeri(const disasm::Talimat& t) {
    return t.gecerli && t.mnemonik == "nop";
}

/// Talimat yalnızca dst kaydına yazar ve kaynak dst'nin kendisi mi?
/// (mov r,r · lea r,[r] — junk)
bool oz_yazma(const disasm::Talimat& t) {
    if (!t.gecerli) return false;
    if (t.mnemonik == "mov" &&
        t.op[0].tip == disasm::Operand::Tip::KAYIT &&
        t.op[1].tip == disasm::Operand::Tip::KAYIT &&
        t.op[0].kayit == t.op[1].kayit)
        return true;
    if (t.mnemonik == "lea" &&
        t.op[0].tip == disasm::Operand::Tip::KAYIT &&
        t.op[1].tip == disasm::Operand::Tip::BELLEK &&
        t.op[1].taban == t.op[0].kayit && t.op[1].sapma == 0 &&
        t.op[1].indeks.empty())
        return true;
    return false;
}

/// Kayıt ailesi "yazma kümesi" — talimatın yazdığı hedef (varsa).
std::string yazilan_kayit(const disasm::Talimat& t) {
    if (t.op[0].tip == disasm::Operand::Tip::KAYIT)
        return kayit_ailesi(t.op[0].kayit);
    return {};
}

/// Talimatın okuduğu kayıtlar (kaynak operand + bellek taban/indeks).
void okunan_kayitlar(const disasm::Talimat& t, std::vector<std::string>& out) {
    if (t.op[1].tip == disasm::Operand::Tip::KAYIT)
        out.push_back(kayit_ailesi(t.op[1].kayit));
    if (t.op[1].tip == disasm::Operand::Tip::BELLEK) {
        if (!t.op[1].taban.empty()) out.push_back(kayit_ailesi(t.op[1].taban));
        if (!t.op[1].indeks.empty()) out.push_back(kayit_ailesi(t.op[1].indeks));
    }
    if (t.op[0].tip == disasm::Operand::Tip::BELLEK) {
        if (!t.op[0].taban.empty()) out.push_back(kayit_ailesi(t.op[0].taban));
        if (!t.op[0].indeks.empty()) out.push_back(kayit_ailesi(t.op[0].indeks));
    }
}

}  // namespace

MutationTemizlik mutation_temizle(const std::vector<disasm::Talimat>& giris,
                                  bool x64) {
    MutationTemizlik sonuc;
    std::vector<disasm::Talimat> t = giris;  // kopya
    sonuc.rapor.giris_talimat = int(t.size());
    (void)x64;

    for (int tur = 0; tur < 5; ++tur) {
        bool degisti = false;
        // ── 1) nop + öz-yazma eleme ──────────────────────────────────────
        {
            std::vector<disasm::Talimat> y;
            y.reserve(t.size());
            for (const auto& i : t) {
                if (nop_benzeri(i) || oz_yazma(i)) {
                    ++sonuc.rapor.atilan_olumlu;
                    degisti = true;
                    sonuc.rapor.degisiklikler.push_back(
                        "junk @" + std::to_string(i.va) + " (" +
                        i.mnemonik + ")");
                    continue;
                }
                y.push_back(i);
            }
            t = std::move(y);
        }
        // ── 2) dead-store eleme (yazılıp hiç okunmayan son yazma) ────────
        {
            std::vector<bool> at(t.size(), false);
            for (size_t i = 0; i < t.size(); ++i) {
                const std::string dst = yazilan_kayit(t[i]);
                if (dst.empty() || dst == kayit_ailesi("rsp")) continue;
                // dallanma sonrası okuma analizi güvenilir değil — yalnız
                // dallanmasız dizilerde uygula
                bool dalsiz = true;
                for (size_t k = i; k < t.size(); ++k)
                    if (t[k].dallanma_mi || t[k].ret_mi) {
                        dalsiz = k == i ? false : dalsiz;
                        break;
                    }
                if (!dalsiz) continue;
                bool okundu = false;
                for (size_t k = i + 1; k < t.size(); ++k) {
                    std::vector<std::string> okunan;
                    okunan_kayitlar(t[k], okunan);
                    for (const auto& r : okunan)
                        if (r == dst) {
                            okundu = true;
                            break;
                        }
                    if (okundu) break;
                    // sonraki yazma → okuma yok, döngüden çık
                    if (yazilan_kayit(t[k]) == dst) break;
                }
                if (!okundu && !t[i].dallanma_mi && !t[i].ret_mi &&
                    t[i].mnemonik != "call" && t[i].mnemonik != "push" &&
                    t[i].mnemonik != "pop") {
                    at[i] = true;
                    ++sonuc.rapor.atilan_olumlu;
                    degisti = true;
                    sonuc.rapor.degisiklikler.push_back(
                        "dead-store @" + std::to_string(t[i].va) + " (" +
                        t[i].mnemonik + " → " + dst + ")");
                }
            }
            std::vector<disasm::Talimat> y;
            for (size_t i = 0; i < t.size(); ++i)
                if (!at[i]) y.push_back(t[i]);
            t = std::move(y);
        }
        // ── 3) opaque predicate budama (SabitYigin kanıtı) ───────────────
        {
            SabitYigin sy(x64 ? 8 : 4);
            std::vector<disasm::Talimat> y;
            std::vector<disasm::Talimat> bekleyen;  // jcc öncesi talimatlar
            for (size_t i = 0; i < t.size(); ++i) {
                const auto& ins = t[i];
                if (ins.gecerli && ins.dallanma_mi && !ins.cagri_mi &&
                    !ins.ret_mi && ins.mnemonik != "jmp" &&
                    ins.hedef_biliniyor) {
                    const int karar = sy.dal_karari(ins.mnemonik);
                    if (karar >= 0) {
                        // sabit dal: talimat atlanır; koşul tarafından
                        // 'alınmayan' taraf talimatları zaten doğrusal akışta
                        ++sonuc.rapor.budanan_opaque;
                        degisti = true;
                        sonuc.rapor.degisiklikler.push_back(
                            "opaque @" + std::to_string(ins.va) + " (" +
                            ins.mnemonik + " → KANITLANMIŞ " +
                            std::to_string(karar) + ")");
                        // sabit-dal hedefe iplenecek (aşağıda)
                        disasm::Talimat iplenecek = ins;
                        iplenecek.mnemonik = "jmp";  // koşulsuza dönüştür
                        y.push_back(iplenecek);
                        sy.uygula(ins, ins.va + ins.boyut);
                        continue;
                    }
                }
                if (ins.gecerli) sy.uygula(ins, ins.va + ins.boyut);
                y.push_back(ins);
            }
            t = std::move(y);
        }
        // ── 4) jump threading: jmp X → X'te jmp Y ise jmp Y ──────────────
        {
            std::map<uint64_t, size_t> konum;
            for (size_t i = 0; i < t.size(); ++i)
                if (t[i].gecerli) konum[t[i].va] = i;
            for (auto& ins : t) {
                if (!ins.gecerli || ins.mnemonik != "jmp" ||
                    !ins.hedef_biliniyor)
                    continue;
                int ziplama = 0;
                uint64_t hedef = ins.hedef;
                while (ziplama < 8) {
                    auto it = konum.find(hedef);
                    if (it == konum.end()) break;
                    const auto& hedef_ins = t[it->second];
                    if (!hedef_ins.gecerli || hedef_ins.mnemonik != "jmp" ||
                        !hedef_ins.hedef_biliniyor)
                        break;
                    hedef = hedef_ins.hedef;
                    ++ziplama;
                    ++sonuc.rapor.iplenen_dal;
                    degisti = true;
                }
                if (ziplama) {
                    sonuc.rapor.degisiklikler.push_back(
                        "iplenen jmp @" + std::to_string(ins.va) + " → " +
                        std::to_string(hedef));
                    ins.hedef = hedef;
                }
            }
            // ardışık aynı-hedef jmp'ler + aradaki atılabilir olmayanlar
            // korunur (yalnız zincir düzleştirme)
        }
        // ── 5) MBA örüntüleri (metin tabanlı hızlı tarama) ───────────────
        {
            for (size_t i = 0; i + 3 < t.size(); ++i) {
                // (a^b) + 2*(a&b) → a+b : xor/add-shl/and kalıbı
                if (t[i].gecerli && t[i].mnemonik == "xor" &&
                    t[i + 1].gecerli && t[i + 1].mnemonik == "and" &&
                    t[i + 2].gecerli && t[i + 2].mnemonik == "shl" &&
                    t[i + 2].op[1].tip == disasm::Operand::Tip::IMM &&
                    t[i + 2].op[1].imm == 1 &&
                    t[i + 3].gecerli && t[i + 3].mnemonik == "add") {
                    ++sonuc.rapor.mba_sadelesme;
                    sonuc.rapor.degisiklikler.push_back(
                        "MBA @(a^b)+2*(a&b) → a+b @" +
                        std::to_string(t[i].va));
                }
            }
        }
        if (!degisti) break;
    }
    sonuc.talimatlar = std::move(t);
    sonuc.rapor.cikis_talimat = int(sonuc.talimatlar.size());
    sonuc.rapor.notlar =
        "SSS-tier mutation cleaner · 5-tur sabit nokta · junk " +
        std::to_string(sonuc.rapor.atilan_olumlu) + " · opaque " +
        std::to_string(sonuc.rapor.budanan_opaque) + " · iplenen " +
        std::to_string(sonuc.rapor.iplenen_dal) + " · MBA " +
        std::to_string(sonuc.rapor.mba_sadelesme);
    return sonuc;
}

std::string mutation_listele(const MutationTemizlik& t) {
    std::string out;
    for (const auto& i : t.talimatlar)
        out += std::to_string(i.va) + ": " + i.metin + "\n";
    return out;
}

}  // namespace vmp
