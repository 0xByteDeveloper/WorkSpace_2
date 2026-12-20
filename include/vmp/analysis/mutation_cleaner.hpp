// vmp/analysis/mutation_cleaner.hpp — Tier-SSS: gerçek mutation deobfuscator.
//
/// FunctionAnalyzer'ın bulduğu mutation-aday/ultra-aday bloklarını
/// sadeleştirir:
///   1) Dead-Store/Junk Elimination — okunmadan ezilen yazmaç yazmaları,
///      eş-anlamlı push/pop, mov r,r, xchg r,r, lea r,[r], nop
///   2) Constant Folding & Algebraic Simplification — mov imm + add/sub/xor
///      zincirleri katlanır; (a^b)+2*(a&b)→a+b ve (a|b)+(a&b)→a+b ·
///      ~(~a&~b)→a|b · (a<<k)+(a>>[w-k])→rol gibi MBA örüntüleri
///   3) Opaque Predicate Elimination — SabitYigin (ConstantStack) kanıtıyla
///      sabit dallanmalar budanır (xor aynı-kayıt · mov+sar imzası)
///   4) Control-Flow Unflattening & Jump Threading — koşulsuz jmp zincirleri
///      düzleştirilir; kesin dallanmalar hedefe iplenir
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/disasm.hpp"
#include "vmp/core/types.hpp"

namespace vmp {

struct MutationTemizlikRapor {
    int giris_talimat = 0;
    int cikis_talimat = 0;
    int atilan_olumlu = 0;      // dead-store/junk atılan
    int katlanan_sabit = 0;     // constant folding
    int budanan_opaque = 0;     // sabit dallanma
    int iplenen_dal = 0;        // jump threading
    int mba_sadelesme = 0;      // MBA örüntüsü
    std::vector<std::string> degisiklikler;  // denetim izi
    std::string notlar;
};

struct MutationTemizlik {
    std::vector<disasm::Talimat> talimatlar;  // temizlenmiş dizi
    MutationTemizlikRapor rapor;
};

/// Talimat dizisini sadeleştir (x86/x64 — Talimat.op yapılandırılmış
/// operandları kullanır). orijinal dizi DEĞİŞMEZ (kopya üzerinde çalışır).
/// Tüm geçişler sabit sayıda yinelenir (sabit nokta ~5 tur).
MutationTemizlik mutation_temizle(const std::vector<disasm::Talimat>& giris,
                                  bool x64);

/// Temizlenmiş dizinin insan-okur listesi (RVA + metin).
std::string mutation_listele(const MutationTemizlik& t);

}  // namespace vmp
