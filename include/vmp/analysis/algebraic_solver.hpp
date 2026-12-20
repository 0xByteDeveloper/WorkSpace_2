// vmp/analysis/algebraic_solver.hpp — Tier-SSS: bijektif zincir cebirsel
// tersleyici (ValueCryptor / VM anahtar-evrimi tersleme).
//
// Model: 32/64-bit bijektif operatör zincirleri AST/DAG olarak modellenir;
// otomatik tam ters (f⁻¹) hesaplanır ve doğrulanır:
//   XOR(c) · ADD(c) · SUB(c) · ROL(n) · ROR(n) · INC · DEC · NOT · NEG ·
//   BSWAP · IMUL_ODD(c) (genişletilmiş Öklid modüler tersi)
#pragma once
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"

namespace vmp {

/// Bijektif operatör.
enum class BiOp {
    Xor,       // x ^ c
    Add,       // x + c
    Sub,       // x - c
    Rol,       // rotl(x, n)
    Ror,       // rotr(x, n)
    Inc,       // x + 1
    Dec,       // x - 1
    Not,       // ~x
    Neg,       // -x
    Bswap,     // bayt sırası çevir
    ImulOdd,   // x * c (c tek — mod 2^32 bijektif)
};

const char* bi_op_metni(BiOp op);

/// Zincir düğümü: op + sabit + bit genişliği (32/64).
struct BiDugum {
    BiOp op;
    uint64_t sabit = 0;   // c ya da n
    unsigned bitler = 32; // 32 | 64
};

/// Bijektif zincir: f(x) = opN(...op2(op1(x))).
class BijectiveChain {
   public:
    unsigned bitler() const { return bitler_; }
    const std::vector<BiDugum>& dugumler() const { return dugumler_; }

    static BijectiveChain yap(unsigned bitler) {
        BijectiveChain c;
        c.bitler_ = bitler;
        return c;
    }

    BijectiveChain& op(BiOp o, uint64_t sabit = 0) {
        dugumler_.push_back({o, sabit, bitler_});
        return *this;
    }

    /// Zinciri uygula: f(x).
    uint64_t uygula(uint64_t x) const;

    /// Otomatik tam ters zinciri üret: f⁻¹ (düğümler ters sırada, her biri
    /// ters-operatörle). IMUL_ODD tersi = IMUL_ODD(c⁻¹ mod 2^bit).
    /// Bijektif olmayan operatör (çift IMUL sabiti) → nullopt.
    std::optional<BijectiveChain> tersi() const;

    /// Doğrulama: rastgele vektörlerde f⁻¹(f(x)) == x.
    bool dogrula(uint64_t tohum = 0x12345678, int vektor_sayisi = 64) const;

    /// İnsan-okur gösterim: "xor 0x5A; rol 7; add 3; imul 0x9E3779B1".
    std::string metin() const;

   private:
    unsigned bitler_ = 32;
    std::vector<BiDugum> dugumler_;
};

/// Tek operatörün tersini uygula (ters zincir inşası için).
uint64_t bi_op_ters_uygula(const BiDugum& d, uint64_t x);

/// Genişletilmiş Öklid: c⁻¹ mod 2^bit (c tek olmalı; değilse false).
bool mod_ters(uint64_t c, unsigned bitler, uint64_t& ters);

}  // namespace vmp
