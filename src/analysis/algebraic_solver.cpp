// vmp/analysis/algebraic_solver.cpp — Tier-SSS: BijectiveChain uygulaması.
#include "vmp/analysis/algebraic_solver.hpp"

#include <cstdio>

namespace vmp {

const char* bi_op_metni(BiOp op) {
    switch (op) {
        case BiOp::Xor: return "xor";
        case BiOp::Add: return "add";
        case BiOp::Sub: return "sub";
        case BiOp::Rol: return "rol";
        case BiOp::Ror: return "ror";
        case BiOp::Inc: return "inc";
        case BiOp::Dec: return "dec";
        case BiOp::Not: return "not";
        case BiOp::Neg: return "neg";
        case BiOp::Bswap: return "bswap";
        case BiOp::ImulOdd: return "imul";
    }
    return "?";
}

namespace {

uint64_t maske(unsigned bitler) {
    return bitler == 64 ? ~uint64_t{0} : (uint64_t{1} << bitler) - 1;
}

uint64_t rol64(uint64_t x, unsigned n, unsigned bitler) {
    n %= bitler;
    if (!n) return x & maske(bitler);
    if (bitler == 64) return (x << n) | (x >> (64 - n));
    return ((x << n) | (x >> (bitler - n))) & maske(bitler);
}

uint64_t ror64(uint64_t x, unsigned n, unsigned bitler) {
    n %= bitler;
    if (!n) return x & maske(bitler);
    if (bitler == 64) return (x >> n) | (x << (64 - n));
    return ((x >> n) | (x << (bitler - n))) & maske(bitler);
}

uint64_t bswap64(uint64_t x, unsigned bitler) {
    if (bitler == 32) return __builtin_bswap32(uint32_t(x));
    return __builtin_bswap64(x);
}

}  // namespace

bool mod_ters(uint64_t c, unsigned bitler, uint64_t& ters) {
    // Newton yinelemesi mod 2^bit (tek c): x ← x·(2 − c·x); doğruluk
    // basamakları her adımda iki katına çıkar — uint64 sarma güvenlidir,
    // 2^64 modülüsünde int64 taşması YOK (Öklid'in zayıf noktası).
    if (!(c & 1)) return false;
    uint64_t x = c;  // tek c için c² ≡ 1 (mod 8) → c⁻¹ ≡ c (mod 8)
    unsigned dogruluk = 3;
    while (dogruluk < bitler) {
        x = x * (2 - c * x);  // uint64 sarma = mod 2^64
        dogruluk *= 2;
    }
    const uint64_t m = maske(bitler);
    ters = x & m;
    return (c * ters & m) == 1;  // kanıtla doğrula
}

uint64_t BijectiveChain::uygula(uint64_t x) const {
    const uint64_t m = maske(bitler_);
    x &= m;
    for (const auto& d : dugumler_) {
        switch (d.op) {
            case BiOp::Xor: x = (x ^ d.sabit) & m; break;
            case BiOp::Add: x = (x + d.sabit) & m; break;
            case BiOp::Sub: x = (x - d.sabit) & m; break;
            case BiOp::Rol: x = rol64(x, unsigned(d.sabit), bitler_); break;
            case BiOp::Ror: x = ror64(x, unsigned(d.sabit), bitler_); break;
            case BiOp::Inc: x = (x + 1) & m; break;
            case BiOp::Dec: x = (x - 1) & m; break;
            case BiOp::Not: x = (~x) & m; break;
            case BiOp::Neg: x = (uint64_t(0) - x) & m; break;
            case BiOp::Bswap: x = bswap64(x, bitler_); break;
            case BiOp::ImulOdd:
                x = (x * d.sabit) & m;
                break;
        }
    }
    return x;
}

uint64_t bi_op_ters_uygula(const BiDugum& d, uint64_t x) {
    const uint64_t m = maske(d.bitler);
    x &= m;
    switch (d.op) {
        case BiOp::Xor: return (x ^ d.sabit) & m;  // öz-ters
        case BiOp::Add: return (x - d.sabit) & m;
        case BiOp::Sub: return (x + d.sabit) & m;
        case BiOp::Rol: return ror64(x, unsigned(d.sabit), d.bitler);
        case BiOp::Ror: return rol64(x, unsigned(d.sabit), d.bitler);
        case BiOp::Inc: return (x - 1) & m;
        case BiOp::Dec: return (x + 1) & m;
        case BiOp::Not: return (~x) & m;
        case BiOp::Neg: return (uint64_t(0) - x) & m;
        case BiOp::Bswap: return bswap64(x, d.bitler);
        case BiOp::ImulOdd: {
            uint64_t t;
            if (!mod_ters(d.sabit, d.bitler, t)) return x;  // tek değil → değil
            return (x * t) & m;
        }
    }
    return x;
}

std::optional<BijectiveChain> BijectiveChain::tersi() const {
    // bijektiflik kontrolü: IMUL sabitleri tek olmalı
    for (const auto& d : dugumler_)
        if (d.op == BiOp::ImulOdd && !(d.sabit & 1)) return std::nullopt;
    BijectiveChain t = BijectiveChain::yap(bitler_);
    for (auto it = dugumler_.rbegin(); it != dugumler_.rend(); ++it) {
        BiDugum d = *it;
        // ters SIRADA + her operatör KENDİ TERSİNE dönüştürülür
        switch (d.op) {
            case BiOp::Xor: break;                    // öz-ters
            case BiOp::Add: d.op = BiOp::Sub; break;  // (x+c)⁻¹ = x-c
            case BiOp::Sub: d.op = BiOp::Add; break;  // (x-c)⁻¹ = x+c
            case BiOp::Rol: d.op = BiOp::Ror; break;
            case BiOp::Ror: d.op = BiOp::Rol; break;
            case BiOp::Inc: d.op = BiOp::Dec; break;
            case BiOp::Dec: d.op = BiOp::Inc; break;
            case BiOp::Not: break;                    // öz-ters
            case BiOp::Neg: break;                    // öz-ters
            case BiOp::Bswap: break;                  // öz-ters
            case BiOp::ImulOdd: {
                uint64_t c_ters;
                if (!mod_ters(d.sabit, d.bitler, c_ters)) return std::nullopt;
                d.sabit = c_ters;  // ters operatör: imul c⁻¹
                break;
            }
        }
        t.dugumler_.push_back(d);
    }
    return t;
}

bool BijectiveChain::dogrula(uint64_t tohum, int vektor_sayisi) const {
    auto t = tersi();
    if (!t) return false;
    uint64_t durum = tohum;
    const uint64_t m = maske(bitler_);
    for (int i = 0; i < vektor_sayisi; ++i) {
        durum = durum * 6364136223846793005ull + 1442695040888963407ull;
        const uint64_t x = durum & m;
        if (t->uygula(uygula(x)) != x) return false;
        if (uygula(t->uygula(x)) != x) return false;
    }
    return true;
}

std::string BijectiveChain::metin() const {
    std::string s;
    for (const auto& d : dugumler_) {
        if (!s.empty()) s += "; ";
        s += bi_op_metni(d.op);
        if (d.op == BiOp::Xor || d.op == BiOp::Add || d.op == BiOp::Sub ||
            d.op == BiOp::ImulOdd) {
            char b[32];
            snprintf(b, sizeof(b), " 0x%llx",
                     (unsigned long long)d.sabit);
            s += b;
        } else if (d.op == BiOp::Rol || d.op == BiOp::Ror) {
            s += " " + std::to_string(d.sabit);
        }
    }
    return s;
}

}  // namespace vmp
