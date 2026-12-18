// vmp/vm/x86mini.hpp — sıfır bağımlılıklı x86-32 mini çözücü (x86mini.py çevirisi).
// Yürüyüşün (Y158/Y161) ihtiyaç duyduğu anlamsal alt küme + TÜM alfabenin
// doğru UZUNLUĞU (capstone skipdata hizası; bilinmeyen bayt = 1 bayt atla).
#pragma once
#include <cstdint>
#include <optional>
#include <string>

#include "vmp/core/types.hpp"

namespace vmp::x86mini {

// Yazmaç indeksleri
enum : int {
    EAX = 0, ECX = 1, EDX = 2, EBX = 3,
    ESP = 4, EBP = 5, ESI = 6, EDI = 7,
};

// TÜR KODLARI (a/b anlamı — Python x86mini ile birebir):
//  0 diğer/junk · 1 yukleme(a=hedef-idx b=0=esi 1=edi) · 2 xor(a,b=idx)
//  3 add-ebp(a=kaynak-idx) · 4 jmp-imm(a=MUTLAK) · 5 jcc(a=MUTLAK, b=koşul)
//  6 ret-c3 · 7 ret-c2 · 8 retf/iret · 9 push(a=idx ya da 'imm'/'fd')
// 10 jmp-ebp · 11 cmp(a,b) · 12 lea(a=idx b=bellek-dizgi) · 13 mov-reg
// 14 lods(b=0=lodsd 1=lodsb) · 15 bilgi(a,b serbest) · 16 jmp-reg(a=idx)

/// İşlenen: tam sayı (register indeksi) ya da dizgesel ('imm', '[esp]'...).
struct Op {
    bool gecerli = false;
    bool sayi_mi = false;
    int sayi = -1;
    std::string metin;

    static Op reg(int idx) {
        Op o;
        o.gecerli = true;
        o.sayi_mi = true;
        o.sayi = idx;
        return o;
    }
    static Op dizgi(std::string m) {
        Op o;
        o.gecerli = true;
        o.sayi_mi = false;
        o.metin = std::move(m);
        return o;
    }
    static Op yok() { return Op{}; }

    bool reg_mi() const { return gecerli && sayi_mi; }
    bool ayni(const Op& d) const {
        if (!gecerli || !d.gecerli) return false;
        if (sayi_mi != d.sayi_mi) return false;
        return sayi_mi ? sayi == d.sayi : metin == d.metin;
    }
};

struct Cozum {
    int boyut = 0;   // talimat uzunluğu (≥1)
    int tur = 0;     // tür kodu (yukarıdaki tablo)
    Op a, b;
    bool hata = false;  // bilinmeyen/junk
};

/// buf[i:] başından bir talimat çöz.
Cozum coz_hizli(const uint8_t* buf, size_t n, size_t i, uint32_t adres);

inline Cozum coz_hizli(const Bytes& buf, size_t i, uint32_t adres) {
    return coz_hizli(buf.data(), buf.size(), i, adres);
}

}  // namespace vmp::x86mini
