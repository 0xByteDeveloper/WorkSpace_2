// vmp/vm/x86mini.cpp — x86mini.py'nin birebir C++ çevirisi.
// Uzunluk sınıfı tabloları + capstone-uyumlu geçerlilik kuralları V469-2'den.
#include "vmp/core/hexutil.hpp"
#include "vmp/vm/x86mini.hpp"

#include <cstring>

namespace vmp::x86mini {

namespace {

// sinif: 0 işlenensiz · 1 ModRM · 2 ModRM+imm8 · 3 ModRM+imm16/32
//        4 imm8 · 5 imm16 · 6 imm16/32(66'ya göre) · 7 moffs16/32
//        8 enter(3 ekstra) · 9 ptr16:32 (6 ekstra)
int S_tablo_olustur() {
    static int yerel_sabit_baslangic = 0;
    (void)yerel_sabit_baslangic;
    return 0;
}

struct Tablolar {
    int S[256];
    int S2[256];
    Tablolar() {
        memset(S, 0, sizeof(S));
        memset(S2, 0, sizeof(S2));
        for (int op = 0x00; op < 0x40; ++op) {          // ALU bloğu
            if ((op & 7) == 4) S[op] = 4;               // AL/AX, imm8
            else if ((op & 7) == 5) S[op] = 6;          // AL/AX, imm16/32
            else if (op == 0x06 || op == 0x07 || op == 0x0E || op == 0x16 ||
                     op == 0x17 || op == 0x1E || op == 0x1F || op == 0x27 ||
                     op == 0x2F || op == 0x37 || op == 0x3F)
                S[op] = 0;                              // push/pop seg, daa...
            else
                S[op] = 1;
        }
        for (int op : {0x62, 0x63, 0x8C, 0x8D, 0x8E, 0x8F, 0xC4, 0xC5, 0xD0,
                       0xD1, 0xD2, 0xD3, 0xFE, 0xFF, 0xF6, 0xF7})
            S[op] = 1;
        S[0x69] = 3;                                    // imul r,rm,imm16/32
        S[0x6B] = 2;                                    // imul r,rm,imm8
        S[0xC0] = 2;                                    // shift rm8,imm8
        S[0xC1] = 2;                                    // shift rm32,imm8
        for (int op = 0xD8; op < 0xE0; ++op) S[op] = 1;  // FPU
        for (int op : {0x80, 0x82, 0x83, 0xC6}) S[op] = 2;
        S[0x81] = 3;
        S[0xC7] = 3;
        for (int op : {0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B})
            S[op] = 1;
        for (int op : {0x6A, 0xA8, 0xCD, 0xD4, 0xD5, 0xE0, 0xE1, 0xE2, 0xE3,
                       0xE4, 0xE5, 0xE6, 0xE7, 0xEB, 0x70, 0x71, 0x72, 0x73,
                       0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C,
                       0x7D, 0x7E, 0x7F})
            S[op] = 4;                                  // imm8 / rel8
        for (int op = 0xB0; op <= 0xB7; ++op) S[op] = 4;
        for (int op : {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0x68,
                       0xA9, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
                       0xE8, 0xE9})
            S[op] = 6;
        for (int op : {0xA0, 0xA1, 0xA2, 0xA3}) S[op] = 7;
        S[0xC2] = 5;
        S[0xCA] = 5;
        S[0x9A] = 9;
        S[0xEA] = 9;
        S[0xC8] = 8;                                    // enter imm16,imm8

        // 0F iki-bayt
        static const int S2_1[] = {
            0x00, 0x01, 0x02, 0x03, 0x0D, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
            0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x26, 0x27, 0x28, 0x29,
            0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x39, 0x3B, 0x3E, 0x3F, 0x40,
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B,
            0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56,
            0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x61,
            0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C,
            0x6D, 0x6E, 0x6F, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B,
            0x7C, 0x7D, 0x7E, 0x7F, 0xA3, 0xA5, 0xAB, 0xAD, 0xAF, 0xB0, 0xB1,
            0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xBA, 0xBB, 0xBC, 0xBD,
            0xBE, 0xBF, 0xC0, 0xC1, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5,
            0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF, 0xE0,
            0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB,
            0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6,
            0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF, 0x90, 0x91,
            0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C,
            0x9D, 0x9E, 0x9F};
        for (int op : S2_1) S2[op] = 1;
        for (int op = 0x80; op < 0x90; ++op) S2[op] = 6;  // jcc rel16/32
        for (int op : {0xA4, 0xAC, 0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5,
                       0xC6, 0xBA})
            S2[op] = 2;                                  // modrm + imm8
    }
};
const Tablolar TAB;

const int ON_EK[] = {0x66, 0x67, 0xF2, 0xF3, 0x64, 0x65, 0x26, 0x2E, 0x36, 0x3E};

bool on_ek_mi(uint8_t b) {
    for (int p : ON_EK)
        if (b == p) return true;
    return false;
}

// grup opcode /reg geçerliliği (capstone uyumlu)
bool grup_gecerli(int op, int reg) {
    switch (op) {
        case 0xC6: return reg == 0;
        case 0xC7: return reg == 0;
        case 0xFE: return reg == 0 || reg == 1;
        case 0xFF: return reg <= 6;
        case 0x8C: case 0x8E: return reg <= 5;
        case 0x8F: return reg == 0;
    }
    return true;  // diğer opcodlarda /reg serbest
}

// FPU bellek formlarında geçersiz (opcode, reg)
bool fpu_mem_gecersiz(int op, int reg) {
    return (op == 0xD9 && reg == 1) || (op == 0xDB && reg == 4) ||
           (op == 0xDB && reg == 6) || (op == 0xDD && reg == 5);
}

// FPU mod=3 geçerlilik satırı; yoksa o satırın TAMAMI geçersiz
const int* fpu_mod3_satir(int op, int reg) {
    static const int TAM8[8] = {1, 1, 1, 1, 1, 1, 1, 1};
    static const int D9_2[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    static const int D9_4[8] = {1, 1, 0, 0, 1, 1, 0, 0};
    static const int D9_5[8] = {1, 1, 1, 1, 1, 1, 1, 0};
    static const int DA_5[8] = {0, 1, 0, 0, 0, 0, 0, 0};
    static const int DB_4[8] = {1, 1, 1, 1, 1, 0, 0, 0};
    static const int DE_3[8] = {0, 1, 0, 0, 0, 0, 0, 0};
    static const int DF_4[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    if (op == 0xD8) return TAM8;
    if (op == 0xD9) {
        if (reg == 2) return D9_2;
        if (reg == 4) return D9_4;
        if (reg == 5) return D9_5;
        return TAM8;
    }
    if (op == 0xDA) return reg == 5 ? DA_5 : TAM8;
    if (op == 0xDB) {
        if (reg == 4) return DB_4;
        return TAM8;
    }
    if (op == 0xDC) return TAM8;
    if (op == 0xDD) return TAM8;  // (0xDD,5) bellek-formu geçersiz; mod3 TAM8
    if (op == 0xDE) return reg == 3 ? DE_3 : TAM8;
    if (op == 0xDF) return reg == 4 ? DF_4 : TAM8;
    return nullptr;  // satır yok → tamamen geçersiz
}

const char* REG32_AD[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};

}  // namespace

Cozum coz_hizli(const uint8_t* buf, size_t n, size_t i, uint32_t adres) {
    Cozum z;
    if (i >= n) {
        z.boyut = 1;
        return z;
    }
    size_t j = i;
    bool pre66 = false, pre67 = false;
    while (j < n && on_ek_mi(buf[j])) {
        if (buf[j] == 0x66) pre66 = true;
        else if (buf[j] == 0x67) pre67 = true;
        ++j;
    }
    if (j >= n) {
        z.boyut = 1;
        return z;
    }
    uint8_t op = buf[j];
    ++j;

    int mod = -1, reg = -1, rm = -1;
    bool modrm_var = false;
    auto modrm_ilerle = [&](size_t& jj) -> bool {
        if (jj >= n) return false;
        uint8_t m = buf[jj];
        mod = m >> 6;
        reg = (m >> 3) & 7;
        rm = m & 7;
        modrm_var = true;
        ++jj;
        if (mod != 3) {
            if (pre67) {
                if (mod == 1) jj += 1;
                else if (mod == 2 || (mod == 0 && rm == 6)) jj += 2;
            } else {
                if (rm == 4) {
                    if (jj >= n) return true;
                    uint8_t sib = buf[jj];
                    ++jj;
                    if (mod == 0 && (sib & 7) == 5) jj += 4;
                }
                if (mod == 1) jj += 1;
                else if (mod == 2 || (mod == 0 && rm == 5)) jj += 4;
            }
        }
        return true;
    };

    if (op == 0x0F) {
        if (j >= n) {
            z.boyut = int(j + 1 - i);
            return z;
        }
        uint8_t op2 = buf[j];
        ++j;
        int sinif = TAB.S2[op2];
        if (sinif == 1 || sinif == 2) {
            if (!modrm_ilerle(j)) {
                z.boyut = int(j + 1 - i);
                return z;
            }
            if (sinif == 2) ++j;  // imm8
            // 0F-grup /reg doğrulaması
            if (op2 == 0xBA) {
                if (reg < 4) {
                    z.boyut = 1;
                    return z;
                }
            } else if (op2 == 0xC7) {
                // geçerli: (reg1, mod!=3) cmpxchg8b · (reg6/7, mod3) rdrand/rdseed
                bool junk = (reg != 1 && reg != 6 && reg != 7) ||
                            (reg == 1 && mod == 3) ||
                            ((reg == 6 || reg == 7) && mod != 3);
                if (junk) {
                    z.boyut = 1;
                    return z;
                }
            }
        } else if (sinif == 6) {
            size_t k = pre66 ? 2 : 4;
            if (j + k > n) {
                z.boyut = int(j + 1 - i);
                return z;
            }
            int64_t fark = 0;
            if (pre66) {
                int16_t x;
                memcpy(&x, buf + j, 2);
                fark = x;
            } else {
                int32_t x;
                memcpy(&x, buf + j, 4);
                fark = x;
            }
            j += k;
            z.boyut = int(j - i);
            if (op2 >= 0x80 && op2 < 0x90) {
                z.tur = 5;
                z.a = Op::reg(int((adres + uint32_t(z.boyut) + uint32_t(fark)) &
                                  0xFFFFFFFFu));
                z.b = Op::reg(op2 & 0xF);
                return z;
            }
            return z;
        }
        z.boyut = int(j - i);
        if (sinif == 0) {
            if (op2 >= 0xC8 && op2 <= 0xCF) {
                z.tur = 13;
                z.a = Op::reg(op2 & 7);
                z.b = Op::dizgi("bswap");
                return z;
            }
            return z;
        }
        if ((op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) &&
            modrm_var) {
            if (mod != 3 && (rm == 6 || rm == 7)) {
                z.tur = 1;
                z.a = Op::reg(reg);
                z.b = Op::reg(rm == 6 ? 0 : 1);
                return z;
            }
            return z;  // junk
        }
        if ((op2 == 0xA3 || op2 == 0xA5 || op2 == 0xAB || op2 == 0xAD ||
             op2 == 0xAF || op2 == 0xB0 || op2 == 0xB1 || op2 == 0xB3 ||
             op2 == 0xBB || op2 == 0xBC || op2 == 0xBD || op2 == 0xBA) &&
            mod == 3) {
            z.tur = 15;
            z.a = Op::reg(reg);
            z.b = Op::reg(rm);
            return z;
        }
        return z;
    }

    int sinif = TAB.S[op];
    if (sinif == 1 || sinif == 2 || sinif == 3) {
        if (!modrm_ilerle(j)) {
            z.boyut = int(j - i);
            if (z.boyut == 0) z.boyut = 1;
            return z;
        }
        if (op == 0xC6 || op == 0xC7 || op == 0xFE || op == 0xFF ||
            op == 0x8C || op == 0x8E || op == 0x8F) {
            if (!grup_gecerli(op, reg)) {
                z.boyut = 1;
                return z;
            }
            if (op == 0xFF && (reg == 3 || reg == 5) && mod == 3) {
                z.boyut = 1;
                return z;  // callf/jmpf bellek ister
            }
        }
        if ((op == 0xC4 || op == 0xC5) && mod == 3) {
            z.boyut = 1;
            return z;  // les/lds bellek ister
        }
        if (op >= 0xD8 && op <= 0xDF) {
            if (mod == 3) {
                const int* satir = fpu_mod3_satir(op, reg);
                if (!satir || !satir[rm]) {
                    z.boyut = 1;
                    return z;
                }
            } else if (fpu_mem_gecersiz(op, reg)) {
                z.boyut = 1;
                return z;
            }
        }
        if (op == 0x62) {
            z.boyut = 1;
            return z;  // BOUND — capstone 32-bit'te saymaz
        }
        if (sinif == 2) ++j;
        else if (sinif == 3) j += pre66 ? 2 : 4;
        else if ((op == 0xF6 || op == 0xF7) && (reg == 0 || reg == 1))
            j += (op == 0xF6) ? 1 : (pre66 ? 2 : 4);
    } else if (sinif == 4) {
        ++j;
    } else if (sinif == 5) {
        j += 2;
    } else if (sinif == 6) {
        j += pre66 ? 2 : 4;
    } else if (sinif == 7) {
        j += pre66 ? 2 : 4;
    } else if (sinif == 8) {
        j += 3;
    } else if (sinif == 9) {
        j += 6;
    }
    z.boyut = int(j - i);

    if (j > n) {  // V470 sınır dersi: ucu aşan talimat → 1-bayt skipdata
        z.boyut = 1;
        return z;
    }

    // --- anlamsal eşleme ---
    if (op == 0xC3) { z.tur = 6; return z; }
    if (op == 0xC2) { z.tur = 7; return z; }
    if (op == 0xCA || op == 0xCB || op == 0xCF) { z.tur = 8; return z; }
    if (op >= 0x50 && op < 0x58) {
        z.tur = 9; z.a = Op::reg(op - 0x50); return z;
    }
    if (op == 0x68 || op == 0x6A) { z.tur = 9; z.a = Op::dizgi("imm"); return z; }
    if (op == 0x9C) { z.tur = 9; z.a = Op::dizgi("fd"); return z; }
    if (op == 0xAD) { z.tur = 14; z.b = Op::reg(0); return z; }  // lodsd
    if (op == 0xAC) { z.tur = 14; z.b = Op::reg(1); return z; }  // lodsb
    if (op >= 0x58 && op < 0x60) {
        z.tur = 15; z.a = Op::reg(op - 0x58); z.b = Op::dizgi("pop"); return z;
    }
    if (op >= 0x40 && op < 0x48) {
        z.tur = 15; z.a = Op::reg(op - 0x40); z.b = Op::dizgi("inc"); return z;
    }
    if (op >= 0x48 && op < 0x50) {
        z.tur = 15; z.a = Op::reg(op - 0x48); z.b = Op::dizgi("dec"); return z;
    }
    if ((op == 0x8A || op == 0x8B) && modrm_var) {
        if (mod != 3 && (rm == 6 || rm == 7)) {
            int dst = (op == 0x8B) ? reg : (reg & 3);
            z.tur = 1; z.a = Op::reg(dst); z.b = Op::reg(rm == 6 ? 0 : 1);
            return z;
        }
        if (op == 0x8B && mod == 3) {
            z.tur = 13; z.a = Op::reg(reg); z.b = Op::reg(rm);
            return z;
        }
        return z;
    }
    if (op == 0x89 && mod == 3) {
        z.tur = 13; z.a = Op::reg(rm); z.b = Op::reg(reg); return z;
    }
    if ((op == 0x31 || op == 0x33) && mod == 3) {
        if (op == 0x33) { z.tur = 2; z.a = Op::reg(reg); z.b = Op::reg(rm); }
        else { z.tur = 2; z.a = Op::reg(rm); z.b = Op::reg(reg); }
        return z;
    }
    if ((op == 0x30 || op == 0x32) && mod == 3) {
        if (op == 0x32) { z.tur = 2; z.a = Op::reg(reg & 3); z.b = Op::reg(rm & 3); }
        else { z.tur = 2; z.a = Op::reg(rm & 3); z.b = Op::reg(reg & 3); }
        return z;
    }
    if ((op == 0x01 || op == 0x03) && mod == 3) {
        int dst = (op == 0x01) ? rm : reg;
        int src = (op == 0x01) ? reg : rm;
        if (dst == 5) { z.tur = 3; z.a = Op::reg(src); return z; }
        z.tur = 15; z.a = Op::reg(dst); z.b = Op::reg(src); return z;
    }
    if ((op == 0x00 || op == 0x02) && mod == 3) {
        int dst = (op == 0x00) ? (rm & 3) : (reg & 3);
        int src = (op == 0x00) ? (reg & 3) : (rm & 3);
        if (dst == 5) { z.tur = 3; z.a = Op::reg(src); return z; }
        z.tur = 15; z.a = Op::reg(dst); z.b = Op::reg(src); return z;
    }
    if ((op == 0x39 || op == 0x3B) && mod == 3) {
        if (op == 0x39) { z.tur = 11; z.a = Op::reg(rm); z.b = Op::reg(reg); }
        else { z.tur = 11; z.a = Op::reg(reg); z.b = Op::reg(rm); }
        return z;
    }
    if ((op == 0x38 || op == 0x3A) && mod == 3) {
        if (op == 0x38) { z.tur = 11; z.a = Op::reg(rm & 3); z.b = Op::reg(reg & 3); }
        else { z.tur = 11; z.a = Op::reg(reg & 3); z.b = Op::reg(rm & 3); }
        return z;
    }
    if (op == 0x83 && mod == 3) {
        if (reg == 7) { z.tur = 11; z.a = Op::reg(rm); z.b = Op::dizgi("imm"); }
        else { z.tur = 15; z.a = Op::reg(rm); z.b = Op::dizgi("imm"); }
        return z;
    }
    if (op == 0x81 && mod == 3) {
        z.tur = 15; z.a = Op::reg(rm); z.b = Op::dizgi("imm"); return z;
    }
    if (op == 0x3D) { z.tur = 11; z.a = Op::reg(0); z.b = Op::dizgi("imm"); return z; }
    if (op == 0x8D && modrm_var) {
        if (mod == 0 && rm == 5) {
            z.tur = 12; z.a = Op::reg(reg); z.b = Op::dizgi("disp32"); return z;
        }
        if (mod == 3) return z;  // lea reg,reg geçersiz → junk
        std::string mem = std::string("[") + REG32_AD[rm] + (mod == 0 ? "]" : "+d]");
        z.tur = 12; z.a = Op::reg(reg); z.b = Op::dizgi(std::move(mem));
        return z;
    }
    if (op == 0xE9) {
        size_t k = pre66 ? 2 : 4;
        if (j < k || j > n) return z;
        int64_t fark = 0;
        if (pre66) {
            int16_t x;
            memcpy(&x, buf + j - k, 2);
            fark = x;
        } else {
            int32_t x;
            memcpy(&x, buf + j - k, 4);
            fark = x;
        }
        z.tur = 4;
        z.a = Op::reg(int((adres + uint32_t(z.boyut) + uint32_t(fark)) & 0xFFFFFFFFu));
        return z;
    }
    if (op == 0xEB) {
        int fark = int(int8_t(buf[j - 1]));
        z.tur = 4;
        z.a = Op::reg(int((adres + uint32_t(z.boyut) + uint32_t(fark)) & 0xFFFFFFFFu));
        return z;
    }
    if (op >= 0x70 && op < 0x80) {
        int fark = int(int8_t(buf[j - 1]));
        z.tur = 5;
        z.a = Op::reg(int((adres + uint32_t(z.boyut) + uint32_t(fark)) & 0xFFFFFFFFu));
        z.b = Op::reg(op & 0xF);
        return z;
    }
    if (op == 0xFF && mod == 3 && reg == 4) {
        if (rm == 5) { z.tur = 10; return z; }   // jmp ebp
        z.tur = 16; z.a = Op::reg(rm); return z;  // jmp reg
    }
    if (op >= 0xB0 && op < 0xB8) {
        z.tur = 13; z.a = Op::reg(op - 0xB0); z.b = Op::dizgi("imm8"); return z;
    }
    if (op >= 0xB8 && op < 0xC0) {
        z.tur = 13; z.a = Op::reg(op - 0xB8); z.b = Op::dizgi("imm"); return z;
    }
    if (op == 0x05) {
        z.tur = 15; z.a = Op::reg(0); z.b = Op::dizgi("imm"); return z;
    }
    return z;  // 0 = diğer/junk
}

}  // namespace vmp::x86mini
