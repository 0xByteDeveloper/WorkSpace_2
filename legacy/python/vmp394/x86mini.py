"""x86mini — vmp394 tohum aşaması için sıfır bağımlılıklı x86-32 mini çözücü.

Yürüyüşün (Y158/Y161) ihtiyaç duyduğu anlamsal alt küme + TÜM alfabenin
doğru UZUNLUĞU (capstone skipdata hizası; bilinmeyen bayt = 1 bayt atla).

API:
  coz_hizli(buf, i, adres) -> (boyut, tur, a, b)
  coz(buf, i, adres)       -> Insn(adres, boyut, tur, a, b)

TÜR KODLARI (a/b anlamı):
  0  diğer/junk (a=b=None)
  1  yukleme   a=hedef-reg-idx(0-7, 32-bit baz) b=0=esi 1=edi   (disp serbest)
  2  xor       a=hedef-idx b=kaynak-idx (ebx-önce = evrim)
  3  add-ebp   a=kaynak-idx
  4  jmp-imm   a=MUTLAK hedef
  5  jcc       a=MUTLAK hedef
  6  ret-c3
  7  ret-c2 (ret imm16 — junk)
  8  retf/iret
  9  push      a=reg-idx (0-7) ya da 'imm'/'fd'
 10  jmp-ebp
 11  cmp       a,b = işlenenler (reg-idx / 'imm')
 12  lea       a=hedef-reg-idx b=bellek-dizgi ('[esp]'/'[esp+d]'/'[eax]'...)
 13  mov-reg   a=hedef-idx b=kaynak-idx veya 'imm'/'imm8'/'bswap'
 14  lods      b=0=lodsd(eax) 1=lodsb(al→eax)
 16  jmp-reg   a=kayıt-idx (yürüyüş durdurur)
 15  bilgi     a,b = serbest (add/sub reg çifti, ebp-imm vb.)
"""
REG32 = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
REG16 = ('ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di')
REG8 = ('al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh')
ON_EK = (0x66, 0x67, 0xF2, 0xF3, 0x64, 0x65, 0x26, 0x2E, 0x36, 0x3E)
# NOT: F0 (lock) ön-eki DEĞİL — capstone junk'ta F0'ı 1-bayt skipdata sayar;
# geçerli lock talimatlarında ise tek talimat çözer. F0'ı skipdata yapmak
# sınır-akışını aynı tutar (aday tespiti etkilenmez: F0 aday üretmez).

# --- uzunluk sınıfı tabloları ---------------------------------------------
# sinif: 0 = işlenensiz · 1 = ModRM · 2 = ModRM+imm8 · 3 = ModRM+imm16/32
#        4 = imm8 · 5 = imm16 · 6 = imm16/32(66'ya göre) · 7 = moffs16/32
#        8 = 3-bayt ekstra (enter) · 9 = 6-bayt ekstra (ptr16:32)
_S = [0] * 256
for _op in range(0x00, 0x40):                  # ALU bloğu
    if _op & 7 in (4,):
        _S[_op] = 4                            # AL/AX, imm8
    elif _op & 7 in (5,):
        _S[_op] = 6                            # AL/AX, imm16/32
    elif _op in (0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F,
                 0x37, 0x3F):
        _S[_op] = 0                            # push/pop seg, daa/das/aaa/aas
    else:
        _S[_op] = 1
for _op in (0x62, 0x63, 0x8C, 0x8D, 0x8E, 0x8F, 0xC4, 0xC5, 0xD0, 0xD1,
            0xD2, 0xD3, 0xFE, 0xFF, 0xF6, 0xF7):
    _S[_op] = 1
_S[0x69] = 3                                   # imul r,rm,imm16/32
_S[0x6B] = 2                                   # imul r,rm,imm8
_S[0xC0] = 2                                   # shift rm8, imm8
_S[0xC1] = 2                                   # shift rm32, imm8
for _op in range(0xD8, 0xE0):
    _S[_op] = 1                                # FPU
for _op in (0x80, 0x82, 0x83, 0xC6):           # grp1 rm8,imm8 · rm32,imm8 · mov rm8,imm8
    _S[_op] = 2
_S[0x81] = 3
_S[0xC7] = 3
for _op in (0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B):
    _S[_op] = 1
for _op in (0x6A, 0xA8, 0xCD, 0xD4, 0xD5, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4,
            0xE5, 0xE6, 0xE7, 0xEB, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75,
            0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F):
    _S[_op] = 4                                # imm8 / rel8
for _op in (0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7):
    _S[_op] = 4
for _op in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0x68, 0xA9,
            0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xE8, 0xE9):
    _S[_op] = 6
for _op in (0xA0, 0xA1, 0xA2, 0xA3):
    _S[_op] = 7
_S[0xC2] = 5
_S[0xCA] = 5
_S[0x9A] = 9
_S[0xEA] = 9
_S[0xC8] = 8                                   # enter imm16,imm8

# 0F iki-bayt — düzeltilmiş tablo (0x04-0x0B/0x30-0x38 işlenensiz/special;
# 0F 38/3A üç-bayt kaçış → 2-bayt junk say [parite: capstone 32-bit
# modunda bunları seyrek çözer; gerçek bölüm verisinde fark üretmez])
_S2 = [0] * 256
for _op in (0x00, 0x01, 0x02, 0x03, 0x0D, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x26, 0x27,
            0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x39, 0x3B,
            0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
            0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51,
            0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B,
            0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65,
            0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
            0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D,
            0x7E, 0x7F, 0xA3, 0xA5, 0xAB, 0xAD, 0xAF, 0xB0, 0xB1, 0xB2,
            0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xBA, 0xBB, 0xBC, 0xBD,
            0xBE, 0xBF, 0xC0, 0xC1, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4,
            0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE,
            0xDF, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8,
            0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF2,
            0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC,
            0xFD, 0xFE, 0xFF,
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
            0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F):
    _S2[_op] = 1
for _op in range(0x80, 0x90):                  # jcc rel16/32
    _S2[_op] = 6
for _op in (0xA4, 0xAC, 0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5, 0xC6,
            0xBA):
    _S2[_op] = 2                                # modrm + imm8 (0F BA=grp8 bt)

# grup opcode /reg geçerliliği (capstone uyumlu: geçersiz → 1-bayt skipdata)
_GRUP_GECERLI = {
    0xC6: (0,), 0xC7: (0,),                     # mov rm,imm yalnız /0
    0xFE: (0, 1),                               # inc/dec rm8
    0xFF: (0, 1, 2, 3, 4, 5, 6),                # inc/dec/call/callf/jmp/jmpf/push
    0x8C: (0, 1, 2, 3, 4, 5), 0x8E: (0, 1, 2, 3, 4, 5),   # seg kayıtları
    0x8F: (0,),                                # pop rm yalnız /0
}
# FPU BELLEK formlarında geçersiz (opcode, reg) — capstone 5.0.9'dan (V469-2):
_FPU_MEM_GECERSIZ = {(0xD9, 1), (0xDB, 4), (0xDB, 6), (0xDD, 5)}
_GRUP2_GECERLI = {
    0xBA: (4, 5, 6, 7),                         # bt/bts/btr/btc rm,imm8
    0xC7: (1, 6, 7),                            # cmpxchg8b · rdrand · rdseed
}

# FPU mod=3 geçerlilik (capstone 5.0.9 CS_MODE_32'den çıkarıldı — V469-2).
# Anahtar yoksa o (opcode, reg) satırının TAMAMI geçersiz.
_FPU_MOD3 = {
    (0xD8, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD8, 1): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD8, 2): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD8, 3): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD8, 4): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD8, 5): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD8, 6): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD8, 7): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD9, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD9, 1): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD9, 2): (1, 0, 0, 0, 0, 0, 0, 0),
    (0xD9, 3): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD9, 4): (1, 1, 0, 0, 1, 1, 0, 0),
    (0xD9, 5): (1, 1, 1, 1, 1, 1, 1, 0),
    (0xD9, 6): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xD9, 7): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDA, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDA, 1): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDA, 2): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDA, 3): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDA, 5): (0, 1, 0, 0, 0, 0, 0, 0),
    (0xDB, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDB, 1): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDB, 2): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDB, 3): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDB, 4): (1, 1, 1, 1, 1, 0, 0, 0),
    (0xDB, 5): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDB, 6): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDC, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDC, 1): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDC, 4): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDC, 5): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDC, 6): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDC, 7): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDD, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDD, 2): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDD, 3): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDD, 4): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDD, 5): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDE, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDE, 1): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDE, 3): (0, 1, 0, 0, 0, 0, 0, 0),
    (0xDE, 4): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDE, 5): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDE, 6): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDE, 7): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDF, 0): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDF, 4): (1, 0, 0, 0, 0, 0, 0, 0),
    (0xDF, 5): (1, 1, 1, 1, 1, 1, 1, 1),
    (0xDF, 6): (1, 1, 1, 1, 1, 1, 1, 1),
}


def coz_hizli(buf, i, adres):
    """buf[i:] başından bir talimat çöz → (boyut, tur, a, b)."""
    n = len(buf)
    if i >= n:
        return 1, 0, None, None
    j = i
    pre66 = pre67 = False
    while j < n and buf[j] in ON_EK:
        if buf[j] == 0x66:
            pre66 = True
        elif buf[j] == 0x67:
            pre67 = True
        j += 1
    if j >= n:
        return 1, 0, None, None
    op = buf[j]
    j += 1

    def _modrm_ilerle(j):
        """ModRM (+SIB+disp) çöz; j'yi ilerlet. 67 öneki → 16-bit adresleme:
        SIB yok; mod=0&rm=6 → disp16; mod=1 → disp8; mod=2 → disp16."""
        if j >= n:
            return None, None, None, j
        m = buf[j]
        mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
        j += 1
        if mod != 3:
            if pre67:
                if mod == 1:
                    j += 1
                elif mod == 2 or (mod == 0 and rm == 6):
                    j += 2
            else:
                if rm == 4:
                    if j >= n:
                        return mod, reg, rm, j
                    sib = buf[j]
                    j += 1
                    if mod == 0 and (sib & 7) == 5:
                        j += 4
                if mod == 1:
                    j += 1
                elif mod == 2 or (mod == 0 and rm == 5):
                    j += 4
        return mod, reg, rm, j

    if op == 0x0F:
        if j >= n:
            return j + 1 - i, 0, None, None
        op2 = buf[j]
        j += 1
        sinif = _S2[op2]
        if sinif == 0 and op2 not in _GRUP2_GECERLI and op2 != 0x0B:
            pass                                    # işlenensiz / bilinmeyen
        reg = rm = mod = None
        if sinif in (1, 2):
            mod, reg, rm, j = _modrm_ilerle(j)
            if sinif == 2:
                j += 1                          # imm8
            # 0F-grup /reg doğrulaması (capstone uyumlu)
            if op2 in _GRUP2_GECERLI and mod is not None:
                if reg not in _GRUP2_GECERLI[op2]:
                    return 1, 0, None, None
                if op2 == 0xC7:
                    if (reg == 1 and mod == 3) or (reg in (6, 7)
                                                    and mod != 3):
                        return 1, 0, None, None
        elif sinif == 6:
            k = 2 if pre66 else 4
            if j + k > n:
                return j + 1 - i, 0, None, None
            fark = int.from_bytes(buf[j:j + k], 'little', signed=True)
            j += k
            boyut = j - i
            if 0x80 <= op2 < 0x90:
                return boyut, 5, (adres + boyut + fark) & 0xffffffff, op2 & 0xF
            return boyut, 0, None, None
        boyut = j - i
        if sinif == 0:
            if 0xC8 <= op2 <= 0xCF:
                return boyut, 13, op2 & 7, 'bswap'
            return boyut, 0, None, None
        if op2 in (0xB6, 0xB7, 0xBE, 0xBF) and mod is not None:
            if mod != 3 and rm in (6, 7):
                return boyut, 1, reg, 0 if rm == 6 else 1
            return boyut, 0, None, None
        if op2 in (0xA3, 0xA5, 0xAB, 0xAD, 0xAF, 0xB0, 0xB1, 0xB3,
                   0xBB, 0xBC, 0xBD, 0xBA) and mod == 3:
            return boyut, 15, reg, rm
        return boyut, 0, None, None

    sinif = _S[op]
    reg = rm = mod = None
    if sinif in (1, 2, 3):
        mod, reg, rm, j = _modrm_ilerle(j)
        # grup /reg doğrulaması (capstone uyumlu: geçersiz → skipdata)
        if op in _GRUP_GECERLI and mod is not None:
            if reg not in _GRUP_GECERLI[op]:
                return 1, 0, None, None
            if op == 0xFF and reg in (3, 5) and mod == 3:
                return 1, 0, None, None    # callf/jmpf bellek ister
        if op in (0xC4, 0xC5) and mod == 3:
            return 1, 0, None, None        # les/lds bellek ister
        if 0xD8 <= op <= 0xDF:
            if mod == 3:
                satir = _FPU_MOD3.get((op, reg))
                if satir is None or not satir[rm]:
                    return 1, 0, None, None    # geçersiz FPU kayıt-kodlaması
            elif (op, reg) in _FPU_MEM_GECERSIZ:
                return 1, 0, None, None        # geçersiz FPU bellek-kodlaması
        if op == 0x62:
            return 1, 0, None, None            # BOUND — capstone 32-bit'te saymaz
        if sinif == 2:
            j += 1
        elif sinif == 3:
            j += 2 if pre66 else 4
        elif op in (0xF6, 0xF7) and reg in (0, 1):
            # test rm, imm — grp3 /0 (capstone /1'i de imm'li sayar)
            j += 1 if op == 0xF6 else (2 if pre66 else 4)
    elif sinif == 4:
        j += 1
    elif sinif == 5:
        j += 2
    elif sinif == 6:
        j += 2 if pre66 else 4
    elif sinif == 7:
        j += 2 if pre66 else 4
    elif sinif == 8:
        j += 3
    elif sinif == 9:
        j += 6
    boyut = j - i

    # V470 sınır dersi (karşı-üretim kapsülü Ayar E): işlenenleri bölüm
    # tamponunun UCUNU AŞAN talimat (ör. son baytta jcc disp8'i) anlamsal
    # eşlemede buf[j-1] ile IndexError üretiyordu — j>n → 1-bayt skipdata
    # (geçersiz-talimat kuralıyla uyumlu; süpürme her bölüm boyunda güvenli).
    if j > n:
        return 1, 0, None, None

    # --- anlamsal eşleme ---
    if op == 0xC3:
        return boyut, 6, None, None
    if op == 0xC2:
        return boyut, 7, None, None
    if op in (0xCA, 0xCB, 0xCF):
        return boyut, 8, None, None
    if 0x50 <= op < 0x58:
        return boyut, 9, op - 0x50, None
    if op in (0x68, 0x6A):
        return boyut, 9, 'imm', None
    if op == 0x9C:
        return boyut, 9, 'fd', None
    if op == 0xAD:
        return boyut, 14, 0, 0                    # lodsd → eax, [esi]
    if op == 0xAC:
        return boyut, 14, 0, 1                    # lodsb → al(eax), [esi]
    if 0x58 <= op < 0x60:
        return boyut, 15, op - 0x58, 'pop'
    if 0x40 <= op < 0x48:
        return boyut, 15, op - 0x40, 'inc'
    if 0x48 <= op < 0x50:
        return boyut, 15, op - 0x48, 'dec'
    if op in (0x8A, 0x8B) and mod is not None:
        if mod != 3 and rm in (6, 7):
            dst = reg if op == 0x8B else (reg & 3)
            return boyut, 1, dst, 0 if rm == 6 else 1
        if op == 0x8B and mod == 3:
            dst = reg if not pre66 else reg      # 16-bit de aynı idx
            return boyut, 13, dst, rm
        return boyut, 0, None, None
    if op == 0x89 and mod == 3:
        dst = rm if not pre66 else rm
        return boyut, 13, dst, reg
    if op in (0x31, 0x33) and mod == 3:
        if op == 0x33:                           # xor r, r/m → dst=reg src=rm
            return boyut, 2, reg, rm
        return boyut, 2, rm, reg                 # 31: xor r/m, r
    if op in (0x30, 0x32) and mod == 3:
        a, b = (reg & 3, rm & 3) if op == 0x32 else (rm & 3, reg & 3)
        return boyut, 2, a, b
    if op in (0x01, 0x03) and mod == 3:
        dst, src = (rm, reg) if op == 0x01 else (reg, rm)
        if dst == 5:
            return boyut, 3, src, None
        return boyut, 15, dst, src
    if op in (0x00, 0x02) and mod == 3:
        dst, src = (rm & 3, reg & 3) if op == 0x00 else (reg & 3, rm & 3)
        if dst == 5:
            return boyut, 3, src, None
        return boyut, 15, dst, src
    if op in (0x39, 0x3B) and mod == 3:
        a, b = (rm, reg) if op == 0x39 else (reg, rm)
        return boyut, 11, a, b
    if op in (0x38, 0x3A) and mod == 3:
        a, b = (rm & 3, reg & 3) if op == 0x38 else (reg & 3, rm & 3)
        return boyut, 11, a, b
    if op == 0x83 and mod == 3:
        if reg == 7:
            return boyut, 11, rm, 'imm'
        return boyut, 15, rm, 'imm'
    if op == 0x81 and mod == 3:
        return boyut, 15, rm, 'imm'
    if op == 0x3D:
        return boyut, 11, 0, 'imm'
    if op == 0x8D and mod is not None:
        if mod == 0 and rm == 5:
            mem = 'disp32'
        elif mod == 3:
            mem = None
        else:
            mem = f'[{REG32[rm]}]' if mod == 0 else f'[{REG32[rm]}+d]'
        return boyut, 12, reg, mem
    if op == 0xE9:
        k = 2 if pre66 else 4
        if j - k < i or j > n:
            return boyut, 0, None, None
        fark = int.from_bytes(buf[j - k:j], 'little', signed=True)
        return boyut, 4, (adres + boyut + fark) & 0xffffffff, None
    if op == 0xEB:
        fark = buf[j - 1] - 256 if buf[j - 1] > 127 else buf[j - 1]
        return boyut, 4, (adres + boyut + fark) & 0xffffffff, None
    if 0x70 <= op < 0x80:
        fark = buf[j - 1] - 256 if buf[j - 1] > 127 else buf[j - 1]
        return boyut, 5, (adres + boyut + fark) & 0xffffffff, op & 0xF
    if op == 0xFF and mod == 3 and reg == 4:
        if rm == 5:
            return boyut, 10, None, None         # jmp ebp
        return boyut, 16, rm, None               # jmp reg (yürüyüş durur)
    if 0xB0 <= op < 0xB8:
        return boyut, 13, op - 0xB0, 'imm8'
    if 0xB8 <= op < 0xC0:
        return boyut, 13, op - 0xB8, 'imm'
    if op == 0x05:
        return boyut, 15, 0, 'imm'
    return boyut, 0, None, None


class Insn:
    __slots__ = ('adres', 'boyut', 'tur', 'a', 'b')

    def __init__(self, adres, boyut, tur, a, b):
        self.adres = adres
        self.boyut = boyut
        self.tur = tur
        self.a = a
        self.b = b


def coz(buf, i, adres):
    boyut, tur, a, b = coz_hizli(buf, i, adres)
    return Insn(adres, boyut, tur, a, b)
