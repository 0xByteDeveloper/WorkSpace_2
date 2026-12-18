"""emulatu — H4: x86-32 alt-küme emülatörü (Aşama H adım-3 ikinci dilim).

Amaç (Y73 handler çözümünün referanssız karşılığı): VM girişstub'ını
GERÇEK yoldan yürütmek — decoy-yama (Ö56: `9c 81 44 24 04 imm32` dönüş
adresini yamar) ve mutasyon-junk'ı (Ö59: sabitler aritmetik zincirde,
`xchg esi,[esp+ebx+0x8e756a5e]` gibi görünen hatalı erişimler ebx+disp
mod-2^32 iptaliyle yığına düşer) DOĞAL takip edilir; doğrusal çözümleme
yanlış negatif üretir (V474-1/2 dersleri).

Tasarım (K11: sıfır bağımlılık):
  Bellek      : 4 KB sayfalı seyrek bellek — decode bölümleri VA'ya eşlenir
  Yazmaçlar   : eax..edi + eip + EFLAGS (CF PF AF ZF SF OF DF)
  Yürütme     : tam bayrak semantiği (inc/dec CF korur; 16-bit üst yarıyı
                korur; shift sayısı &31; imul taşması CF=OF=1)
  Leke (taint): dönüş adresinden türeyen değerler izlenir → kimlik sabiti
                adayı (aritmetik zincir çıktısı, Ö59 kapanışı)
  Durma       : dolaylı call/jmp (VIP/aday), .text'e dönüş, hata, bütçe

Kanıt zinciri: Ö56-Ö60 (V474) + Y34-Y35 (VIP=RETADDR) + Y73 (VIP serimi)
· doc/BL_07 §4d · scripts/v475_2..5
"""
import struct

# --- bayrak konumları -------------------------------------------------------
CF, PF, AF, ZF, SF, DF, OF = 0, 2, 4, 6, 7, 10, 11
_PARITE = [bin(i).count('1') % 2 == 0 for i in range(256)]

REG32 = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
REG8 = ('al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh')
JCC = ('o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a',
       's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g')


class EmulasyonHata(Exception):
    """Yürütme hatası — durma nedeniyle birlikte yükselir."""


class DalBelirsiz(Exception):
    """Koşullu dal belirsiz girdiye dayanıyor — ÇATAL sinyali (H4).

    hedef: dal alınırsa eip; sonraki: alınmazsa eip. İki devam da geçerli.
    """

    def __init__(self, hedef, sonraki):
        super().__init__(f'dal-belirsiz: {hedef:#x} / {sonraki:#x}')
        self.hedef, self.sonraki = hedef, sonraki


class Bellek:
    """4 KB sayfalı seyrek bellek (salt okunur girdi + yazılabilir yığın)."""

    BOYUT = 4096

    def __init__(self):
        self.sayfalar = {}

    def ata(self, va, veri):
        veri = bytes(veri)
        bas = va & ~0xFFF
        son = (va + len(veri) + 0xFFF) & ~0xFFF
        for p in range(bas, son, self.BOYUT):
            sayfa = self.sayfalar.setdefault(p, bytearray(self.BOYUT))
        o = va - bas
        # sayfa-sınır aşan yazılar için bayt-bayt (basit ve doğru)
        for i, b in enumerate(veri):
            self.sayfalar[bas + ((o + i) & ~0xFFF)][(o + i) & 0xFFF] = b

    yumusak = False   # True: haritalanmamış erişim sıfır sayfa açar

    def __init__(self):
        self.sayfalar = {}
        self.rastgele_sayfalar = []       # yumuşak açılan sayfalar (iz)
        self.rastgele_anahtarlar = set()  # yumuşak sayfa VA tabanları
        self.gunluk = None                # [(sayfa_anahtarı, ofset, eski)]

    def _sayfa(self, va):
        p = va & ~0xFFF
        s = self.sayfalar.get(p)
        if s is None:
            if self.yumusak:
                s = self.sayfalar[p] = bytearray(0x1000)
                self.rastgele_sayfalar.append(s)
                self.rastgele_anahtarlar.add(p)
            else:
                raise EmulasyonHata(
                    f'haritalanmamış bellek 0x{va & 0xFFFFFFFF:08x}')
        return s, va & 0xFFF

    def yaz8(self, va, v):
        va &= 0xFFFFFFFF
        if va < 0x10000:
            raise EmulasyonHata(f'null-yakını yazma 0x{va:08x}')
        s, o = self._sayfa(va)
        if self.gunluk is not None:
            self.gunluk.append((id(s), o, s[o], s))
        s[o] = v & 0xFF

    def gunluk_geri_sar(self, uzunluk):
        while len(self.gunluk) > uzunluk:
            _anahtar, ofset, eski, sayfa = self.gunluk.pop()
            sayfa[ofset] = eski

    def rastgele_doldur(self, rng):
        """Yumuşak açılan sayfaları rastgele içerikle doldur (Ö59:
        çalışma-zamanı tablo okumaları statikte sıfır — koşu-koşu
        değişkenlik gerçek-yolu uzlaşımla ayırır)."""
        for s in self.rastgele_sayfalar:
            for i in range(0, 0x1000, 4):
                v = rng.getrandbits(32)
                s[i] = v & 0xFF
                s[i+1] = (v >> 8) & 0xFF
                s[i+2] = (v >> 16) & 0xFF
                s[i+3] = (v >> 24) & 0xFF

    def oku8(self, va):
        va &= 0xFFFFFFFF
        if va < 0x10000:
            raise EmulasyonHata(f'null-yakını okuma 0x{va:08x}')
        s, o = self._sayfa(va)
        return s[o]

    def oku16(self, va):
        va &= 0xFFFFFFFF
        s, o = self._sayfa(va)
        if o <= 0xFFE:
            return s[o] | (s[o + 1] << 8)
        return self.oku8(va) | (self.oku8(va + 1) << 8)

    def oku32(self, va):
        va &= 0xFFFFFFFF
        s, o = self._sayfa(va)
        if o <= 0xFFC:
            return (s[o] | (s[o + 1] << 8) | (s[o + 2] << 16)
                    | (s[o + 3] << 24))
        return (self.oku8(va) | (self.oku8(va + 1) << 8)
                | (self.oku8(va + 2) << 16) | (self.oku8(va + 3) << 24))

    def oku_blob(self, va, n):
        """n baytlık blok oku (talimat getirme — tek sayfada ortak durum)."""
        va &= 0xFFFFFFFF
        s, o = self._sayfa(va)
        if o + n <= 0x1000:
            return bytes(s[o:o + n])
        return bytes(self.oku8(va + k) for k in range(n))

    def yaz16(self, va, v):
        self.yaz8(va, v)
        self.yaz8(va + 1, v >> 8)

    def yaz32(self, va, v):
        for k in range(4):
            self.yaz8(va + k, (v >> (8 * k)) & 0xFF)


class Emulator:
    """x86-32 alt-küme yürütücüsü — mutasyon alfabesini tam sadakatle koşar."""

    def __init__(self, bellek, giris_va, donus_va, yigin_va=0x00190000,
                 guvenli_va=0x00210000, butce=60000, arguman=None):
        self.b = bellek
        self.r = [0] * 8                      # eax..edi
        self.eip = giris_va
        self.fl = {CF: 0, PF: 0, AF: 0, ZF: 0, SF: 0, DF: 0, OF: 0}
        self.butce = butce
        self.iz = []                          # (eip, op_adı, hedef, leke)
        self.dallar = []                      # alınan dal hedefleri
        self.adim_sayisi = 0
        self.durum = None                     # durma nedeni
        self.hata = None
        self.vip_aday = None
        self.vip_slot = None
        self.vip_belirsiz = None
        self.vip_leke = 0
        self.donus_leke = 0
        self.sabit_tohumlari = []         # (eip, imm32, yazmaç) — Ö59
        self._ylk = {}                        # yığın leke izi (adres→leke)
        # yığın + güvenli sayfa kurulumu (Y34 K-zinciri ilkesi: gerçekçi ortam)
        for p in range(yigin_va, yigin_va + 0x20000, 0x1000):
            bellek.sayfalar.setdefault(p, bytearray(0x1000))
        for p in range(guvenli_va, guvenli_va + 0x10000, 0x1000):
            bellek.sayfalar.setdefault(p, bytearray(0x1000))
        self.r[4] = yigin_va + 0x18000        # esp
        self.donus_va = donus_va
        if arguman is not None:               # trampoline 'push reg' argümanı
            self.push32(arguman)
            self._push_leke(self.r[4], 0)
        self.push32(donus_va)
        # dönüş adresinin lekesi: tam (32 bit) — kimlik zinciri tohumu
        self._push_leke(self.r[4], 0xFFFFFFFF)
        # yazmaç lekeleri: dönüş adresinden türeyen değerler izlenir
        self.leke = [0] * 8
        # belirsizlik (H4): çağıran yazmaçları/argüman/çalışma-zamanı sıfır
        # okumaları — gerçek değerleri statikte bilinmez
        self.belirsiz = [1] * 8
        self.fl_belirsiz = {CF: 0, PF: 0, AF: 0, ZF: 0, SF: 0, DF: 0, OF: 0}
        self.guvenli_va = guvenli_va
        self.kod_alani = None             # (lo, hi) — ret-devam uzayı
        self.yuk_kaynak = [None] * 8      # yazmaç ← son bellek yükleme VA'sı
        self._tampon = b'\x00' * 16       # talimat getirme tamponu
        self.catal_modu = False            # H4: belirsiz dalda çatal sinyali
        # çağıran yazmaçları: güvenli sayfayı gösteren zararsız değerler
        for i in (0, 1, 2, 3, 5, 6, 7):
            self.r[i] = guvenli_va

    # --- yığın ---------------------------------------------------------------
    def push32(self, v):
        self.r[4] = (self.r[4] - 4) & 0xFFFFFFFF
        self.b.yaz32(self.r[4], v)

    def pop32(self):
        v = self.b.oku32(self.r[4])
        self.r[4] = (self.r[4] + 4) & 0xFFFFFFFF
        return v
    def push16(self, v):
        self.r[4] = (self.r[4] - 2) & 0xFFFFFFFF
        self.b.yaz16(self.r[4], v)

    def pop16(self):
        v = self.b.oku16(self.r[4])
        self.r[4] = (self.r[4] + 2) & 0xFFFFFFFF
        return v

    # --- bayrak yardımcıları -------------------------------------------------
    def _mantik_bayrak(self, sonuc, maske):
        sonuc &= maske
        self.fl[ZF] = 1 if sonuc == 0 else 0
        self.fl[SF] = (sonuc >> (maske.bit_length() - 1)) & 1
        self.fl[PF] = 1 if _PARITE[sonuc & 0xFF] else 0
        self._bayrak_belirsiz_guncelle()

    girdi_belirsiz = (0, 0)      # alt sınıf dolgu (H4: belirsizlik akışı)

    def _toplama_bayrak(self, a, b, tasan, maske):
        sonuc = (a + b + tasan) & maske
        isaret = maske.bit_length() - 1
        self.fl[CF] = 1 if (a + b + tasan) > maske else 0
        self.fl[OF] = (((~(a ^ b)) & (a ^ sonuc)) >> isaret) & 1
        self.fl[AF] = ((a ^ b ^ sonuc) >> 4) & 1
        self._mantik_bayrak(sonuc, maske)
        self._bayrak_belirsiz_guncelle()
        return sonuc

    def _cikarma_bayrak(self, a, b, borc, maske):
        sonuc = (a - b - borc) & maske
        isaret = maske.bit_length() - 1
        self.fl[CF] = 1 if a < (b + borc) else 0
        self.fl[OF] = (((a ^ b) & (a ^ sonuc)) >> isaret) & 1
        self.fl[AF] = ((a ^ b ^ sonuc) >> 4) & 1
        self._mantik_bayrak(sonuc, maske)
        self._bayrak_belirsiz_guncelle()
        return sonuc

    def _bayrak_belirsiz_guncelle(self):
        b = self.girdi_belirsiz
        belirsiz = b[0] | b[1]
        for f in (CF, PF, AF, ZF, SF, OF):
            if belirsiz:
                self.fl_belirsiz[f] = 1

    def _sart(self, kod):
        f = self.fl
        return (
            f[OF], not f[OF], f[CF], not f[CF], f[ZF], not f[ZF],
            f[CF] or f[ZF], not (f[CF] or f[ZF]), f[SF], not f[SF],
            f[PF], not f[PF],
            f[SF] != f[OF], f[SF] == f[OF],
            f[ZF] or (f[SF] != f[OF]), not f[ZF] and f[SF] == f[OF],
        )[kod]

    # --- modrm/sib çözümleme -------------------------------------------------
    def _bayt(self, of):
        return self._tampon[of] if of < len(self._tampon) \
            else self.b.oku8(self.eip + of)

    def _modrm(self, i):
        """i: eip'e göre bayt konumu. Dönüş: (sonraki_i, reg, rm) — rm
        int ise yazmaç indeksi, değilse ('m', va) bellek işleneni."""
        modrm = self._bayt(i)
        i += 1
        reg = (modrm >> 3) & 7
        mod = modrm >> 6
        rm = modrm & 7
        if mod == 3:
            return i, reg, rm
        if mod == 0 and rm == 5:
            va = (self._bayt(i) | (self._bayt(i + 1) << 8)
                  | (self._bayt(i + 2) << 16) | (self._bayt(i + 3) << 24))
            return i + 4, reg, ('m', va)
        if rm == 4:                                    # SIB
            sib = self._bayt(i)
            i += 1
            olcek = 1 << (sib >> 6)
            indeks = (sib >> 3) & 7
            taban = sib & 7
            if taban == 5 and mod == 0:
                baz = 0
            else:
                baz = self.r[taban]
            of = baz + ((self.r[indeks] if indeks != 4 else 0) * olcek)
        else:
            of = self.r[rm]
        if mod == 1:
            d = self._bayt(i)
            of += d - 256 if d >= 128 else d
            i += 1
        elif mod == 2:
            of += (self._bayt(i) | (self._bayt(i + 1) << 8)
                   | (self._bayt(i + 2) << 16) | (self._bayt(i + 3) << 24))
            i += 4
        return i, reg, ('m', of & 0xFFFFFFFF)

    def _yazmac_oku(self, idx, boy):
        if boy == 32:
            return self.r[idx]
        if boy == 16:
            return self.r[idx] & 0xFFFF
        return (self.r[idx & 3] >> (8 if idx & 4 else 0)) & 0xFF

    def _yazmac_yaz(self, idx, v, boy, leke=None):
        if boy == 32:
            self.r[idx] = v & 0xFFFFFFFF
        elif boy == 16:
            self.r[idx] = (self.r[idx] & 0xFFFF0000) | (v & 0xFFFF)
        else:
            mevcut = self.r[idx & 3]
            kaydir = 8 if idx & 4 else 0
            self.r[idx & 3] = (mevcut & ~(0xFF << kaydir)) | ((v & 0xFF) << kaydir)
        if leke is not None:
            if boy == 32:
                self.leke[idx] = leke
            else:
                self.leke[idx] |= leke

    def _isle_oku(self, rm, boy):
        if isinstance(rm, int):
            return self._yazmac_oku(rm, boy)
        return self.b.oku32(rm[1]) if boy == 32 else (
            self.b.oku16(rm[1]) if boy == 16 else self.b.oku8(rm[1]))

    def _isle_yaz(self, rm, v, boy, leke=None):
        if isinstance(rm, int):
            self._yazmac_yaz(rm, v, boy, leke)
        else:
            if boy == 32:
                self.b.yaz32(rm[1], v)
            elif boy == 16:
                self.b.yaz16(rm[1], v)
            else:
                self.b.yaz8(rm[1], v)
            # bellek lekesi: dönüş adresi yığın yuvalarında yaşar (Ö56/Ö59 —
            # xchg esi,[esp+0x10] argüman yuvasına DEPOLEAR; H4 ölçümü)
            self._ylk[rm[1] & ~3] = leke if leke else self._ylk.get(
                rm[1] & ~3, 0) if leke is None else 0

    def _isle_leke(self, rm):
        """İşlenenin leke değeri (yazmaç → self.leke; bellek → yuva)."""
        if isinstance(rm, int):
            return self.leke[rm]
        return self._ylk.get(rm[1] & ~3, 0)

    def _isle_belirsiz_yaz(self, rm, boy=32):
        """Bellek hedefli ALU sonucunun belirsizliği — bellek izini
        güncellemek yerine işaretleme yapmayız (girişimci çözüm: bellek
        belirsizliği okuma anında yeniden hesaplanır)."""
        return

    def _isle_belirsiz(self, rm, deger=None):
        """İşlenen belirsizliği: yazmaç → self.belirsiz; bellek →
        yumuşak sayfa ya da sıfır-değer yükü (çalışma-zamanı tablo
        yuvası statikte sıfırdır — Ö57 decode .idata dersi)."""
        if isinstance(rm, int):
            return self.belirsiz[rm]
        if deger is None:
            deger = self._isle_oku(rm, 32)
        if deger == 0 or (rm[1] & ~0xFFF) in self.b.rastgele_anahtarlar:
            return 1
        return 0

    # --- ALU yardımcıları (boyut parametreli) --------------------------------
    def _alu(self, op, a, b, boy, ba=None, bb=None):
        if ba is not None:
            self.girdi_belirsiz = (ba, bb if bb is not None else 0)
        maske = (1 << boy) - 1
        if op == 0:      # add
            r = self._toplama_bayrak(a, b, 0, maske)
        elif op == 1:    # or
            r = a | b
            self.fl[CF] = self.fl[OF] = self.fl[AF] = 0
            self._mantik_bayrak(r, maske)
        elif op == 2:    # adc
            r = self._toplama_bayrak(a, b, self.fl[CF], maske)
        elif op == 3:    # sbb
            r = self._cikarma_bayrak(a, b, self.fl[CF], maske)
        elif op == 4:    # and
            r = a & b
            self.fl[CF] = self.fl[OF] = self.fl[AF] = 0
            self._mantik_bayrak(r, maske)
        elif op == 5:    # sub
            r = self._cikarma_bayrak(a, b, 0, maske)
        elif op == 6:    # xor
            r = a ^ b
            self.fl[CF] = self.fl[OF] = self.fl[AF] = 0
            self._mantik_bayrak(r, maske)
        else:            # cmp (7)
            r = self._cikarma_bayrak(a, b, 0, maske)
        return r & maske

    def _kaydir(self, op, v, sayi, boy):
        """grp2: op 0=rol 1=ror 2=rcl 3=rcr 4=shl 5=shr 6=sal 7=sar."""
        maske = (1 << boy) - 1
        v &= maske
        if op in (0, 1, 2, 3):                       # döndürmeler
            genislik = boy + (1 if op in (2, 3) else 0)
            sayi %= genislik
            if sayi == 0:
                self.fl[OF] = 0
                return v
            if op == 0:                              # rol
                r = ((v << sayi) | (v >> (boy - sayi))) & maske
                self.fl[CF] = r & 1
                self.fl[OF] = ((r >> (boy - 1)) & 1) ^ self.fl[CF]
            elif op == 1:                            # ror
                r = ((v >> sayi) | (v << (boy - sayi))) & maske
                self.fl[CF] = (r >> (boy - 1)) & 1
                self.fl[OF] = ((r >> (boy - 1)) ^ (r >> (boy - 2))) & 1
            else:                                    # rcl/rcr
                cf = self.fl[CF]
                tum = (v | (cf << boy))               # boy+1 bit
                if op == 2:
                    r = ((tum << sayi) | (tum >> (genislik - sayi))) & maske
                    self.fl[CF] = (tum >> (genislik - sayi)) & 1
                else:
                    r = ((tum >> sayi) | (tum << (genislik - sayi))) & maske
                    self.fl[CF] = (tum >> (sayi - 1)) & 1 if sayi else cf
                self.fl[OF] = ((r >> (boy - 1)) & 1) ^ self.fl[CF]
            return r
        sayi &= 31
        if sayi == 0:
            return v
        isaret = (v >> (boy - 1)) & 1
        if op in (4, 6):                             # shl/sal
            r = (v << sayi) & maske
            self.fl[CF] = ((v >> (boy - sayi)) & 1) if sayi <= boy else 0
            self.fl[OF] = (((r >> (boy - 1)) & 1) ^ self.fl[CF])
        elif op == 5:                                # shr
            r = v >> sayi
            self.fl[CF] = (v >> (sayi - 1)) & 1
            self.fl[OF] = isaret
        else:                                        # sar
            s = v - (isaret << boy)                   # işaretli
            r = (s >> sayi) & maske
            self.fl[CF] = (s >> (sayi - 1)) & 1
            self.fl[OF] = 0
        self._mantik_bayrak(r, maske)
        return r

    def _imm(self, i, boy):
        if boy == 32:
            v = (self._bayt(i) | (self._bayt(i + 1) << 8)
                 | (self._bayt(i + 2) << 16) | (self._bayt(i + 3) << 24))
            return i + 4, v
        if boy == 16:
            return i + 2, self._bayt(i) | (self._bayt(i + 1) << 8)
        return i + 1, self._bayt(i)

    def _imm_isaretli(self, i, boy):
        i, v = self._imm(i, boy)
        yari = 1 << (boy - 1)
        return i, (v - (1 << boy)) if v >= yari else v

    def _rel(self, i, boy, sonraki):
        i, d = self._imm_isaretli(i, boy)
        return i, (self.eip + sonraki + d) & 0xFFFFFFFF

    # --- yığın lekesi ---------------------------------------------------------
    def _push_leke(self, va, lk):
        self._ylk[va & ~3] = lk

    def _pop_leke(self, va):
        return self._ylk.pop(va & ~3, 0)

    # --- tek adım -------------------------------------------------------------
    def adim(self):
        """Bir talimat çöz ve yürüt. Dönüş: (ad, hedef|None)."""
        self.adim_sayisi += 1
        if self.adim_sayisi > self.butce:
            self.durum = 'butce'
            raise EmulasyonHata('talimat bütçesi aşıldı')
        self._tampon = self.b.oku_blob(self.eip, 16)
        op = self._tampon[0]
        boy = 32
        i = 1
        # önekler
        while True:
            if op == 0x66:
                boy = 16
            elif op in (0x26, 0x2E, 0x36, 0x3E, 0xF0):
                pass                                   # bölüm/kilitle — yoksay
            elif op in (0x64, 0x65, 0x67):
                raise EmulasyonHata(
                    f'segment/adres öneki 0x{op:02x} — destek dışı')
            else:
                break
            op = self._bayt(i)
            i += 1
        ad = f'{op:02x}'
        hedef = None

        # --- 0F iki-bayt -----------------------------------------------------
        if op == 0x0F:
            op2 = self._bayt(i)
            i += 1
            ad = f'0f{op2:02x}'
            if 0x80 <= op2 <= 0x8F:                    # jcc rel16/32
                rel_boy = 4 if boy == 32 else 2
                i, hedef = self._rel(i, boy, i + rel_boy)
                self._dal_denetle(op2 & 15, hedef, i)
                if self._sart(op2 & 15):
                    self.dallar.append(hedef)
                    self.eip = hedef
                    return ad, hedef
                self.eip += i
                return ad, None
            if 0x90 <= op2 <= 0x9F:                    # setcc rm8
                i, _reg, rm = self._modrm(i)
                self._isle_yaz(rm, 1 if self._sart(op2 & 15) else 0, 8)
            elif 0x40 <= op2 <= 0x4F:                  # cmovcc
                i, reg, rm = self._modrm(i)
                kosul_belirsiz = any(self.fl_belirsiz[f]
                                     for f in self._KOSUL_BAYRAK[op2 & 15])
                if self._sart(op2 & 15):
                    lk = self._isle_leke(rm)
                    self._yazmac_yaz(reg, self._isle_oku(rm, boy), boy, lk)
                    if isinstance(rm, int):
                        self.belirsiz[reg] = (self.belirsiz[rm]
                                              | kosul_belirsiz)
                    else:
                        self.belirsiz[reg] = kosul_belirsiz
            elif op2 == 0xAF:                          # imul r,rm
                i, reg, rm = self._modrm(i)
                a, b_ = self._yazmac_oku(reg, boy), self._isle_oku(rm, boy)
                tam = _isaretli(a, boy) * _isaretli(b_, boy)
                r = tam & ((1 << boy) - 1)
                tasan = (tam < -(1 << (boy - 1))
                         or tam >= (1 << (boy - 1)))
                self.fl[CF] = self.fl[OF] = 1 if tasan else 0
                self._yazmac_yaz(reg, r, boy,
                                 self.leke[reg] | self._isle_leke(rm))
            elif op2 in (0xB6, 0xBE, 0xB7, 0xBF):      # movzx/movsx
                i, reg, rm = self._modrm(i)
                kaynak_boy = 8 if op2 in (0xB6, 0xBE) else 16
                v = self._isle_oku(rm, kaynak_boy)
                if op2 in (0xBE, 0xBF):                # işaret-uzat
                    yari = 1 << (kaynak_boy - 1)
                    if v >= yari:
                        v -= (1 << kaynak_boy)
                self._yazmac_yaz(reg, v & 0xFFFFFFFF, boy,
                                 self._isle_leke(rm))
            elif op2 in (0xC0, 0xC1):                  # xadd rm8/r32, r
                i, reg, rm = self._modrm(i)
                b_boy = 8 if op2 == 0xC0 else boy
                a = self._isle_oku(rm, b_boy)
                b_ = self._yazmac_oku(reg, b_boy)
                r = self._alu(0, a, b_, b_boy)
                lk = self._isle_leke(rm) | self.leke[reg]
                self._isle_yaz(rm, r, b_boy)
                self._yazmac_yaz(reg, a, b_boy, lk)
            elif op2 == 0xB0 or op2 == 0xB1:           # cmpxchg
                i, reg, rm = self._modrm(i)
                b_boy = 8 if op2 == 0xB0 else boy
                akum = self._yazmac_oku(0, b_boy)
                a = self._isle_oku(rm, b_boy)
                self._alu(7, akum, a, b_boy)           # cmp akum, rm
                if self.fl[ZF]:
                    self._isle_yaz(rm, self._yazmac_oku(reg, b_boy), b_boy)
                else:
                    self._yazmac_yaz(0, a, b_boy, self._isle_leke(rm))
            elif op2 == 0xA3 or op2 in (0xAB, 0xB3, 0xBB):   # bt/bts/btr/btc
                i, reg, rm = self._modrm(i)
                if isinstance(rm, int):
                    bit = self._yazmac_oku(reg, boy) & 31
                    v = self._yazmac_oku(rm, boy)
                    self.fl[CF] = (v >> bit) & 1
                    if op2 == 0xAB:
                        v |= (1 << bit)
                    elif op2 == 0xB3:
                        v &= ~(1 << bit)
                    elif op2 == 0xBB:
                        v ^= (1 << bit)
                    self._yazmac_yaz(rm, v & 0xFFFFFFFF, boy, self.leke[rm])
                else:
                    bit = self._yazmac_oku(reg, boy)
                    va = (rm[1] + 4 * (bit // 32)) & 0xFFFFFFFF
                    v = self.b.oku32(va)
                    self.fl[CF] = (v >> (bit % 32)) & 1
                    if op2 == 0xAB:
                        self.b.yaz32(va, v | (1 << (bit % 32)))
                    elif op2 == 0xB3:
                        self.b.yaz32(va, v & ~(1 << (bit % 32)))
                    elif op2 == 0xBB:
                        self.b.yaz32(va, v ^ (1 << (bit % 32)))
            elif op2 == 0xBA:                          # grp8 bt rm,imm8
                i, _reg, rm = self._modrm(i)
                bit = self._bayt(i)
                i += 1
                v = self._isle_oku(rm, boy)
                self.fl[CF] = (v >> (bit & 31)) & 1
                if _reg == 5:                          # bts
                    self._isle_yaz(rm, v | (1 << (bit & 31)), boy)
                elif _reg == 6:                        # btr
                    self._isle_yaz(rm, v & ~(1 << (bit & 31)), boy)
                elif _reg == 7:                        # btc
                    self._isle_yaz(rm, v ^ (1 << (bit & 31)), boy)
            elif 0xC8 <= op2 <= 0xCF:                  # bswap
                ridx = op2 & 7
                v = self.r[ridx]
                self.r[ridx] = ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) \
                    | ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF)
            elif op2 in (0xA0, 0xA1, 0xA8, 0xA9):      # fs/gs push/pop
                raise EmulasyonHata(f'fs/gs talimatı 0f{op2:02x}')
            elif op2 == 0x0B:                          # ud2
                raise EmulasyonHata('ud2')
            else:
                raise EmulasyonHata(f'bilinmeyen 0f {op2:02x}')
            self.eip += i
            return ad, hedef

        # --- tek-bayt opcode'lar ---------------------------------------------
        if 0x00 <= op <= 0x3F and (op & 7) < 6 and op not in (
                0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F,
                0x37, 0x3F):
            tur = op >> 3                              # ALU işlemi 0..7
            alt = op & 7
            if alt in (0, 1):                          # r/m, r
                i, reg, rm = self._modrm(i)
                b_boy = 8 if (alt == 0 and boy == 32) else boy
                lk = self._isle_leke(rm) | self.leke[reg]
                # xor/sub reg,kendisi → sonuç kesin 0 → leke sıfırlanır
                if (tur in (5, 6) and isinstance(rm, int) and rm == reg):
                    lk = 0
                va, vb = self._isle_oku(rm, b_boy), self._yazmac_oku(reg, b_boy)
                ba, bb = self._isle_belirsiz(rm, va), self.belirsiz[reg]
                r = self._alu(tur, va, vb, b_boy, ba, bb)
                if tur != 7:
                    self._isle_yaz(rm, r, b_boy, lk)
                    self._isle_belirsiz_yaz(rm, b_boy)
            elif alt in (2, 3):                        # r, r/m
                i, reg, rm = self._modrm(i)
                b_boy = 8 if (alt == 2 and boy == 32) else boy
                lk = self.leke[reg] | self._isle_leke(rm)
                if (tur in (5, 6) and isinstance(rm, int) and rm == reg):
                    lk = 0
                va, vb = self._yazmac_oku(reg, b_boy), self._isle_oku(rm, b_boy)
                ba, bb = self.belirsiz[reg], self._isle_belirsiz(rm, vb)
                r = self._alu(tur, va, vb, b_boy, ba, bb)
                if tur != 7:
                    self._yazmac_yaz(reg, r, b_boy, lk)
                    if isinstance(rm, int):
                        self.belirsiz[reg] = (0 if ba == 0 and bb == 0
                                              else (ba | bb))
                    else:
                        self.belirsiz[reg] = ba | bb
            elif alt == 4:                             # AL, imm8
                i, imm = self._imm(i, 8)
                r = self._alu(tur, self._yazmac_oku(0, 8), imm, 8,
                              self.belirsiz[0], 0)
                if tur != 7:
                    self._yazmac_yaz(0, r, 8, self.leke[0])
            else:                                      # eAX, imm (5)
                i, imm = self._imm(i, boy)
                r = self._alu(tur, self._yazmac_oku(0, boy), imm, boy,
                              self.belirsiz[0], 0)
                if tur != 7:
                    self._yazmac_yaz(0, r, boy, self.leke[0])
        elif op in (0x06, 0x0E, 0x16, 0x1E):           # push seg
            raise EmulasyonHata(f'push seg 0x{op:02x}')
        elif op in (0x07, 0x17, 0x1F):                 # pop seg (priv.)
            raise EmulasyonHata(f'pop seg 0x{op:02x}')
        elif op in (0x27, 0x2F, 0x37, 0x3F):           # daa/das/aaa/aas
            raise EmulasyonHata(f'bcd 0x{op:02x}')
        elif 0x40 <= op <= 0x47:                       # inc r32 (CF korunur)
            ridx = op & 7
            eski_cf = self.fl[CF]
            v = self._alu(0, self.r[ridx], 1, boy,
                          self.belirsiz[ridx], 0)
            self.r[ridx] = v & 0xFFFFFFFF
            self.fl[CF] = eski_cf
        elif 0x48 <= op <= 0x4F:                       # dec r32 (CF korunur)
            ridx = op & 7
            eski_cf = self.fl[CF]
            v = self._alu(5, self.r[ridx], 1, boy,
                          self.belirsiz[ridx], 0)
            self.r[ridx] = v & 0xFFFFFFFF
            self.fl[CF] = eski_cf
        elif 0x50 <= op <= 0x57:                       # push r32
            ridx = op & 7
            self.push32(self.r[ridx])
            self._push_leke(self.r[4], self.leke[ridx])
        elif 0x58 <= op <= 0x5F:                       # pop r32
            ridx = op & 7
            v = self.pop32()
            self.r[ridx] = v
            self.leke[ridx] = self._pop_leke(self.r[4] - 4)
        elif op == 0x60 or op == 0x61:                   # pushad/popad
            raise EmulasyonHata('pushad/popad — desteklenmedi')
        elif op == 0x68:                               # push imm32
            i, imm = self._imm(i, boy)
            self.push32(imm)
            self._push_leke(self.r[4], 0)
        elif op == 0x6A:                               # push imm8 (işaretli)
            i, imm = self._imm_isaretli(i, 8)
            self.push32(imm & 0xFFFFFFFF)
            self._push_leke(self.r[4], 0)
        elif op in (0x69, 0x6B):                       # imul r,rm,imm
            i, reg, rm = self._modrm(i)
            if op == 0x69:
                i, imm = self._imm(i, boy)
            else:
                i, imm = self._imm_isaretli(i, 8)
            a = self._isle_oku(rm, boy)
            tam = _isaretli(a, boy) * _isaretli(imm & 0xFFFFFFFF, 32)
            r = tam & ((1 << boy) - 1)
            tasan = (tam < -(1 << (boy - 1))
                     or tam >= (1 << (boy - 1)))
            self.fl[CF] = self.fl[OF] = 1 if tasan else 0
            self._yazmac_yaz(reg, r, boy, self._isle_leke(rm))
        elif 0x70 <= op <= 0x7F:                       # jcc rel8
            i, hedef = self._rel(i, 8, i + 1)
            self._dal_denetle(op & 15, hedef, i)
            if self._sart(op & 15):
                self.dallar.append(hedef)
                self.eip = hedef
                return ad, hedef
        elif op in (0x80, 0x82):                       # grp1 rm8, imm8
            i, tur, rm = self._modrm(i)
            i, imm = self._imm(i, 8)
            lk = self._isle_leke(rm)
            va = self._isle_oku(rm, 8)
            r = self._alu(tur, va, imm, 8, self._isle_belirsiz(rm, va), 0)
            if tur != 7:
                self._isle_yaz(rm, r, 8, lk)
        elif op == 0x81:                               # grp1 rm, imm32
            i, tur, rm = self._modrm(i)
            i, imm = self._imm(i, boy)
            lk = self._isle_leke(rm) | 0xFFFFFFFF      # sabit girdisi → tohum
            va = self._isle_oku(rm, boy)
            r = self._alu(tur, va, imm, boy, self._isle_belirsiz(rm, va), 0)
            if tur != 7:
                self._isle_yaz(rm, r, boy, lk)
        elif op == 0x83:                               # grp1 rm, imm8 (işaretli)
            i, tur, rm = self._modrm(i)
            i, imm = self._imm_isaretli(i, 8)
            lk = self._isle_leke(rm)
            va = self._isle_oku(rm, boy)
            r = self._alu(tur, va, imm & ((1 << boy) - 1), boy,
                          self._isle_belirsiz(rm, va), 0)
            if tur != 7:
                self._isle_yaz(rm, r, boy, lk)
        elif op in (0x84, 0x85):                       # test
            i, reg, rm = self._modrm(i)
            b_boy = 8 if op == 0x84 else boy
            va, vb = self._isle_oku(rm, b_boy), self._yazmac_oku(reg, b_boy)
            self._alu(4, va, vb, b_boy,
                      self._isle_belirsiz(rm, va), self.belirsiz[reg])
        elif op in (0x86, 0x87):                       # xchg rm,r
            i, reg, rm = self._modrm(i)
            b_boy = 8 if op == 0x86 else boy
            a = self._isle_oku(rm, b_boy)
            b_ = self._yazmac_oku(reg, b_boy)
            la, lb = self._isle_leke(rm), self.leke[reg]
            ba, bb = self._isle_belirsiz(rm, a), self.belirsiz[reg]
            self._isle_yaz(rm, b_, b_boy, lb)
            self._yazmac_yaz(reg, a, b_boy, la)
            if isinstance(rm, int):
                self.belirsiz[rm], self.belirsiz[reg] = bb, ba
            else:
                self.belirsiz[reg] = ba
        elif op in (0x88, 0x89):                       # mov rm,r
            i, reg, rm = self._modrm(i)
            b_boy = 8 if op == 0x88 else boy
            self._isle_yaz(rm, self._yazmac_oku(reg, b_boy), b_boy,
                           self.leke[reg])
        elif op in (0x8A, 0x8B):                       # mov r,rm
            i, reg, rm = self._modrm(i)
            b_boy = 8 if op == 0x8A else boy
            v = self._isle_oku(rm, b_boy)
            self._yazmac_yaz(reg, v, b_boy, self._isle_leke(rm))
            if isinstance(rm, int):
                self.belirsiz[reg] = self.belirsiz[rm]
            else:
                self.belirsiz[reg] = 1 if v == 0 or (
                    rm[1] & ~0xFFF) in self.b.rastgele_anahtarlar else 0
            self.yuk_kaynak[reg] = rm[1] if not isinstance(rm, int) else None
        elif op == 0x8D:                               # lea r,m
            i, reg, rm = self._modrm(i)
            if isinstance(rm, int):
                raise EmulasyonHata('lea yazmaç işleneni')
            self._yazmac_yaz(reg, rm[1], boy, 0)
            self.belirsiz[reg] = 0
            self.yuk_kaynak[reg] = None
        elif op == 0x8F:                               # pop rm
            i, _reg, rm = self._modrm(i)
            v = self.pop32()
            lk = self._pop_leke(self.r[4] - 4)
            self._isle_yaz(rm, v, boy, lk)
        elif op == 0x90:                               # nop
            pass
        elif 0x91 <= op <= 0x97:                       # xchg eax,r
            ridx = op & 7
            self.r[0], self.r[ridx] = self.r[ridx], self.r[0]
            self.leke[0], self.leke[ridx] = self.leke[ridx], self.leke[0]
        elif op == 0x98:                               # cwde
            self.r[0] = _isaretli(self.r[0] & 0xFFFF, 16) & 0xFFFFFFFF
        elif op == 0x99:                               # cdq
            self.r[2] = 0xFFFFFFFF if self.r[0] & 0x80000000 else 0
        elif op == 0x9C:                               # pushfd
            self.push32(self._bayraklar())
            self._push_leke(self.r[4], 0)
        elif op == 0x9D:                               # popfd
            self._bayraklar_ata(self.pop32())
            self._pop_leke(self.r[4] - 4)
        elif op == 0x9E:                               # sahf
            ah = (self.r[0] >> 8) & 0xFF
            self.fl[SF] = (ah >> 7) & 1
            self.fl[ZF] = (ah >> 6) & 1
            self.fl[AF] = (ah >> 4) & 1
            self.fl[PF] = (ah >> 2) & 1
            self.fl[CF] = ah & 1
        elif op == 0x9F:                               # lahf
            ah = (self.fl[SF] << 7) | (self.fl[ZF] << 6) \
                | (self.fl[AF] << 4) | (self.fl[PF] << 2) | 2 | self.fl[CF]
            self._yazmac_yaz(4, ah, 8)
        elif op in (0xA0, 0xA1, 0xA2, 0xA3):           # mov moffs
            i, va = self._imm(i, 32)
            if op == 0xA0:
                self._yazmac_yaz(0, self.b.oku8(va), 8)
            elif op == 0xA1:
                self._yazmac_yaz(0, self.b.oku32(va), boy)
            elif op == 0xA2:
                self.b.yaz8(va, self._yazmac_oku(0, 8))
            else:
                self.b.yaz32(va, self._yazmac_oku(0, boy))
        elif op in (0xA8, 0xA9):                       # test AL/eAX,imm
            if op == 0xA8:
                i, imm = self._imm(i, 8)
                self._alu(4, self._yazmac_oku(0, 8), imm, 8)
            else:
                i, imm = self._imm(i, boy)
                self._alu(4, self._yazmac_oku(0, boy), imm, boy)
        elif 0xB0 <= op <= 0xB7:                       # mov r8,imm8
            i, imm = self._imm(i, 8)
            self._yazmac_yaz(op & 7, imm, 8, 0xFFFFFFFF if imm else 0)
            self.belirsiz[op & 7] = 0
        elif 0xB8 <= op <= 0xBF:                       # mov r32,imm32
            i, imm = self._imm(i, boy)
            # H4: kopya-başına benzersiz sabit (Ö59) → kimlik tohumu
            self._yazmac_yaz(op & 7, imm, boy, 0xFFFFFFFF)
            self.belirsiz[op & 7] = 0
            self.sabit_tohumlari.append((self.eip, imm, op & 7))
        elif op in (0xC0, 0xC1):                       # grp2 rm,imm8
            i, tur, rm = self._modrm(i)
            i, imm = self._imm(i, 8)
            lk = self._isle_leke(rm)
            b_boy = 8 if op == 0xC0 else boy
            r = self._kaydir(tur, self._isle_oku(rm, b_boy),
                             imm, b_boy)
            self._isle_yaz(rm, r, b_boy, lk)
        elif op == 0xC2:                               # ret imm16
            i, imm = self._imm(i, 16)
            hedef = self.pop32()
            lk = self._pop_leke(self.r[4] - 4)
            self.r[4] = (self.r[4] + imm) & 0xFFFFFFFF
            self.eip = hedef
            if self._ret_devam(hedef):
                self.dallar.append(hedef)
                return ad, hedef
            self.durum = 'ret'
            self.donus_leke = lk
            return ad, hedef
        elif op == 0xC3:                               # ret
            hedef = self.pop32()
            lk = self._pop_leke(self.r[4] - 4)
            self.eip = hedef
            if self._ret_devam(hedef):
                self.dallar.append(hedef)
                return ad, hedef
            self.durum = 'ret'
            self.donus_leke = lk
            return ad, hedef
        elif op in (0xC6, 0xC7):                       # mov rm,imm
            i, _reg, rm = self._modrm(i)
            b_boy = 8 if op == 0xC6 else boy
            i, imm = self._imm(i, b_boy)
            self._isle_yaz(rm, imm, b_boy, 0)
        elif op == 0xC9:                               # leave
            self.r[4] = self.r[5]
            self.r[5] = self.pop32()
        elif op in (0xCC, 0xCD, 0xF4):                 # int3/int/hlt
            raise EmulasyonHata(f'kesme/durdurma 0x{op:02x}')
        elif op in (0xD0, 0xD1, 0xD2, 0xD3):           # grp2 (1/cl)
            i, tur, rm = self._modrm(i)
            b_boy = 8 if op in (0xD0, 0xD2) else boy
            sayi = 1 if op in (0xD0, 0xD1) else self._yazmac_oku(1, 8)
            lk = self._isle_leke(rm)
            r = self._kaydir(tur, self._isle_oku(rm, b_boy), sayi, b_boy)
            self._isle_yaz(rm, r, b_boy, lk)
        elif op == 0xD4:                               # aam imm8
            i, taban = self._imm(i, 8)
            if taban == 0:
                raise EmulasyonHata('aam 0 bölme')
            al = self._yazmac_oku(0, 8)
            self._yazmac_yaz(4, al // taban, 8, 0)
            self._yazmac_yaz(0, al % taban, 8, 0)
            self.fl[ZF] = 1 if al % taban == 0 else 0
            self.fl[SF] = 1 if (al % taban) & 0x80 else 0
            self.fl[PF] = 1 if _PARITE[al % taban] else 0
        elif op == 0xD5:                               # aad imm8
            i, taban = self._imm(i, 8)
            al = self._yazmac_oku(0, 8)
            ah = self._yazmac_oku(4, 8)
            r = (al + ah * taban) & 0xFF
            self._yazmac_yaz(0, r, 8, 0)
            self._yazmac_yaz(4, 0, 8, 0)
            self.fl[ZF] = 1 if r == 0 else 0
            self.fl[SF] = 1 if r & 0x80 else 0
            self.fl[PF] = 1 if _PARITE[r] else 0
        elif op == 0xD7:                               # xlat
            self._yazmac_yaz(0, self.b.oku8(
                (self.r[3] + self._yazmac_oku(0, 8)) & 0xFFFFFFFF), 8)
        elif op in (0xE0, 0xE1, 0xE2):                 # loopne/loope/loop
            i, hedef = self._rel(i, 8, i + 1)
            self.r[1] = (self.r[1] - 1) & 0xFFFFFFFF
            if self.catal_modu and (self.belirsiz[1]
                                    or (op != 0xE2 and self.fl_belirsiz[ZF])):
                raise DalBelirsiz(hedef, (self.eip + i) & 0xFFFFFFFF)
            al = (self.r[1] != 0)
            if op == 0xE0:
                al = al and not self.fl[ZF]
            elif op == 0xE1:
                al = al and self.fl[ZF]
            if al:
                self.dallar.append(hedef)
                self.eip = hedef
                return ad, hedef
        elif op == 0xE3:                               # jecxz
            i, hedef = self._rel(i, 8, i + 1)
            if self.catal_modu and self.belirsiz[1]:
                raise DalBelirsiz(hedef, (self.eip + i) & 0xFFFFFFFF)
            if self.r[1] == 0:
                self.dallar.append(hedef)
                self.eip = hedef
                return ad, hedef
        elif op == 0xE8:                               # call rel32
            i, hedef = self._rel(i, 32, i + 4)
            geri = (self.eip + i) & 0xFFFFFFFF
            self.push32(geri)
            self._push_leke(self.r[4], 0)
            self.dallar.append(hedef)
            self.eip = hedef
            self.iz.append((self.eip, 'call', hedef))
            return ad, hedef
        elif op == 0xE9:                               # jmp rel32
            i, hedef = self._rel(i, boy, i + (4 if boy == 32 else 2))
            self.dallar.append(hedef)
            self.eip = hedef
            return ad, hedef
        elif op == 0xEB:                               # jmp rel8
            i, hedef = self._rel(i, 8, i + 1)
            self.dallar.append(hedef)
            self.eip = hedef
            return ad, hedef
        elif op == 0xF5:                               # cmc
            self.fl[CF] ^= 1
        elif op in (0xF6, 0xF7):                       # grp3
            i, tur, rm = self._modrm(i)
            b_boy = 8 if op == 0xF6 else boy
            if tur == 0 or tur == 1:                   # test rm,imm
                i, imm = self._imm(i, b_boy)
                self._alu(4, self._isle_oku(rm, b_boy), imm, b_boy)
            elif tur == 2:                             # not (bayrak yok)
                self._isle_yaz(rm, ~self._isle_oku(rm, b_boy), b_boy,
                               self._isle_leke(rm))
            elif tur == 3:                             # neg
                v = self._isle_oku(rm, b_boy)
                lk = self._isle_leke(rm)
                r = self._cikarma_bayrak(0, v, 0, (1 << b_boy) - 1)
                self._isle_yaz(rm, r, b_boy, lk)
            elif tur in (4, 5):                        # mul/imul
                a = self._isle_oku(rm, b_boy)
                if b_boy == 32:
                    tam = self.r[0] * a
                    self.r[0] = tam & 0xFFFFFFFF
                    self.r[2] = (tam >> 32) & 0xFFFFFFFF
                    tasan = self.r[2] != 0
                else:
                    tam = (self.r[0] & 0xFF) * a
                    self._yazmac_yaz(0, tam & 0xFF, 8)
                    self._yazmac_yaz(4, (tam >> 8) & 0xFF, 8)
                    tasan = tam > 0xFF
                self.fl[CF] = self.fl[OF] = 1 if tasan else 0
            elif tur in (6, 7):                        # div/idiv
                a = self._isle_oku(rm, b_boy)
                if a == 0:
                    raise EmulasyonHata('div 0')
                if b_boy == 32:
                    bolunen = (self.r[2] << 32) | self.r[0]
                    q, r = bolunen // a, bolunen % a
                    if q > 0xFFFFFFFF:
                        raise EmulasyonHata('div taşma')
                    self.r[0], self.r[2] = q, r
                else:
                    bolunen = ((self._yazmac_oku(4, 8) << 8)
                               | self._yazmac_oku(0, 8))
                    self._yazmac_yaz(0, bolunen // a, 8)
                    self._yazmac_yaz(4, bolunen % a, 8)
        elif op == 0xF8:
            self.fl[CF] = 0
        elif op == 0xF9:
            self.fl[CF] = 1
        elif op in (0xFA, 0xFB):                       # cli/sti (priv.)
            raise EmulasyonHata(f'cli/sti 0x{op:02x}')
        elif op == 0xFC:
            self.fl[DF] = 0
        elif op == 0xFD:
            self.fl[DF] = 1
        elif op == 0xFE:                               # grp4 inc/dec rm8
            i, tur, rm = self._modrm(i)
            eski_cf = self.fl[CF]
            v = self._isle_oku(rm, 8)
            r = self._alu(0 if tur == 0 else 5, v, 1, 8)
            self.fl[CF] = eski_cf
            if tur in (0, 1):
                self._isle_yaz(rm, r, 8, self._isle_leke(rm))
            else:
                raise EmulasyonHata('grp4 geçersiz /reg')
        elif op == 0xFF:                               # grp5
            i, tur, rm = self._modrm(i)
            if tur in (0, 1):                          # inc/dec rm32
                eski_cf = self.fl[CF]
                v = self._isle_oku(rm, boy)
                r = self._alu(0 if tur == 0 else 5, v, 1, boy)
                self.fl[CF] = eski_cf
                self._isle_yaz(rm, r, boy, self._isle_leke(rm))
            elif tur == 2:                             # call rm32
                hedef = self._isle_oku(rm, 32)
                if self.kod_alani and self.kod_alani[0] <= hedef \
                        < self.kod_alani[1]:
                    # kod-içi dolaylı çağrı: çözümleyici zinciri — SÜR
                    geri = (self.eip + i) & 0xFFFFFFFF
                    self.push32(geri)
                    self._push_leke(self.r[4], 0)
                    self.dallar.append(hedef)
                    self.eip = hedef
                    return ad, hedef
                self.durum = 'dolaylı-call'
                self.vip_aday = hedef
                self.vip_slot = rm[1] if not isinstance(rm, int) else None
                self.vip_belirsiz = self._isle_belirsiz(rm, hedef)
                self.vip_leke = self._isle_leke(rm)
                raise EmulasyonHata(
                    f'dolaylı call 0x{hedef:08x} — VIP/aday duruşu')
            elif tur == 3:
                raise EmulasyonHata('callf desteklenmedi')
            elif tur == 4:                             # jmp rm32
                hedef = self._isle_oku(rm, 32)
                if self.kod_alani and self.kod_alani[0] <= hedef \
                        < self.kod_alani[1]:
                    # kod-içi dolaylı atlama: zincir halkası — SÜR
                    self.dallar.append(hedef)
                    self.eip = hedef
                    return ad, hedef
                self.durum = 'dolaylı-jmp'
                self.vip_aday = hedef
                if not isinstance(rm, int):
                    self.vip_slot = rm[1]
                else:
                    self.vip_slot = self.yuk_kaynak[rm]
                self.vip_belirsiz = self._isle_belirsiz(rm, hedef)
                self.vip_leke = self._isle_leke(rm)
                raise EmulasyonHata(
                    f'dolaylı jmp 0x{hedef:08x} — VIP/aday duruşu')
            elif tur == 5:
                raise EmulasyonHata('jmpf desteklenmedi')
            elif tur == 6:                             # push rm32
                self.push32(self._isle_oku(rm, 32))
                self._push_leke(self.r[4], self._isle_leke(rm))
            else:
                raise EmulasyonHata('grp5 geçersiz /reg')
        else:
            raise EmulasyonHata(f'bilinmeyen opcode 0x{op:02x}')

        self.eip = (self.eip + i) & 0xFFFFFFFF
        return ad, hedef

    # koşul → bayrak bağımlılığı (H4 çatal denetimi)
    _KOSUL_BAYRAK = {0: (OF,), 1: (OF,), 2: (CF,), 3: (CF,), 4: (ZF,),
                     5: (ZF,), 6: (CF, ZF), 7: (CF, ZF), 8: (SF,),
                     9: (SF,), 10: (PF,), 11: (PF,), 12: (SF, OF),
                     13: (SF, OF), 14: (SF, OF, ZF), 15: (SF, OF, ZF)}

    def _dal_denetle(self, kod, hedef, i):
        """Koşul bayrakları belirsizse DalBelirsiz yükselt (çatal)."""
        if self.catal_modu and any(self.fl_belirsiz[f]
                                   for f in self._KOSUL_BAYRAK[kod]):
            raise DalBelirsiz(hedef, (self.eip + i) & 0xFFFFFFFF)

    def _ret_devam(self, hedef):
        """Ret-as-jump: hedef izinli kod uzayındaysa yürütmeyi sürdür.

        VMP stub'ları decoy-yamalı/hesaplanmış ret ile dal verir (Ö56);
        yalnız çağıran dönüş adresi (ve izin dışı uzay) gerçek duruştur.
        """
        if hedef == self.donus_va:
            return False
        if not self.kod_alani:
            return False
        lo, hi = self.kod_alani
        return lo <= hedef < hi

    # --- bayrak paketleme -----------------------------------------------------
    def _bayraklar(self):
        return ((self.fl[CF]) | (2) | (self.fl[PF] << 2)
                | (self.fl[AF] << 4) | (self.fl[ZF] << 6)
                | (self.fl[SF] << 7) | (self.fl[DF] << 10)
                | (self.fl[OF] << 11) | 0xF002) & 0xFFFF

    def _bayraklar_ata(self, v):
        self.fl[CF] = v & 1
        self.fl[PF] = (v >> 2) & 1
        self.fl[AF] = (v >> 4) & 1
        self.fl[ZF] = (v >> 6) & 1
        self.fl[SF] = (v >> 7) & 1
        self.fl[DF] = (v >> 10) & 1
        self.fl[OF] = (v >> 11) & 1

    # --- ana döngü -------------------------------------------------------------
    def calis(self):
        """Bütçe dolana ya da duruş koşuluna kadar koş; özet döndürür."""
        try:
            while self.adim_sayisi < self.butce:
                self.adim()
        except EmulasyonHata as e:
            if self.durum is None:
                self.durum = 'hata'
                self.hata = str(e)
        kimlik = [(REG32[k], self.r[k], self.leke[k])
                  for k in range(8) if self.leke[k]]
        return {
            'durum': self.durum or 'butce',
            'vip_aday': getattr(self, 'vip_aday', None),
            'vip_slot': getattr(self, 'vip_slot', None),
            'hata': getattr(self, 'hata', None),
            'adim': self.adim_sayisi,
            'eip': self.eip,
            'kimlik_yazmaclar': kimlik,
            'dallar': self.dallar,
            'dallar_benzersiz': sorted(set(self.dallar)),
        }


def _isaretli(v, boy):
    v &= (1 << boy) - 1
    return v - (1 << boy) if v >= (1 << (boy - 1)) else v


# ═══════════════════════════════════════════════════════════════════════
# H4 entegrasyon katmanı — bellek görüntüsü + uzlaşımlı stub izleme
# ═══════════════════════════════════════════════════════════════════════

def bellek_gorseli(pak_pe, akislar, IB=None):
    """Decode akışları + ham bölümleri VA uzayına eşleyen yumuşak bellek.

    Yumuşak mod (Ö59 dersi): mutasyon-junk çağıran yazmaçlarından türeyen
    adreslere erişir — gerçek koşuda bu adresler geçerli bellektir; statik
    koşuda sıfır sayfa açmak junk'ı sessizleştirir (hata değil, ortam).
    """
    import struct as _s
    if IB is None:
        pe_off = _s.unpack_from('<I', pak_pe.veri, 0x3c)[0]
        IB = _s.unpack_from('<I', pak_pe.veri, pe_off + 0x18 + 0x1c)[0]
    b = Bellek()
    b.yumusak = True
    b.ata(IB, pak_pe.veri[:0x1000])
    for blg in pak_pe.bolumler:
        ic = akislar.get(blg.va)
        if ic is None:
            ic = pak_pe.veri[blg.ham:blg.ham + blg.rsz] if blg.rsz else b''
        if len(ic) < blg.vsz:
            ic = bytes(ic) + b'\x00' * (blg.vsz - len(ic))
        b.ata(IB + blg.va, ic[:blg.vsz])
    return b, IB


def stub_izle(bellek, IB, vm_rva, e8_rva, kod_alani, kosu=6, butce=40000,
              tohum=None):
    """Bir VM girişini çoklu-koşu uzlaşımıyla izle (Ö59 → H4).

    Çağıran-bağımsızlık ilkesi: import-koçan stub'ı hangi API argümanıyla
    çağrılırsa çağrılsan AYNI gerçek yolu izler (özü koruma gereği); yalnız
    junk dallar çağıran yazmaçlarına duyarlıdır. N farklı rastgele çağıran
    ortamıyla koş → tekrarlanan terminal = gerçek yol; leke sağkalımı
    kimlik kanıtı olarak eşik-üstyazar.

    Dönüş: {durum, vip_aday, vip_slot, uzlasim (0..1), adim, kimlik, hata}
    """
    import random as _random
    terminaller = []
    for n in range(kosu):
        rng = _random.Random((tohum or 0) * 1000 + n)
        e = Emulator(bellek, IB + vm_rva, IB + e8_rva + 5, butce=butce,
                     arguman=rng.getrandbits(32))
        e.kod_alani = kod_alani
        # çağıran yazmaçları: rastgele (çağıran-bağımsızlık sınaması)
        for k in (0, 1, 2, 3, 5, 6, 7):
            e.r[k] = rng.getrandbits(32)
        # yumuşak sayfaları her koşuda yeniden rastgele doldur
        for sayfa in bellek.rastgele_sayfalar:
            rng.randbytesInto = None
        bellek.rastgele_doldur(rng)
        # sıfır olmayan güvenli okuma alanı (junk okumaları deterministik
        # değil — her koşu farklı içerik)
        try:
            r = e.calis()
        except Exception as ex:                      # savunma hatası
            r = {'durum': 'python', 'hata': repr(ex), 'adim': 0,
                 'vip_aday': None, 'vip_slot': None,
                 'kimlik_yazmaclar': []}
        terminaller.append({
            'durum': r['durum'], 'vip': r.get('vip_aday'),
            'slot': r.get('vip_slot'), 'adim': r.get('adim', 0),
            'kimlik': r.get('kimlik_yazmaclar', []),
            'ret_hedef': e.eip if r['durum'] == 'ret' else None,
        })

    def anahtar(t):
        if t['durum'] in ('dolaylı-call', 'dolaylı-jmp'):
            return ('dolaylı', t['slot'])
        if t['durum'] == 'ret':
            return ('ret', t['ret_hedef'])
        return (t['durum'], None)

    from collections import Counter as _C
    sayim = _C(anahtar(t) for t in terminaller)
    en_iyi, oylar = sayim.most_common(1)[0]
    uzlasim = oylar / len(terminaller)
    temsil = next(t for t in terminaller if anahtar(t) == en_iyi)
    # leke-eşik: leke taşıyan terminal varsa onu seç (kimlik kanıtı)
    lekeli = [t for t in terminaller if t['kimlik']]
    if lekeli and anahtar(lekeli[0]) != en_iyi:
        temsil = lekeli[0]
        en_iyi = anahtar(lekeli[0])
        uzlasim = sum(1 for t in lekeli
                      if anahtar(t) == en_iyi) / len(terminaller)
    return {
        'durum': temsil['durum'],
        'vip_aday': temsil['vip'],
        'vip_slot': temsil['slot'],
        'uzlasim': round(uzlasim, 2),
        'adim': temsil['adim'],
        'kimlik': [(a, v, lk) for a, v, lk in temsil['kimlik']],
        'kosu': kosu,
        'durum_dagilimi': dict(_C(t['durum'] for t in terminaller)),
        'anahtar': f'{en_iyi[0]}:{hex(en_iyi[1]) if en_iyi[1] else "-"}',
    }


def coklu_yol_izle(bellek, IB, vm_rva, e8_rva, kod_alani,
                   yol_butce=4000, toplam_butce=60000, catal_siniri=600):
    """H4: belirsiz dallarda ÇATALlanan çoklu-yol stub izleme.

    Yöntem (Ö59 kapanışı — Y73'ün referanssız karşılığı):
      • Belirsizlik tohumları: çağıran yazmaçları (bilinmez), trampoline
        argümanı (bilinmez), sıfır-değer bellek yükleri (çalışma-zamanı
        tablo yuvası — statikte sıfır, Ö57).
      • Koşullu dal, belirsiz bayrakta → İKİ devam da geçerli: çatal.
      • Geri sarma: bellek yazma günlüğü + yazmaç anlık-görüntüleri.
      • Terminal seçimi: (1) dolaylı call/jmp (API çözümleme duruşu),
        (2) retaddr-lekesi taşıyan terminal (kimlik kanıtı), (3) ilk
        temiz duruş. Kopya-başına benzersiz sabitler (Ö59) çatal
        patlamasını sınırlar — bütçe koruması.

    Dönüş: {durum, vip_aday, vip_slot, kimlik, yollar, adim, catal}
    """
    b = bellek
    if b.gunluk is None:
        b.gunluk = []
    baslangic_gunluk = len(b.gunluk)

    def anlik(e):
        return (list(e.r), e.eip, dict(e.fl), list(e.leke),
                list(e.belirsiz), dict(e.fl_belirsiz), list(e.yuk_kaynak),
                dict(e._ylk), e.adim_sayisi, len(b.gunluk), len(e.dallar))

    def geri_sar(durum):
        (r, eip, fl, leke, belirsiz, flb, yk, ylk, adim, gl, dl) = durum
        b.gunluk_geri_sar(gl)
        e.r[:] = r
        e.eip = eip
        e.fl = dict(fl)
        e.leke[:] = leke
        e.belirsiz[:] = belirsiz
        e.fl_belirsiz = dict(flb)
        e.yuk_kaynak[:] = yk
        e._ylk = dict(ylk)
        e.adim_sayisi = adim
        del e.dallar[dl:]

    e = Emulator(b, IB + vm_rva, IB + e8_rva + 5, butce=yol_butce,
                 arguman=0x5A5A5A5A)
    e.kod_alani = kod_alani
    e.catal_modu = True
    for k in (0, 1, 2, 3, 5, 6, 7):
        e.r[k] = 0x5A5A5A5A
        e.belirsiz[k] = 1
    e.belirsiz[4] = 0            # esp — emülatörün kendisi kurar

    yigin = [anlik(e)]           # (durum, zorlama) — zorlama None
    terminaller = []
    toplam_adim = 0
    catal = 0
    while yigin and toplam_adim < toplam_butce and catal < catal_siniri:
        durum = yigin.pop()
        geri_sar(durum)
        try:
            while toplam_adim < toplam_butce:
                toplam_adim += 1
                ad, hedef = e.adim()
                if e.durum:
                    terminaller.append(_terminal_kaydi(e))
                    e.durum = None
                    e.hata = None
                    e.vip_aday = None
                    e.vip_slot = None
                    break
        except DalBelirsiz as d:
            catal += 1
            # jcc yazmaç/bayrak/bellek değiştirmez — iki anlık-görüntü
            # aynı durumu paylaşır; yalnız eip ayrışır (LIFO: hedef önce)
            e.eip = d.sonraki
            yigin.append(anlik(e))
            e.eip = d.hedef
            yigin.append(anlik(e))
        except EmulasyonHata:
            terminaller.append(_terminal_kaydi(e))
        except Exception as ex:                   # savunma
            terminaller.append({'durum': 'python', 'hata': repr(ex),
                                'vip_aday': None, 'vip_slot': None,
                                'kimlik': [], 'adim': 0, 'leke': 0})
    if not terminaller:
        terminaller.append(_terminal_kaydi(e))
    b.gunluk_geri_sar(baslangic_gunluk)

    # terminal seçimi: deterministik dolaylı (kimlik kanıtı — belirsizlik
    # sıfır) > herhangi bir dolaylı > leke taşıyan > ilk
    dolayli = [t for t in terminaller
               if t['durum'] in ('dolaylı-call', 'dolaylı-jmp')]
    deterministik = [t for t in dolayli if not t.get('vip_belirsiz')]
    lekeli = [t for t in terminaller if t['kimlik'] or t['leke']]
    secilen = (deterministik or dolayli or lekeli or terminaller)[0]
    return {
        **secilen,
        'yol_sayisi': len(terminaller),
        'catal': catal,
        'toplam_adim': toplam_adim,
        'dolayli_terminal': len(dolayli),
        'deterministik_terminal': len(deterministik),
        'lekeli_terminal': len(lekeli),
    }


def _terminal_kaydi(e):
    return {
        'durum': e.durum or 'butce',
        'vip_aday': getattr(e, 'vip_aday', None),
        'vip_slot': getattr(e, 'vip_slot', None),
        'vip_belirsiz': getattr(e, 'vip_belirsiz', None),
        'hata': getattr(e, 'hata', None),
        'adim': e.adim_sayisi,
        'kimlik': [(REG32[k], e.r[k], e.leke[k]) for k in range(8)
                   if e.leke[k]],
        'leke': max(e.leke) if any(e.leke) else 0,
        'ret_hedef': e.eip if (e.durum == 'ret') else None,
    }
