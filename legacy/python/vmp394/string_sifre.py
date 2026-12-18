#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""string_sifre — .data program-içi string şifresi (V488 · İş-1 · v0.10.0).

MODEL (V488'de KANITLANDI — V487'nin mono-F modeli ÇÜRÜTÜLDÜ):
    şifreli[VA] = S(düzmetin) ⊕ CYCLE[VA % 8]
    CYCLE = [0x32, 0x16, 0x14, 0x06, 0x22, 0x26, 0x34, 0x36]
    S(0x00) = 0x00   (null-dolgu → havuzdaki CYCLE tekrarları)

KANIT (doğrulanmış çıpa):
    '%s, %.0fpx'  @ VA 0x101be2c0 (faz 0) ve 's, %.0fpx' @ 0x101be281 (faz 1)
    — aynı 10 baytlık şifreli sonek iki faz-hizalı konumda AYNI düzmetine çözünüyor:
      %=16 s=34 ,=32 boşluk=33 .=10 0=0b f=37 p=24 x=03
    (ImGui font stringi; .rdata düzmetin kopyası 0x10170a-familesiyle çapraz).

V487 modelinin çürütülmesi (kanıt):
    - V487 Tohum-A ('Name: %s' → 14 06 2b 01 22 26) yanlış hizalamayla üretilmişti;
      VA-bazlı çözümde bu baytlar 'Name: %s' DEĞİL başka bir metne ait;
    - Kullanıcının 15 stringi ('??????' çıktısı) V487 F tablosunun 18 girişle
      sınırlı olmasından değil, modelin yanlış olmasından sorumluydu;
    - Havuzdaki '32 16 14 06 22 26 34 36' koşuları = null-dolgunun şifrelenmiş
      hali (S(0)=0 ⊕ CYCLE) — '26-bayt periyot' veya 'mono-F' değil.

OLASILIK DIŞI ÇIPALAR (S'e aday; henüz bağımsız doğrulanmadı — dürüst liste):
    'SKHYNIXP31M2'   @ 0x105b2d08  → S=4b K=3d H=19 Y=2c N=53 I=27 X=8a
                                    P=82 3=86 1=56 M=ea 2=ca
    'fcmovnbe'       @ 0x106996ac  → c=3e m=3f o=1e v=4f n=b2 b=76 d3=e
    (bölgede başka SSD markası bulunamadı → çapraz kanıt YOK; kullanma riski kullanıcıya ait)

YAPI (V486 keşif + V488 genişletme):
    - Tablolar: [01][xx 00][uint16 artan ofset dizisi][00 00][havuz] — 70 gerçek
      tablo (01xx00 başlıklı), ~364 slot; stringler null-sonlu, slot sınırları
      ofsetlerle birebir örtüşmeyebilir (ofsetlerin anlamı hâlâ açık);
    - Havuzlar yalnız tablolarda değil: .data içinde ek şifreli bölgeler var
      (0x105b2xxx donanım, 0x106996xx CPU stringleri aileleri — VA-modelle çözülür);
    - .rdata 0x10171934 HWID alan-tablosu (düzmetin): MachineGUID/DriveSerial/
      MACAddress/ProcessorID/DriveName/PCName + '...: %s' şablonları.

KALAN (dürüst):
    - S-kutusu ~95 görünen karakterden 9'u kanıtlı; tam çözüm için:
      (a) çalışma-zamanı havuz dökümü (menü inşası → decryptor tetiklenir), veya
      (b) yeni doğrulanmış çıpalar (ImGui kaynak sözlüğüyle genişletme).
"""
from __future__ import annotations
import struct
from dataclasses import dataclass, field

CYCLE = bytes([0x32, 0x16, 0x14, 0x06, 0x22, 0x26, 0x34, 0x36])
IMAGE_BASE = 0x10000000
DATA_VA, DATA_RAW, DATA_SZ = 0x1017a000, 0xaade00, 0x5e7a00

# kanıtlanmış S (VA-model çıpası '%s, %.0fpx' ×2 konum)
S_KANITLI = {
    0x16: '%', 0x34: 's', 0x32: ',', 0x33: ' ', 0x10: '.',
    0x0b: '0', 0x37: 'f', 0x24: 'p', 0x03: 'x',
}
# doğrulanmamış adaylar (dürüst ayrım — varsayılan olarak KAPALI)
S_ADAY = {
    0x4b: 'S', 0x3d: 'K', 0x19: 'H', 0x2c: 'Y', 0x53: 'N', 0x27: 'I',
    0x8a: 'X', 0x82: 'P', 0x86: '3', 0x56: '1', 0xea: 'M', 0xca: '2',
    0x3e: 'c', 0x3f: 'm', 0x1e: 'o', 0x4f: 'v', 0xb2: 'n', 0x76: 'b', 0xd3: 'e',
}


@dataclass
class CozumRapor:
    model: str = "şifreli[VA] = S(düzmetin) ⊕ CYCLE[VA % 8]"
    s_kanitli: dict = field(default_factory=lambda: dict(S_KANITLI))
    s_aday: dict = field(default_factory=lambda: dict(S_ADAY))
    kanit_cipalari: list = field(default_factory=lambda: [
        "'%s, %.0fpx' @ 0x101be2c0 (faz 0) · 's, %.0fpx' @ 0x101be281 (faz 1) — "
        "aynı şifreli sonek, aynı düzmetin, faz-hizalı VA"],
    )


def sval_oku(dll: bytes, va: int, adet: int) -> list:
    """VA'dan itibaren adet baytın S-değerlerini hesapla (şifreli ⊕ CYCLE[VA%8])."""
    r = DATA_RAW + (va - DATA_VA)
    if r < 0 or r + adet > len(dll):
        return []
    return [dll[r + i] ^ CYCLE[(va + i) % 8] for i in range(adet)]


def coz_va(dll: bytes, va: int, uzunluk: int, aday_ekle: bool = False) -> str:
    """VA'daki şifreli stringi çöz (kanıtlı S ile; bilinmeyen → '·')."""
    S = dict(S_KANITLI)
    if aday_ekle:
        for k, v in S_ADAY.items():
            S.setdefault(k, v)
    svs = sval_oku(dll, va, uzunluk)
    return ''.join(S.get(s, '·') for s in svs)


def segmentlere_bol(dll: bytes, va_bas: int, va_son: int, min_uzunluk: int = 3):
    """VA aralığını null'larda bölüp (string, başlangıç-VA) listesi döndür."""
    sonuc, bas = [], None
    for va in range(va_bas, va_son):
        r = DATA_RAW + (va - DATA_VA)
        if r >= len(dll):
            break
        sv = dll[r] ^ CYCLE[va % 8]
        if sv != 0:
            if bas is None:
                bas = va
        else:
            if bas is not None and va - bas >= min_uzunluk:
                sonuc.append((bas, va - bas))
            bas = None
    if bas is not None and va_son - bas >= min_uzunluk:
        sonuc.append((bas, va_son - bas))
    return sonuc


def tablolari_bul(dll: bytes):
    """.data içindeki [01][xx 00] başlıklı string tablolarını bul."""
    dd = dll[DATA_RAW:DATA_RAW + DATA_SZ]
    tablolar, i = [], 0
    while i < len(dd) - 8:
        if dd[i] == 0x01 and dd[i + 2] == 0x00 and 0x40 <= dd[i + 1]:
            j, offs, ok = i + 3, [], True
            while True:
                if j + 2 > len(dd):
                    ok = False
                    break
                v = struct.unpack_from('<H', dd, j)[0]
                if v == 0:
                    break
                if not (0 < v < 0x800) or (offs and not offs[-1] < v):
                    ok = False
                    break
                offs.append(v)
                j += 2
                if len(offs) > 100:
                    ok = False
                    break
            if ok and len(offs) >= 2:
                tablolar.append({'va': DATA_VA + i, 'xx': dd[i + 1], 'offs': offs,
                                 'pool_va': DATA_VA + j + 2})
                i = j + 2 + offs[-1]
                continue
        i += 1
    return tablolar


def tumunu_coz(dll: bytes, aday_ekle: bool = False):
    """Tüm tablo havuzlarını çöz → (rapor dict listesi, S tabloları)."""
    tablolar = tablolari_bul(dll)
    satirlar = []
    for t in tablolar:
        sinir = [0] + t['offs']
        for k in range(len(sinir)):
            va_bas = t['pool_va'] + sinir[k]
            va_son = t['pool_va'] + (sinir[k + 1] if k + 1 < len(sinir) else sinir[-1] + 16)
            for (sva, uz) in segmentlere_bol(dll, va_bas, va_son):
                metin = coz_va(dll, sva, uz, aday_ekle=aday_ekle)
                satirlar.append({'va': hex(sva), 'tablo': hex(t['va']), 'slot': k,
                                 'uzunluk': uz, 'cozum': metin,
                                 'bilinen': sum(1 for c in metin if c != '·')})
    return satirlar


def kullanici_15(dll: bytes, aday_ekle: bool = False):
    """V486 MD'sindeki 15 adresi yeni modelle yeniden çöz."""
    adresler = [0x101816f3, 0x10181701, 0x1018171c, 0x10181741, 0x10181753,
                0x10181769, 0x101817e2, 0x10181804,
                0x1018180e, 0x10181817, 0x1018181f, 0x1018183f, 0x10181847,
                0x10181897, 0x101818a3]
    cikti = []
    for i, va in enumerate(adresler, 1):
        uz = {0x101816f3: 5, 0x10181701: 11, 0x1018171c: 5, 0x10181741: 5, 0x10181753: 5,
              0x10181769: 5, 0x101817e2: 7, 0x10181804: 7, 0x1018180e: 5, 0x10181817: 6,
              0x1018181f: 6, 0x1018183f: 6, 0x10181847: 6, 0x10181897: 6, 0x101818a3: 5}[va]
        cikti.append({'no': i, 'va': hex(va), 'cozum': coz_va(dll, va, uz, aday_ekle=aday_ekle)})
    return cikti


if __name__ == '__main__':
    import sys
    dll_yolu = sys.argv[1] if len(sys.argv) > 1 else 'download/Singularity.vmp.UNPACKED.dll'
    dll = open(dll_yolu, 'rb').read()
    rapor = CozumRapor()
    print("MODEL:", rapor.model)
    print("S (kanıtlı):", {hex(k): v for k, v in sorted(rapor.s_kanitli.items())})
    tablolar = tablolari_bul(dll)
    print(f"tablo: {len(tablolar)}")
    satirlar = tumunu_coz(dll)
    bilinen = sum(s['bilinen'] for s in satirlar)
    toplam = sum(s['uzunluk'] for s in satirlar)
    print(f"segment: {len(satirlar)} · karakter: {toplam} · kanıtlı-S ile bilinen: {bilinen} (%{100*bilinen/max(1,toplam):.1f})")
    print("\nKullanıcı 15 (yeni modelle):")
    for r in kullanici_15(dll):
        print(f"  #{r['no']:2d} {r['va']}: {r['cozum']!r}")
