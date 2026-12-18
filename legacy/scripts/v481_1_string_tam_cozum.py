#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
V481 · İş-1 — Singularity .data string şifresi TAM çözüm saldırısı (v2)
Düzeltmeler: ImageBase, gevşek tarama (~70 tablo), faz-çapa hipotezleri.
"""
import struct, json
from collections import Counter

DLL = '/home/z/my-project/download/Singularity.vmp.UNPACKED.dll'
data = open(DLL, 'rb').read()
CYCLE = bytes([0x32, 0x16, 0x14, 0x06, 0x22, 0x26, 0x34, 0x36])

# ---------- PE ----------
pe_off = struct.unpack_from('<I', data, 0x3c)[0]
machine = struct.unpack_from('<H', data, pe_off+4)[0]
opt_off = pe_off + 24
magic = struct.unpack_from('<H', data, opt_off)[0]
IBASE = struct.unpack_from('<Q' if magic == 0x20b else '<I', data, opt_off + (24 if magic == 0x20b else 28))[0]
nsec = struct.unpack_from('<H', data, pe_off+6)[0]
opt_sz = struct.unpack_from('<H', data, pe_off+20)[0]
sec_off = pe_off + 24 + opt_sz
SECS = []
for i in range(nsec):
    o = sec_off + 40*i
    name = data[o:o+8].rstrip(b'\0').decode('latin1')
    vsz, va, rsz, raw = struct.unpack_from('<IIII', data, o+8)
    SECS.append((name, IBASE+va, vsz, raw, rsz))
SEC = {s[0]: s for s in SECS}
DVA = SEC['.data'][1]
dd = data[SEC['.data'][3]:SEC['.data'][3]+SEC['.data'][4]]
print(f"ImageBase={hex(IBASE)} · .data VA={hex(DVA)} raw={hex(SEC['.data'][3])} boy={hex(len(dd))}")

def u16(o): return struct.unpack_from('<H', dd, o)[0]

# ---------- A) Gevşek tablo taraması (ofset-dizisi tabanlı, imza kaydı dahil) ----------
tablo = []
i = 0
while i < len(dd) - 8:
    v0 = u16(i)
    if not (0 < v0 < 0x800): i += 1; continue
    prev = u16(i-2) if i >= 2 else 0xFFFF
    if not (prev == 0 or prev >= 0x800 or (i >= 4 and u16(i-4) >= 0x800)):
        i += 1; continue
    offs = [v0]; j = i; ok = True
    while True:
        nx = u16(j + 2*len(offs))
        if nx == 0: break
        if offs[-1] < nx < 0x800 and len(offs) < 200:
            offs.append(nx)
        else:
            ok = False; break
    if not ok or len(offs) < 3: i += 1; continue
    pool_off = i + 2*len(offs) + 2
    pool_len = offs[-1]
    # imza: ofset dizisinden 3 bayt önce [01][xx 00] ara; yoksa xx=None
    xx = dd[i-2] if i >= 3 and dd[i-3] == 0x01 and dd[i-1] == 0 else None
    va_arr = DVA + i
    pool_va = DVA + pool_off
    pool = dd[pool_off:pool_off+pool_len]
    tail = dd[pool_off+pool_len:pool_off+pool_len+48]
    tablo.append(dict(va=va_arr, xx=xx, n=len(offs), offs=offs, pool_off=pool_off,
                      pool_va=pool_va, pool_len=pool_len, pool=pool, tail=tail,
                      hdr=pool_off - i))
    i = pool_off + pool_len
print(f"tablo sayısı: {len(tablo)}")
print("xx dağılımı:", Counter([t['xx'] for t in tablo]))

# ---------- D) Kullanıcı stringlerinin tabloya yerleşimi ----------
kull = json.load(open('/home/z/my-project/scripts/kullanici_stringleri.json'))
print(f"\n--- KULLANICI STRINGLERİ ({len(kull)}) ---")
user_tbl = None
for k in kull:
    va = k['va']; off = va - DVA
    hangi = None
    for t in tablo:
        if t['pool_off'] <= off < t['pool_off'] + t['pool_len'] + 120:
            hangi = t; break
    if hangi:
        rel = off - hangi['pool_off']
        ofs = [0] + hangi['offs']
        sinir = next(((a, b) for a, b in zip(ofs, ofs[1:]) if a <= rel < b), None)
        print(f"VA={hex(va)} havuz+{rel:>4} tablo@{hex(hangi['va'])} string{sinir} hex={k['hex']}")
        if user_tbl is None: user_tbl = hangi
    else:
        print(f"VA={hex(va)} .data+{hex(off)} → TABLO DIŞI hex={k['hex']}")

# ---------- B) Faz türetimi: her faz için XOR → sıfır-oranı ----------
for t in tablo:
    eniyi = (-1.0, 0, None)
    for f in range(8):
        dec = bytes(b ^ CYCLE[(p + f) % 8] for p, b in enumerate(t['pool']))
        s = dec.count(0) / max(1, len(dec))
        if s > eniyi[0]: eniyi = (s, f, dec)
    t['faz'] = eniyi[1]; t['sifir'] = round(eniyi[0], 3); t['dec'] = eniyi[2]

# ---------- C) Faz-çapa hipotez kontrolü ----------
print("\n--- FAZ ÇAPASI (tüm tablolar, faz vs üç çapa) ---")
uyum = {'pool_va%8': 0, 'va%8': 0, 'hdr%8': 0, 'none': 0}
guclu = [t for t in tablo if t['sifir'] >= 0.12]
print(f"güçlü null tablosu: {len(guclu)}")
for t in guclu:
    c1, c2, c3 = t['pool_va'] % 8, t['va'] % 8, t['hdr'] % 8
    f = t['faz']
    n = sum([f == c1, f == c2, f == c3])
    if f == c1: uyum['pool_va%8'] += 1
    elif f == c2: uyum['va%8'] += 1
    elif f == c3: uyum['hdr%8'] += 1
    else: uyum['none'] += 1
    print(f"tablo@{hex(t['va'])} n={t['n']:>2} xx={t['xx'] and hex(t['xx'])} faz={f} sıfır={t['sifir']}"
          f" | pool%8={c1} va%8={c2} hdr%8={c3} → {'pool' if f==c1 else 'va' if f==c2 else 'hdr' if f==c3 else 'HİÇBİRİ'}")
print("uyum:", uyum)

# ---------- E) Kullanıcı tablosunun faz ile çözümü ----------
if user_tbl:
    t = user_tbl
    print(f"\n--- KULLANICI TABLOSU @ {hex(t['va'])} ---")
    print(f"n={t['n']} offs={t['offs']} pool_len={t['pool_len']} xx={t['xx'] and hex(t['xx'])} faz={t['faz']} sıfır={t['sifir']}")
    for f in range(8):
        dec = bytes(b ^ CYCLE[(p + f) % 8] for p, b in enumerate(t['pool']))
        printable = sum(1 for b in dec if 0x20 <= b < 0x7f) / max(1, len(dec))
        print(f"  faz={f}: yazdırılabilir={printable:.2f} sıfır={dec.count(0)/max(1,len(dec)):.2f}"
              f" baş={dec[:32].hex()} ascii={dec[:32]!r}")

json.dump([{'va': t['va'], 'xx': t['xx'], 'n': t['n'], 'offs': t['offs'],
            'pool_va': t['pool_va'], 'pool_len': t['pool_len'],
            'pool': t['pool'].hex(), 'tail': t['tail'].hex(),
            'faz': t['faz'], 'sifir': t['sifir'], 'dec': t['dec'].hex()}
           for t in tablo],
          open('/home/z/my-project/scripts/v481_tablolar.json', 'w'), indent=1)
print("\nkaydedildi: scripts/v481_tablolar.json")
