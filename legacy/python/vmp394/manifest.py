"""manifest — kanıt-izli çıktı birleştirici (K8).

Her sonuç alanı 'kanit' referansı taşır: hangi yöntem (Y-no), hangi rapor
(V-no), hangi ham ölçüm. out/<sha256>/ kum havuzuna yazar.
"""
import hashlib
import json
import os
import struct

from . import SURUM


def sha256(yol):
    h = hashlib.sha256()
    with open(yol, 'rb') as f:
        for blok in iter(lambda: f.read(1 << 20), b''):
            h.update(blok)
    return h.hexdigest()


def manifest_olustur(girdi_yolu, sonuclear, hata=None):
    """Aşama sonuçlarından manifest sözlüğü."""
    m = {
        'arac': f'vmp394 v{SURUM}',
        'girdi': {
            'yol': os.path.abspath(girdi_yolu),
            'sha256': sonuclear.get('girdi_sha256'),
            'boyut': sonuclear.get('girdi_boyut'),
        },
        'asamalar': {a: r for a, r in sonuclear.get('asamalar', {}).items()},
    }
    if hata is not None:
        m['hata'] = hata if isinstance(hata, dict) else str(hata)
    return m


def _rapor_metni(m):
    """İnsan-okur özet (rapor.txt)."""
    satirlar = []
    satirlar.append(f"vmp394 v{SURUM} — UNPACK RAPORU")
    satirlar.append('=' * 60)
    g = m['girdi']
    satirlar.append(f"girdi      : {g['yol']}")
    satirlar.append(f"sha256     : {g['sha256']}")
    satirlar.append(f"boyut      : {g['boyut']:,} bayt")
    a = m['asamalar']
    if 'tespit' in a:
        t = a['tespit']
        satirlar.append('')
        satirlar.append(f"[TEŞHİS]   : {t['teshis']}  (güven {t['guven']})")
        imz = ' · '.join(f"{k.split('_', 1)[1]}={'✓' if v else '✗'}"
                         for k, v in t['imzalar'].items())
        satirlar.append(f"  imzalar  : {imz}")
    if 'lzma' in a:
        l = a['lzma']
        satirlar.append('')
        satirlar.append(f"[LZMA]     : {l['akis_sayisi']} akış · tablo "
                        f"{l['tablo_ham']} ({l['src_yorumu']} yorumu) · "
                        f"props {','.join(l['props_ham'])}")
        for ak in l['akislar']:
            satirlar.append(f"  akış     : src_rva {ak['src_rva']} → dst "
                            f"{ak['dst_rva']} · {ak['uzunluk']:,} bayt")
    if 'bolum' in a:
        b = a['bolum']
        satirlar.append('')
        satirlar.append(f"[BÖLÜM]    : {len(b['malzelesenler'])} bölüm malzeleşti")
        for mb in b['malzelesenler']:
            satirlar.append(f"  {mb['bolum']:<10}: rsz={mb['yeni_rsz']} "
                            f"ham={mb['yeni_ham']}")
        if b.get('sha256_altin_esit'):
            satirlar.append(f"  ALTIN    : sha256 BİREBİR ✓")
    if 'import' in a:
        i = a['import']
        satirlar.append('')
        satirlar.append(f"[IMPORT]   : mod {i['mod']}")
        for dst, adlar in (i.get('duzmetin_dll') or {}).items():
            satirlar.append(f"  akış {dst}: {', '.join(adlar)}")
        satirlar.append(f"  IAT      : {i['iat']['duzen']}")
    if 'oep' in a:
        o = a['oep']
        satirlar.append('')
        satirlar.append(f"[OEP]      : {o['durum']}")
        satirlar.append(f"  adaylar  : {o['adaylar']}")
        if o.get('aile_bilinen_oep'):
            satirlar.append(f"  bilinen  : {o['aile_bilinen_oep']} "
                            f"(eşleşme: {o['bilinen_adayda']})")
    if 'hata' in m:
        satirlar.append('')
        h = m['hata']
        satirlar.append(f"[HATA-{h.get('asama', '?')}] {h.get('neden', '')}")
        satirlar.append(f"  aranan   : {h.get('aranan', '')}")
        satirlar.append(f"  bakılan  : {h.get('bakilan', '')}")
        satirlar.append(f"  bulunan  : {h.get('bulunan', '')}")
    return '\n'.join(satirlar) + '\n'


def yazdir(kok, manifest):
    """out/<sha256>/ içine manifest.json + rapor.txt yazar; yolları döndürür."""
    os.makedirs(kok, exist_ok=True)
    mj = os.path.join(kok, 'manifest.json')
    rt = os.path.join(kok, 'rapor.txt')
    with open(mj, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=1, ensure_ascii=False)
    with open(rt, 'w', encoding='utf-8') as f:
        f.write(_rapor_metni(manifest))
    return mj, rt


def ep_duzelt(veri, oep_rva):
    """--oep-duzurt: AddressOfEntryPoint yaz (ayrı dosyaya yazılacak kopya)."""
    cikti = bytearray(veri)
    e = struct.unpack_from('<I', cikti, 0x3c)[0]
    opt = e + 24
    struct.pack_into('<I', cikti, opt + 16, oep_rva)
    return bytes(cikti)
