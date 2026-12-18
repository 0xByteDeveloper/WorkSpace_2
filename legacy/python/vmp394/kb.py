"""kb — knowledge/ makine-okur bilgi tabanı (mini-YAML, sıfır bağımlılık).

Desteklenen biçim (bilinçli kısıtlı — KB dosyaları bu gramerle yazılır):
  · tam-satır ve satır-sonu '#' yorumları
  · 'anahtar: deger'  (deger: tırnaklı dizge / tam sayı / düz dizge)
  · 'anahtar:' + derin girinti → iç-içe sözlük
  · 'anahtar:' + '- oge' satırları → dizge listesi
"""
import os
import re

TAM_SAYI = re.compile(r'^-?\d+$')


class KBHata(Exception):
    pass


def _yorum_kes(satir):
    """Tırnak içi olmayan '#' konumuna kadar kes."""
    tirnak = False
    for i, k in enumerate(satir):
        if k == '"':
            tirnak = not tirnak
        elif k == '#' and not tirnak:
            return satir[:i]
    return satir


def _skaler(metin):
    metin = metin.strip()
    if len(metin) >= 2 and metin[0] == '"' and metin[-1] == '"':
        return metin[1:-1]
    if TAM_SAYI.match(metin):
        return int(metin)
    return metin


def _blok(satirlar, i, girinti):
    """satirlar[i:] içinde verilen girintideki sözlüğü çöz."""
    sonuc = {}
    while i < len(satirlar):
        g, icerik = satirlar[i]
        if g < girinti:
            break
        if g > girinti:
            raise KBHata(f'girinti sıçraması: {icerik!r} (g={g}, beklenen={girinti})')
        if ':' not in icerik:
            raise KBHata(f'anahtar yok: {icerik!r}')
        anahtar, deger = icerik.split(':', 1)
        anahtar = anahtar.strip()
        deger = deger.strip()
        if deger:
            sonuc[anahtar] = _skaler(deger)
            i += 1
            continue
        # boş değer: alt sözlük mü liste mi?
        if i + 1 < len(satirlar) and satirlar[i + 1][0] > g:
            if satirlar[i + 1][1].startswith('- '):
                liste = []
                j = i + 1
                while (j < len(satirlar) and satirlar[j][0] > g
                       and satirlar[j][1].startswith('- ')):
                    liste.append(_skaler(satirlar[j][1][2:]))
                    j += 1
                sonuc[anahtar] = liste
                i = j
            else:
                alt, i = _blok(satirlar, i + 1, satirlar[i + 1][0])
                sonuc[anahtar] = alt
        else:
            sonuc[anahtar] = None
            i += 1
    return sonuc, i


def yaml_oku(yol):
    """Tek mini-YAML dosyasını çöz."""
    satirlar = []
    with open(yol, encoding='utf-8') as f:
        for ham in f:
            satir = _yorum_kes(ham.rstrip('\n'))
            if not satir.strip():
                continue
            girinti = len(satir) - len(satir.lstrip(' '))
            satirlar.append((girinti, satir.strip()))
    if not satirlar:
        return {}
    kok, _ = _blok(satirlar, 0, satirlar[0][0])
    return kok


def kb_yukle(kok=None):
    """knowledge/ altındaki tüm YAML'ları tek sözlükte birleştir."""
    if kok is None:
        kok = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), 'knowledge')
    kb = {}
    for ad in sorted(os.listdir(kok)):
        if ad.endswith('.yaml'):
            kb[ad[:-5]] = yaml_oku(os.path.join(kok, ad))
    return kb


def bayt_dizisi(hex_ayrilmis):
    """'5d 00 00 00 01' biçimli dizge → baytlar."""
    return bytes.fromhex(hex_ayrilmis.replace(' ', ''))


def desen_ara(buf, desen_hex):
    """'55 8b ec 83 ?? 0c 01 75' biçimli maskeli deseni ara → konum listesi.

    '??' joker bayt. En uzun sabit parça çapa alınır (C-hızlı find).
    """
    parcalar = [p.strip() for p in desen_hex.split('??')]
    sabitler = [bayt_dizisi(p) if p else b'' for p in parcalar]
    if not any(sabitler):
        raise KBHata('desen tamamen maskeli')
    desen_uz = sum(len(s) for s in sabitler) + len(sabitler) - 1
    cadir_i = max(range(len(sabitler)), key=lambda i: len(sabitler[i]))
    cadir = sabitler[cadir_i]
    on_ofset = sum(len(s) + 1 for s in sabitler[:cadir_i])
    n = len(buf)
    konumlar = []
    k = buf.find(cadir)
    while k >= 0:
        bas = k - on_ofset
        if 0 <= bas and bas + desen_uz <= n:
            ofset = 0
            tam = True
            for s in sabitler:
                if s and buf[bas + ofset:bas + ofset + len(s)] != s:
                    tam = False
                    break
                ofset += len(s) + 1              # her parça sonrası 1 joker
            if tam:
                konumlar.append(bas)
        k = buf.find(cadir, k + 1)
    return konumlar


def hex_int(metin):
    """'0x9eb0' biçimli dizge → int."""
    return int(str(metin), 16)


# --- doğrulama: zorunlu yapı -------------------------------------------

ZORUNLU = {
    'lzma': ['format.props_bayt', 'filtreler.dict_size', 'filtreler.lc',
             'filtreler.lp', 'filtreler.pb', 'packer_info.girdi_boyut'],
    'imzalar': ['lzma_props_bayt', 'ad_aileleri', 'teshis_kurallari'],
    'oep': ['dllmain_prolog_imzasi.bayt', 'aile_bilinen_degerler'],
    'import': ['mod_b_sifreli_y17.formul',
               'mod_b_sifreli_y17.bilinen_metin_listesi'],
    'bolumler': ['malzelestirme_kurali_v468_0d'],
    'altin': ['ikililer', 'kabul_kurali'],
}


def _nokta_al(kb, yol):
    n = kb
    for parca in yol.split('.'):
        if not isinstance(n, dict) or parca not in n:
            raise KBHata(f'KB alanı eksik: {yol}')
        n = n[parca]
    return n


def kb_dogrula(kb):
    """Zorunlu alanları ve çapraz-tutarlılığı denetle."""
    for dosya, alanlar in ZORUNLU.items():
        if dosya not in kb:
            raise KBHata(f'knowledge/{dosya}.yaml yok')
        for alan in alanlar:
            _nokta_al(kb[dosya], alan)
    # çapraz: props baytı iki dosyada aynı olmalı
    p1 = kb['imzalar']['lzma_props_bayt']
    p2 = kb['lzma']['format']['props_bayt']
    if p1 != p2:
        raise KBHata(f'props baytı tutarsız: imzalar={p1} lzma={p2}')
    return kb
