"""asama_lzma — Aşama 2: PACKER_INFO keşfi + LZMA FORMAT_RAW decode (katı mod).

Reçete: Y22 + V468-0b canlı düzeltme (Src=RVA uzayı).
"""
import lzma
import struct

from . import kb as kb_modul


class HataRaporu(Exception):
    """Katı-mod hatası: ne arandı, nerede bakıldı, neden yok (K8 kanıt izi)."""

    def __init__(self, asama, aranan, bakilan, bulunan, neden):
        self.asama = asama
        self.aranan = aranan
        self.bakilan = bakilan
        self.bulunan = bulunan
        self.neden = neden
        super().__init__(f'[{asama}] {neden}')

    def sozluk(self):
        return {'asama': self.asama, 'aranan': self.aranan,
                'bakilan': self.bakilan, 'bulunan': self.bulunan,
                'neden': self.neden}


def _filtre(kb):
    f = kb['lzma']['filtreler']
    return [{'id': lzma.FILTER_LZMA1, 'dict_size': f['dict_size'],
             'lc': f['lc'], 'lp': f['lp'], 'pb': f['pb']}]


def lzma_asamasi(pe, kb):
    """props → PACKER_INFO → akış decode. Dönüş: (akislar, detay, kanit)."""
    veri = pe.veri
    props = kb_modul.bayt_dizisi(kb['lzma']['format']['props_bayt'])
    filtre = _filtre(kb)
    max_uzunluk = 512 * 1024 * 1024

    # --- props adayları ---------------------------------------------------
    props_konumlar = []
    k = veri.find(props)
    while k >= 0:
        props_konumlar.append(k)
        k = veri.find(props, k + 1)
    if not props_konumlar:
        raise HataRaporu('lzma', f'props imzası {props.hex()}',
                         'tüm dosya', 0,
                         'LZMA props baytları bulunamadı — aile dışı veya '
                         'bozuk dosya')

    # --- PACKER_INFO tablo adayları (RVA yorumu önce, ham yedek) ----------
    adaylar = []
    for p in props_konumlar:
        p_rva = pe.ham_rva(p)
        if p_rva is not None:
            adaylar.append(('rva', p, p_rva))
        adaylar.append(('ham', p, p))
    tablo_adaylari = []
    for yorum, p, src in adaylar:
        desen = struct.pack('<II', src, 5)
        k = veri.find(desen)
        while k >= 0:
            tablo_adaylari.append((0 if yorum == 'rva' else 1, k, yorum, p))
            k = veri.find(desen, k + 1)
    tablo_adaylari.sort()
    if not tablo_adaylari:
        raise HataRaporu(
            'lzma', f'<props_RVA/ham><00000005> 8-bayt deseni '
                    f'(props {[hex(p) for p in props_konumlar]})',
            'tüm dosya', 0,
            'PACKER_INFO tablosu bulunamadı — tablo deseni yok (Y16/Y22)')

    # --- tablo oku + decode (ilk geçerli aday kazanır) --------------------
    denemeler = []
    for _, tablo_ham, yorum, props_ham in tablo_adaylari:
        girdiler = []
        for i in range(64):
            if tablo_ham + i * 8 + 8 > len(veri):
                break
            src, dst = struct.unpack_from('<II', veri, tablo_ham + i * 8)
            girdiler.append((src, dst))
        if not girdiler or girdiler[0][1] != 5:
            denemeler.append({'tablo_ham': hex(tablo_ham), 'yorum': yorum,
                              'sonuc': 'ilk girdi Dst=5 değil — geçersiz'})
            continue
        akislar = {}
        akis_detay = []
        for idx, (src, dst) in enumerate(girdiler[1:], start=1):
            if src == 0 and dst == 0:
                break
            ham = (pe.rva_ham(src) if yorum == 'rva'
                   else (src if 0 <= src < len(veri) else None))
            if ham is None:
                break                       # tablo sonu: src ham uzaya eşlenmiyor
            try:
                d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                                          filters=filtre)
                cikti = d.decompress(veri[ham:], max_length=max_uzunluk)
            except Exception as e:
                denemeler.append(
                    {'girdi': idx, 'src': hex(src), 'hata': f'{type(e).__name__}'})
                break
            if not cikti:
                break                       # sessiz-sıfır tuzağı (V335): hata say
            akislar[dst] = cikti
            akis_detay.append({'girdi': idx, 'src_rva': hex(src),
                               'src_ham': hex(ham), 'dst_rva': hex(dst),
                               'uzunluk': len(cikti)})
        if akislar:
            kanit = (f'Y22 reçete + V468-0b canlı ölçüm (Src=RVA) · '
                     f'tablo ham {hex(tablo_ham)} ({yorum} yorumu) · '
                     f'props ham {hex(props_ham)}')
            return akislar, {
                'props_ham': [hex(p) for p in props_konumlar],
                'tablo_ham': hex(tablo_ham), 'src_yorumu': yorum,
                'akis_sayisi': len(akislar),
                'akislar': akis_detay,
                'reddedilen_adaylar': denemeler[:8],
            }, kanit
        denemeler.append({'tablo_ham': hex(tablo_ham), 'yorum': yorum,
                          'sonuc': 'geçerli akış çıkmadı'})

    raise HataRaporu(
        'lzma', 'PACKER_INFO girdilerinden LZMA FORMAT_RAW decode',
        f'{len(tablo_adaylari)} tablo adayı',
        f'{len(denemeler)} deneme, 0 akış',
        'hiçbir aday tablo decode üretmedi — ' + str(denemeler[:3]))
