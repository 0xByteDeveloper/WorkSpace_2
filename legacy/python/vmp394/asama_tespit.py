"""asama_tespit — Aşama 1: yapısal teşhis + özellik parmak izi (V467 devamlılığı).

İmzalar S1-S5 · davranış birebir download/vmp394_tespitci.py ile eşit olmalı
(test_tespit 7/7 devamlılık şartı).
"""
from . import kb as kb_modul


def _skaler_dict(bolumler):
    return [{'ad': b.ad, 'vsz': b.vsz, 'va': b.va, 'rsz': b.rsz,
             'ham': b.ham} for b in bolumler]


def tespit_asamasi(pe, kb=None):
    """PE32 → teşhis sözlüğü (yumuşak mod: asla hata fırlatmaz)."""
    if kb is None:
        kb = kb_modul.kb_yukle()
    lzma_props = kb_modul.bayt_dizisi(kb['imzalar']['lzma_props_bayt'])
    ad_aileleri = kb['imzalar']['ad_aileleri']

    veri = pe.veri
    bolumler = pe.bolumler
    ep = pe.ep_rva

    # S1: RSZ=0 deseni
    rsz0 = [b for b in bolumler if b.vsz > 0 and b.rsz == 0]
    s1 = len(rsz0) >= 3

    # S2: LZMA props
    lzma_konum = [i for i in range(len(veri) - 5)
                  if veri[i:i + 5] == lzma_props]
    s2 = len(lzma_konum) >= 1

    # S3: EP dev ham-veri bölgesi içinde
    ep_bolum = pe.ep_bolumu()
    vm_akis = pe.vm_akis_bolumu()
    s3 = bool(ep_bolum and vm_akis and ep_bolum.ad == vm_akis.ad)

    # S4: bölüm ad ailesi
    ad_eslesme = [b.ad for b in bolumler
                  if any(b.ad.startswith(a) for a in ad_aileleri)]
    s4 = len(ad_eslesme) >= 1

    # S5: 32-bit DLL
    s5 = pe.dll

    imzalar = {'S1_rsz0_deseni': s1,
               'S2_lzma_props': s2,
               'S3_ep_vm_akisinda': s3,
               'S4_ad_ailesi': s4,
               'S5_32bit_dll': s5}
    skor = sum(imzalar.values())

    if skor >= 4 and s1:
        tes = 'PACKED — VMProtect 3.9.4 AİLESİ'
    elif skor >= 3 and s1:
        tes = 'PACKED — VMProtect ailesi (muhtemel)'
    elif (not s1) and s2 and vm_akis and ad_eslesme:
        tes = ('ACILMIS — bölümler maddeleşmiş, VM akışı hâlâ paketli '
               '(önceden unpack edilmiş kopya)')
    else:
        tes = 'TEMIZ / FARKLI PACKER'

    # IAT ipucu (SING .UzA1 düzeni)
    iat_ipucu = None
    for b in bolumler:
        if 0x400 <= b.rsz <= 0x2000 and b.rsz > 0 and b.vsz < 0x2000:
            if b.ad not in ('.reloc', '.rsrc'):
                iat_ipucu = {'bolum': b.ad, 'boyut': hex(b.rsz),
                             'yorum': 'ham-verili küçük bölüm — IAT adayı '
                                      '(SING .UzA1 düzeni)'}

    return {
        'teshis': tes,
        'guven': f'{skor}/5',
        'imzalar': imzalar,
        'parmak_izi': {
            'ep_rva': hex(ep),
            'ep_bolumu': ep_bolum.ad if ep_bolum else None,
            'bolumler': [{'ad': b['ad'], 'vsz': hex(b['vsz']),
                          'rsz': hex(b['rsz'])} for b in _skaler_dict(bolumler)],
            'lzma_props_konum': [hex(k) for k in lzma_konum[:3]],
            'rsz0_bolumler': [b.ad for b in rsz0],
            'vm_akis_bolumu': {'ad': vm_akis.ad, 'rsz': hex(vm_akis.rsz)}
                              if vm_akis else None,
            'ad_ailesi_eslesme': ad_eslesme,
            'iat_ipucu': iat_ipucu,
            'not': ('dispatch profili / mutasyon sitesi / complexity katmanı '
                    'statik taramayla ÇIKMAZ — devirt hattı (BL_06+, V469) '
                    'gerekir; bu çıktı YAPISAL parmak izidir'),
        },
        'kanit': 'imzalar S1-S5: V466-1 ölçümü + V467 7/7 test · '
                 'doc/BL_05_Tespit.md',
    }
