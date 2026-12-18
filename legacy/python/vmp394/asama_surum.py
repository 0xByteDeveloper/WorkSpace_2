"""asama_surum — V471 sürüm matrisi: profil parmak izi + sınıflama + dayanıklılık.

İlk aile-dışı canlı örnek (IMGUIM, V471-0a/0b/0c) ile ölçülen yapısal alanlar:
  · dll_bayragi / akis_sayisi / rsz0_bolum_sayisi / ad_ailesi (S4-S5 genişlemesi)
  · kalici_iat_bolumu (SING .UzA1 · IMGUIM .x' — standart-ad-dışı küçük ham bölüm,
    dword'ları geçerli RVA)
  · idata/reloc/rsrc bölümleri · vm_akisli_bolum_sayisi · ep_bolumu_ham_rsz

Kanıt zinciri: Ö27-Ö43 (V471-0a/0b/0c) · doc/BL_05 · knowledge/imzalar_v2.yaml
"""
import hashlib
import os

from . import kb as kb_modul
from .asama_lzma import lzma_asamasi
from .asama_tespit import tespit_asamasi
from .pe32 import PE32, PEHata

# derleyici-standartı bölüm adları (VMP-ekli bölümler bunların DIŞINDADIR;
# üç gerçek örnekte ölçüldü: özgün adlar korunur, VMP adları rastgele)
STANDART_ADLAR = {'.text', '.rdata', '.data', '.idata', '.tls', '.00cfg',
                  '.rsrc', '.reloc', '.bss', '.edata', '.didat', '.debug',
                  '.CRT', '.didat'}


def _ad_ailesi(pe, kb):
    for b in pe.bolumler:
        for aile in kb['imzalar']['ad_aileleri']:
            if b.ad.startswith(aile):
                return aile
    return 'yok'


def _kalici_iat(pe):
    """Standart-ad-dışı küçük ham bölüm, dword'ları geçerli RVA → SING .UzA1 / IMGUIM .x'."""
    import struct
    for b in pe.bolumler:
        if b.ad in STANDART_ADLAR or not (0 < b.rsz <= 0x1000):
            continue
        n = b.rsz // 4
        if n < 8:
            continue
        dw = struct.unpack_from('<%dI' % n, pe.veri, b.ham)
        gecerli = sum(1 for d in dw if any(
            x.va <= d < x.va + max(x.vsz, x.rsz) for x in pe.bolumler))
        if gecerli >= 10:
            return 1, b.ad
    return 0, None


def parmak_izi(pe, akislar, kb):
    """Yapısal parmak izi alanları (özgün dosyadan ölçülür)."""
    kalici_iat, kalici_iat_ad = _kalici_iat(pe)
    standart_disi_akisli = 0
    for dst in akislar:
        for b in pe.bolumler:
            if b.va == dst and b.vsz >= 0x100000 and b.ad not in STANDART_ADLAR:
                standart_disi_akisli += 1
    ep_bol = pe.ep_bolumu()
    return {
        'dll_bayragi': 1 if pe.dll else 0,
        'akis_sayisi': len(akislar),
        'rsz0_bolum_sayisi': len(pe.rsz0_bolumler()),
        'ad_ailesi': _ad_ailesi(pe, kb),
        'kalici_iat_bolumu': kalici_iat,
        'kalici_iat_bolum_adi': kalici_iat_ad,
        'idata_bolumu': 1 if any(b.ad == '.idata' for b in pe.bolumler) else 0,
        'reloc_bolumu': 1 if any(b.ad == '.reloc' for b in pe.bolumler) else 0,
        'rsrc_bolumu': 1 if any(b.ad == '.rsrc' for b in pe.bolumler) else 0,
        'vm_akisli_bolum_sayisi': standart_disi_akisli,
        'ep_bolumu_ham_rsz': hex(ep_bol.rsz) if ep_bol else None,
    }


def profil_siniflandir(oz, kb):
    """Parmak izini KB profilleriyle eşleştir; birebir alan eşleşmesi gerekir."""
    for ad, profil in kb['imzalar_v2']['profiller'].items():
        uyum = True
        for alan, deger in profil.items():
            if alan in ('aciklama', 'kanit'):
                continue
            if oz.get(alan) != deger:
                uyum = False
                break
        if uyum:
            return ad
    return None


def surum_asamasi(pe, akislar, kb):
    """Aşama çıktısı: parmak izi + profil + dayanıklılık notu."""
    oz = parmak_izi(pe, akislar, kb)
    profil = profil_siniflandir(oz, kb)
    not_ = None
    if profil is None:
        not_ = ('bilinen profillerle birebir eşleşmedi — yeni profil adayı; '
                'universalAllver ekseni doldurulduğunda sınıflama güncellenir')
    return {
        'parmak_izi': oz,
        'profil': profil,
        'not': not_,
        'kanit': 'V471-0a/0b/0c (Ö27-Ö43) · knowledge/imzalar_v2.yaml · BL_05',
    }


def _ornek_karar(kok, ad, blg, kb):
    """Tek örneği işle: tespit + lzma + parmak izi + beklenti karşılaştırması."""
    yol = os.path.join(kok, blg['yol'])
    satir = {'ornek': ad, 'yol': blg['yol'], 'beklenen_profil': blg['profil'],
             'beklenen_tespit': blg['tespit']}
    if not os.path.isfile(yol):
        satir['durum'] = 'dosya yok — atlandı'
        return satir, None, None
    veri = open(yol, 'rb').read()
    satir['sha256_esit'] = hashlib.sha256(veri).hexdigest() == blg['sha256']
    try:
        pe = PE32(veri)
    except PEHata as e:
        satir['durum'] = f'PE ayrıştırma hatası: {e}'
        return satir, None, None
    t = tespit_asamasi(pe, kb)
    satir['tespit'] = t['teshis']
    satir['guven'] = t['guven']
    satir['tespit_beklenen_ile_uyumlu'] = (
        (t['teshis'].startswith('PACKED') and blg['tespit'].startswith('PACKED'))
        or (not t['teshis'].startswith('PACKED')
            and not blg['tespit'].startswith('PACKED')))
    if not t['teshis'].startswith('PACKED'):
        satir['durum'] = 'tamam (PACKED değil — lzma/parmak izi atlandı)'
        return satir, None, None
    try:
        akislar, detay, _kanit = lzma_asamasi(pe, kb)
    except Exception as e:                    # noqa: BLE001 — matris dayanıklı kalmalı
        satir['durum'] = f'lzma aşaması hatası: {e}'
        return satir, None, None
    oz = parmak_izi(pe, akislar, kb)
    profil = profil_siniflandir(oz, kb)
    satir['parmak_izi'] = oz
    satir['profil'] = profil
    satir['profil_uyumu'] = (profil == blg['profil'])
    # motor değişmezleri (imzalar_v2.motor_uyumlulugu)
    satir['degismezler'] = {
        'props_tekil': len(detay['props_ham']) == 1,
        'akis_sayisi': detay['akis_sayisi'],
        'src_yorumu': detay['src_yorumu'],
        'akislar_bos_degil': len(akislar) > 0,
    }
    satir['durum'] = ('tamam' if satir['profil_uyumu']
                      and satir['tespit_beklenen_ile_uyumlu']
                      and satir['sha256_esit'] else 'UYUMSUZLUK')
    return satir, akislar, detay


def matris_olustur(kok=None, kb=None):
    """Bilinen tüm örnekler üzerinde sürüm matrisi (V471 Aşama D çıkışı)."""
    if kb is None:
        kb = kb_modul.kb_yukle()
    if kok is None:
        kok = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    satirlar = []
    for ad, blg in kb['imzalar_v2']['ornekler'].items():
        satir, _akislar, _detay = _ornek_karar(kok, ad, blg, kb)
        satirlar.append(satir)
    tamam = sum(1 for s in satirlar if s.get('durum') == 'tamam')
    uyumsuz = [s['ornek'] for s in satirlar if s.get('durum') == 'UYUMSUZLUK']
    return {
        'satirlar': satirlar,
        'ozet': {
            'ornek_sayisi': len(satirlar),
            'tamam': tamam,
            'uyumsuz': uyumsuz,
            'universalallver_durum': kb['imzalar_v2']['universalallver']['durum'],
            'universalallver_gereken': kb['imzalar_v2']['universalallver']['gereken_ornek'],
            'kanit': 'V471 · knowledge/imzalar_v2.yaml',
        },
    }
