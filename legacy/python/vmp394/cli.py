"""cli — tek-komut arayüz: dosya → teşhis → aç (K5).

    python3 -m vmp394 unpack <dosya>
        [--stage all|tespit|lzma|bolum|import|oep|tohum|devirt|okv|idata|strings]
        [--json] [--oep-duzurt] [--referans orijinal] [--cikti-dizin out]
    python3 -m vmp394 matris
    python3 -m vmp394 izleme        (kampanya durumu + λ=3,0 protokolü)

Güvenlik (K6): girdi salt-okur; tüm çıktılar out/<girdi-sha256>/ kum havuzunda.
Hata modu (K13): teşhis yumuşak, unpack katı (HataRaporu → ne/nerede/neden).
"""
import argparse
import hashlib
import json
import os
import sys

from . import SURUM
from . import kb as kb_modul
from .asama_bolum import bolum_asamasi
from .asama_devirt import devirt_asamasi, referanssız_devirt
from .asama_idata import idata_asamasi
from .asama_import import import_asamasi
from .asama_lzma import HataRaporu, lzma_asamasi
from .asama_oep import oep_asamasi
from .asama_okv import okv_asamasi
from .asama_surum import matris_olustur, surum_asamasi
from .asama_tespit import tespit_asamasi
from .asama_tohum import tohum_asamasi
from .izleme import izleme_raporu
from .manifest import ep_duzelt, manifest_olustur, sha256, yazdir
from .pe32 import PE32, PEHata
from .string_sifre import string_asamasi

BUTUN_ASAMALAR = ('tespit', 'lzma', 'surum', 'bolum', 'import', 'oep',
                  'tohum', 'devirt', 'okv', 'idata', 'strings')


def boru_hatti(girdi_yolu, asamalar, kb, cikti_koku, oep_duzurt_istegi,
               referans_yolu=None):
    """Aşama boru hattını koşur; (manifest, çıkan_dosyalar) döndürür."""
    with open(girdi_yolu, 'rb') as f:
        veri = f.read()
    girdi_sha = hashlib.sha256(veri).hexdigest()
    kum = os.path.join(cikti_koku, girdi_sha)
    os.makedirs(kum, exist_ok=True)

    sonuclear = {'girdi_sha256': girdi_sha, 'girdi_boyut': len(veri),
                 'asamalar': {}}
    cikanlar = {}
    hata = None
    pak_pe = None            # okv/idata aşamaları paketli PE'ye de ihtiyaç duyar
    pak_akislar = None
    fu = fu2 = None          # FULLUNPACK v1/v2 baytları (idata girdisi)
    try:
        pe = PE32(veri)
        pak_pe = pe
        if 'tespit' in asamalar:
            sonuclear['asamalar']['tespit'] = tespit_asamasi(pe, kb)
            t = sonuclear['asamalar']['tespit']['teshis']
            if not t.startswith('PACKED') and (set(asamalar) - {'tespit', 'strings'}):
                # strings (V481) UNPACKED girdide de anlamlıdır — kapı yalnız
                # gerçek unpack aşamaları için geçerli.
                raise HataRaporu(
                    'tespit-kapısı', 'PACKED aile teşhisi', t,
                    sonuclear['asamalar']['tespit']['guven'],
                    'unpack boru hattı yalnız PACKED dosyada devam eder — '
                    'kayıt için --stage tespit kullanın')
        akislar = {}
        if 'lzma' in asamalar:
            akislar, detay, kanit = lzma_asamasi(pe, kb)
            detay['kanit'] = kanit
            sonuclear['asamalar']['lzma'] = detay
            pak_akislar = akislar
        if 'surum' in asamalar:
            sonuclear['asamalar']['surum'] = surum_asamasi(pe, akislar, kb)
        if 'bolum' in asamalar:
            yeni_veri, malzelesenler = bolum_asamasi(pe, akislar)
            cikanlar['unpacked.exe'] = os.path.join(kum, 'unpacked.exe')
            with open(cikanlar['unpacked.exe'], 'wb') as f:
                f.write(yeni_veri)
            # altın karşılaştırması (KB'de varsa)
            altin_esit = None
            for ad, blg in kb['altin']['ikililer'].items():
                if ad.endswith('_packed') and blg['sha256'] == girdi_sha:
                    altin_ad = ad.replace('_packed', '_altin')
                    altin_sha = kb['altin']['ikililer'][altin_ad]['sha256']
                    altin_esit = (sha256(cikanlar['unpacked.exe'])
                                  == altin_sha)
                    break
            sonuclear['asamalar']['bolum'] = {
                'malzelesenler': malzelesenler,
                'cikti': 'unpacked.exe',
                'sha256': sha256(cikanlar['unpacked.exe']),
                'sha256_altin_esit': altin_esit,
                'kanit': 'V468-0d malzemeleştirme kuralı · doc/BL_02',
            }
            pe = PE32(yeni_veri)   # sonraki aşamalar malzemeleşmiş PE'de
        if 'import' in asamalar:
            sonuclear['asamalar']['import'] = import_asamasi(pe, akislar, kb)
        if 'oep' in asamalar:
            oep = oep_asamasi(pe, akislar, kb, girdi_sha=girdi_sha)
            sonuclear['asamalar']['oep'] = oep
            if oep_duzurt_istegi:
                bilinen = oep.get('bilinen_adayda')
                if bilinen and oep.get('aile_bilinen_oep'):
                    rva = int(oep['aile_bilinen_oep'], 16)
                    duzeltilmis = ep_duzelt(pe.veri, rva)
                    cikanlar['unpacked_oep.exe'] = os.path.join(
                        kum, 'unpacked_oep.exe')
                    with open(cikanlar['unpacked_oep.exe'], 'wb') as f:
                        f.write(duzeltilmis)
                    sonuclear['asamalar']['oep']['ep_yazildi'] = hex(rva)
                else:
                    raise HataRaporu(
                        'oep', 'doğrulanmış OEP (B6 protokolü)',
                        f"adaylar {oep['adaylar']}",
                        'doğrulama yok',
                        '--oep-duzurt reddedildi: doğrulanmamış aday EP '
                        'yazılamaz (yanlış EP riski)')
        if 'tohum' in asamalar:
            tohum = tohum_asamasi(pe, kb)
            siteler = tohum.pop('siteler', [])
            dsonlar = tohum.pop('dispatch_sonlari', [])
            sonuclear['asamalar']['tohum'] = tohum
            if siteler:
                # saatler-katmanı tam girdi listesi kum havuzuna yazılır
                import json as _json
                tohum_yolu = os.path.join(kum, 'tohum_siteleri.json')
                with open(tohum_yolu, 'w', encoding='utf-8') as f:
                    _json.dump({'siteler': [hex(s) for s in siteler],
                                'dispatch_sonlari': [hex(s) for s in dsonlar],
                                'site_sayisi': len(siteler)}, f,
                               ensure_ascii=False, indent=1)
                cikanlar['tohum_siteleri.json'] = tohum_yolu
                tohum['tam_liste'] = 'tohum_siteleri.json'
        if 'devirt' in asamalar:
            # Aşama H (V473): import-koçan envanteri + geri-yazım —
            # referans (özgün) dosya zorunlu (K6: her ikisi salt-okur)
            if referans_yolu:
                ref_veri = open(referans_yolu, 'rb').read()
                orj_pe = PE32(ref_veri)
                mt_o = orj_pe.metin_bolumu()
                text_o = ref_veri[mt_o.ham:mt_o.ham + mt_o.rsz]
                mt_p = pe.metin_bolumu()
                text_p = akislar.get(mt_p.va) if akislar else None
                if text_p is None:
                    text_p = pe.veri[mt_p.ham:mt_p.ham + mt_p.rsz]
                sonuclear['asamalar']['devirt'] = devirt_asamasi(
                    pe, orj_pe, text_p, text_o)
            else:
                # V474: referanssız mod (Aşama H adım-3 ilk dilim) —
                # envanter + stub anatomi + dinamik isim kayıtları
                sonuclear['asamalar']['devirt'] = referanssız_devirt(
                    pe, akislar)
        if 'okv' in asamalar:
            # Aşama OKV (V476+V477 · H4-2a/b): import isim şifresi
            # referanssız kırığı + FULLUNPACK. Asla hata üretmez (K13):
            # OKV sınıfı olmayan profillerde yumuşak 'durum: yok'.
            okv = okv_asamasi(pak_pe, veri, pak_akislar or akislar, kb,
                              mat_pe=(pe if pe.veri is not veri else None),
                              mat_veri=(pe.veri if pe.veri is not veri
                                        else None),
                              referans_yolu=referans_yolu)
            fu = okv.pop('_fu_veri', None)
            fu2 = okv.pop('_fu2_veri', None)
            sonuclear['asamalar']['okv'] = okv
            if fu is not None:
                fu_yolu = os.path.join(kum, 'FULLUNPACK.exe')
                with open(fu_yolu, 'wb') as f:
                    f.write(fu)
                cikanlar['FULLUNPACK.exe'] = fu_yolu
                okv.setdefault('fullunpack', {})['sha256'] = sha256(fu_yolu)
            if fu2 is not None:
                fu2_yolu = os.path.join(kum, 'FULLUNPACK_v2.exe')
                with open(fu2_yolu, 'wb') as f:
                    f.write(fu2)
                cikanlar['FULLUNPACK_v2.exe'] = fu2_yolu
                okv.setdefault('fullunpack_v2', {})['sha256'] = sha256(
                    fu2_yolu)
            if okv.get('import_girdi_sayisi'):
                imp_yolu = os.path.join(kum, 'referanssiz_import.json')
                with open(imp_yolu, 'w', encoding='utf-8') as f:
                    json.dump(okv['referanssiz_import'], f, indent=1,
                              ensure_ascii=False)
                cikanlar['referanssiz_import.json'] = imp_yolu
        if 'strings' in asamalar:
            # Aşama STRINGS (V487 · İş-1): .data program-içi string şifresi —
            # mono-F modeli (V485 kanıt, V486 18 çift), sayfa ayrıştırma,
            # şablon eşleme, kullanıcı 15 kısmi çözüm. Asla hata üretmez (K13).
            sonuclear['asamalar']['strings'] = string_asamasi(pak_pe, veri, kb)
        if 'idata' in asamalar:
            # Aşama İDATA (V479 · H4-2c): FULLUNPACK çalıştırılabilirliği —
            # .idata yeniden-inşası + TLS + DD düzeltmeleri. v2 (referans
            # geri-yazımlı) varsa onun üstünde; yoksa v1 (referanssız,
            # idata-yürüyüş modu). Asla hata üretmez (K13).
            if fu2 is not None or fu is not None:
                kaynak = fu2 if fu2 is not None else fu
                idt = idata_asamasi(pak_pe, veri, pak_akislar or akislar,
                                    kb, kaynak, PE32(kaynak),
                                    referans_yolu=referans_yolu)
                fu3 = idt.pop('_fu3_veri', None)
                sonuclear['asamalar']['idata'] = idt
                if fu3 is not None:
                    fu3_yolu = os.path.join(kum, 'FULLUNPACK_v3.exe')
                    with open(fu3_yolu, 'wb') as f:
                        f.write(fu3)
                    cikanlar['FULLUNPACK_v3.exe'] = fu3_yolu
                    idt.setdefault('fullunpack_v3', {})[
                        'sha256'] = sha256(fu3_yolu)
            else:
                sonuclear['asamalar']['idata'] = {
                    'durum': 'yok',
                    'neden': 'FULLUNPACK üretilemedi — okv aşaması gerekli'}
    except (HataRaporu, PEHata) as e:
        if isinstance(e, HataRaporu):
            hata = e.sozluk()
        else:
            hata = {'asama': 'pe', 'neden': str(e), 'aranan': 'MZ/PE başlığı',
                    'bakilan': 'dosya başı', 'bulunan': 'geçersiz'}
    m = manifest_olustur(girdi_yolu, sonuclear, hata)
    mj, rt = yazdir(kum, m)
    cikanlar['manifest.json'] = mj
    cikanlar['rapor.txt'] = rt
    return m, cikanlar


def ana(argv=None):
    p = argparse.ArgumentParser(
        prog='vmp394',
        description='VMProtect 3.9.4 aile tespit + statik unpack '
                    f'(v{SURUM}, sıfır bağımlılık)')
    alt = p.add_subparsers(dest='komut')
    u = alt.add_parser('unpack', help='dosya → teşhis → aç')
    u.add_argument('dosya')
    u.add_argument('--stage', default='all',
                   choices=['all'] + list(BUTUN_ASAMALAR),
                   help='aşama seçimi (varsayılan: all)')
    u.add_argument('--json', action='store_true',
                   help="manifest.json çıktısını stdout'a bas")
    u.add_argument('--oep-duzurt', action='store_true', dest='oep_duzurt',
                   help="doğrulanmış OEP'yi EP'ye yaz (ayrı dosya)")
    u.add_argument('--referans', default=None, dest='referans',
                   help='devirt aşaması için özgün (paketlenmemiş) dosya')
    u.add_argument('--cikti-dizin', default='out', dest='cikti_koku',
                   help='çıktı kökü (varsayılan: out/)')
    alt.add_parser('surum', help='sürümü yazdır')
    m2 = alt.add_parser('matris', help='sürüm matrisi (V471) — bilinen örnekler')
    m2.add_argument('--json', action='store_true',
                    help='matris JSON çıktısını stdout\'a bas')
    iz = alt.add_parser('izleme', help='kampanya durumu + λ=3,0 protokolü '
                                       '(İzleme-6 · K9/K10 · salt-okur)')
    iz.add_argument('--json', action='store_true',
                    help='durum JSON çıktısını stdout\'a bas')
    arg = p.parse_args(argv)

    if arg.komut == 'surum' or not arg.komut:
        print(f'vmp394 v{SURUM} — python3 -m vmp394 unpack <dosya>')
        return 0
    if arg.komut == 'unpack':
        if not os.path.isfile(arg.dosya):
            print(f'hata: dosya yok: {arg.dosya}', file=sys.stderr)
            return 2
        try:
            kb = kb_modul.kb_yukle()
            kb_modul.kb_dogrula(kb)
        except Exception as e:
            print(f'hata: bilgi tabanı geçersiz: {e}', file=sys.stderr)
            return 3
        asamalar = (BUTUN_ASAMALAR if arg.stage == 'all'
                    else (arg.stage,))
        # bağımlılık genişletmesi: surum aşaması tespit+lzma çıktısına ihtiyaç duyar
        if 'surum' in asamalar:
            asamalar = tuple(a for a in BUTUN_ASAMALAR
                             if a in asamalar or a in ('tespit', 'lzma'))
        # devirt: tespit+lzma+bolum zinciri üzerinde koşar
        if 'devirt' in asamalar:
            asamalar = tuple(a for a in BUTUN_ASAMALAR
                             if a in asamalar
                             or a in ('tespit', 'lzma', 'bolum'))
        # okv (V476+V477): FULLUNPACK için tespit+lzma+bolum zinciri gerekir
        if 'okv' in asamalar:
            asamalar = tuple(a for a in BUTUN_ASAMALAR
                             if a in asamalar
                             or a in ('tespit', 'lzma', 'bolum'))
        # idata (V479): okv zinciri + okv aşaması gerekir
        if 'idata' in asamalar:
            asamalar = tuple(a for a in BUTUN_ASAMALAR
                             if a in asamalar
                             or a in ('tespit', 'lzma', 'bolum', 'okv'))
        # strings (V481): yalnız tespit (PE ayrıştırma) gerekir
        if 'strings' in asamalar:
            asamalar = tuple(a for a in BUTUN_ASAMALAR
                             if a in asamalar
                             or a in ('tespit',))
        m, cikanlar = boru_hatti(arg.dosya, asamalar, kb,
                                 arg.cikti_koku, arg.oep_duzurt,
                                 referans_yolu=arg.referans)
        if arg.json:
            print(json.dumps(m, indent=1, ensure_ascii=False))
        else:
            kum = os.path.dirname(cikanlar['manifest.json'])
            print(f"kum havuzu : {kum}")
            for ad, yol in cikanlar.items():
                print(f"  {ad:<18} {yol}")
            if 'hata' in m:
                print(f"HATA [{m['hata'].get('asama')}]: "
                      f"{m['hata'].get('neden')}")
                return 1
        return 0
    if arg.komut == 'izleme':
        print(izleme_raporu(json_cikti=arg.json))
        return 0
    if arg.komut == 'matris':
        try:
            kb = kb_modul.kb_yukle()
            kb_modul.kb_dogrula(kb)
        except Exception as e:
            print(f'hata: bilgi tabanı geçersiz: {e}', file=sys.stderr)
            return 3
        m = matris_olustur(kb=kb)
        kok = os.path.join('out', 'matris')
        os.makedirs(kok, exist_ok=True)
        with open(os.path.join(kok, 'surum_matrisi.json'), 'w',
                  encoding='utf-8') as f:
            json.dump(m, f, ensure_ascii=False, indent=1)
        if arg.json:
            print(json.dumps(m, indent=1, ensure_ascii=False))
        else:
            print(f"örnek: {m['ozet']['ornek_sayisi']} · tamam: "
                  f"{m['ozet']['tamam']} · uyumsuz: {m['ozet']['uyumsuz']}")
            for s in m['satirlar']:
                print(f"  {s['ornek']:<18} {str(s.get('profil')):<8} "
                      f"{str(s.get('tespit', s.get('durum')))[:44]:<44} "
                      f"{s.get('durum', '')}")
            print(f"universalAllver: {m['ozet']['universalallver_durum']} "
                  f"(gereken {m['ozet']['universalallver_gereken']} örnek)")
            print(f"matris dosyası: {os.path.join(kok, 'surum_matrisi.json')}")
        return 0
    p.print_help()
    return 0
