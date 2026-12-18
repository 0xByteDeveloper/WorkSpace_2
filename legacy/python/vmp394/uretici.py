"""uretici — V470 karşı-üretim kapsülü: bilinen-ayarlı fikstür üreticisi (Y24/Y25).

"Karşı-üretim": packer motoru yerine, motordan ÇIKAN PAKETLEME BİÇİMİNİ birebir
üreten bir vekil konur. Her ayarın GERÇEĞİ üreticide bilinir (özgün bölüm
içerikleri, Y17 anahtarı, OEP + 32 bayt, malzemeleştirme altını) — böylece
tespitçi/unpacker, ÜRETTİĞİMİZ yeni dosyalar üzerinde bilinen-gerçekle sınanır.
Kapalı döngü (Y24 idempotent üretim · Y25 üret→tespit→aç→karşılaştır).

İki BAĞIMSIZ uygulama çapraz-denetlenir:
  · uretici._altin_kur  — V468-0d malzemeleştirme kuralının bağımsız kodlaması
    (bolumler.yaml'deki BELGELENEN kuraldan yazıldı, asama_bolum'a bakmadan)
  · vmp394.asama_bolum  — aracın yeniden-inşası
İkisinin çıktısı bayt-özdeş ÇIKMAK ZORUNDADIR; değilse kural iki taraftan
birinde bozuktur (tek-gerçeğin üç yüzü ilkesi, K3).

Üretilen dosya biçimi (VM bölümü ham verisi içinde, sırayla):
  [stub 0x80][Mod B: Y17 şifreli import tablosu HAM kopyası][dolgu]
  [props 5B][LZMA akışları][PACKER_INFO: (props_rva,5)+(src_rva,dst)*N]
  [sonlandırıcı: ham uzaya eşlenmeyen src][şifreli-bölge benzeri çöp]
Bölüm düzeni aile profili sırasını izler (bolumler.yaml): MOB .retard* ·
SING .UzA* (+ .UzA1 IAT işaretçi tablosu).

Determinizm: tüm rastgelelik hashlib-sha256 tohumlu random.Random ile sabit;
LZMA FORMAT_RAW çıktısı girdi+filtre belirleyicidir → aynı ayar her yerde
aynı baytları üretir (KB karsi_uretim.yaml sha256 çapraz-denetimi bunu bağlar).
"""
import hashlib
import lzma
import random
import re
import struct

from . import kb as kb_modul
from .pe32 import PE32

PROPS = b'\x5d\x00\x00\x00\x01'
FILTRE = [{'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 24,
           'lc': 3, 'lp': 0, 'pb': 2}]
SONLANDIRICI_SRC = 0xF7000000      # hiçbir bölüm sanal aralığına düşmeyen RVA
SONLANDIRICI_DST = 0xDEADBEEF

# bağımsız düzmetin-DLL deseni (asama_import.DLL_DESEN ile çapraz; buradan
# yazıldı — iki eşit regex birbirini denetler)
_DLL_DESEN = re.compile(rb'[A-Za-z0-9_.\-]{4,60}\.dll', re.IGNORECASE)


# --------------------------------------------------------------------------
# yardımcılar
# --------------------------------------------------------------------------

def _hizala(x, h=0x200):
    return (x + h - 1) // h * h


def _tohum(*anahtarlar):
    """(ayar, bölüm) → deterministik tohum (stdlib hashlib; sabit ortamdan bağımsız)."""
    metin = ':'.join(str(a) for a in anahtarlar)
    return int.from_bytes(hashlib.sha256(metin.encode()).digest()[:4], 'big')


def _rastgele(uz, tohum):
    r = random.Random(tohum)
    return bytes(r.randrange(256) for _ in range(uz))


def _rotl32(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _y17_sifrele(metin, key):
    """Y17 kayıt şifrelemesi: enc[i]=pt[i]^uint8(rotl32(key,i)+i); NUL da şifreli."""
    b = metin.encode('ascii') if isinstance(metin, str) else metin
    out = bytes(b[i] ^ ((_rotl32(key, i) + i) & 0xFF) for i in range(len(b)))
    return out + bytes([(_rotl32(key, len(b)) + len(b)) & 0xFF])


def _prolog_32(varyant):
    """Sentetik DllMain prologu (32 B) — KB maskesi 55 8b ec 83 ?? 0c 01 75."""
    govde = bytearray(b'\x55\x8b\xec\x83')
    govde.append(varyant)                       # 0x6d (sub) / 0x7d (cmp)
    govde += b'\x0c\x01\x75\x1a'
    govde += bytes.fromhex(
        '56 8b 75 08 57 6a 00 6a 00 6a 00 68 00 00 00 00 '
        'e8 00 00 00 00 5f 5e')
    assert len(govde) == 32
    return bytes(govde)


def _oep_bayt32(oep_spec, kb):
    """Ayarın OEP 32 baytı: KB ölçümü (aile-bilinen) ya da sentetik prolog."""
    if 'kaynak32' in oep_spec:
        return kb_modul.bayt_dizisi(
            kb['oep']['olculmus_32bayt_v468'][oep_spec['kaynak32']])
    return _prolog_32(oep_spec['varyant'])


# --------------------------------------------------------------------------
# AYAR KATALOĞU (5 ayar — rehber §6 Aşama C kabulü: dosya × 5 ayar)
# --------------------------------------------------------------------------

AYARLAR = {
    # A — MOB-benzeri temel: .retard* · düzmetin import (sbiedll dahil) ·
    #     OEP 0x9EB0 = aile-bilinen değer + KB 32/32 bayt (DOĞRULANDI yolu)
    'A_mob_temel': {
        'aciklama': ('MOB-benzeri temel — .retard* bölümleri, düzmetin import '
                     '(ntdll/python27/sbiedll), OEP 0x9EB0 aile-bilinen + '
                     '32/32 KB baytları'),
        'profil': 'MOB', 'vm_adi': '.retard1', 'props_konum': 0x200,
        'akis_bolumleri': ['.text', '.rdata', '.data', '.retard0'],
        'icerik_uzunluklari': {'.text': 0x10000, '.rdata': 0x8000,
                               '.data': 0x6000, '.retard0': 0x10000},
        'oep': {'rva': 0x9EB0, 'kaynak32': 'MOB_9eb0'},
        'yem': None,
        'import_mod': 'A',
        'dll_adlari': {'.rdata': ['ntdll.dll', 'python27.dll', 'shcore.dll',
                                  'user32.dll'],
                       '.data': ['imagehlp.dll'],
                       '.retard0': ['USER32.DLL', 'sbiedll.dll']},
        'iat': None, 'akissiz': None, 'rsrc': True,
    },
    # B — SING-benzeri: .UzA* bölümleri + .UzA1 kalıcı IAT işaretçi tablosu
    #     (dword'lar geçerli RVA'lar — Ö11) · OEP 0x5F070 aile-bilinen + 32/32
    'B_sing_iat': {
        'aciklama': ('SING-benzeri — .UzA* bölümleri, .UzA1 IAT işaretçi '
                     'tablosu (24 geçerli RVA dwordu), OEP 0x5F070 '
                     'aile-bilinen + 32/32 KB baytları'),
        'profil': 'SING', 'vm_adi': '.UzA2', 'props_konum': 0x200,
        'akis_bolumleri': ['.text', '.rdata', '.data', '.UzA0'],
        'icerik_uzunluklari': {'.text': 0x5F100, '.rdata': 0x10000,
                               '.data': 0x8000, '.UzA0': 0x10000},
        'oep': {'rva': 0x5F070, 'kaynak32': 'SING_5f070'},
        'yem': None,
        'import_mod': 'A',
        'dll_adlari': {'.rdata': ['d3d9.dll', 'xinput1_3.dll'],
                       '.UzA0': ['USER32.DLL', 'sbiedll.dll']},
        'iat': {'bolum': '.UzA1', 'rsz': 0x800, 'dword_sayisi': 24},
        'akissiz': None, 'rsrc': True,
    },
    # C — Y17 şifreli import (Mod B): düzmetin YOK; şifreli tablo özgün
    #     .rdata'da + V333 düzeni gibi HAM kopya VM bölümünde; bilinen key
    'C_y17_sifreli': {
        'aciklama': ('Y17 şifreli import (Mod B) — düzmetin yok; 14 KB-bilinen '
                     'metin + dolgu kayıtları key=0x7114E936 ile şifreli; tablo '
                     'özgün .rdata içinde VE packed ham verisinde (V333 düzeni)'),
        'profil': 'MOB', 'vm_adi': '.retard1', 'props_konum': 0x400,
        'akis_bolumleri': ['.text', '.rdata', '.data', '.retard0'],
        'icerik_uzunluklari': {'.text': 0x10000, '.rdata': 0x8000,
                               '.data': 0x6000, '.retard0': 0x10000},
        'oep': {'rva': 0x4800, 'varyant': 0x6d},
        'yem': None,
        'import_mod': 'B',
        'y17_key': 0x7114E936,
        'y17_konum': 0x400,          # .rdata içeriği içinde tablo başlangıcı
        'y17_tablo': [
            'api-ms-win-crt-environment-l1-1-0.dll',
            'api-ms-win-crt-runtime-l1-1-0.dll',
            'api-ms-win-crt-stdio-l1-1-0.dll',
            'api-ms-win-crt-math-l1-1-0.dll',
            'api-ms-win-crt-convert-l1-1-0.dll',
            'api-ms-win-crt-string-l1-1-0.dll',
            'api-ms-win-crt-locale-l1-1-0.dll',
            'api-ms-win-crt-filesystem-l1-1-0.dll',
            'api-ms-win-crt-time-l1-1-0.dll',
            'api-ms-win-crt-heap-l1-1-0.dll',
            'api-ms-win-crt-process-l1-1-0.dll',
            'api-ms-win-crt-utility-l1-1-0.dll',
            'api-ms-win-crt-multibyte-l1-1-0.dll',
            'api-ms-win-crt-conio-l1-1-0.dll',
            'sbiedll.dll', 'xinput1_3.dll', 'D3DCOMPILER_43.dll',
        ],
        'iat': None, 'akissiz': None, 'rsrc': True,
    },
    # D — hizasız akış + çoklu OEP adayı: .data içeriği 0x1234 (0x200 hizası
    #     DIŞI → yuvarlama+sıfır-dolgu yolu) · .text'te iki prolog (gerçek
    #     0x24680 + yem 0xCF901 — gerçek MOB'daki ikinci adayın RVA'sı)
    'D_hizasiz_coklu_aday': {
        'aciklama': ('Hizasız akış + çoklu OEP adayı — .data 0x1234 bayt '
                     '(yuvarlama yolu), .text içinde gerçek OEP 0x24680 + yem '
                     '0xCF901 (gerçek MOB yem-adayı ile aynı RVA); insan-onay '
                     'protokolü + --oep-duzurt reddi sınanır'),
        'profil': 'MOB', 'vm_adi': '.retard1', 'props_konum': 0x200,
        'akis_bolumleri': ['.text', '.rdata', '.data', '.retard0'],
        'icerik_uzunluklari': {'.text': 0xD2000, '.rdata': 0x8000,
                               '.data': 0x1234, '.retard0': 0x10000},
        'oep': {'rva': 0x24680, 'varyant': 0x6d},
        'yem': {'rva': 0xCF901, 'varyant': 0x7d},
        'import_mod': 'A',
        'dll_adlari': {'.rdata': ['ntdll.dll'], '.retard0': ['sbiedll.dll']},
        'iat': None, 'akissiz': None, 'rsrc': True,
    },
    # E — akışsız rsz=0 bölüm tuzağı + yerleşim varyasyonu: 5 rsz=0 bölümden
    #     biri (.retard9) PACKER_INFO'da karşılıksız → dokunulmaz kalmalı;
    #     props 0x800'de (yerleşim varyasyonu) · .rsrc yok
    'E_akissiz_tuzak': {
        'aciklama': ('Akışsız rsz=0 bölüm tuzağı — 5 sanal bölümden .retard9 '
                     'PACKER_INFO içinde karşılıksız (dokunulmazlık kuralı); '
                     'props konumu 0x800, .rsrc yok (yerleşim varyasyonu)'),
        'profil': 'MOB', 'vm_adi': '.retard1', 'props_konum': 0x800,
        'akis_bolumleri': ['.text', '.rdata', '.data', '.retard0'],
        'icerik_uzunluklari': {'.text': 0x10000, '.rdata': 0x8000,
                               '.data': 0x6000, '.retard0': 0x10000},
        'oep': {'rva': 0x3000, 'varyant': 0x6d},
        'yem': None,
        'import_mod': 'A',
        'dll_adlari': {'.rdata': ['ntdll.dll', 'user32.dll'],
                       '.retard0': ['sbiedll.dll']},
        'iat': None, 'akissiz': '.retard9', 'rsrc': False,
    },
}


# --------------------------------------------------------------------------
# içerik üretimi
# --------------------------------------------------------------------------

def _y17_tablo_baytlari(ayar):
    return b''.join(_y17_sifrele(m, ayar['y17_key'])
                    for m in ayar['y17_tablo'])


def _icerik_uret(ayar_adi, ayar, ad, kb):
    """Bir akış bölümünün ÖZGÜN (sıkıştırma öncesi) içeriği — gerçek burada."""
    uz = ayar['icerik_uzunluklari'][ad]
    buf = bytearray(_rastgele(uz, _tohum(ayar_adi, ad)))

    if ad == '.text':                          # OEP (+ yem) prologları
        off = ayar['oep']['rva'] - 0x1000
        b32 = _oep_bayt32(ayar['oep'], kb)
        buf[off:off + 32] = b32
        if ayar.get('yem'):
            yoff = ayar['yem']['rva'] - 0x1000
            buf[yoff:yoff + 32] = _prolog_32(ayar['yem']['varyant'])

    if ayar['import_mod'] == 'A':              # düzmetin DLL adları
        yer = 0x100
        buf[yer] = 0            # öncü NUL: rastgele bayt isme yapışmasın (V470 dersi)
        yer += 1
        for isim in ayar['dll_adlari'].get(ad, []):
            parca = isim.encode('ascii') + b'\0'
            buf[yer:yer + len(parca)] = parca
            yer += len(parca)

    if ayar['import_mod'] == 'B' and ad == '.rdata':
        tablo = _y17_tablo_baytlari(ayar)      # özgün dosyada şifreliydi
        kon = ayar['y17_konum']
        buf[kon:kon + len(tablo)] = tablo

    return bytes(buf)


def _iat_icerigi(ayar):
    """SING .UzA1: dword işaretçi tablosu — değerler malzemeleşmiş .text
    aralığına düşen geçerli RVA'lar (Ö11 düzeni)."""
    rsz = ayar['iat']['rsz']
    n = ayar['iat']['dword_sayisi']
    dwords = [0x20000 + i * 0x1800 + i * i * 0x40 for i in range(n)]
    icerik = b''.join(struct.pack('<I', d) for d in dwords)
    return icerik + b'\x00' * (rsz - len(icerik)), dwords


def _vm_icerigi(ayar_adi, ayar, vm_va, akislar, dst_vlar):
    """VM bölümü ham verisi: stub + [Y17 ham kopya] + props + akışlar +
    PACKER_INFO + sonlandırıcı + şifreli-bölge artığı."""
    parca = bytearray()
    parca += _rastgele(0x80, _tohum(ayar_adi, 'vm_stub'))
    if ayar['import_mod'] == 'B':
        # V333 düzeni: şifreli import tablosunun HAM kopyası da dosyada durur
        # (gerçek 3.9.4-ALL: key @ham 0x11BD4C2) — düşük ofsette
        parca += _y17_tablo_baytlari(ayar)
    if len(parca) < ayar['props_konum']:
        parca += _rastgele(ayar['props_konum'] - len(parca),
                           _tohum(ayar_adi, 'vm_dolgu'))
    assert len(parca) == ayar['props_konum'], 'props_konum tabloyla çakışıyor'

    props_yerel = len(parca)
    parca += PROPS
    src_yerel = {}
    for ad, akis in akislar.items():
        src_yerel[ad] = len(parca)
        parca += akis
    tablo_yerel = len(parca)
    tablo = struct.pack('<II', vm_va + props_yerel, 5)      # girdi[0]
    for ad in akislar:                                      # girdi[1..N]
        tablo += struct.pack('<II', vm_va + src_yerel[ad], dst_vlar[ad])
    parca += tablo
    parca += struct.pack('<II', SONLANDIRICI_SRC, SONLANDIRICI_DST)
    parca += _rastgele(16, _tohum(ayar_adi, 'vm_artik'))    # şifreli bölge

    rsz = max(_hizala(len(parca)), 0x100400)                # S3: VM bölümü dev
    parca += b'\x00' * (rsz - len(parca))
    return bytes(parca), props_yerel, tablo_yerel, src_yerel, rsz


# --------------------------------------------------------------------------
# PE yazıcı (bağımsız — tests/ortak.pe_uret'e bakılmadan yazıldı)
# --------------------------------------------------------------------------

def _pe_yaz(bolumler, ep_rva, dll=True):
    """bolumler: [{'ad','vsz','va','rsz','icerik'}] (tablo sırası) → PE baytları.

    rsz>0 bölümlerine tablo sırasıyla ardışık 0x200-hizalı ham ofsetler verilir;
    dosya son ham bölümün hizalı ucunda biter (altın-düzen append bunu izler).
    """
    n = len(bolumler)
    opt_boyut = 224
    bt = 0x80 + 24 + opt_boyut
    ham = _hizala(bt + n * 40)
    for i, b in enumerate(bolumler):
        b['tablo_ofset'] = bt + i * 40
        if b['rsz'] > 0:
            b['ham'] = ham
            ham += _hizala(b['rsz'])
        else:
            b['ham'] = 0

    buf = bytearray(ham)
    buf[0:2] = b'MZ'
    struct.pack_into('<I', buf, 0x3c, 0x80)
    buf[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', buf, 0x84, 0x14c)             # i386
    struct.pack_into('<H', buf, 0x86, n)
    struct.pack_into('<H', buf, 0x94, opt_boyut)
    struct.pack_into('<H', buf, 0x96, 0x2102 if dll else 0x0102)
    opt = 0x98
    struct.pack_into('<H', buf, opt, 0x10b)              # PE32
    struct.pack_into('<I', buf, opt + 16, ep_rva)        # AddressOfEntryPoint
    struct.pack_into('<I', buf, opt + 28, 0x10000000)    # ImageBase
    struct.pack_into('<I', buf, opt + 32, 0x1000)        # SectionAlignment
    struct.pack_into('<I', buf, opt + 36, 0x200)         # FileAlignment
    struct.pack_into('<H', buf, opt + 68, 3)             # Subsystem: CUI
    son_va = max(b['va'] + b['vsz'] for b in bolumler)
    struct.pack_into('<I', buf, opt + 56, _hizala(son_va, 0x1000))  # SizeOfImage
    struct.pack_into('<I', buf, opt + 60, _hizala(bt + n * 40))     # SizeOfHeaders
    struct.pack_into('<I', buf, opt + 92, 16)            # NumberOfRvaAndSizes

    for b in bolumler:
        o = b['tablo_ofset']
        buf[o:o + 8] = b['ad'].encode('ascii').ljust(8, b'\0')
        struct.pack_into('<III', buf, o + 8, b['vsz'], b['va'], b['rsz'])
        struct.pack_into('<I', buf, o + 20, b['ham'])
        kod = b['ad'] in ('.text',)
        struct.pack_into('<I', buf, o + 36,
                         0x60000020 if kod else 0xC0000040)
        if b['rsz'] > 0:
            buf[b['ham']:b['ham'] + len(b['icerik'])] = b['icerik']
    return bytes(buf)


def _altin_kur(packed, bolumler, akis_icerikleri):
    """V468-0d malzemeleştirme kuralının BAĞIMSIZ kodlaması.

    bolumler.yaml malzelestirme_kurali_v468_0d belgesinden yazıldı:
      1. packed TAMAMI kopyalanır · 2. rsz==0 && akışı var → rsz=hizalı uzunluk,
      ham=son uç · 3. sıralı append · 4. EP dokunulmaz · 5. akışsız bölüm
      dokunulmaz.  (asama_bolum.py'ye bakılmadan — çapraz denetim için.)
    """
    cikti = bytearray(packed)
    son = _hizala(max((b['ham'] + b['rsz'] for b in bolumler
                       if b['rsz'] > 0), default=0))
    for b in bolumler:
        if b['rsz'] != 0:
            continue
        akis = akis_icerikleri.get(b['va'])
        if akis is None:
            continue                       # akışı olmayan bölüm dokunulmaz
        rsz = _hizala(len(akis))
        struct.pack_into('<I', cikti, b['tablo_ofset'] + 16, rsz)
        struct.pack_into('<I', cikti, b['tablo_ofset'] + 20, son)
        if len(cikti) < son:
            cikti.extend(b'\x00' * (son - len(cikti)))
        cikti[son:son + len(akis)] = akis
        if len(cikti) < son + rsz:
            cikti.extend(b'\x00' * (son + rsz - len(cikti)))
        son += rsz
    return bytes(cikti)


# --------------------------------------------------------------------------
# ana üretim işlevi
# --------------------------------------------------------------------------

def kapsul_uret(ayar_adi, kb=None):
    """(packed, altin, beklenen) üçlüsü — tam deterministik."""
    if kb is None:
        kb = kb_modul.kb_yukle()
    ayar = AYARLAR[ayar_adi]

    # 1) özgün içerikler (sıkıştırma öncesi gerçek)
    icerikler = {ad: _icerik_uret(ayar_adi, ayar, ad, kb)
                 for ad in ayar['akis_bolumleri']}

    # 2) bölüm planı + VA yerleşimi (.text her zaman 0x1000'den başlar)
    bolumler = []
    va = 0x1000
    dst_vlar = {}
    for ad in ayar['akis_bolumleri']:
        vsz = _hizala(len(icerikler[ad]), 0x1000)
        bolumler.append({'ad': ad, 'tur': 'akis', 'vsz': vsz, 'va': va,
                         'rsz': 0, 'icerik': b''})
        dst_vlar[ad] = va
        va += vsz
    akissiz_va = None
    if ayar.get('akissiz'):
        akissiz_va = va
        bolumler.append({'ad': ayar['akissiz'], 'tur': 'sanal', 'vsz': 0x2000,
                         'va': va, 'rsz': 0, 'icerik': b''})
        va += 0x2000
    iat_va, iat_dwords = None, None
    if ayar.get('iat'):
        iat_va = va
        iat_icerik, iat_dwords = _iat_icerigi(ayar)
        bolumler.append({'ad': ayar['iat']['bolum'], 'tur': 'iat',
                         'vsz': 0x1000, 'va': va, 'rsz': ayar['iat']['rsz'],
                         'icerik': iat_icerik})
        va += 0x1000
    vm_va = va

    # 3) LZMA akışları + VM bölümü
    akislar = {ad: lzma.compress(ic, format=lzma.FORMAT_RAW, filters=FILTRE)
               for ad, ic in icerikler.items()}
    vm_icerik, props_yerel, tablo_yerel, src_yerel, vm_rsz = _vm_icerigi(
        ayar_adi, ayar, vm_va, akislar, dst_vlar)
    bolumler.append({'ad': ayar['vm_adi'], 'tur': 'vm',
                     'vsz': _hizala(vm_rsz, 0x1000), 'va': vm_va,
                     'rsz': vm_rsz, 'icerik': vm_icerik})
    va = vm_va + _hizala(vm_rsz, 0x1000)
    for kuyruk in ('.reloc', '.rsrc'):
        if kuyruk == '.rsrc' and not ayar.get('rsrc', True):
            continue
        bolumler.append({'ad': kuyruk, 'tur': 'kuyruk', 'vsz': 0x200,
                         'va': va, 'rsz': 0x200, 'icerik': b'\x00' * 0x200})
        va += 0x1000

    # 4) PE yazımı (EP VM stub'ında — S3)
    ep_rva = vm_va + 0x80
    packed = _pe_yaz(bolumler, ep_rva, dll=True)
    vm_ham = next(b['ham'] for b in bolumler if b['ad'] == ayar['vm_adi'])
    props_ham = vm_ham + props_yerel
    tablo_ham = vm_ham + tablo_yerel
    props_rva = vm_va + props_yerel
    src_rvalar = {ad: vm_va + src_yerel[ad] for ad in akislar}

    # 5) altın (bağımsız V468-0d kodlaması)
    altin = _altin_kur(packed, bolumler,
                       {dst_vlar[ad]: icerikler[ad] for ad in icerikler})

    # 6) yapısal öz-denetimler (üretici kendi çıktısını kanıtlar)
    pe = PE32(packed)
    assert pe.n_bolum == len(bolumler)
    assert pe.ham_rva(props_ham) == props_rva, 'props RVA eşlemesi bozuk'
    assert pe.rva_ham(SONLANDIRICI_SRC) is None, 'sonlandırıcı eşleniyor!'
    assert packed.count(PROPS) == 1, 'props baytları dosyada tek olmalı (S2)'
    assert packed.count(struct.pack('<II', props_rva, 5)) == 1, \
        'PACKER_INFO deseni tek olmalı'
    for ad in akislar:                        # LZMA roundtrip (üretim tarafı)
        d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=FILTRE)
        assert d.decompress(packed[pe.rva_ham(src_rvalar[ad]):]) == \
            icerikler[ad], f'{ad} akış roundtrip bozuk'
    desen = kb['oep']['dllmain_prolog_imzasi']['bayt']
    aday_ofsetler = kb_modul.desen_ara(icerikler['.text'], desen)
    beklenen_ofsetler = sorted(
        [ayar['oep']['rva'] - 0x1000] +
        ([ayar['yem']['rva'] - 0x1000] if ayar.get('yem') else []))
    assert aday_ofsetler == beklenen_ofsetler, \
        f'prolog adayları saptı: {aday_ofsetler} != {beklenen_ofsetler}'
    if ayar['import_mod'] == 'B':             # Mod A boşta kalmalı (Mod B koşsun)
        for ad, ic in icerikler.items():
            assert not _DLL_DESEN.search(ic), \
                f'Mod B ayarında düzmetin DLL adı sızdı: {ad}'
    altin_pe = PE32(altin)
    assert altin_pe.ep_rva == ep_rva, 'altın düzen EP dokunulmazlığını bozdu'
    for ad in icerikler:
        b = next(x for x in altin_pe.bolumler if x.ad == ad)
        assert b.rsz == _hizala(len(icerikler[ad])), f'{ad} altın rsz bozuk'
        assert altin[b.ham:b.ham + len(icerikler[ad])] == icerikler[ad], \
            f'{ad} altın içerik bozuk'
    if ayar.get('akissiz'):
        b = next(x for x in altin_pe.bolumler if x.ad == ayar['akissiz'])
        assert b.rsz == 0, 'akışsız bölüm dokunulmazlığı bozdu'

    # 7) beklentiler (test + betik bu gerçekle karşılaştırır)
    beklenen = {
        'ayar': ayar_adi,
        'aciklama': ayar['aciklama'],
        'profil': ayar['profil'],
        'ep_rva': hex(ep_rva),
        'oep_rva': hex(ayar['oep']['rva']),
        'adaylar': [hex(0x1000 + o) for o in aday_ofsetler],
        'oep_bilinen_eslesme': (ayar['profil'] == 'MOB'
                                and ayar['oep']['rva'] == 0x9EB0) or \
                               (ayar['profil'] == 'SING'
                                and ayar['oep']['rva'] == 0x5F070),
        'oep_32_32': 'kaynak32' in ayar['oep'],
        'akis_sayisi': len(akislar),
        'akis_uzunluklari': {hex(dst_vlar[ad]): len(icerikler[ad])
                             for ad in ayar['akis_bolumleri']},
        'malzelesen_sayisi': len(akislar),
        'props_ham': hex(props_ham), 'props_rva': hex(props_rva),
        'tablo_ham': hex(tablo_ham), 'tablo_desen_tek': True,
        'src_yorumu': 'rva',
        'import_mod': ayar['import_mod'],
        'dll_adlari': ({ad: sorted(isimlar)
                        for ad, isimlar in ayar['dll_adlari'].items()}
                       if ayar['import_mod'] == 'A' else {}),
        'y17': ({'key': hex(ayar['y17_key']),
                 'ham_kopya_ham': hex(vm_ham + 0x80),
                 'akis_konum': ayar['y17_konum'],
                 'akis_kaynak': f'akis_{hex(dst_vlar[".rdata"])}',
                 'kayit_sayisi': len(ayar['y17_tablo'])}
                if ayar['import_mod'] == 'B' else None),
        'iat': ({'bolum': ayar['iat']['bolum'],
                 'gecerli_rva_dword': ayar['iat']['dword_sayisi'],
                 'ornek_dword': hex(iat_dwords[0])}
                if ayar.get('iat') else None),
        'akissiz_bolum': ayar.get('akissiz'),
        'hizasiz': (
            {'.data': {'icerik': ayar['icerik_uzunluklari']['.data'],
                       'rsz': hex(_hizala(ayar['icerik_uzunluklari']['.data']))}}
            if ayar['icerik_uzunluklari']['.data'] % 0x200 else None),
        'vm_bolumu': ayar['vm_adi'],
        'packed_sha256': hashlib.sha256(packed).hexdigest(),
        'altin_sha256': hashlib.sha256(altin).hexdigest(),
        'packed_boyut': len(packed),
        'altin_boyut': len(altin),
        'kanit': 'Y24/Y25 kapalı döngü · V470 · uretici bağımsız altın kuralı',
    }
    return packed, altin, beklenen


def ayar_listesi():
    return sorted(AYARLAR)
