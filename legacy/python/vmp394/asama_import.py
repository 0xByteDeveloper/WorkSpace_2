"""asama_import — Aşama 4: import/IAT raporu (çift-mod).

Mod A: çözülen akışlarda düzmetin DLL-adı taraması (bu aile — V468-0c).
Mod B: Y17 known-plaintext saldırısı (import koruması açık yapılandırma) —
       yalnız Mod A boşsa çalışır (hız).
IAT : SING .UzA1 düzeni (dword işaretçi tablosu) / MOB çağrı-başına notu.
"""
import re

from . import kb as kb_modul

DLL_DESEN = re.compile(rb'[A-Za-z0-9_.\-]{4,60}\.dll', re.IGNORECASE)


def _rotl32(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _saldiri_4dilim(buf, pt, sinir=2):
    """Y17 4-dilim: her ofsette key türet + bağımsız baytlarla doğrula.

    Ders (V468): şifreli metin düz-metin baytıyla ÇAPALANAMAZ (enc[0] key'e
    bağlı) — tam ofset taraması zorunludur.
    """
    sonuc = []
    n, m = len(buf), len(pt)
    if m < 25:
        return sonuc
    for k in range(n - m + 1):
        b0 = buf[k] ^ pt[0]
        b8 = ((buf[k + 8] ^ pt[8]) - 8) & 0xFF
        b16 = ((buf[k + 16] ^ pt[16]) - 16) & 0xFF
        b24 = ((buf[k + 24] ^ pt[24]) - 24) & 0xFF
        key = b0 | (b24 << 8) | (b16 << 16) | (b8 << 24)
        # ilk doğrulama baytı (i=1) — çoğu aday burada ölür
        if buf[k + 1] ^ ((_rotl32(key, 1) + 1) & 0xFF) != pt[1]:
            continue
        tamam = True
        for i in range(2, m):
            if i % 8 == 0 and i <= 24:
                continue
            if buf[k + i] ^ ((_rotl32(key, i) + i) & 0xFF) != pt[i]:
                tamam = False
                break
        if tamam:
            sonuc.append({'konum': k, 'key': hex(key), 'metin':
                          pt.decode('ascii', 'replace')})
            if len(sonuc) >= sinir:
                break
    return sonuc


def _kayit_coz(buf, konum, key, en_az=6, en_fazla=64):
    """Konumdan itibaren tek NUL-sonlu kayıt çöz (i kayıt içinde 0'dan başlar).

    Dönüş: (düzmetin, adım) veya None (geçersiz kayıt).
    """
    out = bytearray()
    for j in range(en_fazla):
        if konum + j >= len(buf):
            return None
        b = buf[konum + j] ^ ((_rotl32(key, j) + j) & 0xFF)
        if b == 0:
            if len(out) < en_az:
                return None
            return bytes(out), j + 1
        if not (0x20 <= b < 0x7F):
            return None
        out.append(b)
    return None


def _zincir_say(buf, konum, key, en_az_kayit=3, en_az_uzunluk=6):
    """Zincir-filtre (V334): konumdan ileriye ≥en_az_kayit ardışık geçerli kayıt."""
    p = konum
    say = 0
    while p < len(buf):
        r = _kayit_coz(buf, p, key, en_az=en_az_uzunluk)
        if r is None:
            break
        p += r[1]
        say += 1
        if say >= en_az_kayit:
            break
    return say


def _saldiri_3dilim(buf, pt, sinir=2):
    """Y17 3-dilim + key[1] brute-force + zincir-filtre (kısa bilinen metin).

    Matematik (V468 düzeltmesi): i<24 doğrulama baytları key[1]'in yalnız
    bit-15'ini görür (rotl32 LSB penceresi bits 8-14'e ancak i>=24'te ulaşır)
    → 18-24 baytlık metinde yapısal doğrulama 128 aday bırakır; kesin sonuç
    V334 zincir-filtresiyle (>=3 ardışık geçerli kayıt) alınır.
    """
    sonuc = []
    n, m = len(buf), len(pt)
    if m < 17:
        return sonuc
    for k in range(n - m + 1):
        b0 = buf[k] ^ pt[0]
        b8 = ((buf[k + 8] ^ pt[8]) - 8) & 0xFF
        b16 = ((buf[k + 16] ^ pt[16]) - 16) & 0xFF
        # yapısal doğrulamayı geçen tüm key[1] adayları
        adaylar = []
        for k1 in range(256):
            key = b0 | (k1 << 8) | (b16 << 16) | (b8 << 24)
            tamam = True
            for i in range(1, m):
                if i in (8, 16):
                    continue
                if buf[k + i] ^ ((_rotl32(key, i) + i) & 0xFF) != pt[i]:
                    tamam = False
                    break
            if tamam:
                adaylar.append(key)
        # zincir-filtre: gerçek key tabloyu aydınlatır
        for key in adaylar:
            if _zincir_say(buf, k, key) >= 3:
                sonuc.append({'konum': k, 'key': hex(key),
                              'key1_brute': (key >> 8) & 0xFF,
                              'yontem': '3-dilim + zincir-filtre (V334)'})
                break
        if len(sonuc) >= sinir:
            break
    return sonuc


def _duzmetin_dll(akislar):
    bulgu = {}
    for dst, icerik in sorted(akislar.items()):
        isimler = sorted({m.group(0).decode('ascii', 'replace')
                          for m in DLL_DESEN.finditer(icerik)})
        if isimler:
            bulgu[hex(dst)] = isimler
    return bulgu


def _y17_fallback(veri, akislar, kb):
    """Mod B: ham dosya + akışlarda 4-dilim saldırı (bilinen metin listesiyle).

    V470 düzeltmesi: KB yolu import.mod_b_sifreli_y17.bilinen_metin_listesi —
    eski 'import.bilinen_metin_listesi' yolu V468'de hiçbir testte uçtan uca
    koşmadığı için (Mod A her zaman doluydu) farkedilmemiş ölü-yol hatasıydı;
    karşı-üretim kapsülü Ayar C'de ilk koşuşta yakaladı.
    """
    bulgular = []
    metinler = [m.encode('ascii')
                for m in kb['import']['mod_b_sifreli_y17']
                ['bilinen_metin_listesi']
                if len(m) >= 25]
    hedefler = [('ham_dosya', veri)] + [
        (f'akis_{hex(dst)}', icerik) for dst, icerik in akislar.items()]
    for etiket, buf in hedefler:
        for pt in metinler:
            for blg in _saldiri_4dilim(buf, pt, sinir=1):
                blg['kaynak'] = etiket
                bulgular.append(blg)
        if len(bulgular) >= 2:
            return bulgular
    return bulgular


def import_asamasi(pe, akislar, kb):
    """Import/IAT raporu (yumuşak: bulgusuzluk hata değil, rapor edilir)."""
    duzmetin = _duzmetin_dll(akislar)
    mod = 'A — akış-içi düzmetin' if duzmetin else None
    y17 = []
    if not duzmetin:
        y17 = _y17_fallback(pe.veri, akislar, kb)
        mod = 'B — Y17 known-plaintext' if y17 else None

    # IAT düzeni
    iat = None
    for b in pe.bolumler:
        if 0x400 <= b.rsz <= 0x2000 and b.rsz > 0 and b.vsz < 0x2000 \
                and b.ad not in ('.reloc', '.rsrc'):
            # dword değerleri geçerli RVA'lar mı? (SING .UzA1 kanıtı V468-0c)
            bolge = pe.veri[b.ham:b.ham + b.rsz]
            dwords = struct_dwords(bolge)
            gecerli = sum(1 for d in dwords
                          if d and pe.rva_ham(d) is not None)
            iat = {'bolum': b.ad, 'boyut': hex(b.rsz),
                   'duzen': 'SING tipi — kalıcı IAT işaretçi tablosu',
                   'gecerli_rva_dword': gecerli,
                   'kanit': "V468-0c Ö11 (.UzA1 dword'ları RVA uzayında)"}
            break
    if iat is None:
        iat = {'duzen': 'MOB tipi — kalıcı IAT yok, çağrı-başına çözümleme '
                        '(tam inşa devirt hattı ister — V469+)',
               'kanit': 'Y17/V400 çağrı-başına analiz'}

    return {
        'mod': mod or 'bulgu yok',
        'duzmetin_dll': duzmetin,
        'y17_saldırı': y17,
        'iat': iat,
        'kanit': 'V468-0c (Mod A canlı) · Y17/V333 (Mod B) · doc/BL_03',
    }


def struct_dwords(bolge):
    import struct
    n = len(bolge) // 4
    return list(struct.unpack(f'<{n}I', bolge[:n * 4]))
