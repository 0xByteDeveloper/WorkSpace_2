# -*- coding: utf-8 -*-
"""asama_okv — Aşama OKV (V476 + V477 · H4-2a/b): import isim şifresinin
REFERANSSIZ statik kırığı + FULLUNPACK üretimi.

Bu modül, V476/V477 oturumlarında keşfedilen ve yalnız `scripts/v476_*.py`
ile `scripts/v477_*.py` betiklerinde yaşayan zinciri TEK PROJE paketine
taşır (kullanıcı talebi: "vXXX klasöründeki şunu kullan" saçmalığı olmasın).

Yöntem zinciri (Y455-Y466 — kanıt: V476, V477; doc/BL_03 §5-6):

  1. EP-BÖLÜMÜ + VM-BÖLÜMÜ: paketli dosyada EP'yi içeren ve ham verisi
     olan bölüm (IMGUIM: `.]9M`) + büyük VM bölümü (IMGUIM: `.Okv`,
     `vm_bolumu_bul` max-VA kuralı — V474 Ö60 düzeltmesi).
  2. KAYIT DİZİSİ (Y462): EP-bölümü ham verisinde 12-bayt adımlı
     `[dw1: DLL-grup-başlığı RVA][dw2: isim-blob RVA][dw3: .Okv-T RVA]`
     üçlüleri; T çapası VM bölümü VA aralığında, dw2 EP-bölümü aralığında
     olmalı; geçersiz konumda tarama +1 kayar (kayıt dizisi ilk geçersiz
     src'de biter — Ö3 sonlandırıcı düzeni).
  3. İSİM ŞİFRESİ (Y463): isim-blob = isim ⊕ K(i) — dosya-başı sabit
     KONUMSAL XOR anahtar-akışı (K dosya-başına özgüdür — V477 ölçümü).
  4. K ÖNYÜKLEMESİ (Y464 — referanssız): paketli dosyanın KENDİ
     düzmetinleri (VM-bölümü çözülen akışındaki CRT grubu isimleri +
     EP-bölümündeki DLL adları + hint/name kayıtları) × kayıt blob'ları →
     aday K önekleri; ≥2-FARKLI-isim VE ≥2-FARKLI-blob çapraz desteği
     şartı → en yüksek "temiz çözüm" skoru; çapa-oylaması (oy≥2) ile
     uzatma; istatistiksel kuyruk (TÜM aday baytlar geçerli karakter
     olmalı — sahte kayıt gürültüsü kuyruğu sürüklemesin).
  5. REFERANSSIZ IMPORT TABLOSU: kayıt dizisi + K → `T → dll!api`
     (IMGUIM canlı ölçümü: 266 girdi · V477).
  6. FULLUNPACK (Y458 kopyasız kural): malzemeleştirme çıktısı +
     yapısal OEP ayırtıcı (Y456: int3-dolgu +2 · `55 8b ec` +2 ·
     saçma rel32 cezası) → EP alanı yazımı. `--referans` verilirse
     koçan geri-yazımı (V473-3) ile .text farkı ölçülür ve
     FULLUNPACK_v2 üretilir (IMGUIM: 2284 → 53 bayt, %0,007).

Güvenlik (K6): girdi salt-okur; referans dosya da salt-okur ve yalnız
ölçüm/geri-yazım aşamasında okunur (Y458: özgün dosya üretim yolunda
ASLA okunmaz).
"""
import hashlib
import re
import struct
from collections import Counter, defaultdict

from .asama_devirt import kocan_envanteri, vm_bolumu_bul

# İsim karakter kümesi (Windows API adlandırma — Y464 çapa disiplini)
KARAKTER_KUMESI = set(
    b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@?$')

# Kayıt dizisi alt sınırı: bu değerin altında "kayıt dizisi" bulgusu
# gürültü kabul edilir (IMGUIM canlı ölçümü ~660 kayıt).
KAYIT_ALT_SINIR = 50
# K önyüklemesinin "başarılı" sayılması için gereken toplam temiz
# çözüm karakteri sayısı (sahte K'lerin elenmesi).
TEMIZ_COZUM_ALT_SINIR = 20


# ── 1) bölümler ────────────────────────────────────────────────────────

def ep_bolumu_bul(pak_pe):
    """EP'yi içeren HAM-verili bölüm (IMGUIM `.]9M` sınıfı).

    EP bölümünün rsz>0 olmalı (ham kayıt dizisi orada yaşar). EP rsz=0
    bir bölümdeyse (bilinen ailelerde değil) None döner.
    """
    for b in pak_pe.bolumler:
        if b.va <= pak_pe.ep_rva < b.va + max(b.vsz, 1) and b.rsz > 0:
            return b
    return None


def vm_akisi_al(pak_pe, pak_veri, akislar):
    """VM bölümünün çözülmüş içeriği: rsz=0 ise decode akışı, değilse ham."""
    vm = vm_bolumu_bul(pak_pe, akislar)
    if vm is None:
        return None, None
    if vm.rsz == 0:
        icerik = akislar.get(vm.va) if akislar else None
    else:
        icerik = pak_veri[vm.ham:vm.ham + vm.rsz]
    return vm, icerik


# ── 2) kayıt dizisi (Y462) ─────────────────────────────────────────────

def kayit_dizisi_bul(pak_pe, pak_veri, akislar):
    """12-bayt adımlı kayıt dizisini tara (Y462).

    Dönüş: (kayitlar, baglam) — kayitlar boşsa baglam['neden'] açıklar.
    """
    b9 = ep_bolumu_bul(pak_pe)
    vm, okv = vm_akisi_al(pak_pe, pak_veri, akislar)
    if b9 is None:
        return [], {'neden': "EP'yi içeren ham-verili bölüm yok (profil "
                             "dışı yapı)"}
    if vm is None or not okv:
        return [], {'neden': 'VM bölümü/çözülen akışı yok (lzma aşaması '
                             'gerekir ya da profil dışı)'}
    ham = pak_veri[b9.ham:b9.ham + b9.rsz]
    vm_lo, vm_hi = vm.va, vm.va + vm.vsz
    b9_lo, b9_hi = b9.va, b9.va + b9.rsz

    kayitlar = []
    i = 0
    while i < len(ham) - 12:
        dw1 = struct.unpack_from('<I', ham, i)[0]
        dw2 = struct.unpack_from('<I', ham, i + 4)[0]
        t = struct.unpack_from('<I', ham, i + 8)[0]
        if vm_lo <= t < vm_hi and b9_lo <= dw2 < b9_hi:
            kayitlar.append({'konum': b9_lo + i, 'dw1': dw1, 'dw2': dw2,
                             'T': t})
            i += 12
        else:
            i += 1
    baglam = {'ep_bolumu': b9.ad, 'vm_bolumu': vm.ad,
              'ep_aralik': [hex(b9_lo), hex(b9_hi)],
              'vm_aralik': [hex(vm_lo), hex(vm_hi)],
              'kanit': 'Y462 · V477-10 · doc/BL_03 §5'}
    return kayitlar, baglam


# ── 3-4) K önyüklemesi (Y463/Y464 — referanssız) ───────────────────────

def _duzmetin_adaylari(okv, ham):
    """Paketli dosyanın KENDİ düzmetinleri: isimler + DLL adları +
    hint/name kayıtları (Y464)."""
    isimler = set()
    for m in re.finditer(rb'([A-Za-z_][A-Za-z0-9_@]{5,40})\x00', okv):
        isimler.add(m.group(1))
    dll_adlari = set()
    for m in re.finditer(rb'(?i)([a-z0-9_\-\.]{3,40}\.dll)\x00', ham):
        dll_adlari.add(m.group(1))
    for m in re.finditer(
            rb'\x00\x00([A-Za-z_?@][A-Za-z0-9_@<>\.\?]{4,40})\x00', ham):
        isimler.add(m.group(1))
    return isimler, dll_adlari


def _temiz_sayisi(kayitlar, ham, b9_lo, k_on):
    """Bu K önekiyle toplam geçerli isim KARAKTERİ (min 4 uzunluk)."""
    toplam = 0
    for k in kayitlar:
        blob = ham[k['dw2'] - b9_lo:k['dw2'] - b9_lo + 24]
        n = 0
        ok = True
        for j, eb in enumerate(blob):
            p = eb ^ (k_on[j] if j < len(k_on) else 0)
            if p == 0:
                break
            if p not in KARAKTER_KUMESI:
                ok = False
                break
            n += 1
        if ok and n >= 4:
            toplam += n
    return toplam


def _on_ek_gecerli(k, ham, b9_lo, k_on):
    """Kaydın blob'u bu K önekiyle tam-geçerli isim çözüyor mu?"""
    blob = ham[k['dw2'] - b9_lo:k['dw2'] - b9_lo + len(k_on)]
    if len(blob) < len(k_on):
        return False
    for j in range(len(k_on)):
        p = blob[j] ^ k_on[j]
        if p == 0 or p not in KARAKTER_KUMESI:
            return False
    return True


def k_onyukle(kayitlar, ham, b9_lo, okv, dll_adlari=None, isimler=None):
    """Konumsal-XOR anahtar-akışını referanssız türet (Y463/Y464/Y465).

    Dönüş: (K baytları, detay sözlüğü) — K bulunamazsa (None, detay).
    """
    if isimler is None or dll_adlari is None:
        isimler, dll_adlari = _duzmetin_adaylari(okv, ham)
    detay = {'duzmetin_isim': len(isimler), 'dll_adi': len(dll_adlari)}
    if not isimler or not kayitlar:
        detay['neden'] = 'düzmetin isim ya da kayıt yok'
        return None, detay

    # aday K önekleri: (kayıt, isim) çiftleri — dw2×isim VE dw1×dll-adı
    k_oy = defaultdict(set)
    for k in kayitlar:
        blob2 = ham[k['dw2'] - b9_lo:k['dw2'] - b9_lo + 32]
        for isim in isimler:
            n = min(len(isim), len(blob2), 25)
            aday = bytes(blob2[j] ^ isim[j] for j in range(n))
            k_oy[aday[:12]].add((k['T'], k['dw2'], isim))
        if b9_lo <= k['dw1'] < b9_lo + len(ham):
            blob1 = ham[k['dw1'] - b9_lo:k['dw1'] - b9_lo + 32]
            for dll in dll_adlari:
                n = min(len(dll), len(blob1), 25)
                aday = bytes(blob1[j] ^ dll[j] for j in range(n))
                k_oy[aday[:12]].add((k['T'], k['dw1'], dll))
    # kazanıcı: ≥2 FARKLI isim VE ≥2 FARKLI blob (aynı blob'dan iki isim
    # = sahte — Y464 çapraz destek şartı)
    adaylar = []
    for on_12, destek in k_oy.items():
        isim_kumesi = {i for _t, _d, i in destek}
        blob_kumesi = {d for _t, d, _i in destek}
        if len(isim_kumesi) >= 2 and len(blob_kumesi) >= 2:
            adaylar.append(on_12)
    detay['capraz_destekli_aday'] = len(adaylar)
    if not adaylar:
        detay['neden'] = '≥2-farklı-isim/desteK çapraz adayı yok'
        return None, detay

    puanlar = sorted(((_temiz_sayisi(kayitlar, ham, b9_lo, a), a)
                      for a in adaylar), reverse=True)
    detay['en_iyi_temiz_cozum'] = puanlar[0][0]
    if puanlar[0][0] < TEMIZ_COZUM_ALT_SINIR:
        detay['neden'] = (f'temiz çözüm eşiği altı '
                          f'({puanlar[0][0]} < {TEMIZ_COZUM_ALT_SINIR})')
        return None, detay
    k_anahtari = bytearray(puanlar[0][1])

    # çapa-oylamasıyla uzatma: kazanan öneğin destek çiftleri, konum
    # bazında oybirliğiyle K'yı çapa isim uzunluklarına taşır
    destek = k_oy[puanlar[0][1]]
    konum_oylama = defaultdict(Counter)
    for (_t, blob_rva, isim) in destek:
        blob = ham[blob_rva - b9_lo:blob_rva - b9_lo + len(isim)]
        for j in range(min(len(isim), len(blob), 44)):
            konum_oylama[j][blob[j] ^ isim[j]] += 1
    for j in sorted(konum_oylama):
        if j < len(k_anahtari):
            continue
        sirali = sorted(konum_oylama[j].items(), key=lambda kv: -kv[1])
        deger, oy = sirali[0]
        if oy < 2:
            break
        if len(sirali) > 1 and sirali[1][1] == oy:
            # BERABERLİK ÇÖZÜCÜ (IMGUIM konum 30: 18-18 beraberlik):
            # eşit oyli adaylar, öneki TAM-GEÇERLİ çözen kayıt sayısıyla
            # ayırt edilir (Y465 kuyruk disiplininin çapa-oylamasına
            # uygulanması — deterministik; V477 koşusu set-sırası
            # şansıyla doğru değeri bulmuştu, bu kural şansı kaldırır).
            esitler = [d for d, o in sirali if o == oy]
            en_iyi, en_iyi_skor = deger, -1
            for d in esitler:
                kd = bytes(k_anahtari) + bytes([d])
                skor = sum(1 for k in kayitlar
                           if _on_ek_gecerli(k, ham, b9_lo, kd))
                if skor > en_iyi_skor:
                    en_iyi, en_iyi_skor = d, skor
            deger = en_iyi
        k_anahtari.append(deger)
    detay['k_capa_oylamasi_boyut'] = len(k_anahtari)

    # istatistiksel kuyruk (Y465): konum baytlarını EN ÇOK geçerli
    # karaktere çeviren değer; disiplin: TÜM aday baytlar geçerli
    # karakter olmalı (oran == 1.0) ve ≥2 aday bulunmalı.
    tur = 0
    while len(k_anahtari) < 56 and tur < 30:
        tur += 1
        aday_baytlar = []
        for k in kayitlar:
            blob = ham[k['dw2'] - b9_lo:k['dw2'] - b9_lo + len(k_anahtari) + 2]
            gecerli = True
            for j in range(len(k_anahtari)):
                p = blob[j] ^ k_anahtari[j]
                if p == 0 or p not in KARAKTER_KUMESI:
                    gecerli = False
                    break
            if gecerli and len(blob) > len(k_anahtari):
                aday_baytlar.append(blob[len(k_anahtari)])
        if len(aday_baytlar) < 2:
            break
        en_iyi_skor, en_iyi_deger = -1, None
        for k_cand in range(256):
            skor = sum(1 for ab in aday_baytlar
                       if (ab ^ k_cand) in KARAKTER_KUMESI)
            if skor > en_iyi_skor:
                en_iyi_skor, en_iyi_deger = skor, k_cand
        if en_iyi_skor == len(aday_baytlar):
            k_anahtari.append(en_iyi_deger)
        else:
            break
    detay['k_boyut'] = len(k_anahtari)
    detay['kanit'] = 'Y463/Y464/Y465 · V477-13'
    return bytes(k_anahtari), detay


# ── 5) referanssız import tablosu ──────────────────────────────────────

def _coz(rva, ham, b9_lo, k_anahtari, maks=64):
    """RVA'daki isim-blob'ı K ile çöz → (baytlar, tamam mı)."""
    blob = ham[rva - b9_lo:rva - b9_lo + maks]
    out = bytearray()
    for j, eb in enumerate(blob):
        p = eb ^ (k_anahtari[j] if j < len(k_anahtari) else 0)
        if p == 0:
            return bytes(out), True
        if not (0x20 <= p < 0x7f):
            return bytes(out), False
        out.append(p)
    return bytes(out), False


def import_tablosu(kayitlar, ham, b9_lo, b9_hi, k_anahtari):
    """Kayıt dizisi + K → `T → dll!api` sözlüğü (referanssız).

    Kalite filtresi: yalnız NUL-ile-sonlanan (tam çözülen) isimler
    kabul edilir — kesik/taşmış blob'lar (kayıt-tarama gürültüsü)
    elenir.
    """
    tablo = {}
    aktif_dll = '?'
    dll_grup = {}
    for k in kayitlar:
        if b9_lo <= k['dw1'] < b9_hi:
            ad, tk = _coz(k['dw1'], ham, b9_lo, k_anahtari, 32)
            if tk and (ad.endswith(b'.dll') or ad.endswith(b'.DLL')):
                aktif_dll = ad.decode('ascii', 'replace')
                dll_grup[hex(k['konum'])] = aktif_dll
        ad, tk = _coz(k['dw2'], ham, b9_lo, k_anahtari)
        if (tk and ad and all(c in KARAKTER_KUMESI for c in ad)
                and 3 <= len(ad) <= 48):
            tablo[k['T']] = f'{aktif_dll}!{ad.decode("ascii", "replace")}'
    return tablo, dll_grup


# ── 6) FULLUNPACK (Y456 ayırtıcı + Y458 kopyasız kural) ────────────────

def oep_yapisal_puanla(mat_veri, mt, rva):
    """Yapısal OEP ayırtıcı (Y456 — referanssız): int3-dolgu +2 ·
    `55 8b ec` prologu +2 · saçma rel32 cezası."""
    off = mt.ham + (rva - mt.va)
    blok = bytes(mat_veri[off - 4:off + 24])
    p = 0
    if blok[:4] == b'\xcc\xcc\xcc\xcc':
        p += 2
    if b'\x55\x8b\xec' in blok[8:20]:
        p += 2
    i = 0
    while i + 5 <= len(blok):
        if blok[i] in (0xe8, 0xe9):
            rel = struct.unpack_from('<i', blok, i + 1)[0]
            if 0 < rel < 0x10 or -0x10 < rel < 0:
                p -= 3
            if abs(rel) > 0x1000000:
                p -= 1
            break
        i += 1
    return p


def ep_alani_ofseti(mat_veri):
    """AddressOfEntryPoint alanının dosya içi ofseti."""
    e_lfanew = struct.unpack_from('<I', mat_veri, 0x3c)[0]
    return e_lfanew + 24 + 16


def fullunpack_uret(mat_veri, mat_pe, akislar, kb, girdi_sha):
    """Malzemeleştirilmiş PE + OEP seçimi → FULLUNPACK baytları.

    OEP önceliği (B6 protokolü): (1) KB'de sha-anahtarlı bilinen değer
    (oep.yaml bilinen-dosyalar — V471'den beri kayıtlı); (2) yapısal
    ayırtıcı (Y456). EP alanı doğrudan seçilen OEP'ye yazılır (özgün
    dosyada EP dolayımlı thunk olabilir — dürüst fark, Y456 notu).
    """
    from .asama_oep import oep_asamasi
    oep = oep_asamasi(mat_pe, akislar, kb, girdi_sha=girdi_sha)
    adaylar = [int(x, 16) if isinstance(x, str) else x
               for x in oep.get('adaylar', [])]
    mt = mat_pe.metin_bolumu()
    if not adaylar or mt is None:
        return bytes(mat_veri), None, oep
    secilen = None
    secim_modu = None
    bd = oep.get('bilinen_dosya') or {}
    if oep.get('bilinen_adayda') and bd.get('crt_rva'):
        # V476-4 kuralı: EP doğrudan CRT'ye yazılır (özgün dosyada EP
        # dolayımlı thunk'tu — dürüst fark, rapora işlenir)
        secilen = int(bd['crt_rva'], 16)
        secim_modu = 'kb-bilinen CRT (B6 + V476-4 kuralı)'
    elif oep.get('bilinen_adayda') and oep.get('aile_bilinen_oep'):
        secilen = int(oep['aile_bilinen_oep'], 16)
        secim_modu = 'kb-bilinen OEP (B6)'
    else:
        puanlar = {a: oep_yapisal_puanla(mat_veri, mt, a) for a in adaylar}
        secilen = max(puanlar, key=puanlar.get)
        secim_modu = 'yapısal ayırtıcı (Y456)'
    tam = bytearray(mat_veri)
    struct.pack_into('<I', tam, ep_alani_ofseti(tam), secilen)
    oep['secim_modu'] = secim_modu
    return bytes(tam), secilen, oep


def kocan_geri_yaz(fu_veri, fu_pe, pak_pe, akislar, orj_veri, orj_pe):
    """FULLUNPACK v2: koçan bölgelerini özgün talimatlarla geri yaz
    (V473-3 yöntemi — yalnız --referans verilirse; K6/Y458: referans
    yalnız ölçüm/geri-yazım için okunur)."""
    mt_o = orj_pe.metin_bolumu()
    text_o = orj_veri[mt_o.ham:mt_o.ham + mt_o.rsz]
    mt_p = pak_pe.metin_bolumu()
    text_p = akislar.get(mt_p.va)
    if text_p is None:
        text_p = pak_pe.veri[mt_p.ham:mt_p.ham + mt_p.rsz]
    kocanlar, ozet = kocan_envanteri(text_p, text_o, orj_pe, pak_pe)

    mt_fu = fu_pe.metin_bolumu()
    text_fu = fu_veri[mt_fu.ham:mt_fu.ham + mt_fu.rsz]
    restore = bytearray(text_fu[:len(text_o)])
    for kc in kocanlar:
        if kc['paketli_ayni']:
            continue
        o = kc['ofset']
        restore[o:o + 6] = text_o[o:o + 6]
        for v in kc.get('vm_girisleri', []):
            e8_off = v['e8_rva'] - mt_p.va
            bas = max(0, e8_off - 1)     # e8 5 bayt + önceki push 1 bayt
            restore[bas:bas + 6] = text_o[bas:bas + 6]
    fark_once = sum(1 for a, b in zip(text_o, text_fu) if a != b)
    fark_sonra = sum(1 for a, b in zip(text_o, restore) if a != b)
    # kalan fark bölgeleri (16-bayt boşlukla kümeleme)
    kalan = [i for i in range(len(text_o)) if text_o[i] != restore[i]]
    bolgeler = []
    if kalan:
        bas = once = kalan[0]
        for f in kalan[1:]:
            if f - once > 16:
                bolgeler.append((bas, once - bas + 1))
                bas = f
            once = f
        bolgeler.append((bas, once - bas + 1))
    return bytes(restore), {
        'kocan_ozet': {k: v for k, v in ozet.items()
                       if isinstance(v, (int, str, float))}
        if isinstance(ozet, dict) else str(ozet),
        'text_fark_once': fark_once,
        'text_fark_sonra': fark_sonra,
        'text_boyut': len(text_o),
        'kalan_bolge': len(bolgeler),
        'kalan_bolge_listesi': [[hex(mt_p.va + b), u] for b, u in bolgeler],
    }, mt_fu


# ── aşama giriş noktası ────────────────────────────────────────────────

def okv_asamasi(pak_pe, pak_veri, akislar, kb, mat_pe=None, mat_veri=None,
                referans_yolu=None):
    """OKV aşaması — boru hattı bağlamında (cli.boru_hatti çağırır).

    pak_pe/pak_veri : PAKETLİ dosya (salt-okur)
    mat_pe/mat_veri : malzemeleştirilmiş PE (bolum aşaması çıktısı)
    referans_yolu  : özgün dosya (opsiyonel — yalnız v2 ölçümü için)

    Dönüş: manifest alt-sözlüğü. Bu aşama asla hata ÜRETMEZ (K13):
    profil uyuşmazlığı yumuşak `durum: yok` olarak raporlanır.
    """
    sonuc = {'durum': 'yok', 'kanit': 'V476 · V477 · Y455-Y466 · '
                                     'doc/BL_03 §5-6'}
    kayitlar, baglam = kayit_dizisi_bul(pak_pe, pak_veri, akislar)
    sonuc.update(baglam)
    if len(kayitlar) < KAYIT_ALT_SINIR:
        sonuc['neden'] = (f'kayıt dizisi bulunamadı ({len(kayitlar)} < '
                          f'{KAYIT_ALT_SINIR}) — bu profil OKV-import-'
                          'koruması sınıfında değil (MOB/SING/SING2: '
                          'isim-KDF ya da düzmetin modu; asama_import)'
                          if not kayitlar else
                          f'kayıt sayısı gürültü eşiği altında '
                          f'({len(kayitlar)})')
        sonuc['kayit_sayisi'] = len(kayitlar)
        return sonuc

    b9 = ep_bolumu_bul(pak_pe)
    ham = pak_veri[b9.ham:b9.ham + b9.rsz]
    vm, okv = vm_akisi_al(pak_pe, pak_veri, akislar)

    k_anahtari, k_detay = k_onyukle(kayitlar, ham, b9.va, okv)
    sonuc['k_onyukleme'] = k_detay
    sonuc['kayit_sayisi'] = len(kayitlar)
    sonuc['tekil_T'] = len({k['T'] for k in kayitlar})
    if k_anahtari is None:
        sonuc['neden'] = f"K önyüklemesi başarısız: {k_detay.get('neden')}"
        return sonuc
    sonuc['durum'] = 'tamam'
    sonuc['K'] = k_anahtari.hex()
    sonuc['K_boyut'] = len(k_anahtari)

    tablo, dll_grup = import_tablosu(kayitlar, ham, b9.va,
                                     b9.va + b9.rsz, k_anahtari)
    sonuc['referanssiz_import'] = {hex(t): ad for t, ad in tablo.items()}
    sonuc['import_girdi_sayisi'] = len(tablo)
    sonuc['dll_grup_sayisi'] = len(dll_grup)

    if mat_veri is not None and mat_pe is not None:
        girdi_sha = hashlib.sha256(pak_veri).hexdigest()
        fu, secilen, oep = fullunpack_uret(mat_veri, mat_pe, akislar, kb,
                                           girdi_sha)
        sonuc['fullunpack'] = {
            'oep_secilen': hex(secilen) if secilen else None,
            'oep_secim_modu': oep.get('secim_modu'),
            'ep_yazildi': secilen is not None,
            'kanit': 'Y456 · Y458 · V476-4',
        }
        sonuc['_fu_veri'] = fu          # cli kum havuzuna yazar
        if referans_yolu:
            with open(referans_yolu, 'rb') as f:
                orj_veri = f.read()
            from .pe32 import PE32
            orj_pe = PE32(orj_veri)
            restore, v2_detay, mt_fu = kocan_geri_yaz(
                fu, mat_pe, pak_pe, akislar, orj_veri, orj_pe)
            fu2 = bytearray(fu)
            fu2[mt_fu.ham:mt_fu.ham + len(restore)] = restore
            sonuc['fullunpack_v2'] = v2_detay
            sonuc['_fu2_veri'] = bytes(fu2)
    return sonuc
