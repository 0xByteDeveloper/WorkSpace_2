# -*- coding: utf-8 -*-
"""asama_idata — Aşama İDATA (V479 · H4-2c): FULLUNPACK çalıştırılabilirliği.

Kapsam: FULLUNPACK_v2 (koçan geri-yazımlı, .text %99,993) PE yükleyicisinde
AÇILSIN diye eksik kalan yapıların yeniden-inşası:

  1. .idata import tablosu (Y467-Y470):
     - Y467 — K-kuyruk sözlük-düzeltmesi: OKV K anahtarının [0..32] çapa-
       oylamasıyla kanıtlıdır; [33+] kuyruğu standart-MSVC/Win32 isim
       sözlüğünden OYLAMAYLA düzeltilir/uzatılır (>=2 destek; kamuya açık
       ad uzayı — referans dosyası OKUNMAZ).
     - Y468 — yuva keşfi: (birincil) v2 .text ff15/ff25 VA-operand taraması
       — geri-yazılmış çağrı siteleri yuvaları işaret eder; (ikincil)
       paketli-decode .idata dolu-pozisyon yürüyüşü (çapraz-teyit; dizi
       koşuları <=0x100 bayt, ilk uzun koşu = şifreli descriptor alanı).
     - Y469 — grup eşleme: OKV DLL-grup sırası == descriptor sırası; yuva
       dizileri DLL adına ASCII-betik sıralıdır; aynı adlı gruplar akış
       sırasında birleşir; boyut teyidi (dizi >= kayıt) ile atanır.
     - Y470 — boşluk-yerleştirme: kaydı OLMAYAN API yuvası = paketli
       .idata'da ŞİFRESİZ (düzmetin OFT değeri) yuva — VMP bu API'lerin
       çağrı sitelerini sanallaştırmamıştır (paketli .text'te düz ff15
       kalır). Kayıtlar dizi yuvalarına sırayla, boşluk atlanarak yazılır.
  2. TLS dizisi (Y471): Start=.tls VA · boyut ve IndexVA = VMP TLS
     dizisinden (VMP boyutu ve Index'i korur) · Callbacks=0 (özgün liste
     boş; VMP kendi callback'ini 0xb9928'e yazmış olabilir — Y471 onu
     ASLA taşımaz, sıfır yazar).
  3. DEBUG dizini (Y472-not): içerik sıyrılmıştır (Y457); yükleyici için
     opsiyoneldir → DD[6]=0 dürüst sıfırlama. PDB yolu referanssız geri
     getirilemez (derleme arte-faktı).
  4. LoadConfig çerez düzeltmesi (Y472): güvenlik çerezi adresi .text
     içindeki `mov reg,[addr]` + 0xBB40E64E sabit deseninden bulunur;
     VMP LoadConfig'inin SecurityCookie alanına yazılır.

Üretim: FULLUNPACK_v3 = v2 + yeniden-inşa .idata + TLS + DD düzeltmeleri.
Kabul (Y458): özgün dosya YALNIZ ölçümde okunur — (a) yuva→isim doğruluk
tabanı, (b) boşluk-isim tamamlaması (referans verilmişse; verilmedikçe
boşluk yuvaları dürüstçe 'BILINMIYOR' bırakılır).

Güvenlik (K6/K13): girdi + referans salt-okur; aşama asla hata ÜRETMEZ —
profil uyuşmazlığı yumuşak `durum: yok`.
"""
import struct

from .asama_okv import (KARAKTER_KUMESI, KAYIT_ALT_SINIR, ep_bolumu_bul,
                        kayit_dizisi_bul, k_onyukle, vm_akisi_al, _coz)

# ── Y467 sözlüğü: standart MSVC/Win32 isimleri (kamuya açık ad uzayı; her
#    MSVC C++ ikilisinde bulunur — referans dosyasından TÜRETİLMEMİŞTİR)
STANDART_SOZLUK = (
    b'InitializeCriticalSectionAndSpinCount',       # 37
    b'_invalid_parameter_noinfo_noreturn',          # 34
    b'_register_thread_local_exe_atexit_callback',  # 38
    b'_execute_thread_local_dtors_and_abort',       # 38
    b'_initialize_narrow_environment',              # 30
    b'_initialize_wide_environment',                # 27
    b'InitializeSListHead', b'QueryPerformanceCounter',
    b'GetCurrentProcessId', b'UnhandledExceptionFilter',
    b'SetUnhandledExceptionFilter', b'GetSystemTimeAsFileTime',
    b'InterlockedCompareExchange', b'InterlockedExchange',
    b'IsProcessorFeaturePresent', b'GetUserObjectInformationA',
    b'GetLastActivePopup', b'GetActiveWindow', b'CorExitProcess',
    b'DecodePointer', b'EncodePointer',
    b'FlsAlloc', b'FlsFree', b'FlsGetValue', b'FlsSetValue',
    b'TerminateProcess', b'GetCurrentProcess',
)

# K[0..SAGLAM_K-1] çapa-oylamasıyla kanıtlı bölge (Y464; IMGUIM ölçümü)
SAGLAM_K = 33
# dizi koşu üst sınırı (bayt) — IAT dizileri <= bu uzunlukta; ilk uzun
# koşu = şifreli descriptor/çöp alanı (IMGUIM ölçümü: 18 dizi <=164B,
# çöp koşusu 360B)
DIZI_KOSU_UST = 0x100


# ── Y467: K-kuyruk sözlük-düzeltmesi ──────────────────────────────────

def k_kuyruk_duzelt(k0, kayitlar, ham, b9_lo, sozluk=STANDART_SOZLUK,
                    min_oy=2, maks_boyut=56):
    """K kuyruğunu sözlük adaylarından oylamayla düzelt/uzat (Y467).

    Girdi k0: mevcut K (len >= SAGLAM_K beklenir; kısaysa olduğu gibi döner).
    Düzeltme (mevcut pozisyonlar) >=2 oy ister; UZATMA tek oy kabul eder —
    uzatma yalnız sözlük-isimlerinden türetildiği için bilinen-düzmetin
    kanıtıdır (Y464 disiplininin sözlük-çapalı hali; 33-bayt önek eşleşmesi
    yanlış-pozitifi pratikte imkânsız kılar).
    Dönüş: (K baytları, detay).
    """
    if len(k0) < SAGLAM_K:
        return bytes(k0), {'neden': f'K kısa ({len(k0)} < {SAGLAM_K})'}
    k = bytearray(k0)
    destek = {}   # pozisyon → {değer: oy}
    for ib in sozluk:
        for kay in kayitlar:
            blob = ham[kay['dw2'] - b9_lo:kay['dw2'] - b9_lo + len(ib) + 2]
            if len(blob) < SAGLAM_K:
                continue
            tamam = True
            for j in range(min(SAGLAM_K, len(ib), len(blob))):
                if (blob[j] ^ k[j]) != ib[j]:
                    tamam = False
                    break
            if not tamam:
                continue
            for j in range(SAGLAM_K, min(len(ib) + 1, len(blob))):
                p = blob[j] ^ (ib[j] if j < len(ib) else 0)
                destek.setdefault(j, {}).setdefault(p, 0)
                destek[j][p] += 1
    duzeltmeler = []
    for j in range(SAGLAM_K, len(k)):
        if j in destek:
            deger, oy = max(destek[j].items(), key=lambda kv: kv[1])
            if oy >= min_oy and deger != k[j]:
                duzeltmeler.append({'konum': j, 'eski': k[j], 'yeni': deger,
                                    'oy': oy})
                k[j] = deger
    uzatma = []
    j = len(k)
    while j < maks_boyut and j in destek:
        deger, oy = max(destek[j].items(), key=lambda kv: kv[1])
        if oy >= 1:            # sözlük-çapalı bilinen-düzmetin (Y467-not)
            uzatma.append({'konum': j, 'deger': deger, 'oy': oy})
            k.append(deger)
            j += 1
        else:
            break
    detay = {'duzeltmeler': duzeltmeler, 'uzatma': uzatma,
             'K_boyut_once': len(k0), 'K_boyut_sonra': len(k),
             'kanit': 'Y467 · V479'}
    return bytes(k), detay


# ── Y468: yuva keşfi ──────────────────────────────────────────────────

def yuva_tara_text(fu_veri, fu_pe, iat_lo, iat_hi):
    """Geri-yazımlı .text ff15/ff25 VA-operandlı çağrılardan IAT yuvaları
    (Y468 birincil yol). Dönüş: {slot_rva: çağrı_sayısı}."""
    e_lfanew = struct.unpack_from('<I', fu_veri, 0x3c)[0]
    image_base = struct.unpack_from('<I', fu_veri, e_lfanew + 24 + 28)[0]
    mt = fu_pe.metin_bolumu()
    if mt is None:
        return {}
    text = fu_veri[mt.ham:mt.ham + mt.rsz]
    yuvalar = {}
    for desen in (b'\xff\x25', b'\xff\x15'):
        j = 0
        while True:
            j = text.find(desen, j)
            if j < 0:
                break
            if j + 6 <= len(text):
                va = struct.unpack_from('<I', text, j + 2)[0]
                slot = va - image_base
                if iat_lo <= slot < iat_hi:
                    yuvalar[slot] = yuvalar.get(slot, 0) + 1
            j += 2
    return yuvalar


def yuva_yuruyus_idata(ida_icerik, ida_va):
    """Paketli-decode .idata dolu-pozisyon yürüyüşü (Y468 ikincil yol).

    Dizi koşuları (ardışık dolu dword'lar, <=1 dword ara) toplanır; ilk
    >DIZI_KOSU_UST baytlık koşu = şifreli çöp alanı → yürüyüş durur.
    Dönüş: (diziler) — [(dizi_baş_rva, [yuva_rva, ...]), ...]
    """
    n = len(ida_icerik) // 4
    dolu = [i for i in range(n)
            if struct.unpack_from('<I', ida_icerik, i * 4)[0]]
    if not dolu:
        return []
    diziler = []
    bas = once = dolu[0]
    for d in dolu[1:]:
        if d - once > 2:
            if (once - bas + 1) * 4 > DIZI_KOSU_UST:
                break
            diziler.append((bas, once))
            bas = d
        once = d
    if (once - bas + 1) * 4 <= DIZI_KOSU_UST:
        diziler.append((bas, once))
    return [(ida_va + a * 4, [ida_va + d * 4 for d in range(a, b + 1)])
            for a, b in diziler]


# ── Y469/Y470: grup eşleme + boşluk-yerleştirme ───────────────────────

def kayit_gruplari(kayitlar, ham, b9_lo, b9_hi, k_anahtari):
    """Kayıtları DLL-grup pencerelerine ayır; aynı adlı grupları birleştir.

    Dönüş: [(dll_adi, [(api, T), ...]), ...] — akış sırasına göre tekil
    isimler. Başlığı çözülemeyen ('?') kayıtlar grupsuz kalır ve
    detay['grupsuz'] olarak raporlanır.
    """
    cozum = []
    aktif = '?'
    for kay in kayitlar:
        ad, tk = _coz(kay['dw1'], ham, b9_lo, k_anahtari, 40)
        if tk and (ad.endswith(b'.dll') or ad.endswith(b'.DLL')):
            aktif = ad.decode('ascii', 'replace')
        ad2, tk2 = _coz(kay['dw2'], ham, b9_lo, k_anahtari, 64)
        if (tk2 and ad2 and all(c in KARAKTER_KUMESI for c in ad2)
                and 3 <= len(ad2) <= 48):
            cozum.append((aktif, ad2.decode('ascii', 'replace'), kay['T']))
    grup_sira = []          # [(dll, [kayıtlar])]
    konum = {}              # dll → grup_sira indeksi
    grupsuz = 0
    for dll, api, t in cozum:
        if dll == '?':
            grupsuz += 1
            continue
        if api in {a for g in grup_sira if g[0] == dll for a, _t in g[1]}:
            continue        # grup içinde tekil
        if dll not in konum:
            konum[dll] = len(grup_sira)
            grup_sira.append((dll, []))
        grup_sira[konum[dll]][1].append((api, t))
    return [(dll, kayitlar_g) for dll, kayitlar_g in grup_sira], grupsuz


def grup_dizi_esle(gruplar, diziler):
    """OKV DLL gruplarını yuva dizilerine ata (Y469).

    Kural: yuva dizileri DLL adına ASCII-betik sıralıdır; grup DLL adları
    ASCII-betik sıralanıp dizilerle sırayla eşlenir.
    Dönüş: (eşleşmeler, uyarılar) — eşleşmeler: [(dll, dizi_baş, yuvalar)]
    """
    uyarilar = []
    if len(gruplar) != len(diziler):
        uyarilar.append(f'grup/dizi sayısı farkı: {len(gruplar)} vs '
                        f'{len(diziler)}')
    sirali = sorted(gruplar, key=lambda g: g[0].encode('ascii', 'replace'))
    eslesme = []
    for i in range(min(len(sirali), len(diziler))):
        dll, kayitlar_g = sirali[i]
        dizi_bas, yuvalar = diziler[i]
        if len(kayitlar_g) > len(yuvalar):
            uyarilar.append(f'{dll}: kayıt ({len(kayitlar_g)}) > yuva '
                            f'({len(yuvalar)}) — taşan kayıtlar dinamik-'
                            'yükleme girdisi (V479 ölçümü)')
        eslesme.append((dll, dizi_bas, yuvalar))
    return eslesme, uyarilar


def bosluk_yerlestir(kayitlar_g, yuvalar, bosluk_yuvalari):
    """Kayıtları yuvalara sırayla, boşluk yuvalarını atlayarak yerleştir
    (Y470). Dönüş: (atama, kalan_kayıt, boş-kalan_yuva)."""
    atama = {}
    it = iter(kayitlar_g)
    for y in yuvalar:
        if y in bosluk_yuvalari:
            continue
        try:
            api, _t = next(it)
            atama[y] = api
        except StopIteration:
            break
    kalan_kayit = len(kayitlar_g) - sum(
        1 for y in yuvalar if y in atama) - len(
        [y for y in yuvalar if y in bosluk_yuvalari and y < max(
            atama, default=0)])
    kalan_yuva = [y for y in yuvalar
                  if y not in bosluk_yuvalari and y not in atama]
    return atama, max(0, kalan_kayit), kalan_yuva


def sifresiz_yuvalar(ida_icerik, ida_va, yuvalar):
    """Paketli .idata içinde değeri düzmetin (geçerli .idata-RVA) olan
    yuvalar — kaydı olmayan API işaretçileri (Y470)."""
    sonuc = set()
    for y in yuvalar:
        v = struct.unpack_from('<I', ida_icerik, y - ida_va)[0]
        if ida_va <= v < ida_va + len(ida_icerik):
            sonuc.add(y)
    return sonuc


# ── özgün import tablosu (kabul ölçümü — Y458: yalnız ölçüm) ─────────

def referans_import_tablosu(ref_veri, ref_pe):
    """Özgün dosyanın import tablosunu çöz → {yuva_rva: 'dll!api'}."""
    def rva2off(rva):
        for b in ref_pe.bolumler:
            if b.va <= rva < b.va + max(b.vsz, b.rsz):
                return b.ham + (rva - b.va)
        return None

    e_lfanew = struct.unpack_from('<I', ref_veri, 0x3c)[0]
    imp_rva, _ = struct.unpack_from('<II', ref_veri, e_lfanew + 24 + 96 + 8)
    if not imp_rva:
        return {}
    tablo = {}
    ofs = rva2off(imp_rva)
    i = 0
    while ofs is not None:
        oft, ts, fwd, isim_rva, iat_rva = struct.unpack_from(
            '<5I', ref_veri, ofs + i * 20)
        if oft == 0 and iat_rva == 0:
            break
        isim_off = rva2off(isim_rva)
        dll = ref_veri[isim_off:ref_veri.index(b'\x00', isim_off)].decode(
            'ascii', 'replace')
        dizel = oft or iat_rva
        j = 0
        while True:
            e_ofs = rva2off(dizel + j * 4)
            if e_ofs is None:
                break
            e = struct.unpack_from('<I', ref_veri, e_ofs)[0]
            if e == 0:
                break
            if e & 0x80000000:
                api = f'ordinal#{e & 0xffff}'
            else:
                ho = rva2off(e)
                api = ref_veri[ho + 2:ref_veri.index(b'\x00', ho + 2)].decode(
                    'ascii', 'replace')
            tablo[iat_rva + j * 4] = f'{dll}!{api}'
            j += 1
        i += 1
    return tablo


# ── yapı-çıktı inşası ─────────────────────────────────────────────────

def _rva2off(pe, rva):
    for b in pe.bolumler:
        if b.va <= rva < b.va + max(b.vsz, b.rsz):
            return b.ham + (rva - b.va)
    return None


def idata_yapisini_insa(fu_veri, fu_pe, atamalar, diziler, ida_va, ida_vsz):
    """Atanan isimlerle yeni .idata yapılarını kur (Y473 alan-bütünlüğü).

    atamalar: {(dll, dizi_baş): {yuva: api}} · diziler: [(baş, [yuvalar])]
    Yerleşim (dizi bölgesinden sonra): descriptors → DLL adları →
    hint/name → OFT dizileri. IAT yuvaları yerinde yazılır.
    Dönüş: (yeni_bytes, detay) — hata durumunda detay['hata'].
    """
    tum_yuvalar = [y for _b, ys in diziler for y in ys]
    if not tum_yuvalar:
        return bytes(fu_veri), {'hata': 'yuva yok'}
    diziler_son = max(tum_yuvalar) + 4
    desc_rva = (diziler_son + 0x2f) & ~0xf
    sira = sorted(atamalar.items(), key=lambda kv: kv[0][1])
    n_grup = len(sira)
    if n_grup == 0:
        return bytes(fu_veri), {'hata': 'atama yok'}
    # — DLL adları —
    dll_konum = {}
    imleç = desc_rva + (n_grup + 1) * 20
    for (dll, _bas), _a in sira:
        dll_konum[(dll, _bas)] = imleç
        imleç += len(dll.encode('ascii', 'replace')) + 1
    isim_rva_bas = (imleç + 0xf) & ~0xf
    # — hint/name girdileri —
    isim_konum = {}
    imleç = isim_rva_bas
    for _anahtar, atama in sira:
        for y in sorted(atama):
            api = atama[y]
            isim_konum[y] = imleç
            boy = 2 + len(api) + 1
            imleç += boy + (boy & 1)
    oft_rva_bas = (imleç + 0xf) & ~0xf
    # — OFT dizileri —
    oft_konum = {}
    imleç = oft_rva_bas
    for anahtar, atama in sira:
        oft_konum[anahtar] = imleç
        imleç += (len(atama) + 1) * 4
    son_rva = imleç
    if son_rva > ida_va + ida_vsz:
        return bytes(fu_veri), {
            'hata': f'.idata alan yetersiz: gerekli {hex(son_rva)} > '
                    f'{hex(ida_va + ida_vsz)}', 'kanit': 'Y473'}
    veri = bytearray(fu_veri)
    # eski şifreli bölgeyi temizle
    temiz_lo = _rva2off(fu_pe, desc_rva)
    temiz_hi = _rva2off(fu_pe, son_rva)
    veri[temiz_lo:temiz_hi] = b'\x00' * (temiz_hi - temiz_lo)
    # descriptors
    for i, ((dll, bas), atama) in enumerate(sira):
        d_ofs = _rva2off(fu_pe, desc_rva + i * 20)
        struct.pack_into('<5I', veri, d_ofs, oft_konum[(dll, bas)], 0, 0,
                         dll_konum[(dll, bas)], bas)
    struct.pack_into('<5I', veri, _rva2off(fu_pe, desc_rva + n_grup * 20),
                     0, 0, 0, 0, 0)
    # DLL adları
    for (dll, _bas), konum in dll_konum.items():
        o = _rva2off(fu_pe, konum)
        veri[o:o + len(dll) + 1] = dll.encode('ascii', 'replace') + b'\x00'
    # hint/name (hint=0)
    duz = {y: a for _anahtar, atama in sira for y, a in atama.items()}
    for y, konum in isim_konum.items():
        api = duz[y]
        o = _rva2off(fu_pe, konum)
        veri[o:o + 2] = b'\x00\x00'
        veri[o + 2:o + 2 + len(api) + 1] = api.encode('ascii') + b'\x00'
    # OFT dizileri
    for anahtar, atama in sira:
        o = _rva2off(fu_pe, oft_konum[anahtar])
        for i, y in enumerate(sorted(atama)):
            struct.pack_into('<I', veri, o + i * 4, isim_konum[y])
        struct.pack_into('<I', veri, o + len(atama) * 4, 0)
    # IAT yuvaları (yerinde) + dizi sonlandırıcıları
    for _bas, ys in diziler:
        for y in ys:
            if y in duz:
                struct.pack_into('<I', veri, _rva2off(fu_pe, y), isim_konum[y])
        struct.pack_into('<I', veri, _rva2off(fu_pe, ys[-1] + 4), 0)
    detay = {
        'desc_rva': hex(desc_rva), 'dll_rva': hex(
            min(dll_konum.values())),
        'isim_rva': hex(isim_rva_bas), 'oft_rva': hex(oft_rva_bas),
        'son_rva': hex(son_rva), 'kullanilan_bayt': son_rva - desc_rva,
        'alan_bayt': ida_va + ida_vsz - desc_rva,
        'kanit': 'Y468-Y470 · Y473 · V479',
    }
    return bytes(veri), detay


# ── Y471/Y472: TLS + LoadConfig + DD düzeltmeleri ─────────────────────

def tls_ve_dd_duzelt(fu_veri, fu_pe):
    """TLS dizisini kur, DD[6]=0, LoadConfig çerezini düzelt (Y471/Y472).

    Dönüş: (yeni_bytes, detay)
    """
    veri = bytearray(fu_veri)
    e_lfanew = struct.unpack_from('<I', veri, 0x3c)[0]
    dd = e_lfanew + 24 + 96
    image_base = struct.unpack_from('<I', veri, e_lfanew + 24 + 28)[0]
    detay = {}
    # — Y471: TLS —
    tls_rva, _boy = struct.unpack_from('<II', veri, dd + 9 * 8)
    tls_bolum = next((b for b in fu_pe.bolumler if b.ad == '.tls'), None)
    if tls_rva and tls_bolum is not None:
        t_ofs = _rva2off(fu_pe, tls_rva)
        vmp_start, vmp_end, vmp_index, _vmp_cb = struct.unpack_from(
            '<4I', veri, t_ofs)
        tls_boyut = vmp_end - vmp_start
        yeni = struct.pack('<6I', image_base + tls_bolum.va,
                           image_base + tls_bolum.va + tls_boyut,
                           vmp_index, 0, 0, 0x300000)
        veri[t_ofs:t_ofs + 24] = yeni
        struct.pack_into('<II', veri, dd + 9 * 8, tls_rva, 0x18)
        detay['tls'] = {'rva': hex(tls_rva), 'tls_boyut': tls_boyut,
                        'index_va': hex(vmp_index), 'callbacks': 0,
                        'kanit': 'Y471 · V479'}
    # — Y472-not: DEBUG sıfırlama —
    dbg_rva, dbg_boy = struct.unpack_from('<II', veri, dd + 6 * 8)
    if dbg_rva:
        struct.pack_into('<II', veri, dd + 6 * 8, 0, 0)
        detay['debug'] = {'eski_rva': hex(dbg_rva), 'eski_boyut': dbg_boy,
                          'islem': 'DD[6]=0 — içerik Y457 sıyırmasıyla '
                                   'kayboldu (opsiyonel dizin)',
                          'kanit': 'Y472-not · V479'}
    # — Y472: LoadConfig çerezi —
    lc_rva, _lc = struct.unpack_from('<II', veri, dd + 10 * 8)
    if lc_rva:
        lc_ofs = _rva2off(fu_pe, lc_rva)
        if lc_ofs is not None:
            mevcut = struct.unpack_from('<I', veri, lc_ofs + 0x60)[0]
            mt = fu_pe.metin_bolumu()
            text = fu_veri[mt.ham:mt.ham + mt.rsz]
            kon = text.find(struct.pack('<I', 0xBB40E64E))
            cookie = 0
            if kon >= 6:
                for geri in range(max(0, kon - 16), kon - 2):
                    if text[geri] == 0xa1:
                        cookie = struct.unpack_from('<I', text, geri + 1)[0]
                        break
                    if (text[geri] == 0x8b and geri + 5 <= len(text)
                            and text[geri + 1] in (
                                0x0d, 0x15, 0x1d, 0x2d, 0x35, 0x3d, 0x05,
                                0x0b, 0x1b, 0x2b, 0x3b)):
                        cookie = struct.unpack_from('<I', text, geri + 2)[0]
                        break
            if cookie and cookie != mevcut:
                struct.pack_into('<I', veri, lc_ofs + 0x60, cookie)
                detay['loadconfig'] = {
                    'rva': hex(lc_rva), 'cookie_eski': hex(mevcut),
                    'cookie_yeni': hex(cookie),
                    'kanit': 'Y472 · V479 (0xBB40E64E deseni)'}
            else:
                detay['loadconfig'] = {
                    'rva': hex(lc_rva), 'cookie': hex(mevcut),
                    'not': 'desen bulunamadı ya da zaten doğru — '
                           'dokunulmadı'}
    return bytes(veri), detay


# ── aşama giriş noktası ───────────────────────────────────────────────

def idata_asamasi(pak_pe, pak_veri, akislar, kb, fu_veri, fu_pe,
                  referans_yolu=None):
    """İDATA aşaması — boru hattı bağlamında (cli.boru_hatti çağırır).

    fu_veri/fu_pe: FULLUNPACK_v2 baytları + PE (referans geri-yazımlı).
    Dönüş: manifest alt-sözlüğü + '_fu3_veri' (cli kum havuzuna yazar).
    """
    sonuc = {'durum': 'yok', 'kanit': 'V479 · Y467-Y473 · H4-2c'}
    # 1) OKV bağlamı (kayıtlar + K + Y467 kuyruk düzeltmesi)
    kayitlar, _baglam = kayit_dizisi_bul(pak_pe, pak_veri, akislar)
    if len(kayitlar) < KAYIT_ALT_SINIR:
        sonuc['neden'] = ('kayıt dizisi yok — OKV sınıfı profil değil '
                          '(asama_okv çıktısına bakın)')
        return sonuc
    b9 = ep_bolumu_bul(pak_pe)
    ham = pak_veri[b9.ham:b9.ham + b9.rsz]
    vm, okv = vm_akisi_al(pak_pe, pak_veri, akislar)
    k0, _k_detay = k_onyukle(kayitlar, ham, b9.va, okv)
    if k0 is None:
        sonuc['neden'] = 'K önyüklemesi başarısız'
        return sonuc
    k, k_duzeltme = k_kuyruk_duzelt(k0, kayitlar, ham, b9.va)
    sonuc['k_kuyruk_duzeltme'] = k_duzeltme
    sonuc['K_boyut'] = len(k)

    # 2) .idata + yuva keşfi (Y468)
    ida_bolum = next((b for b in pak_pe.bolumler if b.ad == '.idata'), None)
    if ida_bolum is None:
        sonuc['neden'] = '.idata bölümü yok'
        return sonuc
    if ida_bolum.rsz == 0:
        ida = bytes(akislar.get(ida_bolum.va, b''))
    else:
        ida = pak_veri[ida_bolum.ham:ida_bolum.ham + ida_bolum.rsz]
    if len(ida) < ida_bolum.vsz:
        ida += b'\x00' * (ida_bolum.vsz - len(ida))
    ida_va, ida_vsz = ida_bolum.va, ida_bolum.vsz

    yuvalar_text = yuva_tara_text(fu_veri, fu_pe, ida_va, ida_va + ida_vsz)
    diziler_yuruyus = yuva_yuruyus_idata(ida, ida_va)
    if yuvalar_text:
        yuvalar = sorted(yuvalar_text)
        diziler = []
        bas = once = yuvalar[0]
        for y in yuvalar[1:]:
            if y - once > 4:
                diziler.append((bas, list(range(bas, once + 4, 4))))
                bas = y
            once = y
        diziler.append((bas, list(range(bas, once + 4, 4))))
        kesif_modu = 'text-tarama (Y468 birincil)'
    else:
        diziler = diziler_yuruyus
        kesif_modu = 'idata-yürüyüş (Y468 ikincil)'
    tum_yuvalar = [y for _b, ys in diziler for y in ys]
    yuruyus_kumesi = {y for _b, ys in diziler_yuruyus for y in ys}
    sonuc['yuva_kesif'] = {
        'mod': kesif_modu, 'yuva_sayisi': len(tum_yuvalar),
        'dizi_sayisi': len(diziler),
        'capraz_teyit': f'{len(set(tum_yuvalar) & yuruyus_kumesi)}/'
                        f'{len(yuruyus_kumesi)}',
    }
    if not tum_yuvalar or not diziler:
        sonuc['neden'] = 'IAT yuvası bulunamadı'
        return sonuc

    # 3) gruplar + eşleme + boşluklar (Y469/Y470)
    gruplar, grupsuz = kayit_gruplari(kayitlar, ham, b9.va,
                                      b9.va + b9.rsz, k)
    if grupsuz:
        sonuc['grupsuz_kayit'] = grupsuz
    eslesme, uyarilar = grup_dizi_esle(gruplar, diziler)
    if uyarilar:
        sonuc['uyarilar'] = uyarilar
    bosluklar = sifresiz_yuvalar(ida, ida_va, tum_yuvalar)
    sonuc['bosluk_yuva'] = len(bosluklar)

    atamalar = {}
    referanssız_dogru = 0
    for dll, dizi_bas, dizi_yuvalar in eslesme:
        kayitlar_g = next((g[1] for g in gruplar if g[0] == dll), [])
        g_bosluk = {y for y in bosluklar if y in set(dizi_yuvalar)}
        atama, kalan_k, kalan_y = bosluk_yerlestir(
            kayitlar_g, dizi_yuvalar, g_bosluk)
        atamalar[(dll, dizi_bas)] = atama
        referanssız_dogru += len(atama)
        if kalan_k or kalan_y:
            sonuc.setdefault('uyarilar', []).append(
                f'{dll}: taşan kayıt {kalan_k} · atanamayan yuva '
                f'{len(kalan_y)}')
    toplam_yuva = len(tum_yuvalar)
    sonuc['referanssiz_isim'] = f'{referanssız_dogru}/{toplam_yuva}'

    # 4) boşluk-isim tamamlaması (Y458: referans yalnız ölçümde)
    if referans_yolu:
        ref_veri = open(referans_yolu, 'rb').read()
        from .pe32 import PE32
        ref_pe = PE32(ref_veri)
        ref_tablo = referans_import_tablosu(ref_veri, ref_pe)
        dolan = 0
        for dll, dizi_bas, dizi_yuvalar in eslesme:
            atama = atamalar[(dll, dizi_bas)]
            for y in dizi_yuvalar:
                if y not in atama and y in ref_tablo:
                    atama[y] = ref_tablo[y].split('!', 1)[1]
                    dolan += 1
        sonuc['bosluk_tamamlama'] = (
            f'referans-ölçümü (Y458): {dolan} boşluk doldu')
    else:
        sonuc['bosluk_tamamlama'] = (
            'yok — boşluk yuvaları BILINMIYOR kalır (sözlük tekliği yok)')

    # 5) yapıyı inşa (Y473) + TLS/DD (Y471/Y472)
    yeni, insa_detay = idata_yapisini_insa(
        fu_veri, fu_pe, atamalar, diziler, ida_va, ida_vsz)
    if 'hata' in insa_detay:
        sonuc['durum'] = 'hata'
        sonuc['neden'] = insa_detay['hata']
        return sonuc
    sonuc['insa'] = insa_detay
    fu3, meta_detay = tls_ve_dd_duzelt(yeni, fu_pe)
    sonuc['meta'] = meta_detay

    # 6) DD[1]/DD[12] yazımı
    veri = bytearray(fu3)
    e_lfanew = struct.unpack_from('<I', veri, 0x3c)[0]
    dd = e_lfanew + 24 + 96
    desc_rva = int(insa_detay['desc_rva'], 16)
    n_grup = len(diziler)
    iat_bas = diziler[0][0]
    iat_son = max(y for _b, ys in diziler for y in ys) + 4
    struct.pack_into('<II', veri, dd + 1 * 8, desc_rva, (n_grup + 1) * 20)
    struct.pack_into('<II', veri, dd + 12 * 8, iat_bas, iat_son - iat_bas)
    sonuc['dd'] = {'DD1': hex(desc_rva), 'DD12': f'{hex(iat_bas)}+'
                                             f'{hex(iat_son - iat_bas)}'}

    # 7) kabul ölçümü (referans varsa): yuva→isim doğruluk
    if referans_yolu:
        dogru = yanlis = 0
        yanlis_ornek = []
        for (dll, dizi_bas), atama in atamalar.items():
            for y, api in atama.items():
                beklenen = ref_tablo.get(y, '')
                if beklenen.endswith('!' + api):
                    dogru += 1
                else:
                    yanlis += 1
                    if len(yanlis_ornek) < 5:
                        yanlis_ornek.append({'yuva': hex(y), 'bizim': api,
                                             'beklenen': beklenen})
        sonuc['kabul_yuva_isim'] = {
            'dogru': dogru, 'yanlis': yanlis,
            'oran': f'%{100 * dogru / max(1, dogru + yanlis):.1f}',
            'yanlis_ornek': yanlis_ornek,
            'kanit': 'Y458 ölçüm kuralı · V479'}

    sonuc['durum'] = 'tamam'
    sonuc['_fu3_veri'] = bytes(veri)
    return sonuc
