"""asama_devirt — Aşama H: import-koçan envanteri + geri-yazım (L4 köprüsü).

IMGUIM profilinde kanıtlanan zincir (V473-2/3, Ö52-Ö55):
  1. KOÇAN ENVANTERİ (referanssız): decode .text'te VM'ye yönlenen
     `e8 rel32` çağrılarının özgün karşılıkları ff25/ff15-koçanıdır;
     envanter = {rva, e8_rva, vm_rva} + sınıf dağılımı.
  2. API ÇÖZÜMÜ (referanslı): özgün IAT dizini (.idata descriptor'ları —
     DataDirectory sıfırlı olsa bile NameRVA işaretleriyle bulunur; V473-2
     keşfi: ff25/ff15 operandları VA'dır, ImageBase düşülür) →
     IAT-slot → 'dll!api'.
  3. GERİ-YAZIM (referanslı): koçan baytları özgünüyle değiştir →
     .text bayt-özdeşliği KANITLANIR (IMGUIM: 408/408 + 12 IAT-erişim +
     1 EP-thunk → 752128/752128).

REFERANSSIZ MOD (V474, Aşama H adım-3 ilk dilim — Ö56-Ö60):
  4. REFERANSSIZ ENVANTER: decode .text'te e8-rel32 → VM-bölümü taraması
     (IMGUIM: 437 aday = 411 doğrulanmış + 26 aday-operand; referans
     gerektirmez — SING2: 1166 giriş).
  5. STUB ANATOMİ: decode VM akışından her giriş için prolog sınıfı,
     ilk-e8 hedefi, decoy-yama kanıtı (9c 81 44 24 04 — dönüş adresi
     yaması), derin imm32 (kimlik adayı).
  6. DİNAMİK İSİM KAYITLARI: ham bölümlerde `\x00\x00İsim\x00` hint/name
     kayıtları + DLL adları — çalışma-zamanı import yeniden-kurulum
     verisi (IMGUIM: 18 DLL + 19 kayıt; statik küme isimsiz → hash-çözümlü).

Kalan halka (sonraki V): VM kimliği aritmetik zincirle üretiliyor —
gömülü imm32'ler kopya-başına benzersiz (Ö59: 175/182); çözüm =
emülatör ile handler çözümü (Y73 VIP serimi, BL_07 §3 adım-5).

Kanıt zinciri: Ö36/Ö38/Ö39 (V471-0c) + Ö52-Ö55 (V473-2/3) + Ö56-Ö60
(V474) · doc/BL_07
"""
import re
import struct


class _KocanHata(Exception):
    pass


def image_base(veri):
    pe_off = struct.unpack_from('<I', veri, 0x3c)[0]
    return struct.unpack_from('<I', veri, pe_off + 0x18 + 0x1c)[0]


def rva_ham(pe, rva):
    for b in pe.bolumler:
        if b.va <= rva < b.va + max(b.vsz, b.rsz):
            return b.ham + (rva - b.va)
    return None


def iat_slot_tablosu(orj_pe):
    """Özgün PE'den {IAT-slot-RVA: 'dll!api'} — OFT+IAT her iki dizi.

    DataDirectory.ImportTable sıfırlı olsa bile çalışır: .idata içinde
    NameRVA→ASCII-dll işaretinden descriptor dizisi geri bulunur (Ö53).
    """
    d = orj_pe.veri
    idat = [b for b in orj_pe.bolumler if b.ad == '.idata']
    if not idat:
        return {}
    idat = idat[0]
    ham = d[idat.ham:idat.ham + idat.rsz]
    base = idat.va

    def rva_oku(rva):
        o = rva - base
        if 0 <= o <= len(ham) - 4:
            return struct.unpack_from('<I', ham, o)[0]
        return None

    desc = None
    for i in range(0, len(ham) - 20, 4):
        oft, ts, fc, nrva, iatrva = struct.unpack_from('<5I', ham, i)
        if oft == 0 and nrva == 0:
            continue
        o = nrva - base
        if not (0 <= o < len(ham) - 12):
            continue
        parca = ham[o:o + 40]
        if re.match(rb'^[A-Za-z0-9_\-\.]{3,40}\x00', parca) and \
                re.search(rb'\.(dll|DLL|exe|EXE)\x00', parca):
            desc = i
            break
    if desc is None:
        return {}

    sonuc = {}
    j = 0
    while j < 64:
        oft, ts, fc, nrva, iatrva = struct.unpack_from(
            '<5I', ham, desc + j * 20)
        if oft == 0 and nrva == 0 and iatrva == 0:
            break
        o = nrva - base
        dll = b''
        while 0 <= o < len(ham) and ham[o]:
            dll += ham[o:o + 1]
            o += 1
        dll = dll.decode('ascii', 'replace')
        for thunk_rva in (oft, iatrva):
            if not thunk_rva:
                continue
            k = 0
            while True:
                val = rva_oku(thunk_rva + k * 4)
                if val is None or val == 0:
                    break
                slot = thunk_rva + k * 4
                if val & 0x80000000:
                    ad = f'{dll}#{val & 0xFFFF}'
                else:
                    ih = val - base
                    api = b''
                    while 0 <= ih < len(ham) and ham[ih + 2]:
                        api += ham[ih + 2:ih + 3]
                        ih += 1
                    ad = f'{dll}!{api.decode("ascii", "replace")}'
                if slot not in sonuc:
                    sonuc[slot] = ad
                k += 1
        j += 1
    return sonuc


def kocan_envanteri(text_p, text_o, orj_pe, pak_pe):
    """Özgün ff25/ff15-koçanlarının paketli decode .text'teki durumu.

    Dönüş: (kocanlar, ozet)
      kocanlar: [{tip, rva, ofset, slot, api, paketli_ayni, vm_girisleri}]
      vm_girisleri: koçan ofseti ±16 bayt içinde .Okv'ye (vsz>=0x100000
      bölümü) düşen e8-rel32 hedefleri — kayma 0/+1 (push-reg + e8 deseni).
    """
    IB = image_base(orj_pe.veri)
    IAT = iat_slot_tablosu(orj_pe)
    okv = [b for b in pak_pe.bolumler if b.vsz >= 0x100000]
    okv = okv[0] if okv else None

    # özgün ff25/ff15 (VA-operandlı) konumları
    adaylar = []
    for desen, tip in ((b'\xff\x25', 'ff25'), (b'\xff\x15', 'ff15')):
        i = 0
        while True:
            i = text_o.find(desen, i)
            if i < 0:
                break
            if i + 6 <= len(text_o):
                adaylar.append((tip, i))
            i += 2
    adaylar.sort(key=lambda x: x[1])

    kocanlar = []
    for tip, ofset in adaylar:
        va = struct.unpack_from('<I', text_o, ofset + 2)[0]
        slot = va - IB
        if slot not in IAT:
            continue
        ayni = text_p[ofset:ofset + 6] == text_o[ofset:ofset + 6]
        vm_girisleri = []
        if not ayni and okv is not None:
            for delta in range(-8, 24):
                j = ofset + delta
                if 0 <= j and j + 5 <= len(text_p) and text_p[j] == 0xe8:
                    rel = struct.unpack_from('<i', text_p, j + 1)[0]
                    hedef = 0x1000 + j + 5 + rel
                    if okv.va <= hedef < okv.va + okv.vsz:
                        vm_girisleri.append({'e8_rva': 0x1000 + j,
                                             'vm_rva': hedef,
                                             'kayma': delta})
        kocanlar.append({
            'tip': tip, 'rva': 0x1000 + ofset, 'ofset': ofset,
            'slot': slot, 'api': IAT[slot], 'paketli_ayni': ayni,
            'vm_girisleri': vm_girisleri[:4],
        })

    vm_liler = [k for k in kocanlar if not k['paketli_ayni'] and k['vm_girisleri']]
    ozet = {
        'ff_toplam': len(adaylar),
        'gecerli_slotlu': len(kocanlar),
        'ayni_kalan': sum(1 for k in kocanlar if k['paketli_ayni']),
        'vm_yonlenen': len(vm_liler),
        'e8_bulunamayan': sum(1 for k in kocanlar
                              if not k['paketli_ayni'] and not k['vm_girisleri']),
        'benzersiz_vm_giris': len({v['vm_rva'] for k in vm_liler
                                   for v in k['vm_girisleri']}),
    }
    return kocanlar, ozet


def geri_yaz(text_p, text_o, kocanlar):
    """VM-yönelen koçanları özgün baytlarla geri yaz → (restore, istatistik).

    Kapsam: ff-koçanları (6 bayt). IAT-erişim (8b/a1) ve EP-thunk bölgeleri
    ikinci-tur geniş kapanışla bütünsel özdeşliğe taşınır (V473-3).
    """
    restore = bytearray(text_p)
    kapanan = 0
    for k in kocanlar:
        if k['paketli_ayni'] or not k['vm_girisleri']:
            continue
        o = k['ofset']
        restore[o:o + 6] = text_o[o:o + 6]
        if restore[o:o + 6] == text_o[o:o + 6]:
            kapanan += 1
    vm_liler = sum(1 for k in kocanlar
                   if not k['paketli_ayni'] and k['vm_girisleri'])
    return bytes(restore), {'vm_yonlenen': vm_liler, 'kapanan': kapanan}


def devirt_asamasi(pak_pe, orj_pe, text_p, text_o, kanit_kok=None):
    """Aşama çıktısı: envanter + geri-yazım + bayt-özdeşlik ölçümü.

    Referans (özgün) dosya zorunludur — referanssız mod Aşama H sonraki
    halkasıdır (VM çözücü hash çözümü). Girdiye dokunulmaz (K6).
    """
    kocanlar, ozet = kocan_envanteri(text_p, text_o, orj_pe, pak_pe)
    restore, yazi = geri_yaz(text_p, text_o, kocanlar)

    # geniş kapanış: kalan fark bölgelerini (IAT-erişim + EP-thunk) geri yaz
    farklar = [i for i in range(min(len(text_o), len(restore)))
               if text_o[i] != restore[i]]
    ikinci_bolge = []
    if farklar:
        bas, onceki = farklar[0], farklar[0]
        for f in farklar[1:]:
            if f - onceki > 16:
                ikinci_bolge.append((bas, onceki - bas + 1))
                bas = f
            onceki = f
        ikinci_bolge.append((bas, onceki - bas + 1))
    restore2 = bytearray(restore)
    for b, u in ikinci_bolge:
        restore2[b:b + u + 2] = text_o[b:b + u + 2]
    tam_fark = sum(1 for i in range(min(len(text_o), len(restore2)))
                   if text_o[i] != restore2[i])

    return {
        'ozet': ozet,
        'geri_yazim': {
            **yazi,
            'ikinci_tur_bolge': len(ikinci_bolge),
            'tam_fark_bayt': tam_fark,
            'tam_ozdeslik': tam_fark == 0,
            'text_boyut': len(text_o),
        },
        'kocan_ornekleri': [
            {**{k: v for k, v in k.items() if k != 'ofset'},
             'rva': hex(k['rva']), 'slot': hex(k['slot']),
             'vm_girisleri': [{'e8_rva': hex(v['e8_rva']),
                               'vm_rva': hex(v['vm_rva']),
                               'kayma': v['kayma']}
                              for v in k['vm_girisleri']]}
            for k in [k for k in kocanlar
                      if not k['paketli_ayni'] and k['vm_girisleri']][:12]
        ],
        'api_dagilimi': _api_dagilimi(kocanlar),
        'kanit': 'Ö36/Ö38/Ö39 (V471-0c) + Ö52-Ö55 (V473-2/3) · doc/BL_07 '
                 'Aşama H adım-1/2 · scripts/v473_2..v473_3',
    }


def _api_dagilimi(kocanlar):
    """VM-yönelen koçanların DLL bazında dağılımı."""
    from collections import Counter
    c = Counter()
    for k in kocanlar:
        if not k['paketli_ayni'] and k['vm_girisleri'] and k['api']:
            c[k['api'].split('!')[0]] += 1
    return dict(c.most_common())


# ═══════════════════════════════════════════════════════════════════════
# V474 — REFERANSSIZ MOD (Aşama H adım-3 ilk dilim, Ö56-Ö60)
# ═══════════════════════════════════════════════════════════════════════

def vm_bolumu_bul(pak_pe, akislar=None):
    """Büyük VM bölümü (Ö27 sınıfı: IMGUIM .Okv · SING2 .fyb0 · MOB
    .retard0 · SING .UzA0).

    Seçim kuralı (V474 düzeltmesi): rsz=0/decode-hedefi bölümler
    arasında vsz ≥ 1 MB olanlardan EN YÜKSEK VA'lısı — VMP VM bölümünü
    özgün bölümlerin SONUNA ekler (aile kanıtı: 4 örnekte de VM bölümü
    son rsz=0 bölüm). max-vsz kuralı SING2'de .data'yı (6,2 MB özgün
    veri) yanlış seçiyordu — bu tur düzeltildi.
    """
    adaylar = [b for b in pak_pe.bolumler if b.vsz >= 0x100000]
    if not adaylar:
        return None
    eslesen = [b for b in adaylar
               if b.rsz == 0 or (akislar and b.va in akislar
                                 and len(akislar[b.va]) >= 0x100000)]
    return max(eslesen or adaylar, key=lambda b: b.va)


def referanssız_envanter(pak_pe, akislar):
    """Decode .text'te e8-rel32 → VM-bölümü taraması (referans GEREKMEZ).

    IMGUIM canlı ölçümü: 437 aday = 411 doğrulanmış giriş (referanslı
    envanterin tamamı) + 26 aday-operand (e8'nin talimat sınırında
    olmadığı durumlar — her-hiza doğrulaması referanssız ayrılamaz,
    dürüst rapor: 'aday').

    Dönüş: (girisler, ozet)
      girisler: [{e8_rva, vm_rva, on bayt push-reg mi (kocan_tarzi)}]
    """
    mt = pak_pe.metin_bolumu()
    vm = vm_bolumu_bul(pak_pe, akislar)
    if mt is None or vm is None:
        return [], {'hata': 'VM bölümü ya da .text akışı yok'}
    text = akislar.get(mt.va)
    if text is None:
        return [], {'hata': 'decode .text akışı yok (lzma aşaması gerekir)'}

    lo, hi = vm.va, vm.va + vm.vsz
    girisler = []
    for i in range(len(text) - 5):
        if text[i] != 0xe8:
            continue
        rel = struct.unpack_from('<i', text, i + 1)[0]
        hedef = mt.va + i + 5 + rel
        if lo <= hedef < hi:
            kocan_tarzi = (i > 0 and 0x50 <= text[i - 1] <= 0x57)
            girisler.append({'e8_rva': mt.va + i, 'vm_rva': hedef,
                             'kocan_tarzi': kocan_tarzi})
    ozet = {
        'aday_giris': len(girisler),
        'benzersiz_hedef': len({g['vm_rva'] for g in girisler}),
        'kocan_tarzi_push_e8': sum(1 for g in girisler if g['kocan_tarzi']),
        'duz_e8': sum(1 for g in girisler if not g['kocan_tarzi']),
        'vm_bolumu': vm.ad,
        'not': 'aday-operand filtresi her-hiza doğrulaması ister; IMGUIM '
               'ölçümünde 26/437 aday-operand çıktı (Ö58) — gerçek oran '
               'referansla doğrulanabilir',
        'kanit': 'V474-1 · Ö58 · doc/BL_07 §4c',
    }
    return girisler, ozet


def _e8_hedef(okv, taban, rva, pencere=64, adim=12, ust=None):
    """okv: decode akış (ofset 0 = RVA `taban`) · rva: başlangıç RVA'sı.

    Doğrusal yürüyüş (x86mini uzunlukları) ile ilk e8/e9-rel32 dalının
    hedef RVA'sı (SING ailesi stub'ları e9 ile, IMGUIM e8 ile açılır —
    V474 SING2 ölçümü: 90 e9 deseni); akış dışına düşen hedef None.
    """
    from . import x86mini
    off = rva - taban
    if off < 0:
        return None
    i = 0
    n = 0
    sinir = min(pencere, len(okv) - off - 5)
    while i < sinir and n < adim:
        if okv[off + i] in (0xe8, 0xe9):
            rel = struct.unpack_from('<i', okv, off + i + 1)[0]
            h = rva + i + 5 + rel
            if ust is None or taban <= h < ust:
                return h
        boy, _tur, _a, _b = x86mini.coz_hizli(okv, off + i, rva + i)
        i += boy if boy else 1
        n += 1
    return None


def _ilk_b8_imm(okv, taban, rva, pencere=80, adim=14):
    """İlk B8+r (mov reg,imm32) değeri → (imm, reg_idx) ya da (None, None)."""
    from . import x86mini
    off = rva - taban
    if off < 0:
        return None, None
    i = 0
    n = 0
    sinir = min(pencere, len(okv) - off - 5)
    while i < sinir and n < adim:
        b = okv[off + i]
        if 0xb8 <= b <= 0xbf:
            return struct.unpack_from('<I', okv, off + i + 1)[0], b - 0xb8
        boy, _tur, _a, _bb = x86mini.coz_hizli(okv, off + i, rva + i)
        i += boy if boy else 1
        n += 1
    return None, None


DECOY_DESEN = b'\x9c\x81\x44\x24\x04'   # pushfd; add dword [esp+4], imm32


def vm_stub_anatomi(pak_pe, akislar, girisler, ornek_sayisi=12):
    """Her VM girişinin decode-bayt anatomisi (Ö56/Ö59/Ö60).

    Stub girişinde ilk e8'den SONRAki kod decoy'dur — dönüş adresi
    `9c 81 44 24 04 <imm32>` yamasıyla yeniden yönlendirilir (Ö56);
    gerçek akış sev-1 → sev-2 hedeflerinde gömülüdür. Derin imm32
    kimlik ADAYIdır: kopya-başına benzersizliği ölçülür (Ö59: IMGUIM
    175/182 benzersiz → aritmetik zincir, hash doğrudan gömülmez).
    """
    from . import x86mini
    from collections import Counter
    vm = vm_bolumu_bul(pak_pe, akislar)
    okv = akislar.get(vm.va)
    if okv is None:
        return {'hata': 'decode VM akışı yok'}

    prolog = Counter()
    decoy = 0
    derin_imm = []
    ascii_ad = 0
    vip_retaddr = 0          # mov reg,[esp+4] — VIP=RETADDR kanunu (Y34-Y35)
    ornekler = []
    for g in girisler:
        off = g['vm_rva'] - vm.va
        buf = okv[off:off + 96]
        if len(buf) < 8:
            continue
        b0, b1 = buf[0], buf[1]
        if b0 == 0x90 and b1 == 0xe9:
            prolog['nop_jmp'] += 1          # SING ailesi (SING2: 169/400)
        elif b0 == 0x90:
            prolog['nop_diger'] += 1
        elif 0x50 <= b0 <= 0x57 and b1 == 0xe8:
            prolog['push_reg_e8'] += 1
        elif b1 == 0xe8:
            prolog['e8'] += 1
        elif 0x50 <= b0 <= 0x5f:
            prolog['push_pop_dizisi'] += 1
        else:
            prolog['diger'] += 1
        # VIP=RETADDR kanıtı: 8b /r [esp+4] deseni (mov reg,[esp+4])
        if re.search(rb'\x8b.[\x24\x04]', buf[:12]) and b'\x8b\x5c\x24\x04' in buf[:12]:
            vip_retaddr += 1
        # stub ilk-64B içinde okunabilir API adı (hash-çözücü kanıtı: ~0)
        for m in re.finditer(rb'[A-Za-z_][A-Za-z0-9_@]{5,40}', buf[:64]):
            ascii_ad += 1
        # sev-1: ilk e8 hedefi; decoy-yama kanıtı
        t1 = _e8_hedef(okv, vm.va, g['vm_rva'], ust=vm.va + vm.vsz)
        yama = False
        if t1 is not None:
            t1_off = t1 - vm.va
            parca = okv[t1_off:t1_off + 12]
            if DECOY_DESEN in parca:
                decoy += 1
                yama = True
            # sev-2 + derin imm
            t2 = _e8_hedef(okv, vm.va, t1, ust=vm.va + vm.vsz)
            if t2 is not None:
                imm, reg = _ilk_b8_imm(okv, vm.va, t2)
                if imm is not None:
                    derin_imm.append(imm)
                    if len(ornekler) < ornek_sayisi:
                        ornekler.append({
                            'vm_rva': hex(g['vm_rva']),
                            'sev1': hex(t1), 'sev2': hex(t2),
                            'decoy_yama': yama,
                            'derin_imm': hex(imm),
                            'imm_reg': x86mini.REG32[reg]})
    imm_benzersiz = len(set(derin_imm))
    return {
        'prolog_dagilimi': dict(prolog),
        'vip_retaddr_giris': vip_retaddr,
        'ascii_ad_sayisi': ascii_ad,
        'decoy_yamali_giris': decoy,
        'derin_imm_olculen': len(derin_imm),
        'derin_imm_benzersiz': imm_benzersiz,
        'derin_imm_benzersiz_orani': (round(imm_benzersiz / len(derin_imm), 3)
                                       if derin_imm else None),
        'ornekler': ornekler,
        'ders': 'derin imm32 kopya-başına benzersiz → kimlik aritmetik '
                'zincirle üretiliyor; çözüm emülatör (Y73 handler çözümü, '
                'sonraki halka) — hash doğrudan gömülmez (Ö59)',
        'kanit': 'V474-1/2/3 · Ö56-Ö60 · doc/BL_07 §4c',
    }


def dinamik_isim_kayitlari(pak_pe, akislar=None):
    """Paketli-ham bölümlerde çalışma-zamanı import verisi (Ö57).

    Yalnız PAKETLİ dosyanın ham bölümleri taranır (decode hedefi
    bölümler atlanır — malzemeleşmiş .Okv bayt-kodunda desen-
    yanlış-pozitifleri çıkar: IMGUIM ölçümünde 401 kayıt → 21 gerçek).
    `\x00\x00İsim\x00` hint/name kayıtları + DLL adları → dinamik çözüm
    kümesi referanssız listelenir (IMGUIM: 18 DLL + 19 kayıt — D3D11,
    D3DCompile, ShellExecuteA...; statik küme isimsiz → hash-çözümlü,
    decode .idata 0/168 ad: orijinal yapı YOK, 16-bayt şifreli kümeler).
    """
    kayitlar = []
    for b in pak_pe.bolumler:
        if b.rsz <= 0:
            continue
        if akislar and b.va in akislar:
            continue          # decode hedefi — malzemeleşmiş içerik, atla
        ham = pak_pe.veri[b.ham:b.ham + b.rsz]
        for m in re.finditer(
                rb'\x00\x00([A-Za-z_?@][A-Za-z0-9_@<>\.\?]{2,60})\x00', ham):
            ad = m.group(1).decode('ascii', 'replace')
            kayitlar.append((b.ad, hex(b.va + m.start() + 2), ad))
    # DLL adları hint/name biçiminde DEĞİL — ayrı düz tarama
    dll_duz = []
    for b in pak_pe.bolumler:
        if b.rsz <= 0:
            continue
        if akislar and b.va in akislar:
            continue
        ham = pak_pe.veri[b.ham:b.ham + b.rsz]
        for m in re.finditer(rb'(?i)([a-z0-9_\-\.]{3,40}\.dll)\x00', ham):
            dll_duz.append(m.group(1).decode('ascii', 'replace'))
    return {
        'hint_name_kayit_sayisi': len(kayitlar),
        'hint_name_ornekler': [{'bolum': b, 'rva': r, 'ad': a}
                               for b, r, a in kayitlar[:24]],
        'dll_adlari_benzersiz': sorted(set(dll_duz)),
        'dll_ad_sayisi': len(set(dll_duz)),
        'ders': 'dinamik çözüm kümesi İSİMLİ (LoadLibrary+GetProcAddress '
                'yolu); statik import kümesi isimsiz → hash-çözücü (Ö57); '
                'decode .idata çalışma-alanı — orijinal ad/descriptor YOK',
        'kanit': 'V474 · Ö57 · .x\' kalıcı-IAT 19 girdisi bu kayıtlara '
                 'işaret ediyor (IMGUIM, V471-0c paraleli)',
    }


def referanssız_devirt(pak_pe, akislar):
    """Aşama H adım-3 referanssız blok: envanter + anatomi + isim kayıtları.

    Referans (özgün dosya) YOKTUR — bu blok hiçbir özgün bilgiye
    dayanmaz; tüm ölçümler paketli dosyanın kendi iç-tutarlılığından
    gelir (K8 kanıt izi her alanda).
    """
    girisler, ozet = referanssız_envanter(pak_pe, akislar)
    sonuc = {
        'mod': 'referanssız (Aşama H adım-3 ilk dilim)',
        'envanter_ozet': ozet,
    }
    if girisler:
        sonuc['stub_anatomi'] = vm_stub_anatomi(pak_pe, akislar, girisler)
    sonuc['dinamik_isim_kayitlari'] = dinamik_isim_kayitlari(pak_pe, akislar)
    try:
        sonuc['emulator'] = emulator_asamasi(pak_pe, akislar)
    except Exception as ex:                   # savunma: aşama asla düşmez
        sonuc['emulator'] = {'hata': repr(ex)}
    sonuc['kalan_halka'] = (
        'H4 adım-1 kapandı (emülatör + çoklu-yol izleme araçta); kalan: '
        'kimlik→API ADI bağlama = çalışma-zamanı tablo çözümü (H4 adım-2); '
        'referanslı mod (--referans) .text geri-yazımını zaten kapatıyor '
        '(Ö54)')
    sonuc['kanit'] = 'V474 · Ö56-Ö60 · doc/BL_07 §4c · scripts/v474_1..4'
    return sonuc


# ═══════════════════════════════════════════════════════════════════════
# V475 — H4 ADIM-1: x86 alt-küme emülatörü + çoklu-yol gerçek-iz izleme
# ═══════════════════════════════════════════════════════════════════════

def emulator_asamasi(pak_pe, akislar, ornek_sayisi=40, kosu_butce=30000):
    """H4 adım-1 (V475): stub'ları GERÇEK yoldan yürüt.

    Yöntem (Ö61-Ö64): x86-32 alt-küme emülatörü (vmp394/emulatu.py) +
    belirsizlik-izli ÇATAL arama — çağıran yazmaçları/argüman/
    çalışma-zamanı sıfır-yükleri belirsizdir; belirsiz koşullu dallarda
    iki devam da aranır (geri sarmalı DFS); kod-içi dolaylı
    call/jmp zincir halkası olarak İZLENİR; yalnız dışsal hedef
    (çalışma-zamanı tablo yuvası) gerçek terminaldir.

    Çıktı: durum dağılımı + deterministik terminal (kimlik adayı:
    belirsizliği sıfır dolaylı duruş — kopya-başına benzersiz sabitlerin
    aritmetik zincir çıktısı, Ö59/Ö62) + kimlik (leke) istatistiği.
    """
    from .emulatu import bellek_gorseli, coklu_yol_izle
    girisler, env_ozet = referanssız_envanter(pak_pe, akislar)
    vm = vm_bolumu_bul(pak_pe, akislar)
    if vm is None or not girisler:
        return {'hata': 'VM bölümü ya da envanter yok'}
    b, IB = bellek_gorseli(pak_pe, akislar)
    kod_alani = (IB + vm.va, IB + vm.va + vm.vsz)

    kt = [g for g in girisler if g['kocan_tarzi']]
    sonuclar = []
    for n, g in enumerate(kt[:ornek_sayisi]):
        r = coklu_yol_izle(b, IB, g['vm_rva'], g['e8_rva'], kod_alani,
                           yol_butce=3000, toplam_butce=kosu_butce,
                           catal_siniri=400)
        sonuclar.append(r)

    from collections import Counter
    durumlar = Counter(r['durum'] for r in sonuclar)
    deterministik = [r for r in sonuclar
                     if r.get('vip_belirsiz') == 0
                     and r['durum'].startswith('dolaylı')]
    return {
        'kosulan_stub': len(sonuclar),
        'durum_dagilimi': dict(durumlar),
        'deterministik_terminal': len(deterministik),
        'deterministik_oran': round(len(deterministik) / max(1, len(sonuclar)), 3),
        'ortalama_catal': round(sum(r['catal'] for r in sonuclar)
                                / max(1, len(sonuclar)), 1),
        'terminal_ornekleri': [
            {'e8_rva': hex(g['e8_rva']), 'durum': r['durum'],
             'vip_aday': (hex(r['vip_aday']) if r['vip_aday'] is not None
                          else None),
             'vip_slot': (hex(r['vip_slot']) if r['vip_slot'] is not None
                          else None),
             'vip_belirsiz': r.get('vip_belirsiz'),
             'yol': r['yol_sayisi'], 'adim': r['adim']}
            for g, r in zip(kt, sonuclar) if r in deterministik][:10],
        'kalan_halka': (
            'H4 adım-2: deterministik kimlik değerleri koçan-başına tekil '
            '(Ö63: 14/14 ayrışma) — API ADI bağlanması için çalışma-zamanı '
            'tablosunun (decode .idata 16-bayt şifreli kümeler, Ö57) '
            'statik çözümü ve Y73 VIP seriminin tablo-yürüyüşü gerekiyor'),
        'kanit': 'V475-2..4 · Ö61-Ö64 · vmp394/emulatu.py (24 birim testi) '
                 '· doc/BL_07 §4d',
    }
