"""asama_tohum — Aşama 6: DEVİRT TOHUM RAPORU (dispatch-site envanteri).

V469 (BL_06). Yöntem: Y158 (süpürme + hizalı yürüyüş) + Y161 (kararlanabilir
jcc ile kuyruk izleme) + Y167 (aile-devri parametrizasyonu) — x86mini
(standart kütüphane) üzerinde.

ALGORİTMA (V469-0 kalibrasyonu — MOB %4,0 / SING %4,7 sapma bandı):
  1) süpürme: tüm ham-içerikli bölümler doğrusal taranır; [esi/edi] KAYNAK
     konumlu yükleme adayları toplanır (mov · movzx/movsx · lodsd);
  2) her adaydan yürüyüş:
     - koşulsuz jmp TAKİP; boru rejiminde jcc DÜŞÜŞ;
     - xor R,ebx = karışım (boru sıfırlanmaz; sahibin kaydıyla karışım işaretlenir);
     - xor ebx,R = anahtar EVRİMİ; ≤6 talimat içinde add ebp,R = DISPATCH SONU;
     - aynı- veya farklı-R yeni yükleme = SON YÜKLEME KAZANIR (sahip devri);
     - lods-sahip borularda evrim eax olmalı + karışım görülmeli (junk-elere);
     - ret ailesi (C3/C2/retf/iret) GEÇİLİR (junk);
     - push ebp; C3 = kuyruk terminali; çıplak push ebp = yürüyüş iptali;
     - kuyruk rejiminde KARARLANABİLİR jcc kararlanır: cmp esi/edi vs
       esp-türetilmiş → akış > yığın → ja/jae/jne/jg/jge ALINIR (Y161);
     - jmp ebp = kuyruk terminali; jmp reg = iptal; döngü = iptal; sınır 600;
  3) site = kuyruğa ulaşan yürüyüşün BORU SAHİBİ (son yükleme) konumu;
  4) tramplen kataloğu: terminal yakınsama sayısı ≥ eşik (50) → tramplen;
     uzak-zincir sınıfı = tramplene yakınsayan siteler;
  5) L1/L2 giriş stub'ları: push edi;ret (57 C3) / push esi;ret (56 C3);
  6) VIP kanunu: VIP = RETADDR+1 (Y34-Y35) — rapora işaretlenir.

Çıktı: saatler-katmanına (devirt) girdi listesi — site adresleri, dispatch
sonları, tramplenler, L1/L2 girişleri + KB referans karşılaştırması.
"""
from . import kb as kb_modul
from . import x86mini

EBX, ESP, EBP, ESI, EDI = 3, 4, 5, 6, 7

KALIBRASYON = {
    'yuruyus_siniri': 600,
    'evrim_yas_siniri': 6,
    'tramplen_esik': 50,
    'surum': 'V469-0 (capstone kalibrasyonu: MOB +%5,6 / SING -%4,7)',
}

# kararlanabilir jcc koşul indeksleri (x86mini tur 5, b alanı)
_JCC_YUKARI = {0x3, 0x5, 0x7, 0xD, 0xF}     # jae/jne/ja/jge/jg
_JCC_ASAGI = {0x2, 0x5, 0x6, 0xC, 0xE}      # jb/jne/jbe/jl/jle


class CozucuOnbellek:
    """Bölüm baytları üzerinde dizi-tabanlı coz_hizli önbelleği.
    Kodlama: a/b dizilerinde -2 = None · -1 = dizgesel değer (nadir:
    yeniden çözülür) · ≥0 = tamsayı."""

    def __init__(self, veri, taban_rva):
        self.veri = veri
        self.taban = taban_rva
        n = len(veri)
        self.boyut = bytearray(n)
        self.tur = bytearray(n)
        self.a = [0] * n
        self.b = [0] * n
        self.hazir = bytearray(n)

    def coz(self, rva):
        off = rva - self.taban
        if off < 0 or off >= len(self.veri):
            return None
        if not self.hazir[off]:
            cozum = x86mini.coz_hizli(self.veri, off, rva)
            boyut, tur, a, b = cozum
            self.boyut[off] = boyut
            self.tur[off] = tur
            self.a[off] = -2 if a is None else (-1 if not isinstance(a, int) else a)
            self.b[off] = -2 if b is None else (-1 if not isinstance(b, int) else b)
            self.hazir[off] = 1
            return cozum
        a, b = self.a[off], self.b[off]
        if a == -1 or b == -1:
            return x86mini.coz_hizli(self.veri, off, rva)
        return (self.boyut[off], self.tur[off],
                None if a == -2 else a, None if b == -2 else b)


def supurme(veri, taban_rva, onbellek):
    """[esi/edi] kaynak-konumlu yükleme adayları (RVA listesi)."""
    adaylar = []
    n = len(veri)
    off = 0
    while off < n:
        boyut, tur, a, b = onbellek.coz(taban_rva + off)
        if boyut <= 0:
            boyut = 1
            tur = 0
        # tur 1 = yükleme (a=hedef-idx, b=0=esi/1=edi) · tur 14 = lods (b=0)
        if tur == 1 or (tur == 14 and b == 0):
            adaylar.append((taban_rva + off, a, 'lods' if tur == 14 else 'mov'))
        off += boyut
    return adaylar


def yuruyus(aday_rva, aday_R, aday_tip, coz, veri, taban_rva, son_rva,
            kal=KALIBRASYON):
    """Kalibre yürüyüş; sonuç None ya da (sinif, sahip_rva, disp_son_rva,
    terminal_rva)."""
    rva = aday_rva
    sahip, sahip_R, sahip_tip = aday_rva, aday_R, aday_tip
    karisim_ok = False
    evrim_R, evrim_yas = None, 99
    disp_son = None
    esp_turet = 0                            # bit-maskesi (idx → 1<<idx)
    son_cmp = None
    gorulen = set()
    for _ in range(kal['yuruyus_siniri']):
        if rva < taban_rva or rva >= son_rva or rva in gorulen:
            return None
        gorulen.add(rva)
        cozum = coz(rva)
        if cozum is None:
            return None
        boyut, tur, a, b = cozum
        # --- esp-türetilmiş takibi (lea/mov ile yazılanlar) ---
        if tur == 12:                        # lea a, [b]
            if isinstance(a, int):
                if isinstance(b, str) and 'esp' in b:
                    esp_turet |= (1 << a)
                else:
                    esp_turet &= ~(1 << a)
        elif tur == 13:                      # mov a, b
            if isinstance(a, int) and isinstance(b, int):
                if esp_turet & (1 << b):
                    esp_turet |= (1 << a)
                else:
                    esp_turet &= ~(1 << a)
        # --- yükleme → sahip devri (son yükleme kazanır) ---
        if tur == 1 or (tur == 14 and b == 0):
            sahip, sahip_R, sahip_tip = rva, (a if tur == 1 else 0), \
                ('lods' if tur == 14 else 'mov')
            karisim_ok = False
        # --- xor semantiği ---
        elif tur == 2:
            if a == EBX and b != EBX:        # evrim: xor ebx, R
                evrim_R, evrim_yas = b, 0
            else:
                if b == EBX and a != EBX:     # karışım: xor R, ebx
                    if a == sahip_R:
                        karisim_ok = True
                evrim_R, evrim_yas = None, 99
        # --- add ebp, R (yalnız İLK dispatch sonu sayılır) ---
        if tur == 3 and disp_son is None and a == evrim_R:
            disp_son = rva
            if sahip_tip == 'lods' and (evrim_R != 0 or not karisim_ok):
                return None                  # lods-boru akış filtresi
        elif evrim_R is not None:
            evrim_yas += 1
            if evrim_yas > kal['evrim_yas_siniri']:
                evrim_R = None
        # --- cmp izleme ---
        if tur == 11:
            son_cmp = (a, b)
        # --- terminaller / akış ---
        if tur == 10:                        # jmp ebp
            return ('jmp-ebp', sahip, disp_son, rva)
        if tur == 16:                        # jmp reg — izlenemez
            return None
        if tur == 9 and a == EBP:            # push ebp
            off = rva - taban_rva
            if off + 1 < len(veri) and veri[off + 1] == 0xC3:
                return ('push-ebp-ret', sahip, disp_son, rva)
            return None
        if tur == 6 or tur == 7 or tur == 8:  # ret ailesi — junk geç
            rva += boyut
            continue
        if tur == 4:                         # jmp imm — takip
            rva = a
            continue
        if tur == 5:                         # jcc
            if disp_son is not None and son_cmp:
                x, y = son_cmp
                akis_tarafi = None
                if isinstance(x, int) and x in (ESI, EDI):
                    akis_tarafi = 'sol'
                elif isinstance(y, int) and y in (ESI, EDI):
                    akis_tarafi = 'sag'
                esp_tarafi = None
                if isinstance(y, int) and y == ESP:
                    esp_tarafi = 'sag'
                elif isinstance(x, int) and x == ESP:
                    esp_tarafi = 'sol'
                if akis_tarafi is None:
                    # esp-türetilmiş kayıt tarafı (maske)
                    if isinstance(x, int) and esp_turet & (1 << x):
                        esp_tarafi = 'sol'
                    elif isinstance(y, int) and esp_turet & (1 << y):
                        esp_tarafi = 'sag'
                karar = None
                if akis_tarafi == 'sol' and esp_tarafi == 'sag':
                    karar = b in _JCC_YUKARI if isinstance(b, int) else None
                elif akis_tarafi == 'sag' and esp_tarafi == 'sol':
                    karar = b in _JCC_ASAGI if isinstance(b, int) else None
                if karar is True:
                    rva = a
                    continue
            rva += boyut
            continue
        rva += boyut
    return None


def bolum_tara(pe, bolum, kal=KALIBRASYON):
    """Bir bölümün site envanteri: (siteler, aday_sayisi).
    siteler: sahip_rva → (sinif, disp_son, terminal)"""
    veri = pe.rva_ham(bolum.va)
    if veri is None:
        return {}, 0
    veri = pe.veri[veri:veri + bolum.rsz]
    taban, son = bolum.va, bolum.va + len(veri)
    onbellek = CozucuOnbellek(veri, taban)
    coz = onbellek.coz
    adaylar = supurme(veri, taban, onbellek)
    siteler = {}
    for rva, R, tip in adaylar:
        r = yuruyus(rva, R, tip, coz, veri, taban, son, kal)
        if r is None:
            continue
        sinif, sahip, disp_son, terminal = r
        if sahip not in siteler:
            siteler[sahip] = (sinif, disp_son, terminal)
    return siteler, len(adaylar)


def tramplen_katalogu(siteler, esik=KALIBRASYON['tramplen_esik']):
    """Terminal yakınsaması ≥ eşik → tramplen; sınıflama güncellenir."""
    from collections import Counter
    yakinsama = Counter()
    for sahip, (sinif, dson, term) in siteler.items():
        if sinif == 'push-ebp-ret' and term is not None:
            yakinsama[term] += 1
    tramplenler = {t: n for t, n in yakinsama.items() if n >= esik}
    sinifli = {}
    for sahip, (sinif, dson, term) in siteler.items():
        if sinif == 'push-ebp-ret' and term in tramplenler:
            sinifli[sahip] = ('uzak-zincir', dson, term)
        else:
            sinifli[sahip] = (sinif, dson, term)
    return sinifli, tramplenler


def l1l2_stublari(veri, taban_rva):
    """push edi;ret (57 C3) ve push esi;ret (56 C3) konumları."""
    l1, l2 = [], []
    ara = veri.find
    off = ara(b'\x57\xc3')
    while off != -1:
        l1.append(taban_rva + off)
        off = ara(b'\x57\xc3', off + 1)
    off = ara(b'\x56\xc3')
    while off != -1:
        l2.append(taban_rva + off)
        off = ara(b'\x56\xc3', off + 1)
    return l1, l2


def tohum_asamasi(pe, kb, kal=KALIBRASYON):
    """Tohum raporu — saatler katmanına girdi listesi + KB referansı.

    Bölüm seçimi: aile profilinin KB-kayıtlı bölümü (MOB .retard1 ·
    SING .UzA0 — Y158/Y167 yöntem sadakati) ham içerikliyse o seçilir;
    değilse (bilinmeyen profil ya da packed girdi) en çok site veren
    bölüm otomatik seçilir ve raporda belirtilir."""
    # profil tespiti
    profil = None
    for b in pe.bolumler:
        if b.ad.startswith('.retard'):
            profil = 'MOB'
        elif b.ad.startswith('.UzA'):
            profil = 'SING'
    profil_bolum_adi = None
    if profil:
        profil_bolum_adi = kb.get('tohum', {}).get(
            'referans_sayilar', {}).get(profil, {}).get('bolum')

    bolum_raporlari = []
    tum_siteler = {}
    vm_bolum = None
    secim_modu = 'otomatik'
    for bolum in pe.bolumler:
        if bolum.rsz <= 0:
            continue
        siteler, n_aday = bolum_tara(pe, bolum, kal)
        if siteler:
            bolum_raporlari.append({
                'bolum': bolum.ad, 'aday': n_aday, 'site': len(siteler)})
            if bolum.ad == profil_bolum_adi:
                tum_siteler, vm_bolum = siteler, bolum
                secim_modu = 'aile-profili'
            elif vm_bolum is None or (secim_modu != 'aile-profili'
                                      and len(siteler) > len(tum_siteler)):
                tum_siteler = siteler
                vm_bolum = bolum
    if vm_bolum is None:
        return {'durum': 'VM bölümü bulunamadı — site envanteri boş',
                'bolum_raporlari': [], 'kanit': 'BL_06'}

    sinifli, tramplenler = tramplen_katalogu(tum_siteler, kal['tramplen_esik'])
    from collections import Counter
    sinif_sayim = Counter(s[0] for s in sinifli.values())

    # L1/L2 girişleri (aday listesi + KB-bilinen üyelik)
    veri = pe.rva_ham(vm_bolum.va)
    veri = pe.veri[veri:veri + vm_bolum.rsz]
    l1, l2 = l1l2_stublari(veri, vm_bolum.va)
    l1l2 = {
        'l1_aday_sayisi': len(l1), 'l2_aday_sayisi': len(l2),
        'l1_ornek': [f'0x{x:x}' for x in l1[:5]],
        'l2_ornek': [f'0x{x:x}' for x in l2[:5]],
        'not': 'girişler çalışma-zamanı dolaylı geçişlerle ulaşılır — '
               'aday listesi; iz-dönemi bilinenler KB tohum.yaml',
    }
    if profil == 'MOB':
        bilinen = kb.get('tohum', {}).get('bilinen_l1l2', {}).get('MOB', {})
        if bilinen.get('L1_rva'):
            l1l2['kb_bilinen'] = {
                'L1': {'rva': bilinen['L1_rva'],
                       'aday_listesinde': kb_modul.hex_int(
                           bilinen['L1_rva']) in l1},
                'L2': {'rva': bilinen['L2_rva'],
                       'aday_listesinde': kb_modul.hex_int(
                           bilinen['L2_rva']) in l2},
            }
    # bilinen tramplen üyeliği ("RVA · tür · yakınsama · kaynak" skalerleri)
    bilinen_tr = kb.get('tohum', {}).get('bilinen_tramplenler', {}).get(
        profil or '', [])
    tramplen_dogrulama = None
    if bilinen_tr:
        tramplen_dogrulama = {}
        for kayit in bilinen_tr:
            rva = kb_modul.hex_int(kayit.split(' · ')[0])
            tramplen_dogrulama[f'0x{rva:x}'] = rva in tramplenler

    # KB referans karşılaştırması
    referans = kb.get('tohum', {}).get('referans_sayilar', {}).get(profil)
    karsilastirma = None
    if referans:
        hedef = referans['site_sayisi']
        sapma = 100 * (len(sinifli) - hedef) / hedef
        karsilastirma = {
            'referans': hedef, 'olculen': len(sinifli),
            'sapma_yuzde': round(sapma, 1),
            'bant_ici': abs(sapma) <= referans.get('kabul_banti_yuzde', 5),
            'bant_yuzde': referans.get('kabul_banti_yuzde', 5),
        }

    # saatler-katmanı girdi listesi (gövde — tam liste kum havuzuna yazılır)
    return {
        'durum': f'{vm_bolum.ad} üzerinde {len(sinifli):,} dispatch site',
        'vm_bolumu': vm_bolum.ad,
        'bolum_secimi': secim_modu,
        'profil': profil,
        'bolum_raporlari': bolum_raporlari,
        'site_sayisi': len(sinifli),
        'sinif_dagilimi': dict(sinif_sayim),
        'tramplenler': {f'0x{t:x}': n for t, n in
                        sorted(tramplenler.items(), key=lambda x: -x[1])},
        'bilinen_tramplen_dogrulama': tramplen_dogrulama,
        'l1l2': l1l2,
        'vip_kanunu': 'VIP = RETADDR+1 (Y34-Y35; V452-V454)',
        'kaynak_yontemler': 'Y158 · Y161 · Y167 (V389-V391)',
        'kalibrasyon_surumu': kal['surum'],
        'kb_karsilastirma': karsilastirma,
        'siteler': sorted(sinifli.keys()),
        'dispatch_sonlari': sorted({s[1] for s in sinifli.values()
                                    if s[1] is not None}),
        'kanit': 'BL_06, V469',
    }
