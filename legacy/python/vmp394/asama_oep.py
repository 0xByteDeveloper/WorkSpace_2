"""asama_oep — Aşama 5: OEP aday üretimi + 32/32 doğrulama (B6 protokolü).

Keşif: DllMain prolog imzası (V468-0c) · aile-bilinen değerler (Y60/Y63) ·
EXE CRT kuyruk-zincir imzası + sha-anahtarlı bilinen-dosya (V471-0c Ö31/Ö41).
EP yazımı yalnız --oep-durzurt bayrağıyla, doğrulanmış adayla.
"""
import struct

from . import kb as kb_modul


def _profil(pe):
    """Bölüm adından aile profili: MOB (.retard*) / SING (.UzA*)."""
    for b in pe.bolumler:
        if b.ad.startswith('.retard'):
            return 'MOB'
        if b.ad.startswith('.UzA'):
            return 'SING'
    return None


def oep_asamasi(pe, akislar, kb, girdi_sha=None):
    """OEP raporu: adaylar + bilinen değer karşılaştırması + 32/32.

    girdi_sha: paketli GİRDİ dosyanın sha256'i (boru hattı başında hesaplanır;
    sha-anahtarlı bilinen-dosya doğrulaması için — V471).
    """
    metin_bolum = pe.metin_bolumu()
    if metin_bolum is None or metin_bolum.va not in akislar:
        return {'adaylar': [], 'giris_turu': None, 'durum':
                '.text akışı yok — OEP taraması atlandı', 'kanit': 'BL_04'}
    akis = akislar[metin_bolum.va]
    exe_mi = not pe.dll

    # --- imza seçimi: DLL → DllMain prolog · EXE → CRT kuyruk-zinciri ------
    if exe_mi:
        desen = kb['oep']['exe_crt_imzasi']['bayt']
        tur = 'exe-crt (MSVC CRT kuyruk-zincir girişi — V471-0c Ö41)'
    else:
        desen = kb['oep']['dllmain_prolog_imzasi']['bayt']
        tur = 'dllmain (DLL_PROCESS_ATTACH prologu — V468-0c Ö9)'
    adaylar = [metin_bolum.va + k for k in kb_modul.desen_ara(akis, desen)]
    adaylar_rva = [hex(a) for a in adaylar]

    # --- yol 1: aile-bilinen değer (ad-ailesi profili; MOB/SING) -----------
    profil = _profil(pe)
    bilinen = None
    if profil and profil in kb['oep']['aile_bilinen_degerler']:
        bilinen = kb_modul.hex_int(
            kb['oep']['aile_bilinen_degerler'][profil]['oep_rva'])
    bilinen_eslesme = (bilinen in adaylar) if bilinen is not None else None

    # --- 32/32 doğrulama (KB referans baytlarıyla — aile dosyaları) --------
    dogrulama_32 = None
    if bilinen is not None and bilinen in adaylar:
        off = bilinen - metin_bolum.va
        bayt32 = akis[off:off + 32]
        referans_anahtari = f'{profil}_{bilinen:x}'
        referanslar = kb['oep'].get('olculmus_32bayt_v468', {})
        if referans_anahtari in referanslar:
            referans = kb_modul.bayt_dizisi(referanslar[referans_anahtari])
            dogrulama_32 = {'beklenen': referans_anahtari,
                            'birebir_32': bayt32 == referans,
                            'olculen': bayt32.hex()}
        else:
            dogrulama_32 = {'beklenen': referans_anahtari,
                            'birebir_32': None,
                            'not': 'KB referansı yok — bayt32 raporlandı',
                            'olculen': bayt32.hex()}

    # --- yol 2: sha-anahtarlı bilinen-dosya (V471 — aile-dışı çiftler) -----
    bilinen_dosya = None
    if girdi_sha:
        for ad, blg in kb['oep'].get('bilinen_dosyalar', {}).items():
            if blg['sha256'] == girdi_sha:
                bilinen_dosya = dict(blg)
                bilinen_dosya['ad'] = ad
                break
    bd_rapor = None
    if bilinen_dosya is not None:
        oep_rva = kb_modul.hex_int(bilinen_dosya['oep_rva'])
        crt_rva = (kb_modul.hex_int(bilinen_dosya['crt_rva'])
                   if 'crt_rva' in bilinen_dosya else None)
        referans = kb_modul.bayt_dizisi(bilinen_dosya['dogrulama_32bayt'])
        dog_rva = crt_rva if crt_rva is not None else oep_rva
        off = dog_rva - metin_bolum.va
        birebir = 0 <= off and akis[off:off + 32] == referans
        # EP thunk durumu: çözülmüş .text'te opcode e9 (jmp rel32) mı,
        # hedefi özgün CRT'ye mi VM'ye mi dönük?
        thunk = None
        toff = oep_rva - metin_bolum.va
        if 0 <= toff < len(akis) - 5 and akis[toff] == 0xe9:
            rel = struct.unpack('<i', akis[toff + 1:toff + 5])[0]
            hedef = oep_rva + 5 + rel
            thunk = {'rva': hex(oep_rva), 'opcode': 'e9 (jmp rel32)',
                     'hedef_rva': hex(hedef),
                     'hedef_crt_mi': (crt_rva is not None
                                      and hedef == crt_rva)}
        adayda = (crt_rva in adaylar) if crt_rva is not None \
            else (oep_rva in adaylar)
        bd_rapor = {'ad': bilinen_dosya['ad'],
                    'oep_rva': hex(oep_rva),
                    'crt_rva': hex(crt_rva) if crt_rva is not None else None,
                    'dogrulama_rva': hex(dog_rva),
                    'birebir_32': birebir,
                    'crt_adaylarda': adayda,
                    'thunk': thunk}
        if bilinen is None:
            # EP yazımı bu yolla da mümkün olsun (cli --oep-duzurt ortak alan)
            bilinen = oep_rva
            bilinen_eslesme = bool(birebir and adayda)
            dogrulama_32 = {'beklenen': bilinen_dosya['ad'],
                            'birebir_32': birebir,
                            'olculen': akis[off:off + 32].hex()}

    # --- durum hükmü --------------------------------------------------------
    if exe_mi and bilinen_dosya is not None and bilinen_eslesme:
        durum = ('DOĞRULANDI — sha-anahtarlı bilinen-dosya + CRT 32/32 '
                 'birebir; EP yazımı özgün başlık değeriyle')
    elif exe_mi and adaylar:
        durum = (f'{len(adaylar)} aday (exe-crt imzası) — bilinen-dosya '
                 'eşleşmesi yok; EP yazımı için insan onayı gerekir (B6 adım 3)')
    elif exe_mi:
        durum = 'adaya rastlanmadı — .text içinde CRT kuyruk-zinciri yok'
    elif bilinen_eslesme:
        durum = ('DOĞRULANDI — prolog adayı aile-bilinen değerle eşleşti'
                 + (' ve 32/32 birebir' if dogrulama_32 and
                    dogrulama_32['birebir_32'] else ''))
    elif adaylar:
        durum = (f'{len(adaylar)} aday — aile-bilinen değerle eşleşme YOK; '
                 'EP yazımı için insan onayı gerekir (B6 adım 4)')
    else:
        durum = 'adaya rastlanmadı — .text içinde DllMain prologu yok'

    return {
        'profil': profil,
        'giris_turu': tur,
        'adaylar': adaylar_rva,
        'aile_bilinen_oep': hex(bilinen) if bilinen is not None else None,
        'bilinen_adayda': bilinen_eslesme,
        'bilinen_dosya': bd_rapor,
        'dogrulama_32': dogrulama_32,
        'durum': durum,
        'ep_yazimi': 'yalnız --oep-duzurt bayrağıyla, doğrulanmış adayla; '
                     'varsayılan altın düzen EP dokunmaz (V468-0d Ö7)',
        'kanit': 'Y18/Y60/Y63/B6 + V468-0c Ö9 + V471-0c Ö31/Ö41 · '
                 'doc/BL_04_OEP.md',
    }
