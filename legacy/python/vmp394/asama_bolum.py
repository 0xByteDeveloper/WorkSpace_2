"""asama_bolum — Aşama 3: malzemeleştirme + altın-düzen PE yeniden-inşası.

Kural: V468-0d — RSZ=len(akış) (hizalı), ham ofsetler son uçtan sıralı append,
EP DOKUNULMAZ, packed içerik TAMAMEN korunur. Kabul: sha256 == altın.
"""
import struct

from .asama_lzma import HataRaporu


def _hizala(x, hizalama):
    return (x + hizalama - 1) // hizalama * hizalama


def bolum_asamasi(pe, akislar):
    """(yeni_veri, malzelesenler) — bayt-özdeş altın üretimi hedeflenir."""
    veri = pe.veri
    fa = pe.dosya_hizalama
    cikti = bytearray(veri)

    son = max((b.ham + b.rsz for b in pe.bolumler if b.rsz > 0), default=0)
    son = _hizala(son, fa)

    malzelesenler = []
    for b in pe.bolumler:
        if b.rsz != 0:
            continue
        akis = akislar.get(b.va)
        if akis is None:
            continue                      # akışı olmayan bölüm dokunulmaz
        rsz = _hizala(len(akis), fa)
        ham = son
        struct.pack_into('<I', cikti, b.tablo_ofset + 16, rsz)
        struct.pack_into('<I', cikti, b.tablo_ofset + 20, ham)
        if len(cikti) < ham:
            cikti.extend(b'\x00' * (ham - len(cikti)))
        cikti[ham:ham + len(akis)] = akis
        if len(cikti) < ham + rsz:
            cikti.extend(b'\x00' * (ham + rsz - len(cikti)))
        son = ham + rsz
        malzelesenler.append({'bolum': b.ad, 'va': hex(b.va),
                              'yeni_rsz': hex(rsz), 'yeni_ham': hex(ham),
                              'akis_uzunlugu': len(akis)})

    if not malzelesenler:
        raise HataRaporu(
            'bolum', 'rsz==0 bölümlerine eşlenen decode akışları (dst==bölüm.VA)',
            f'{len(pe.rsz0_bolumler())} rsz=0 bölüm · '
            f'{len(akislar)} akış (dst: {[hex(k) for k in akislar]})',
            0, 'hiçbir rsz=0 bölümüne akış eşleşmedi — dst/VA uyuşmazlığı')
    return bytes(cikti), malzelesenler
