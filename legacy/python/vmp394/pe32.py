"""pe32 — PE32 ayrıştırıcı: bölümler, EP, RVA↔ham dönüşümleri.

Salt-okur: dosya içeriği bayt dizisi olarak alınır, asla yazılmaz.
"""
import struct


class PEHata(Exception):
    pass


class Bolum:
    __slots__ = ('ad', 'vsz', 'va', 'rsz', 'ham', 'tablo_ofset', 'karakteristik')

    def __init__(self, ad, vsz, va, rsz, ham, tablo_ofset, karakteristik=0):
        self.ad = ad
        self.vsz = vsz
        self.va = va
        self.rsz = rsz
        self.ham = ham
        self.tablo_ofset = tablo_ofset          # bölüm başlığının dosyadaki ofseti
        self.karakteristik = karakteristik


class PE32:
    """32-bit PE ayrıştırılmış görünümü."""

    def __init__(self, veri):
        self.veri = veri
        if len(veri) < 0x40 or veri[:2] != b'MZ':
            raise PEHata('MZ imzası yok')
        self.e_lfanew = struct.unpack_from('<I', veri, 0x3c)[0]
        if self.e_lfanew + 24 > len(veri) or \
                veri[self.e_lfanew:self.e_lfanew + 4] != b'PE\0\0':
            raise PEHata('PE imzası yok')
        self.n_bolum = struct.unpack_from('<H', veri, self.e_lfanew + 6)[0]
        self.karakteristik = struct.unpack_from(
            '<H', veri, self.e_lfanew + 22)[0]
        opt_boyut = struct.unpack_from('<H', veri, self.e_lfanew + 20)[0]
        opt = self.e_lfanew + 24
        sihirli = struct.unpack_from('<H', veri, opt)[0]
        if sihirli != 0x10b:
            raise PEHata(f'PE32 değil (sihirli 0x{sihirli:x})')
        self.ep_rva = struct.unpack_from('<I', veri, opt + 16)[0]
        self.goruntu_tabani = struct.unpack_from('<I', veri, opt + 28)[0]
        self.dosya_hizalama = struct.unpack_from('<I', veri, opt + 36)[0] or 0x200
        self.dll = bool(self.karakteristik & 0x2000)

        self.bolumler = []
        bt = opt + opt_boyut
        for i in range(self.n_bolum):
            o = bt + i * 40
            if o + 40 > len(veri):
                break
            ad = veri[o:o + 8].rstrip(b'\0').decode('ascii', errors='replace')
            vsz, va, rsz = struct.unpack_from('<III', veri, o + 8)
            ham = struct.unpack_from('<I', veri, o + 20)[0]
            kar = struct.unpack_from('<I', veri, o + 36)[0]
            self.bolumler.append(Bolum(ad, vsz, va, rsz, ham, o, kar))

    # --- dönüşümler -----------------------------------------------------

    def rva_ham(self, rva):
        """RVA → ham dosya ofseti (ham karşılık yoksa None)."""
        for b in self.bolumler:
            if b.va <= rva < b.va + max(b.vsz, b.rsz, 1):
                d = rva - b.va
                if d < b.rsz:
                    return b.ham + d
                return None
        return None

    def ham_rva(self, ham):
        """ham ofset → RVA (bölüm ham aralığındaysa)."""
        for b in self.bolumler:
            if b.rsz > 0 and b.ham <= ham < b.ham + b.rsz:
                return b.va + (ham - b.ham)
        return None

    def ep_bolumu(self):
        for b in self.bolumler:
            if b.va <= self.ep_rva < b.va + max(b.vsz, 1):
                return b
        return None

    def rsz0_bolumler(self):
        return [b for b in self.bolumler if b.vsz > 0 and b.rsz == 0]

    def vm_akis_bolumu(self):
        """En büyük ham-veri bölümü (rsz >= 0x100000)."""
        adaylar = [b for b in self.bolumler if b.rsz >= 0x100000]
        return max(adaylar, key=lambda b: b.rsz) if adaylar else None

    def metin_bolumu(self):
        for b in self.bolumler:
            if b.ad == '.text':
                return b
        return None

    def bolum(self, ad):
        """Adı eşleşen bölüm (yoksa None) — V481 string aşaması için."""
        for b in self.bolumler:
            if b.ad == ad:
                return b
        return None
