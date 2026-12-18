#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kozvm_x32_kesif.py — KozVM tekniğinin 32-bit portu (eklenti dışında).

Model: KozVM/src/cpuid_discovery.h (Ivan Kozlovsky, GPLv2).
Paketli loader'ı Unicorn x86-32'de PE girişinden yürütür;
VM-kontrol CPUID zincirini (leaf 1 → 0x40000000 → 0x40000003) canlı
emülasyonda yakalar, nokta adreslerini ve leaf sırasını kaydeder.
Sonuç politikası = KozVM: "Microsoft Hv" (Hyper-V) taklidi.

Modlar:
  kesif (varsayılan) : 3 yapraklı kontrol zinciri tamamlanınca durur.
  genis              : zincirden sonra da devam eder; tüm API çağrılarını,
                       firmware okumalarını ve yeni cpuid'leri kaydeder
                       (firmware tarayıcı avı için) — ilk bilinmeyen API'de durur.
"""
import struct, json, sys, time, ctypes, os
from unicorn import *
from unicorn.x86_const import *

LOADER = '/home/z/my-project/download/metin2-mobware-v3-loader.ORIGINAL.exe'
NTDLL  = '/home/z/my-project/work/w32root/usr/lib/i386-linux-gnu/wine/i386-windows/ntdll.dll'
K32    = '/home/z/my-project/work/w32root/usr/lib/i386-linux-gnu/wine/i386-windows/kernel32.dll'
CPULIB = '/home/z/my-project/scripts/cpuid_exec.so'
OUTDIR = '/home/z/my-project/download/kozvm_kanit'

MOD = sys.argv[1] if len(sys.argv) > 1 else 'kesif'

BASE = 0x400000
TEB, PEB = 0x7ffdf000, 0x7ffdb000
STACK_LO, STACK_HI = 0x00180000, 0x00280000
ESP0 = 0x0027ffe0
HEAP = 0x00300000
HEAP_SZ = 0x00100000
ARENA = 0x61000000          # LocalAlloc/VirtualAlloc arena
SENTINEL = 0x0D15EA5E      # yığındaki sahte dönüş adresi (haritalanmamış)

cpulib = ctypes.CDLL(CPULIB)
_cout = (ctypes.c_uint * 4)()
def host_cpuid(leaf, sub):
    cpulib.cpuid_exec(leaf, sub, _cout)
    return list(_cout)

# ---------------------------------------------------------------- PE yardımcıları
def parse_pe(path):
    d = open(path, 'rb').read()
    e = struct.unpack_from('<I', d, 0x3c)[0]
    machine = struct.unpack_from('<H', d, e + 4)[0]
    assert machine == 0x14c, 'x86 değil'
    nsec = struct.unpack_from('<H', d, e + 6)[0]
    optsz = struct.unpack_from('<H', d, e + 20)[0]
    opt = e + 24
    magic = struct.unpack_from('<H', d, opt)[0]
    assert magic == 0x10b, 'PE32 değil'
    base = struct.unpack_from('<I', d, opt + 28)[0]
    ep = struct.unpack_from('<I', d, opt + 16)[0]
    align = struct.unpack_from('<I', d, opt + 32)[0]
    imgsz = struct.unpack_from('<I', d, opt + 56)[0]
    secs = []
    sh = opt + optsz
    for i in range(nsec):
        name, vsz, va, rsz, rraw = struct.unpack_from('<8sIIII', d, sh + i * 40)
        name = name.rstrip(b'\x00').decode('latin1')
        secs.append((name, va, vsz, rraw, rsz))
    dd = opt + 96  # 32-bit PE: data dizisi burada başlar
    exp_rva, exp_sz = struct.unpack_from('<II', d, dd)  # 0. girdi = export
    return dict(data=d, base=base, ep=ep, imgsz=imgsz, secs=secs, exp_rva=exp_rva, exp_sz=exp_sz)

def pe_exports(pe):
    """(ad → RVA) sözlüğü."""
    d = pe['data']
    exp_rva, exp_sz = pe['exp_rva'], pe['exp_sz']
    if not exp_rva or exp_sz < 40:
        return {}
    off = rva_to_off(pe, exp_rva)
    if off is None:
        return {}
    baseord = struct.unpack_from('<I', d, off + 16)[0]
    nfuncs = struct.unpack_from('<I', d, off + 20)[0]
    nnames = struct.unpack_from('<I', d, off + 24)[0]
    funcs_rva = struct.unpack_from('<I', d, off + 28)[0]
    names_rva = struct.unpack_from('<I', d, off + 32)[0]
    ords_rva = struct.unpack_from('<I', d, off + 36)[0]
    funcs_off = rva_to_off(pe, funcs_rva)
    names_off = rva_to_off(pe, names_rva)
    ords_off = rva_to_off(pe, ords_rva)
    if None in (funcs_off, names_off, ords_off):
        return {}
    exp = {}
    for i in range(nnames):
        nrva = struct.unpack_from('<I', d, names_off + i * 4)[0]
        noff = rva_to_off(pe, nrva)
        if noff is None:
            continue
        end = d.index(b'\x00', noff)
        name = d[noff:end].decode('latin1')
        iord = struct.unpack_from('<H', d, ords_off + i * 2)[0]  # WORD ordinal
        frva = struct.unpack_from('<I', d, funcs_off + iord * 4)[0]
        if frva:
            exp[name] = frva
    return exp

def rva_to_off(pe, rva):
    for (name, va, vsz, rraw, rsz) in pe['secs']:
        if va <= rva < va + max(vsz, rsz):
            if rva - va < rsz:
                return rraw + (rva - va)
            return rraw  # sıfır-dolgu bölgesi
    return None

# ---------------------------------------------------------------- KEŞİF MOTORU
class Kesif:
    def __init__(self, mod='kesif'):
        self.mod = mod
        self.log = []
        self.api = {}            # adres -> (ad, arg_adet, işleyici)
        self.module_bases = {}   # isim -> taban
        self.module_exports = {} # taban -> {ad: taban+rva}
        self.cpuid_kayit = []    # (va, leaf, sıra)
        self.leaves = 0
        self.found = []
        self.arena = ARENA
        self.hatalar = []
        self.mapped_extra = 0
        self.let_page = {}
        self.pages = set()   # 4KB sayfa tabanları (haritalı)
        self.ntdll_fresh = 0
        self.sec_handle = 0x4b564d01
        self.t0 = time.time()
        self.instr_stop = False

    def l(self, s):
        self.log.append(s)
        print(s, flush=True)

    # ---- bellek
    def is_mapped(self, addr):
        return (addr & ~0xfff) in self.pages

    def map_range(self, uc, beg, size):
        beg &= ~0xfff
        size = (size + 0xfff) & ~0xfff
        for p in range(beg, beg + size, 0x1000):
            if p not in self.pages:
                uc.mem_map(p, 0x1000, UC_PROT_ALL)
                self.pages.add(p)
                self.mapped_extra += 1

    def map_pe(self, uc, pe, at=None):
        at = at if at is not None else pe['base']
        d = pe['data']
        imgsz = (pe['imgsz'] + 0xfff) & ~0xfff
        self.map_range(uc, at, imgsz)
        uc.mem_write(at, d[:0x1000])  # başlıklar
        for (name, va, vsz, rraw, rsz) in pe['secs']:
            raw = d[rraw:rraw + rsz] if rsz else b''
            uc.mem_write(at + va, raw)
        return at

    def map_zfill(self, uc, beg, size):
        beg &= ~0xfff
        size = (size + 0xfff) & ~0xfff
        for p in range(beg, beg + size, 0x1000):
            if p not in self.pages:
                uc.mem_map(p, 0x1000, UC_PROT_ALL)
                self.pages.add(p)
                self.mapped_extra += 1
        return beg

    def arena_alloc(self, uc, size):
        size = (max(size, 0x1000) + 0xfff) & ~0xfff
        p = self.arena
        self.arena += size + 0x1000
        self.map_zfill(uc, p, size)
        return p

    # ---- stdcall araçları
    def r32(self, uc, a):
        return struct.unpack('<I', uc.mem_read(a, 4))[0]

    def w32(self, uc, a, v):
        uc.mem_write(a, struct.pack('<I', v & 0xffffffff))

    def finish(self, uc, result, args_pop):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        ret = self.r32(uc, sp)
        self.set(uc, UC_X86_REG_EAX, result)
        self.set(uc, UC_X86_REG_ESP, sp + 4 + args_pop)
        self.set(uc, UC_X86_REG_EIP, ret)

    def set(self, uc, reg, val):
        uc.reg_write(reg, val & 0xffffffff)

    def r32uc(self, uc, reg):
        return uc.reg_read(reg) & 0xffffffff

    def cstr(self, uc, a, n=260):
        if not a:
            return ''
        raw = uc.mem_read(a, n)
        z = raw.find(b'\x00')
        return raw[:z if z >= 0 else n].decode('latin1', 'replace')

    def wstr(self, uc, a, n=260):
        if not a:
            return ''
        raw = uc.mem_read(a, n * 2)
        z = raw.find(b'\x00\x00')
        s = raw[:z if z >= 0 else n * 2]
        return s.decode('utf-16-le', 'replace')

    # ---- API işleyiciler (x86 stdcall — arg sayıları dönüş temizliği için)
    def api_localalloc(self, uc):
        size = self.r32(uc, self.r32uc(uc, UC_X86_REG_ESP) + 8)
        if size and size <= 0x10000000:
            r = self.arena_alloc(uc, size)
            self.l(f'API LocalAlloc(size={size:#x}) -> {r:#x}')
            return self.finish(uc, r, 8)
        return self.finish(uc, 0, 8)

    def api_rtlalloc(self, uc):
        size = self.r32(uc, self.r32uc(uc, UC_X86_REG_ESP) + 12)
        r = self.arena_alloc(uc, size) if size else 0
        return self.finish(uc, r, 12)

    def api_rtlfree(self, uc):
        return self.finish(uc, 1, 12)

    def api_ntopensection(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        phandle, acc, pobj = self.r32(uc, sp + 4), self.r32(uc, sp + 8), self.r32(uc, sp + 12)
        # OBJECT_ATTRIBUTES+8 -> UNICODE_STRING*; +4 -> Buffer
        us = self.r32(uc, pobj + 8) if pobj else 0
        buf = self.r32(uc, us + 4) if us else 0
        name = self.wstr(uc, buf) if buf else ''
        self.l(f'API NtOpenSection("{name}")')
        if name.lower() == '\\knowndlls\\ntdll.dll':
            self.w32(uc, phandle, self.sec_handle)
            return self.finish(uc, 0, 12)
        return self.finish(uc, 0, 12)

    def api_ntmapview(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        handle = self.r32(uc, sp + 4)
        pbase = self.r32(uc, sp + 12)
        pview = self.r32(uc, sp + 28)
        self.l(f'API NtMapViewOfSection(handle={handle:#x})')
        if handle != self.sec_handle or not pbase:
            return self.finish(uc, 0xc0000034, 32)  # STATUS_OBJECT_NAME_NOT_FOUND
        if not self.ntdll_fresh:
            dest = self.arena_alloc(uc, self.nt_pe['imgsz'] + 0x1000)
            uc.mem_write(dest, self.nt_img[:self.nt_pe['imgsz']])  # tam görüntü kopyası (başlık+bölümler)
            # taze kopyanın export adreslerini kaydet
            for ad, (name, args, fn) in list(self.api.items()):
                if ad >= self.nt_base and ad - self.nt_base < self.nt_pe['imgsz']:
                    self.api[dest + (ad - self.nt_base)] = (name, args, fn)
            self.ntdll_fresh = dest
            self.module_exports[dest] = {n: dest + r for n, r in self.nt_exp.items()}
        else:
            dest = self.ntdll_fresh
        self.w32(uc, pbase, dest)
        if pview:
            self.w32(uc, pview, self.nt_pe['imgsz'])
        return self.finish(uc, 0, 32)

    def api_ntunmap(self, uc):
        self.l('API NtUnmapViewOfSection')
        return self.finish(uc, 0, 8)

    def api_ntclose(self, uc):
        return self.finish(uc, 0, 4)

    def api_getmodulehandle(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        pa = self.r32(uc, sp + 4)
        if not pa:
            return self.finish(uc, BASE, 4)
        name = self.cstr(uc, pa).lower()
        b = self.module_bases.get(name)
        self.l(f'API GetModuleHandleA("{name}") -> {b:#x}' if b else f'API GetModuleHandleA("{name}") -> 0')
        return self.finish(uc, b or 0, 4)

    def api_loadlibrary(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        pa = self.r32(uc, sp + 4)
        name = self.cstr(uc, pa).lower()
        b = self.module_bases.get(name)
        self.l(f'API LoadLibraryA("{name}") -> {b:#x}' if b else f'API LoadLibraryA("{name}") -> BİLİNMİYOR')
        return self.finish(uc, b or 0, 4)

    def api_getprocaddress(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        h = self.r32(uc, sp + 4)
        pn = self.r32(uc, sp + 8)
        exps = self.module_exports.get(h, {})
        if pn and not (pn & 0xffff0000) == 0 and pn < 0x10000:
            # ordinal
            return self.finish(uc, 0, 8)
        name = self.cstr(uc, pn)
        a = exps.get(name)
        self.l(f'API GetProcAddress({h:#x}, "{name}") -> {a and hex(a)}')
        return self.finish(uc, a or 0, 8)

    def api_ntprotect(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        pold = self.r32(uc, sp + 20)
        if pold:
            self.w32(uc, pold, 0x40)  # PAGE_EXECUTE_READWRITE
        return self.finish(uc, 0, 20)

    def api_virtualalloc(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        size = self.r32(uc, sp + 8)
        r = self.arena_alloc(uc, size) if size else 0
        self.l(f'API VirtualAlloc(size={size:#x}) -> {r:#x}')
        return self.finish(uc, r, 16)

    def api_virtualprotect(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        pold = self.r32(uc, sp + 16)
        if pold:
            self.w32(uc, pold, 0x40)
        return self.finish(uc, 1, 16)

    def api_firmwaretable(self, uc):
        sp = self.r32uc(uc, UC_X86_REG_ESP)
        prov = self.r32(uc, sp + 4)
        self.l(f'*** API GetSystemFirmwareTable(provider={prov:#x}) — VM-FIRMWARE OKUMASI! ***')
        return self.finish(uc, 0, 16)

    def api_isdebuggerpresent(self, uc):
        self.l('API IsDebuggerPresent -> 0')
        return self.finish(uc, 0, 0)

    def api_getversion(self, uc):
        return self.finish(uc, 0x1db101a5, 0)  # Windows 10-sürümlü GetVersion karışık değeri

    def api_getcurrentprocess(self, uc):
        return self.finish(uc, 0xffffffff, 0)

    def api_getcurrentthread(self, uc):
        return self.finish(uc, 0xfffffffe, 0)

    def api_waitforsingle(self, uc):
        self.l('API WaitForSingleObject(0) — takılma riski')
        return self.finish(uc, 0, 8)

    def api_zzz(self, uc):  # bilinmeyen — fail-hard
        return None

    # ---- CPUID kancası (KozVM politikası)
    def cpuid_hook(self, uc, user):
        pc = self.r32uc(uc, UC_X86_REG_EIP)
        leaf = self.r32uc(uc, UC_X86_REG_EAX)
        sub = self.r32uc(uc, UC_X86_REG_ECX)
        in_img = BASE <= pc < BASE + self.imgsz
        byt = uc.mem_read(pc, 2) if in_img else b''
        valid = in_img and byt == b'\x0f\xa2'
        idx = len(self.cpuid_kayit)
        self.cpuid_kayit.append((pc, leaf, idx))
        raw = host_cpuid(leaf, sub)
        if leaf == 1:
            raw[2] |= 0x80000000
        elif leaf == 0x40000000:
            raw[0] = max(raw[0], 0x40000003)
            raw[1], raw[2], raw[3] = 0x7263694d, 0x666f736f, 0x76482074
        elif leaf == 0x40000003:
            raw[1] |= 1
        for reg, val in zip((UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX), raw):
            self.set(uc, reg, val)
        bit = 1 if leaf == 1 else 2 if leaf == 0x40000000 else 4 if leaf == 0x40000003 else 0
        if bit:
            self.leaves |= bit
        self.l(f'CPUID #{idx} pc={pc:#x} (RVA {pc - BASE:#x}) leaf={leaf:#x} in_img={in_img} valid0FA2={valid} leaves_mask={self.leaves:#x}')
        if valid and bit:
            if pc not in self.found:
                self.found.append(pc)
        if self.mod == 'kesif' and self.leaves == 7:
            self.l('*** 3-YAPRAK KONTROL ZİNCİRİ TAMAMLANDI — duruyor ***')
            uc.emu_stop()
            self.instr_stop = True
        return 1

    # ---- blok kancası: görüntü dışı yürütme → API dağıtımı
    BOOT_LO, BOOT_HI = 0x40000, 0x41000  # GDT bootstrap bölgesi
    def block_hook(self, uc, address, size, user):
        if self.BOOT_LO <= address < self.BOOT_HI:
            return  # bootstrap atla
        if address == SENTINEL:
            self.l(f'*** STUB DÖNÜŞÜ ({address:#x}) — EP zinciri bitti ***')
            uc.emu_stop()
            return
        ent = self.api.get(address)
        if ent is None:
            raw = uc.mem_read(address, 8) if self.is_mapped(address) else b''
            self.hatalar.append(f'bilinmeyen dış-yürütme {address:#x} byt={raw.hex()}')
            self.l(f'BİLİNMEYEN DIŞ-YÜRÜTME {address:#x} byt={raw.hex()}')
            uc.emu_stop()
            return
        name, args, fn = ent
        try:
            fn(uc)
        except Exception as ex:
            self.l(f'API {name} hatası: {ex}')
            uc.emu_stop()

    # ---- haritalanmamış bellek
    def unmapped_hook(self, uc, typ, address, size, value, user):
        if address < 0x10000:
            self.l(f'null-yakını erişim {address:#x} tip={typ}')
            regs = {n: uc.reg_read(g) for n, g in
                    (('EAX', UC_X86_REG_EAX), ('EBX', UC_X86_REG_EBX), ('ECX', UC_X86_REG_ECX),
                     ('EDX', UC_X86_REG_EDX), ('ESP', UC_X86_REG_ESP), ('EBP', UC_X86_REG_EBP),
                     ('ESI', UC_X86_REG_ESI), ('EDI', UC_X86_REG_EDI), ('EIP', UC_X86_REG_EIP))}
            self.l(f'  yazmaçlar: {regs}')
            eip = regs['EIP']
            try:
                raw = uc.mem_read(eip, 16)
                self.l(f'  EIP baytları: {raw.hex()}')
            except Exception:
                pass
            return False
        try:
            self.map_zfill(uc, address, size)
            if len(self.let_page) < 60:
                self.l(f'  otomatik-sayfa {address:#x} tip={typ} boy={size}')
            self.let_page.setdefault(address & ~0xfff, 0)
            self.let_page[address & ~0xfff] += 1
            return True
        except Exception as ex:
            self.l(f'sayfa açılamadı {address:#x}: {ex}')
            return False

    # ---- ana
    def run(self):
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self.uc = uc

        # PE'leri çözümle
        ld = parse_pe(LOADER)
        self.imgsz = ld['imgsz']
        self.l(f"loader: base={ld['base']:#x} EP_RVA={ld['ep']:#x} imgsz={ld['imgsz']:#x} nsec={len(ld['secs'])}")
        for s in ld['secs']:
            self.l(f"  bölüm {s[0]:<10} VA={s[1]:#x} vsz={s[2]:#x} raw={s[3]:#x} rsz={s[4]:#x}")

        self.map_pe(uc, ld, BASE)
        self.nt_pe = parse_pe(NTDLL)
        self.k32_pe = parse_pe(K32)
        # basit tut: tam görüntüyü (imgsz kadar) inşa et
        img = bytearray(self.nt_pe['imgsz'])
        img[:0x1000] = self.nt_pe['data'][:0x1000]
        for (name, va, vsz, rraw, rsz) in self.nt_pe['secs']:
            seg = self.nt_pe['data'][rraw:rraw + rsz]
            img[va:va + len(seg)] = seg
        self.nt_img = bytes(img)

        self.nt_base = self.map_pe(uc, self.nt_pe)
        uc.mem_write(self.nt_base, self.nt_img[:0x1000])
        for (name, va, vsz, rraw, rsz) in self.nt_pe['secs']:
            uc.mem_write(self.nt_base + va, self.nt_img[va:va + ((rsz + 0xfff) & ~0xfff)])
        self.k32_base = self.map_pe(uc, self.k32_pe)
        self.nt_exp = pe_exports(self.nt_pe)
        self.k32_exp = pe_exports(self.k32_pe)
        self.module_bases = {'ntdll.dll': self.nt_base, 'kernel32.dll': self.k32_base}
        self.module_exports = {self.nt_base: {n: self.nt_base + r for n, r in self.nt_exp.items()},
                               self.k32_base: {n: self.k32_base + r for n, r in self.k32_exp.items()}}
        self.l(f"ntdll@{self.nt_base:#x} ({len(self.nt_exp)} export) · kernel32@{self.k32_base:#x} ({len(self.k32_exp)} export)")

        def reg(mod_map, name, args, fn):
            if name in mod_map:
                self.api[mod_map[name]] = (name, args, fn)

        nt = {n: self.nt_base + r for n, r in self.nt_exp.items()}
        k3 = {n: self.k32_base + r for n, r in self.k32_exp.items()}
        for name, args, fn in [
            ('RtlAllocateHeap', 3, self.api_rtlalloc), ('RtlFreeHeap', 3, self.api_rtlfree),
            ('NtOpenSection', 3, self.api_ntopensection), ('ZwOpenSection', 3, self.api_ntopensection),
            ('NtMapViewOfSection', 8, self.api_ntmapview), ('ZwMapViewOfSection', 8, self.api_ntmapview),
            ('NtUnmapViewOfSection', 2, self.api_ntunmap), ('ZwUnmapViewOfSection', 2, self.api_ntunmap),
            ('NtClose', 1, self.api_ntclose), ('ZwClose', 1, self.api_ntclose),
            ('NtProtectVirtualMemory', 5, self.api_ntprotect), ('ZwProtectVirtualMemory', 5, self.api_ntprotect),
            ('NtQueryPerformanceCounter', 2, lambda u: self.finish(u, 1, 8)),
            ('RtlImageNtHeader', 1, lambda u: self.finish(u, BASE, 4)),
        ]:
            reg(nt, name, args, fn)
        for name, args, fn in [
            ('LocalAlloc', 2, self.api_localalloc), ('LocalFree', 1, lambda u: self.finish(u, 0, 4)),
            ('GetModuleHandleA', 1, self.api_getmodulehandle),
            ('LoadLibraryA', 1, self.api_loadlibrary),
            ('GetProcAddress', 2, self.api_getprocaddress),
            ('VirtualAlloc', 4, self.api_virtualalloc), ('VirtualProtect', 4, self.api_virtualprotect),
            ('GetSystemFirmwareTable', 4, self.api_firmwaretable),
            ('IsDebuggerPresent', 0, self.api_isdebuggerpresent),
            ('GetCurrentProcess', 0, self.api_getcurrentprocess),
            ('GetCurrentThread', 0, self.api_getcurrentthread),
            ('WaitForSingleObject', 2, self.api_waitforsingle),
            ('GetProcessHeap', 0, lambda u: self.finish(u, HEAP, 0)),
            ('RtlZeroMemory', 2, lambda u: self.finish(u, 0, 8)),
            ('GetVersionExA', 1, lambda u: self.finish(u, 0, 4)),
        ]:
            reg(k3, name, args, fn)
        # ntdll'den de kernel32 benzerleri (wine'da ntdll birçok API'yi forward eder)
        for name, args, fn in [
            ('RtlAllocateHeap', 3, self.api_rtlalloc),
        ]:
            reg(nt, name, args, fn)

        # yığın / TEB / PEB / yığın-nesnesi
        self.map_zfill(uc, STACK_LO, STACK_HI - STACK_LO)
        self.map_zfill(uc, HEAP, HEAP_SZ)
        self.map_zfill(uc, TEB, 0x4000)   # TEB+PEB bölgesi
        self.map_zfill(uc, PEB, 0x1000)
        uc.mem_write(TEB + 0x18, struct.pack('<I', TEB))
        uc.mem_write(TEB + 0x30, struct.pack('<I', PEB))
        uc.mem_write(TEB + 0xF24, b'\x00\x00\x00\x00')
        uc.mem_write(PEB + 0x02, b'\x00')           # BeingDebugged = 0
        uc.mem_write(PEB + 0x08, struct.pack('<I', BASE))
        uc.mem_write(PEB + 0x18, struct.pack('<I', HEAP))
        uc.mem_write(PEB + 0x64, struct.pack('<I', 1))  # NumberOfProcessors
        uc.mem_write(PEB + 0x68, b'\x00\x00\x00\x00')  # NtGlobalFlag
        uc.mem_write(HEAP + 0x0C, struct.pack('<I', 0x02))  # Flags = HEAP_GROWABLE
        uc.mem_write(HEAP + 0x10, struct.pack('<I', 0))    # ForceFlags temiz
        uc.reg_write(UC_X86_REG_FS_BASE, TEB)
        # SS/DS/ES/CS tabanları unicorn'da mod-32'de 0 varsayılır

        # EP anlık durum: yığında sahte dönüş
        esp = ESP0
        uc.mem_write(esp, struct.pack('<I', SENTINEL))
        for r in (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                  UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP):
            uc.reg_write(r, 0)
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EFLAGS, 0x202)

        # ---- GDT bootstrap: FS tabanı TEB'e bağlanır (unicorn 2.1.4'te FS_BASE no-op)
        # DERS: mov fs,ax SS32 hflag'ini bozuyor → SS/ES/DS'i 32-bit tanımlayıcıyla YENİDEN yükle
        GDT, GDTR, BOOT = 0x51000, 0x50000, 0x40000
        self.map_zfill(uc, GDT, 0x100)
        self.map_zfill(uc, GDTR, 0x10)
        self.map_zfill(uc, BOOT, 0x1000)

        def gdt_desc(base, limit=0xFFFFF, access=0x92, flags=0xCF):
            return bytes([limit & 0xFF, (limit >> 8) & 0xFF, base & 0xFF, (base >> 8) & 0xFF,
                         (base >> 16) & 0xFF, access,
                         ((flags << 4) | ((limit >> 16) & 0xF)) & 0xFF, (base >> 24) & 0xFF])
        # null + FS(base=TEB) + SS(flat32) + DS(flat32)
        gdt = b'\x00' * 8 + gdt_desc(TEB) + gdt_desc(0) + gdt_desc(0)
        uc.mem_write(GDT, gdt)
        uc.mem_write(GDTR, struct.pack('<HI', 0x1F, GDT))
        epva = BASE + ld['ep']
        boot = b'\x0f\x01\x15' + struct.pack('<I', GDTR)      # lgdt [GDTR]
        boot += b'\x66\xb8\x08\x00' + b'\x8e\xe0'              # mov ax,8; mov fs,ax
        boot += b'\x66\xb8\x10\x00' + b'\x8e\xd0'              # mov ax,0x10; mov ss,ax
        boot += b'\x66\xb8\x18\x00' + b'\x8e\xc0'              # mov ax,0x18; mov es,ax
        boot += b'\x66\xb8\x18\x00' + b'\x8e\xd8'              # mov ax,0x18; mov ds,ax
        rel = epva - (BOOT + len(boot) + 5)
        boot += b'\xe9' + struct.pack('<i', rel)               # jmp EP
        uc.mem_write(BOOT, boot)
        self.l(f'GDT bootstrap (SS32-onarımlı): {boot.hex()} → EP {epva:#x}')

        # kancalar
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self.unmapped_hook)
        uc.hook_add(UC_HOOK_BLOCK, self.block_hook, None, 0, BASE - 1)
        uc.hook_add(UC_HOOK_BLOCK, self.block_hook, None, BASE + self.imgsz, 0xFFFFFFFF)
        uc.hook_add(UC_HOOK_INSN, self.cpuid_hook, None, 1, 0, UC_X86_INS_CPUID)

        if self.mod == 'iz':
            import capstone
            from collections import deque
            _md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            _n = [0]
            _ring = deque(maxlen=160)
            _head = []
            def code_hook(ucc, address, size, user):
                _n[0] += 1
                try:
                    raw = ucc.mem_read(address, min(size, 12))
                    ins = next(_md.disasm(bytes(raw), address), None)
                    txt = f"{ins.mnemonic} {ins.op_str}" if ins else raw.hex()
                except Exception:
                    txt = ''
                if _n[0] <= 80:
                    _head.append((address, ucc.reg_read(UC_X86_REG_ESP), txt))
                _ring.append((address, ucc.reg_read(UC_X86_REG_ESP), txt))
                if _n[0] >= 2_000_000:
                    ucc.emu_stop()
            uc.hook_add(UC_HOOK_CODE, code_hook, None, 1, 0)
            self._ring = _ring
            self._head = _head
            self._ninstr = _n

        self.l(f'EMU BAŞLIYOR: BOOT={BOOT:#x} → EP={epva:#x} mod={self.mod}')
        t0 = time.time()
        try:
            uc.emu_start(BOOT, 0, timeout=600 * 1000000, count=3_000_000_000)
        except UcError as e:
            self.l(f'EMU HATA: {e} (EIP={self.r32uc(uc, UC_X86_REG_EIP):#x})')
        dt = time.time() - t0
        eip = self.r32uc(uc, UC_X86_REG_EIP)
        if self.mod == 'iz':
            print('--- İLK 80 TALİMAT ---')
            for a, sp, t in self._head:
                print(f'{a:#010x} esp={sp:#010x} {t}')
            print(f'--- SON {len(self._ring)} TALİMAT ---')
            for a, sp, t in self._ring:
                print(f'{a:#010x} esp={sp:#010x} {t}')
            print(f'toplam talimat: {self._ninstr[0]}')
            ebp = self.r32uc(uc, UC_X86_REG_EBP)
            print(f'hata yazmaçları: EBP={ebp:#x} [ebp]={self.r32(uc, ebp):#x} EAX={self.r32uc(uc, UC_X86_REG_EAX):#x} EBX={self.r32uc(uc, UC_X86_REG_EBX):#x} ESI={self.r32uc(uc, UC_X86_REG_ESI):#x} EDI={self.r32uc(uc, UC_X86_REG_EDI):#x}')
        self.l(f'EMU DURDU: {dt:.1f}s EIP={eip:#x} cpuid_sayısı={len(self.cpuid_kayit)} ek_sayfa={self.mapped_extra}')

        # kanıt dökümü
        os.makedirs(OUTDIR, exist_ok=True)
        dump = uc.mem_read(BASE, self.imgsz)
        open(os.path.join(OUTDIR, 'ram_goruntusu_ep.bin'), 'wb').write(dump)
        json.dump({
            'mod': self.mod, 'sure_s': dt, 'eip': eip,
            'cpuid_kayit': self.cpuid_kayit, 'found': self.found,
            'leaves_mask': self.leaves, 'log': self.log,
            'hatalar': self.hatalar,
        }, open(os.path.join(OUTDIR, 'kesif_sonuc.json'), 'w'), indent=1, ensure_ascii=False)
        self.logfile = os.path.join(OUTDIR, 'kesif_log.txt')
        open(self.logfile, 'w').write('\n'.join(self.log))
        self.l(f"kanıt: {self.logfile} · ram_goruntusu_ep.bin ({len(dump)} bayt)")

if __name__ == '__main__':
    Kesif(MOD).run()
