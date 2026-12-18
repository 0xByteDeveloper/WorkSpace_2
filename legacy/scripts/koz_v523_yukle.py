#!/usr/bin/env python3
"""koz_v523_yukle — V523 cerrahi-yamali loader'in PC'ye nazik yuklenmesi.
16KB parcalar + SHA dogrulama + birlestirme (gece disiplini).
Ardindan: eski loader sureclerini oldurur (koşu ayri yapilir).
"""
import base64, hashlib, importlib.util, time, sys, re

spec = importlib.util.spec_from_file_location('zbx', '/home/z/my-project/scripts/zbx.py')
zbx = importlib.util.module_from_spec(spec); spec.loader.exec_module(zbx)

PCD = r'C:\Users\Admib\Desktop\mobware_mt2'
PCH = 16 * 1024
YEREL = '/home/z/my-project/download/metin2-mobware-v3-loader.V524.exe'
HEDEF = 'metin2-mobware-v3-loader.V524.exe'
PARCA_ON = "v524"

def tur(k, cmd, sn=30):
    r = k.cagri('sh', {'cmd': cmd}, sn)
    return (r.get('ret') or {}).get('out', ''), (r.get('ret') or {}).get('exit')

def ana():
    k = zbx.Kopru(bekle=30); k.ac()
    try:
        ham = open(YEREL, 'rb').read()
        sha = hashlib.sha256(ham).hexdigest()
        b64 = base64.b64encode(ham).decode()
        n = (len(b64) + PCH - 1) // PCH
        print(f'V523: {len(ham)} bayt, {n} parca, SHA {sha[:16]}...', flush=True)
        tur(k, rf'if not exist {PCD}\parts mkdir {PCD}\parts', 20)
        # mevcut parcalar (resume)
        out, _ = tur(k, rf'dir {PCD}\parts\{PARCA_ON}.*.b64 2>nul', 30)
        mevcut = {}
        for satir in (out or '').replace('\r', '').split('\n'):
            if PARCA_ON + '.' in satir and satir.strip().endswith('.b64'):
                try:
                    parca = satir.split()[-1]
                    idx = int(parca.split('.')[1])
                    boyut = int(satir.split()[-2].replace(',', ''))
                    if idx < n and boyut == len(b64[idx*PCH:(idx+1)*PCH]):
                        mevcut[idx] = True
                except Exception:
                    pass
        print(f'resume: {len(mevcut)}/{n} parca hazir', flush=True)
        bas = time.time(); hata = 0
        for i in range(n):
            if i in mevcut:
                continue
            ok = False
            for deneme in range(3):
                r = k.cagri('fs.write', {'path': rf'{PCD}\parts\{PARCA_ON}.{i:03d}.b64',
                                         'b64': b64[i*PCH:(i+1)*PCH]}, 25)
                if isinstance(r.get('ret'), dict) and r['ret'].get('path'):
                    ok = True; break
                time.sleep(1.2)
            if not ok:
                hata += 1
                print(f'  parca {i} HATA', flush=True)
            if (i+1) % 25 == 0:
                print(f'  {i+1}/{n} ({time.time()-bas:.0f}s, hata {hata})', flush=True)
            time.sleep(0.25)
        print(f'parcalar bitti ({time.time()-bas:.0f}s, hata {hata})', flush=True)
        # birlestir
        out, _ = tur(k, rf'copy /b "{PCD}\parts\{PARCA_ON}.*.b64" "{PCD}\{HEDEF}"', 60)
        out, _ = tur(k, rf'certutil -hashfile "{PCD}\{HEDEF}" SHA256', 40)
        m = re.search(r'[0-9a-f]{64}', out or '')
        pc_sha = m.group(0) if m else 'YOK'
        if pc_sha.lower() == sha.lower():
            print(f'DOGRULANDI: PC sha {pc_sha[:16]}... == yerel {sha[:16]}...')
            print('V523 YUKLEME TAMAM')
        else:
            print(f'UYUSMAZLIK: PC {pc_sha[:16]}... != yerel {sha[:16]}...')
            sys.exit(1)
    finally:
        k.kapat()

if __name__ == '__main__':
    ana()
