#!/usr/bin/env python3
"""koz_v523_kosu — V523 yamalı loader'ın PC'de koşusu + INSERT + ekran kanıtı.
Yama: TEK DOĞRU SİTE (0x3d164a: 0F A2 → 31 C9) — tezgahta kanıtlanmış
"hipervizör yok" yolu. Debugger YOK → VMP anti-debug tetiklenmez.
"""
import importlib.util, json, time, base64, os

KOK = '/home/z/my-project'
spec = importlib.util.spec_from_file_location('zbx', f'{KOK}/scripts/zbx.py')
zbx = importlib.util.module_from_spec(spec); spec.loader.exec_module(zbx)

PCD = r'C:\Users\Admib\Desktop\mobware_mt2'
KANIT = f'{KOK}/download/v523_kanit'
os.makedirs(KANIT, exist_ok=True)
EXE = f'{PCD}\\metin2-mobware-v3-loader.V524.exe'

def bekle(sn):
    time.sleep(sn)

def tur(k, cmd, sn=30):
    r = k.cagri('sh', {'cmd': cmd}, sn)
    return (r.get('ret') or {}).get('out', ''), r

def shot_al(k, ad, sn=60):
    r = k.cagri('shot', {}, sn)
    ret = r.get('ret') or {}
    b64 = ret.get('png') or ret.get('png_b64') or ret.get('b64') or ret.get('img')
    if b64:
        veri = base64.b64decode(b64)
        p = f'{KANIT}/{ad}.png'
        open(p, 'wb').write(veri)
        print(f'[kanit] {p} ({len(veri):,} B)', flush=True)
        return p
    print(f'[shot ham] {ad}: {json.dumps(r, default=str)[:200]}', flush=True)
    return None

def ana():
    k = zbx.Kopru(bekle=30); k.ac()
    try:
        print('[0] temizlik', flush=True)
        tur(k, 'taskkill /F /IM metin2-mobware-v3-loader.exe 2>nul', 20)
        tur(k, 'taskkill /F /IM metin2-mobware-v3-loader.V524.exe 2>nul', 20)
        bekle(2)
        print('[1] V523 koşusu (detached, debugger YOK)', flush=True)
        out, r = tur(k, f'start "" /D {PCD} {EXE}', 20)
        print(f'  start: {json.dumps(r.get("ret"))[:120]}', flush=True)
        # t+20 / t+45 / t+75 gözlem
        for t, ad in ((20, 'v523_t20'), (45, 'v523_t45'), (75, 'v523_t75')):
            bekle(20 if t == 20 else 25)
            out, _ = tur(k, 'tasklist /FI "IMAGENAME eq metin2-mobware-v3-loader.V524.exe" /FO LIST', 20)
            print(f'  [t+{t}] surec: {(out or "").strip()[:90]}', flush=True)
            shot_al(k, ad)
        print('[2] pencere listesi', flush=True)
        r = k.cagri('win.list', {'filter': ''}, 30)
        pencereler = (r.get('ret') or {}).get('windows') or []
        with open(f'{KANIT}/win_list.json', 'w') as f:
            json.dump(pencereler, f, ensure_ascii=False, indent=1)
        for w in pencereler:
            if isinstance(w, dict):
                print('  ', json.dumps(w, ensure_ascii=False)[:140], flush=True)
        # tum pencerelere INSERT dene (menu toggle)
        print('[3] INSERT denemeleri', flush=True)
        for w in pencereler:
            if not isinstance(w, dict):
                continue
            hw = w.get('hwnd')
            if not hw:
                continue
            r2 = k.cagri('input.keys', {'hwnd': str(hw), 'keys': '{INSERT}'}, 20)
            print(f"  INSERT -> hwnd={hw} {w.get('title')!r}: {json.dumps(r2.get('ret', r2))[:80]}", flush=True)
            bekle(1.5)
        bekle(5)
        print('[4] INSERT sonrasi ekranlar', flush=True)
        shot_al(k, 'v523_insert_sonrasi_1')
        bekle(10)
        shot_al(k, 'v523_insert_sonrasi_2')
        bekle(15)
        shot_al(k, 'v523_insert_sonrasi_3')
        print('TAMAM', flush=True)
    finally:
        k.kapat()

if __name__ == '__main__':
    ana()
