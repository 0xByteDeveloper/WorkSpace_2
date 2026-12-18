#!/usr/bin/env python3
"""koz_v527_pc — KozFull-32v2 (native-ctx + heaven's-gate guard) PC round'u."""
import importlib.util, json, time, base64, os

KOK = '/home/z/my-project'
spec = importlib.util.spec_from_file_location('zbx', f'{KOK}/scripts/zbx.py')
zbx = importlib.util.module_from_spec(spec); spec.loader.exec_module(zbx)

PCD = r'C:\Users\Admib\Desktop\mobware_mt2'
KANIT = f'{KOK}/download/v527_kanit'
os.makedirs(KANIT, exist_ok=True)
PS1 = f'{PCD}\\v527_kosu.ps1'
PS1_YEREL = f'{KOK}/scripts/v527_kosu.ps1'
V525 = f'{PCD}\\metin2-mobware-v3-loader.V525.exe'
LOG = f'{PCD}\\v527_kosu.log'
PCH = 16 * 1024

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
    print(f'[shot ham] {ad}: {json.dumps(r, default=str)[:140]}', flush=True)
    return None

def ps1_yukle(k):
    b = open(PS1_YEREL, 'rb').read()
    b64 = base64.b64encode(b).decode()
    n = (len(b64) + PCH - 1) // PCH
    for i in range(n):
        r = k.cagri('fs.write', {'path': rf'{PCD}\parts\v527.{i:03d}.b64',
                                  'b64': b64[i*PCH:(i+1)*PCH]}, 25)
        if not isinstance(r.get('ret'), dict):
            print(f'  parca {i} HATA: {json.dumps(r)[:120]}', flush=True)
            return False
        time.sleep(0.25)
    tur(k, rf'del {PCD}\parts\v526.*.b64 2>nul', 15)
    tur(k, rf'copy /b "{PCD}\parts\v527.*.b64" "{PS1}"', 30)
    out, _ = tur(k, rf'for %A in ("{PS1}") do @echo %~zA', 25)
    boyut = (out or '').strip().split()[-1] if (out or '').strip() else '0'
    print(f'ps1 yuklendi ({len(b):,} bayt), PC boyut: {boyut}', flush=True)
    return boyut.isdigit() and int(boyut) == len(b)

def ana():
    k = zbx.Kopru(bekle=30); k.ac()
    try:
        print('[1] ps1 yukleme', flush=True)
        tur(k, rf'if not exist {PCD}\parts mkdir {PCD}\parts', 20)
        if not ps1_yukle(k):
            print('UYARI: boyut dogrulanamadi, devam', flush=True)
        print('[2] temizlik', flush=True)
        for ad in ('metin2-mobware-v3-loader.V524.exe', 'metin2-mobware-v3-loader.V525.exe'):
            tur(k, f'taskkill /F /IM {ad} 2>nul', 20)
        time.sleep(2)
        print('[3] v527 kousu (detach, 600sn)', flush=True)
        tur(k, rf'del {LOG} 2>nul', 15)
        tur(k, rf'start "" /min powershell -NoProfile -ExecutionPolicy Bypass -File "{PS1}" "{V525}" 600', 20)
        bitti = False
        for deneme in range(34):
            time.sleep(20)
            out, _ = tur(k, rf'type {LOG} 2>nul', 20)
            satirlar = (out or '').replace('\r', '').strip().split('\n')
            son5 = [s for s in satirlar[-5:] if s]
            print(f'  [t+{(deneme+1)*20}s] {len(satirlar)} satir | son: {son5[-1][:110] if son5 else "(bos)"}', flush=True)
            if 'OZET:' in (out or '') or 'surec cikis' in (out or '') or '*** UNPACK' in (out or ''):
                bitti = 'OZET:' in (out or '')
                if bitti: break
        out, _ = tur(k, rf'type {LOG} 2>nul', 25)
        open(f'{KANIT}/v527_kosu.log', 'w').write(out or '')
        print(f'[4] log kaydedildi ({len(out or "")} karakter)', flush=True)
        print('[5] ekran + INSERT zinciri', flush=True)
        time.sleep(10)
        shot_al(k, 'v527_calisma')
        r = k.cagri('win.list', {'filter': ''}, 30)
        pencereler = (r.get('ret') or {}).get('windows') or []
        with open(f'{KANIT}/v527_win_list.json', 'w') as f:
            json.dump(pencereler, f, ensure_ascii=False, indent=1)
        for w in pencereler:
            if isinstance(w, dict):
                print('  ', json.dumps(w, ensure_ascii=False)[:120], flush=True)
        for w in pencereler:
            if not isinstance(w, dict) or not w.get('hwnd'):
                continue
            r2 = k.cagri('input.keys', {'hwnd': str(w['hwnd']), 'keys': '{INSERT}'}, 20)
            print(f"  INSERT -> {w.get('title')!r}: {json.dumps(r2.get('ret', r2))[:60]}", flush=True)
            time.sleep(1.2)
        time.sleep(5)
        shot_al(k, 'v527_insert_1')
        time.sleep(12)
        shot_al(k, 'v527_insert_2')
        time.sleep(15)
        shot_al(k, 'v527_insert_3')
        print('TAMAM', flush=True)
    finally:
        k.kapat()

if __name__ == '__main__':
    ana()
