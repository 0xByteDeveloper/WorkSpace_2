#!/usr/bin/env python3
"""koz_v524_devriye — ajan canlaninca V524 yuklemesini resume eder, sonra koşar."""
import importlib.util, time, subprocess, os, json

KOK = '/home/z/my-project'
spec = importlib.util.spec_from_file_location('zbx', f'{KOK}/scripts/zbx.py')
zbx = importlib.util.module_from_spec(spec); spec.loader.exec_module(zbx)

def ajan_hayatta():
    try:
        k = zbx.Kopru(bekle=12); k.ac()
        r = k.cagri('sh', {'cmd': 'echo CANLI'}, 12)
        ok = isinstance(r.get('ret'), dict) and 'CANLI' in (r.get('ret') or {}).get('out', '')
        k.kapat()
        return ok
    except Exception:
        return False

print('devriye: ajan bekleniyor...', flush=True)
for i in range(720):   # 12 saatlik pencere
    if ajan_hayatta():
        print(f'ajan CANLI (deneme {i+1})', flush=True)
        break
    time.sleep(60)
else:
    print('ajan 12 saatte gelmedi'); raise SystemExit(1)

print('yukleme resume...', flush=True)
r = subprocess.run(['python3', f'{KOK}/scripts/koz_v523_yukle.py'], capture_output=True, text=True, timeout=2400)
print(r.stdout[-800:], flush=True)
if 'V524 YUKLEME TAMAM' not in r.stdout:
    print('yukleme YINE basarisiz'); raise SystemExit(1)

# koşu
print('V524 kousu...', flush=True)
r2 = subprocess.run(['python3', f'{KOK}/scripts/koz_v523_kosu.py'], capture_output=True, text=True, timeout=900)
print(r2.stdout[-2000:], flush=True)
