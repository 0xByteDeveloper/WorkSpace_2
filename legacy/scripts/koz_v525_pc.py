#!/usr/bin/env python3
"""koz_v525_pc — PC cephesi:
  A) yuklu V524 + 40 baytlik CRC-tablo farki -> V525 uret (PowerShell) + SHA dogrula
  B) kontrol koususu: V524 (disk-CRC bozuk) -> ekranlar
  C) asil kousu: V525 (disk-CRC duzeltilmis) -> ekranlar + INSERT
Kanit: download/v525_kanit/
"""
import importlib.util, json, time, base64, os, hashlib

KOK = '/home/z/my-project'
spec = importlib.util.spec_from_file_location('zbx', f'{KOK}/scripts/zbx.py')
zbx = importlib.util.module_from_spec(spec); spec.loader.exec_module(zbx)

PCD = r'C:\Users\Admib\Desktop\mobware_mt2'
KANIT = f'{KOK}/download/v525_kanit'
os.makedirs(KANIT, exist_ok=True)
V524 = f'{PCD}\\metin2-mobware-v3-loader.V524.exe'
V525 = f'{PCD}\\metin2-mobware-v3-loader.V525.exe'
YEREL_V525 = f'{KOK}/download/metin2-mobware-v3-loader.V525.exe'
FARK_HEX = 'ea5c997b7caaeb67d350d5f550ac82e71b282859a544ac884fa0b2c852f5ccc635a97a6688bdf2c8'
FARK_OFSET = 0x4236f5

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
    print(f'[shot ham] {ad}: {json.dumps(r, default=str)[:160]}', flush=True)
    return None

def v525_uret_pc(k):
    sha_local = hashlib.sha256(open(YEREL_V525, 'rb').read()).hexdigest()
    ps = ('$b=[IO.File]::ReadAllBytes("' + V524 + '");'
          f'$h="{FARK_HEX}";'
          f'$o={FARK_OFSET};'
          'for($i=0;$i -lt $h.Length/2;$i++){$b[$o+$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};'
          '[IO.File]::WriteAllBytes("' + V525 + '",$b)')
    cmd = f'powershell -NoProfile -Command "{ps}"'
    out, r = tur(k, cmd, 90)
    out, _ = tur(k, rf'certutil -hashfile "{V525}" SHA256', 40)
    pc_sha = ''
    for satir in (out or '').replace('\r', '').split('\n'):
        satir = satir.strip()
        if len(satir) == 64 and all(c in '0123456789abcdefABCDEF' for c in satir):
            pc_sha = satir.lower()
            break
    print(f'V525 PC uretildi: sha {pc_sha[:16]}... / yerel {sha_local[:16]}...', flush=True)
    return pc_sha == sha_local

def kousu(k, exe, etiket):
    print(f'--- {etiket} koususu ({exe.split(chr(92))[-1]}) ---', flush=True)
    tur(k, 'taskkill /F /IM metin2-mobware-v3-loader.V524.exe 2>nul', 20)
    tur(k, 'taskkill /F /IM metin2-mobware-v3-loader.V525.exe 2>nul', 20)
    tur(k, 'taskkill /F /IM metin2-mobware-v3-loader.VM499.exe 2>nul', 20)
    time.sleep(2)
    tur(k, f'start "" /D {PCD} "{exe}"', 20)
    for t, ad in ((20, f'{etiket}_t20'), (45, f'{etiket}_t45'), (75, f'{etiket}_t75')):
        time.sleep(20 if t == 20 else 25)
        out, _ = tur(k, f'tasklist /FI "IMAGENAME eq {exe.split(chr(92))[-1]}" /FO LIST', 20)
        satirlar = [s for s in (out or '').split('\n') if 'mem' in s.lower() or 'PID' in s]
        print(f'  [t+{t}] surec: {" | ".join(satirlar)[:110]}', flush=True)
        shot_al(k, ad)
    print(f'  [pencereler]', flush=True)
    r = k.cagri('win.list', {'filter': ''}, 30)
    pencereler = (r.get('ret') or {}).get('windows') or []
    with open(f'{KANIT}/{etiket}_win_list.json', 'w') as f:
        json.dump(pencereler, f, ensure_ascii=False, indent=1)
    for w in pencereler:
        if isinstance(w, dict):
            print('   ', json.dumps(w, ensure_ascii=False)[:130], flush=True)
    for w in pencereler:
        if not isinstance(w, dict) or not w.get('hwnd'):
            continue
        r2 = k.cagri('input.keys', {'hwnd': str(w['hwnd']), 'keys': '{INSERT}'}, 20)
        print(f"  INSERT -> {w.get('title')!r}: {json.dumps(r2.get('ret', r2))[:70]}", flush=True)
        time.sleep(1.2)
    time.sleep(4)
    shot_al(k, f'{etiket}_insert_1')
    time.sleep(10)
    shot_al(k, f'{etiket}_insert_2')

def ana():
    k = zbx.Kopru(bekle=30); k.ac()
    try:
        print('[A] V525 PC uretimi', flush=True)
        if not v525_uret_pc(k):
            print('V525 SHA uyusmadi — uyari, yine de devam', flush=True)
        print('[B] kontrol: V524 koususu', flush=True)
        kousu(k, V524, 'v524_kontrol')
        print('[C] asil: V525 koususu', flush=True)
        kousu(k, V525, 'v525_duzeltilmis')
        print('TAMAM', flush=True)
    finally:
        k.kapat()

if __name__ == '__main__':
    ana()
