# WORKSPACE_2 BASELINE — Faz 0 (SSS-Tier Guide)

**Tarih:** 2026-12-19T11:45Z  **BASE_COMMIT:** 1d52ca6007cba90f0870d925c024363b57896b05

## Ortam
- g++ 14.2.0 (Debian) · CMake 4.5.1 · liblzma 5.8.1 · Unicorn 2.1.3 (work/deps/unicorn-install)

## Envanter (HEAD, .git hariç)
- Toplam dosya: 112
- C++ kaynak/başlık: 41
- C++ satır: 6977
- Tek üst-seviye CMakeLists.txt · hedefler: vmp_tool, vmp_tests (+statik kütüphaneler)
- legacy/python/vmp394 = DONDURULMUŞ referans (ikinci canlı motor DEĞİL — tools/check_duplicates.py garantisi)

## Build
```
$ cmake -B build -DCMAKE_BUILD_TYPE=Release -DUNICORN_HINT=work/deps/unicorn-install
$ cmake --build build -j2
```
Sonuç: BAŞARILI (tek warning: livestep.cpp rol_ebx unused)

## Test
```
vmp-suite test paketi (kök: ..)
==========================================
[mini-YAML]
[hexutil]
[pe32]
[x86mini]
[y17]
[kozcrc]
[lzma]
[bolum]
[delta-k]
[knowledge]
[entegrasyon] R1 matris…
  örnek 5 · tamam 5
[entegrasyon] R2 MOB altın unpack…
  altın: sha256 BİREBİR ✓ (bayt-özdeş altın)
[entegrasyon] R3 SING altın unpack…
  altın: sha256 BİREBİR ✓ (bayt-özdeş altın)
[entegrasyon] R4/R5 KozCRC loader V524/V525…
  kayıt#0 crc(V524-içerik)=0x2f089a8a · δ-pencere 40 bayt [0x4236f5,0x42371c]
  kayıt#0 crc(ORIGINAL)=0x946bfb
[entegrasyon] R6 Δk — birim testte kapsandı
[entegrasyon] R7 IMGUIM çift koçan geri-yazımı…
  .text fark: 2284 → 53 · kapanan 408
==========================================
geçti: 59 · kaldı: 0
```
