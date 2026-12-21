# vmp-suite — VMProtect 3.5.1/3.9.4 Aile Çözümleme + Unpack Araç Zinciri

**Tek kanonik C++ projesi** (C++20 + CMake). 270 mesajlık DeepScan kampanyasının
(V372-V529, 17.285 araç çağrısı) KANITLI bilgi birikiminin tek ağaçta birleşimi —
her iddia regression koşusuyla yeniden üretilebilir.

## Ne yapar (kanıt durumlarıyla)

| Yetenek | Kanıt | Durum |
|---|---|---|
| Yapısal teşhis S1-S5 (PACKED ailesi) | V466/V467 7/7 | ✅ matris 5/5 (R1) |
| PACKER_INFO keşfi + LZMA FORMAT_RAW decode | Y22 + V468-0b | ✅ 4-7 akış, ölçümlerle birebir |
| Bölüm malzemeleştirme (altın düzen) | V468-0d | ✅ MOB+SING **bayt-özdeş altın** (R2/R3) |
| OEP adayları + 32/32 doğrulama (B6) | Y18/Y60/Y63 | ✅ MOB 0x9eb0 · SING 0x5f070 · IMGUIM CRT 0xb1dcd |
| Sürüm matrisi (profil parmak izi) | V471 | ✅ 5/5: MOB/SING/SING2/IMGUIM/özgün |
| Devirt tohum envanteri (Y158/Y161/Y167) | V469 | ✅ MOB 2970 site (Python ile birebir) · IMGUIM .Okv 824 |
| OKV referanssız import isim kırma (Y455-Y466) | V476/V477 | ✅ K 35 bayt · 262 girdi (Python 266) |
| FULLUNPACK v1/v3 üretimi | Y456/Y458 + V479 | ✅ EP yazımı + .idata/TLS/DD inşası |
| Δk bütünlük imza düzeltmesi | V484/V493 | ✅ tablo: MOB 0x8a231d78 · SING 0x862a063d |
| KozCRC disk-CRC (CrcLayout) | V525 | ✅ vmp_crc32 doğrulandı: 0x00946bfb/0x2f089a8a + 40-bayt pencere + δ-rotasyonları (R4/R5) |
| Unicorn livestep emülatörü | V493 k4/s4 | 🔧 motor hazır (REGPATCH/MEMPATCH/EBX-izleme); uzun koşular Faz-7 |
| Loader-meta şema ayrıştırıcı (G1) | universalObfus kaynağı | ✅ PACKER 4 fixture'ta ölçümlü · CRCValueCryptor portu (R8) |
| Mesaj/SDK/CompilationType (G5-G7) | common.h + files.cc | ✅ 5+1 mesaj · 14 SDK · Ultra=Mutate+VM · menü görünümü |
| Katmanlı anti-VM/anti-debug (G3-G4) | core.cc:264-914 | ✅ decoded-LZMA katmanında kanıt (MOB .text: 3 CPUID+2 DR) |
| Kalkan (anti-VM hook paketi) | V529 | 🔧 runtime/kalkan_v529c.c — Windows hedefi (kaynak birebir) |

**Hâlâ açık hedefler (dürüst)**: devirtualization (769/515 fonksiyon bytecode kaldı),
IAT rebuild'in tam kapanışı, SING 657KB şifreli blok, menü-inşa döngüsü, VMware
backdoor (.vmx reçetesi). "Çözüldü" = regression koşusu yeşil + kanıt dosyası.

## Faz 4.5 — üç-taraf denetim düzeltmeleri (20.12.2026)

ChatGPT+Gemini birleşik denetim promptu (SSS-Tier Hardening): x64 tutarlılığı
(pe32 FileAlignment opt+36 · merkezi DataDirectory · coz64 yolu), derin-imm
TAM sayım (12/193 → 191/193), livestep __stdcall ret-imm16 + gerçek
IMAGE_EXPORT_DIRECTORY + PEB→Ldr üçlü liste + IAT bağlama + duruş tanısı
(ölçüm-önce) + x64 dürüst red (**MOB EP: 101831 'doğal son' → 300001 bütçe —
stdcall stack kayması ölçümlü kök neden**), LayerEngine GERÇEK iş kuyruğu
(sha-dedup + çözülen katmanda yeniden analiz: MOB 537 anti-analiz bulgusu +
2 iç string tablosu), FunctionAnalyzer (.pdata kesin sınır · ret/dolgu
doğrulaması · belirsiz_sinir bayrağı · sabit-dallanma adayı · çağrı
grafiği), koruma menüsü 5 kanonik durum (Confirmed | Static candidate |
Historical fixture evidence | Unknown | Not detected) + FunctionAnalyzer
bağlantısı. 235/235 test.

## SSS-Tier oturumu (19.12.2026)

universalObfusPublicSrc (VMProtect 3.5.1 tabanlı protector kaynağı, ZIP
d93ef6fa…) referansıyla: **Faz 0** bağımsız baseline denetimi → **Faz 1**
kaynak profili + eşleştirme matrisi (reports/matrix/) → **G1** loader-meta
şema ayrıştırıcı → **G5/G6/G7** mesaj/SDK/koruma-türü + menü görünümü →
**G3/G4** katmanlı anti-VM/anti-debug analizcisi. Kanıt zinciri:
96/96 test · evidence/source_manifest.json · knowledge/kaynak_harita.yaml.

```bash
vmp_tool loader-meta <dosya>    # loader şema tabloları (runtime/loader.h)
vmp_tool koruma <dosya>         # mesaj/SDK/CompilationType + menü görünümü
vmp_tool anti-analiz <dosya>    # katmanlı anti-VM/anti-debug (LZMA üstünden)
```

## Derleme

```bash
# bağımlılıklar: liblzma (sistem), unicorn 2.x (yerel prefix — opsiyonel:
# emulator modülü yoksa STUB derlenir, build kırılmaz)
git clone https://github.com/0xByteDeveloper/WorkSpace_2 && cd WorkSpace_2
cmake -B build -DCMAKE_BUILD_TYPE=Release \
      -DUNICORN_HINT=/path/to/unicorn-install   # opsiyonel
cmake --build build -j
ctest --test-dir build                          # 235 test (birim+entegrasyon+regresyon)
```

Unicorn derlemesi:
```bash
git clone --depth 1 --branch 2.1.3 https://github.com/unicorn-engine/unicorn
cmake -S unicorn -B unicorn/build -DCMAKE_INSTALL_PREFIX=$PWD/unicorn-install \
      -DUNICORN_BUILD_TESTS=OFF && cmake --build unicorn/build -j && cmake --install unicorn/build
```

## Kullanım

```bash
cd build
./vmp_tool analyze <dosya>          # katman grafiği + koruma + anti-analiz +
                                    # SÜRÜM PROFİLİ + BÜTÜNLÜK/CRC + 13+5
                                    # anti-analiz envanteri + File-corrupted
                                    # üç-durum (P0/P1 entegrasyon)
./vmp_tool unpack <dosya> [--strip-vmp]   # tam boru hattı: ... + [BÜTÜNLÜK] +
                                    # [STRINGS-EVRENSEL] (CYCLE+DIRECTORY) +
                                    # [İAT-ZİNCİRİ] (find_xfers→StubEmu→.iat→
                                    # FULLUNPACK_v4) + STRIPPED.exe
./vmp_tool verify <dosya>           # kapalı döngü + otomatik File-corrupted
                                    # gözcüsü (üç-durum emülasyon bölümü)
./vmp_tool lift <dosya>             # vmenter → semantik IR (.vasm/_native.c)
./vmp_tool matris --kok ..          # R1: 5/5 teşhis
./vmp_tool kozcrc <loader.exe> [--tablo 0x4236ed] [--seed 0x66d152a1] [--duzelt out.exe]
./vmp_tool delta-k                  # Δk bütünlük tablosu
./vmp_tool info <dosya>             # PE + teşhis + CRC özeti
./vmp_tool livestep-durum           # unicorn motoru durumu
```

Çıktılar `out/<girdi-sha256>/` kum havuzunda: `unpacked.exe`, `FULLUNPACK.exe`,
`FULLUNPACK_v3.exe`, `FULLUNPACK_v4.exe` (.iat inşalı), `STRIPPED.exe`,
`referanssiz_import.json`, `tohum_siteleri.json`, `butunluk.json`,
`file_corrupted.json`, `katman_grafigi.json`, `rapor.txt`.

## Ağaç

```
├── CMakeLists.txt          # tek üst-seviye build (vmp_tool + vmp_tests + vmp_shield*)
├── src/
│   ├── core/               # miniyaml, kb, hexutil (sha256/crc), hata raporlama
│   ├── pe/                 # PE32 çözümleme (pe32.py çevirisi)
│   ├── analysis/           # tespit (S1-S5) + sürüm matrisi (V471)
│   ├── unpack/             # lzma, bolum, oep, import(Y17), okv, idata, string_sifre,
│   │                       # integrity (Δk + KozCRC/vmp_crc32)
│   ├── vm/                 # x86mini çözücü + tohum (dispatch-site envanteri)
│   ├── emulator/           # Unicorn livestep (REGPATCH/MEMPATCH/EBX/verdict gözcüleri)
│   ├── diagnostics/        # boru hattı + rapor üretimi
│   └── app/                # vmp_tool CLI
├── include/vmp/            # genel başlıklar
├── knowledge/              # YAML bilgi tabanı (imzalar, lzma, oep, altın, tohum,
│                           # okv, anti_vm, anti_debug, integrity_keys, samples…)
├── tests/                  # 235 test: birim + entegrasyon (R1-R6) + fixtures/
├── runtime/                # kalkan_v529*.c, kalkan_inject.c, bd_test.c (Windows)
├── legacy/                 # DONDURULMUŞ referans: kanonik Python (vmp394) + koz zinciri
├── tools/                  # fetch_fixtures.sh, check_duplicates.py
├── docs/                   # mimari + dersler + STATE
└── reports/                # kanıt koşusu çıktıları (commit SHA referanslı)
```

## Kurallar (kampanyadan dersler)

1. **Tek kanonik ağaç** — aynı modülün ikinci canlı kopyası yasak (`tools/check_duplicates.py`).
2. **Rapor = commit SHA + test çıktısı** — rapora kaynak kod gömülmez.
3. **Kanıtsız özellik "çözüldü" sayılmaz** — her özellik `tests/`'te regression koşusuyla gelir.
4. **A/B/C seviye etiketi** — her bilgi `knowledge/` girdisinde kanıt seviyesi taşır.
5. **Bileşen yüzdesi raporlanırken toplam skor da yazılır** (%100 PACK ≠ %100 unpack).
6. **Yama yaparken bütünlük tablosu her zaman yeniden kodlanır** (KozCRC).
7. **Ortam değişince R2-R6 yeniden koşulur** (sandbox↔VMware↔fiziksel).

## Atıf zinciri

- TEK_PROJE (Python, 10.12.2026, 163 test yeşil) — statik boru hattının kanonik kaynağı
- V481-V529 sandbox zinciri (kalkan/koz/Δk) — bu repoya port edildi (legacy/)
- Forensic audit (18.12.2026): 270/270 mesaj indirildi, 1.791 workspace dosyası
  kurtarıldı, 262 rapor denetlendi — bu projenin bilgi tabanı o denetimin çıktısıdır.
