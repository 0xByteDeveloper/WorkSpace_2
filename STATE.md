# STATE — Kaldığın Yerden Eksiksiz Devam Noktası

**Son güncelleme:** 19.12.2026 (bu oturum) · **Repo:** WorkSpace_2 (tek kanonik C++ ağacı)
**Durum:** Faz 1-3 + Faz 6 TAMAM · Faz 4 kısmi (motor hazır) · Faz 5 kaynak taşındı (Windows derlemesi kullanıcı ortamında) · Faz 7 açık

---

## 1. Bu oturumda bitenler (kanıt koşularıyla)

| # | İş | Kanıt |
|---|---|---|
| 1 | C++20 + CMake iskeleti; core/pe/analysis/unpack/vm/emulator/diagnostics/app modülleri | `cmake --build` yeşil (g++ 14.2) |
| 2 | TEK_PROJE Python → C++ birebir çevirisi (pe32, tespit, surum/matris, lzma, bolum, oep, import/Y17, tohum+x86mini, string_sifre, okv, idata) | 55/55 test |
| 3 | **R1 matris 5/5** — MOB/SING/SING2/IMGUIM/özgün teşhis+profil | `vmp_tool matris` |
| 4 | **R2/R3 altın unpack BAYT-ÖZDEŞ** — MOB (sha 4bbc8e5c…) + SING (sha a5f7a7bf…) | `tests/` entegrasyon |
| 5 | **Tohum paritesi** — MOB .retard1: 2970 site (Python V469: 2970) · IMGUIM .Okv: 824 (Python 825) | unpack çıktısı |
| 6 | **OKV referanssız import kırma** — IMGUIM: K=35 bayt, 262 girdi (Python: 266), gerçek API adları (`KERNEL32.dll!ResumeThread`…) | referanssiz_import.json |
| 7 | **FULLUNPACK v1+v3** — EP 0xb1dcd (kb-bilinen CRT), .idata/TLS/DD inşası | kum havuzu çıktıları |
| 8 | **KozCRC çözüldü**: `vmp_crc32` = reflected CRC32 init=0 xorout=~0 — ORIGINAL→0x00946bfb, V524-içerik→0x2f089a8a, 40-bayt pencere @0x4236f5, 10 dword'un hepsi δ=0x2f9cf171 rotasyonu (ROL7 zincir kanıtı) | R4/R5 testler |
| 9 | Δk tablosu port edildi (MOB 0x8a231d78 · SING 0x862a063d) | birim test |
| 10 | Unicorn 2.1.3 derlendi + livestep motoru (REGPATCH/MEMPATCH/EBX-evrim/verdict gözcüleri) | `livestep-durum` → BAĞLI |
| 11 | Kalkan/bd_test C kaynakları runtime/'a taşındı (Windows hedefi) | kaynak birebir |
| 12 | Knowledge YAML'ları + yeni anti_vm/anti_debug/integrity_keys/samples | KB doğrulama testi |
| 13 | Fixture'lar sha256-doğrulamalı çekildi (tests/fixtures/, ~55MB) | fetch_fixtures.sh |

## 2. Sonraki oturumun İLK İŞLERİ (öncelik sırasıyla)

1. **Faz-4 kanıtı (R2/R3 emulator)**: `src/emulator/livestep.cpp`'de koşu profili
   yaz — MOB Δk=0x8a231d78, REGPATCH @~128M talimat, bütçe 200M; beklenen: EBX
   0xf3faa6e0→0x79d9bb98, "File corrupted" erişimi HİÇ. (V493 k4 koşusunun C++ tekrarı.)
   **BU OTURUMDA ÖLÇÜLEN GERÇEK DURUM**: motor çalışıyor (görüntü kurulumu + yumuşak
   bellek + EBX izleme + REGPATCH makinesi hazır); MOB EP'den koşu **168.579 talimat**
   sonra API-null üzerinden doğal-sona ulaşıyor (ret → adres 0). KALAN İŞ: **shim
   katmanı** — 0x400000 bölgesine minihost-ret sayfaları (V493 el-sıkışma noktası
   0x042bb869) + import çözümleme yollarına sahte dönüş değerleri. Python
   emulatu.py'nin 'sahte shim değerleri' bölümü (legacy/python/vmp394/emulatu.py)
   buradaki şablondur. LivestepAyar.null_sayfa_ac=true ile null-okuma devam
   modu zaten eklendi (deterministik LCG dolgu — Ö59 çoklu-yol disiplini).
2. **KozCRC tam tablo çözümü**: 0x4236ed tablosunun kayıt-alan yerleşimi (kayıp
   koz_crc_kesif.py'nin yaptığı): 4 kayıt × alan düzeni + ROL7 zincirinin yazım
   yönü. Elinde kanıt: V524/V525 çifti + δ-rotasyon özelliği + vmp_crc32 (doğrulanmış).
   `kozcrc --duzelt` bu çözülünce V524→V525 farkını birebir üretebilmeli.
3. **OKV 262→266 kapanışı**: K kuyruk uzatmasında (Y467 sözlük) 4 girdi farkı —
   legacy/python/vmp394/asama_okv.py ile çift koşu + fark analizi.
   (NOT: kocan_geri_yaz/v2 portu artık TAMAM — R7 testi, madde 5'e geçti.)
4. **Tohum 824→825**: IMGUIM'de 1 site farkı — yürüyüş kararlarında kenar durumu.
5. **İDATA isim 5/10**: yuva eşleştirmede grup/dizi sayısı farkı (10 yuva ama 2 dizi
   beklentisi) — V479'da 18 dizi ölçülmüştü; gruplama eşiğini gözden geçir.
6. **SING2 (Singularity.vmp.dll) OEP**: 0xc81a0 adayı insan onayı bekler (B6) —
   knowledge/samples.yaml'a sha ile kaydet.
7. **SING 657KB şifreli blok + menü-inşa döngüsü** (Faz-7 büyük hedefleri).
8. **Windows çapraz derleme**: x86_64-w64-mingw32-gcc ile vmp_shield + kalkan zinciri;
   VMware'de R6 (kalkan DLL: GSFT=0, NQSI-76=0).

## 3. Bilinen sapmalar (dürüst tablo)

| Konu | C++ | Python | Not |
|---|---|---|---|
| OKV import girdisi | 262 | 266 | K-kuyruk uzatma farkı — madde 3 |
| Tohum site (IMGUIM) | 824 | 825 | madde 4 |
| Tohum site (MOB) | 2970 | 2970 | BİREBİR ✓ |
| İDATA yuva/isim | 186/164 (v2 üstünde) | 168/168 kabul | yuva kümeleme eşiği farkı — madde 5 (v2 portu TAMAM) |
| KozCRC tablo düzeni | ROL7+gözlem | tam çözüm | koz_crc_kesif.py kayıp — madde 2 |

NOT: `kocan_geri_yaz` (V473-3) BU OTURUMDA PORT EDİLDİ (src/vm/devirt.cpp) ve
KANITLANDI: R7 testi — .text fark 2284 → **53** bayt (Python V476 ile birebir),
408 koçan kapandı, IAT slot tablosu 336 girdi (gerçek API adlarıyla).
FULLUNPACK_v2 + İDATA-v2 zinciri çalışıyor: 186 yuva / 164 isim.
Kalibrate edilecek: yuva kümeleme eşiği (186 vs Python 168) — madde 5.

## 4. Ortam notları

- Derleme: `cmake -B build -DUNICORN_HINT=work/deps/unicorn-install && cmake --build build -j`
- Test: `cd build && LD_LIBRARY_PATH=<unicorn>/lib ./vmp_tests ..` (55 test)
- Fixture çekimi: `tools/fetch_fixtures.sh` (sha256 doğrulamalı; TEK_PROJE/work/binaries yolu)
- Unicorn 2.1.3 kurulu: /home/z/my-project/work/deps/unicorn-install (bu sandbox'ta)
- Kimlik bilgisi: GitHub PAT `~/.gh-creds` (credential.helper=store) — SOHBETE YAZMA

## 5. Push disiplini

Her mantıklı adım sonrası commit + push. Commit mesajı: ne + kanıt (test sayısı).
Uzun emulator koşularından ÖNCE push et — sandbox ölürse repoda kalır.
