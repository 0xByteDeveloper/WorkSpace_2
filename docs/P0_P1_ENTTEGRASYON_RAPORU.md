# P0/P1 Entegrasyon Oturumu — Teslim Matrisleri

Rakip-AI denetimi (21.12.2026): "Güçlü parçalar var; eksik olan, bunların tek
ve gerçekten uçtan uca çalışan bir ürüne dönüşmesi." Bu oturum o kapanıştır.
Durum taksonomisi prompt1.txt §11 ile uyumludur: COMPLETE / PARTIAL /
DETECTION_ONLY / EXPERIMENTAL / NOT_IMPLEMENTED / BLOCKED.

## 1. Bileşen-bileşen uygulama durumu

| Bileşen | Durum | Kanıt |
|---|---|---|
| CrcLayout disk/image CRC keşfi | **COMPLETE** (artık üretimde) | analyze [BÜTÜNLÜK] + unpack aşaması; IMGUIM canlı 3 tablo/315 kayıt eşleşti |
| NativeCrc (maskeli tablo + döngü kanıtı) | **PARTIAL** (üretimde, 2MB kod-tarama bütçesi) | analyze çıktısında sınır notu; döngü kanıtı x86+x64 synthetic testli |
| image-CRC kayıt taraması | **PARTIAL** (yalnız çözülen akışlar, akış başına 1MB) | [BÜTÜNLÜK] satırı; gerçek 3 fixture'ta dürüst 0 buluntu |
| "File corrupted" üç-durum | **COMPLETE** (statik+CRC) / **DETECTION_ONLY** (emülasyon: MOCKED etiketli ölçüm) | verify otomatik gözcü + üç-durum bölümü + JSON |
| 13 anti-debug kontrol envanteri | **PARTIAL** (8/13 statik kanıtlanabilir aile taranır; 5 aile ALGILAMA-SINIRLI — CloseHandle benzeri statik ayırt edilemez) | [ANTİ-ANALİZ ENVANTERİ] tablosu durum etiketleriyle |
| 5 anti-VM bacak envanteri | **PARTIAL** (5/5 statik tarama; firmware/registry/backroom yalnız statik kanıt üretir) | envanter tablosu |
| CYCLE otomatik keşif | **COMPLETE** (üretim katman kuyruğunda) | IMGUIM canlı: P=32, 1352 kanıt |
| STRING_DIRECTORY şeması | **COMPLETE** (üretim katman kuyruğunda) | kiremit-kanıt testli; gerçek fixture'ta dürüst 0 |
| V488 string modeli | **COMPLETE** (önceden üretimdeydi) | [STRINGS] aşaması |
| İAT zinciri (find_xfers→StubEmu→isim→.iat) | **PARTIAL** — zincir üretimde çalışır; isim köprüsü (T↔e8) VM semantiği gerektirir → gerçek örneklerde isim 0 | [İAT-ZİNCİRİ] satırları; SING: 1218 aktarım, 48/48 sınıflanan |
| strip-vmp | **COMPLETE** (üretim CLI `--strip-vmp`) | SING: .fyb0 atıldı, standart bölümler korundu |
| VerificationEngine (--verify) | **COMPLETE** + üç-durum bölümü eklendi | verify çıktısı |
| VM lifter bilinmeyen handler dürüstlüğü | **COMPLETE** (önceden) | "kanıt yetersiz — dürüst bilinmeyen" + sayaç |

## 2. Port matrisi (kozVmprot.zip kapanışı — KozDbg eklentisizleştirme)

| Referans özellik | Mevcut uygulama | Eksik davranış | Son durum |
|---|---|---|---|
| kozScanChunks parçalı tarama | analiz_envanter 256KB+64B süpürme | yok (birebir eşdeğer disiplin) | COMPLETE |
| syscallNumber (canlı ntdll SSN) | SSN komşuluk deseni (mov eax,SSN+syscall+sınıf imm) | SSN→API adı çözümü canlı ntdll ister (sürüm-bağımlı) | DETECTION_ONLY |
| rangeDecoderPage deseni | vmp_profiler (önceden) | — | COMPLETE |
| 3.3.1→3.10.1 profil matrisi | vmp_profiler (önceden) | — | COMPLETE |
| bpm/bph/DR-kanca/kanca katmanları | YOK (kasıtlı) | canlı süreç müdahalesi = güvenlik sınırı dışı | NOT_IMPLEMENTED (kasıtlı) |
| KozCRC CrcLayout/NativeCrc/StartupLayout | üretim hattına bağlandı (bu oturum) | — | COMPLETE/PARTIAL (bkz. §1) |
| VMProtect-Unpacker find_v39/iat/xfers/emulator | üretim hattına bağlandı (bu oturum) | T↔e8 isim köprüsü | PARTIAL |

## 3. Üretim entegrasyon matrisi (gerçek çağrı yerleri)

| Modül | Üretim çağrı yeri | Girdi/çıktı sözleşmesi |
|---|---|---|
| butunluk_envanteri | `vmp_tool analyze` §3c · `unpack` [BÜTÜNLÜK] aşaması · `verify` (file-corrupted CRC bölümü) | PE+akislar → ButunlukRapor + butunluk.json |
| file_corrupted_statik/ucdurum | analyze §3d · unpack [FILE CORRUPTED] · verify | PE → üç-durum satırları + file_corrupted.json |
| file_corrupted_gozlec_va | verify_pe (otomatik gözcü kurulumu) | statik konumlar → LivestepAyar.gozlec_va |
| analiz_envanteri_cikar | analyze §3e | PE+akislar+aa+vp+bt → 13+5 envanter tablosu |
| cycle_kesfet / string_dizin_tara | LayerEngine kuyruk (katman başına) · unpack [STRINGS-EVRENSEL] | katman içeriği → hipotez + düğüm + olay |
| find_xfers / stublari_siniflandir | unpack [İAT-ZİNCİRİ] | malzeme .text → aktarım/sınıf raporu |
| iat_insaa_ve_yama | unpack [İAT-ZİNCİRİ] (FULLUNPACK_v4) | CozulmusKocan → .iat bölümü + yama |
| strip_vmp | `unpack --strip-vmp` (STRIPPED.exe) | FULLUNPACK* → VM-bölümleri-atılmış PE |
| native_crc_kesfet (bütçeli) | butunluk_envanteri içinden | PE+görüntü+2MB sınır → aday listesi |

## 4. Test matrisi (sonuçlar)

| Kategori | Sonuç |
|---|---|
| Temel (miniyaml/hexutil/pe32/x86mini/y17/kozcrc/lzma/bölüm/delta-k/loader-meta/knowledge) | 55/55 |
| Faz 0-4.5 (koruma/anti-analiz/sentinel/faz1/emulatu/faz2/faz3/livestep×2/layer-kuyruk/fonksiyon) | önceden yeşil (404 taban) |
| Tier-A/S/SSS/GOD | 64+51+41 = 156/156 |
| **P0/P1 entegrasyon (YENİ)** | **52/52** (bütünlük 9 · üç-durum 12 · boru/verify 7 · envanter 15 · SSN 2 · fazlalık taşımalar) |
| **TOPLAM** | **456/456** (final koşu — FINAL_DONE exit=0) |
| Atlanan test | yok (zydis'siz geri-düşüş derlemesi ayrıca doğrulandı; unicorn'suz stub derlemesi mevcut) |

## 5. Değişen dosyalar (bu oturum)

| Dosya | Neden değişti |
|---|---|
| include/vmp/analysis/butunluk.hpp + src/analysis/butunluk.cpp | YENİ — bütünlük envanteri + üç-durum |
| include/vmp/analysis/analiz_envanter.hpp + src/analysis/analiz_envanter.cpp | YENİ — 13+5 envanter + SSN deseni |
| src/analysis/layer_engine.cpp + hpp | string_evrensel kuyruk bağlantısı + sayaçlar |
| src/diagnostics/boru.cpp + hpp | butunluk/iat aşamaları, [STRINGS-EVRENSEL], yalniz() düzeltmesi |
| src/diagnostics/verification.cpp + hpp | otomatik gozlec_va + üç-durum |
| src/app/main.cpp | analyze bölümleri + --strip-vmp + yardım |
| src/core/disasm.cpp + hpp | segment_fs/gs bool + INT3/INT1 mnemonik |
| src/unpack/crc_layout.cpp | izinli kipte kısmi keşif (bozuk kayıt dürüst raporu) |
| src/unpack/native_crc.cpp + hpp | kod_tarama_siniri bütçe parametresi |
| CMakeLists.txt | ZYCORE_HINT ayrı prefix desteği (tekrarlanabilir derleme) |
| tests/integrasyon_p0_tests.cpp | YENİ — 52 entegrasyon testi |
| docs/TEMIZ_ODA_ATIFLARI.md · STATE.md · README | belgeleme |

## 6. Derleme ve test komutları

```
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DUNICORN_HINT=work/deps/unicorn-install \
  -DZYDIS_HINT=work/deps/zydis-install \
  -DZYCORE_HINT=work/deps/zycore-install
cmake --build build -j$(nproc)
cd build && LD_LIBRARY_PATH=work/deps/unicorn-install/lib ctest
```

## 7. Kalan sınırlamalar (dürüst)

1. **İAT isim köprüsü**: OKV T (VM-içi per-import giriş) ↔ e8 hedefi (9 ortak
   dispatch girişi) eşlemesi VM yürütme semantiği (VIP izleme) gerektirir;
   gerçek örneklerde isim çözülen 0 — zincir yapısal olarak hazır, sınıflandırma
   48/48 çalışıyor. IMGUIM 411-koçan hedefi bu köprüye bağlı.
2. **SSN→API adı**: SSN değeri Windows sürümüne göre değişir; statik analizde
   yalnız komşuluk + sınıf imm kanıtı üretilebilir (canlı ntdll eşlemesi
   eklenti/çalışma-zamanı kapsamıdır — taşınmadı).
3. **Emülasyon üç-durumu** MOCKED_EMULATION ölçümüdür; gerçek Windows
   davranışının kanıtı DEĞİL ("çıkmayacağı garanti edilmez" çerçevesi).
4. **Ölçüm farkları** (İDATA 186/164, OKV 262): kampanya ölçümü
   yeniden-üretilebilir olmadıkça daraltma yapılmaz (veri uydurma yasağı);
   farklar artık çapraz-teyit kırılımıyla AÇIKLANIR.
5. **SING 657KB** şifreli blok: ENCRYPTED_DATA (unresolved) dürüst etiketiyle
   açık kalır (KDF/xref çözümü gerektirir).
