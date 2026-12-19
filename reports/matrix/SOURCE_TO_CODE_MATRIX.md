# SOURCE-TO-CODE MATRIX — SSS-Tier Faz 1

**Tarih:** 2026-12-19 · **BASE_COMMIT:** 1d52ca6 · **ZIP sha256:** d93ef6faba1d5096c1b9409ef037234b4b99ee29bd4bee003faf4abb33b7a2a4
**Yöntem:** her kaynak satır-aralığı `sed` ile arşivden doğrulandı (rapor değil, gerçek dosya). Mevcut modül eşleşmeleri WorkSpace_2 HEAD'in gerçek dosyalarından okundu.

## Durum özeti

- Arşiv: 571 ZIP üyesi · 525 normal dosya · 24 kilit dosya hash'lendi (`evidence/source_manifest.json`)
- Kimlik: VMProtect 3.5.1 tabanlı **protector** kaynağı (unpacker değil) · `_YAMALAR/yamalar.diff` ile değiştirilmiş · ayrı LICENSE yok
- Sonuç: **mevcut C++ ağacı 11/19 kaynak ailesini zaten karşılıyor** (çoğu kampanya-ampirik yoldan, bağımsız olarak doğru); **8 kanıtlı boşluk** var, öncelik sırasıyla aşağıda.

## Matris

| # | Kaynak dosya:satır | Algoritma / yapı | Mevcut WorkSpace_2 modülü | Durum | Boşluk / Aksiyon |
|---|---|---|---|---|---|
| 1 | `runtime/loader.cc:2286-2310` | PACKER_INFO tablosu + LZMA props/decode döngüsü | `src/unpack/lzma.cpp` (FORMAT_RAW; R2/R3 bayt-özdeş) | **KARŞILANIYOR** | — |
| 2 | `runtime/crypto.cc:1070-1086` | CalcCRC: reflected CRC32, init=0, xorout=~0 | `src/unpack/integrity.cpp` `vmp_crc32` (R4/R5) | **KARŞILANIYOR + kaynakça doğrulandı** | kaynak çapraz-ref'i knowledge'a işlendi |
| 3 | `runtime/loader.h:6-113` | CRC/FILE_CRC/SECTION/PACKER/IAT/DLL/IMPORT/FIXUP/RELOCATION_INFO şeması | kısmen: lzma.cpp (PACKER_INFO ampirik), bolum.cpp (altın düzen), import.cpp/idata.cpp (ampirik) | **KISMİ** | **G1: şema-doğrulamalı loader-meta ayrıştırıcısı** (sınır kontrollü) |
| 4 | `runtime/loader.cc:840-865` | LoaderProcessFixups (FIXUP_INFO blokları) | yok | **BOŞLUK** | G1 kapsamında |
| 5 | `runtime/loader.cc:2329-2355` | IAT_INFO kopyalama + DLL/IMPORT_INFO çözümleme | `src/unpack/import.cpp` (Y17), `okv.cpp`, `idata.cpp` (ampirik zincir) | **KISMİ** | G1: şema doğrulaması ampirik zincire bağlanır |
| 6 | `runtime/loader.cc:2378-2423` | RELOCATION_INFO (IRELATIVE/PC32) | yok | **BOŞLUK** | G1 kapsamında |
| 7 | `runtime/loader.cc:1910-1940` | loader CRC + CRCValueCryptor | `integrity.cpp` KozCRC (farklı katman: disk-CRC, ROL7) | **KISMİ** | G2: loader-CRC katmanı ayrı bulgu sınıfı |
| 8 | `runtime/core.cc:168-262` | ExportedIsValidImageCRC + image CRC tablosu | yok (statik taraf) | **BOŞLUK** | G2: image-CRC tablo analizcisi |
| 9 | `runtime/core.cc:264-400` + `loader.cc:2463-2648` | Anti-VM (CPUID/Hyper-V/DMI/vendor/Sandboxie) | `knowledge/anti_vm.yaml` (kampanya: 5 bacak, kalkan tarafı) | **KISMİ** | **G3: anti-VM statik analizcisi** (binary'de bulgu üretir, kanıtlı) |
| 10 | `runtime/core.cc:402-914` + `loader.cc:1742-1907,2425-2462` | Anti-debug (PEB/TracerPid/P_TRACED/DR/kernel) | `knowledge/anti_debug.yaml` (13 kontrol — kampanya) | **KISMİ** | **G4: anti-debug statik analizcisi** |
| 11 | `runtime/common.h:36-55` | 5+1 koruma mesajı sabiti | `anti_debug.yaml` içinde 2/5 metin | **BOŞLUK** | **G5: mesaj sınıflandırıcısı** (5 sınıf + sorgu API'si ilişkisi) |
| 12 | `core/files.cc:634-650` | SDK işaretleyici tablosu (Begin*/End/Is*/DecryptString/FreeString + ioLockToKey) | `string_sifre.cpp` (farklı alan: .data içi şifre) | **BOŞLUK** | **G6: SDK işaretleyici/protected-function tespiti** |
| 13 | `core/files.h:308-313` | CompilationType: Virtualization/Mutation/Ultra/None | **kavram ağaçta yok** | **BOŞLUK** | **G7: koruma türü sınıflandırması** |
| 14 | `core/intel.cc:18436-18453` | Mutation→native · Virtualization→VM · **Ultra→Mutate+CompileToVM** | yok | **BOŞLUK** | G7: Ultra = bileşik hipotez kuralı |
| 15 | `VMProtect/function_dialog.cc:85-92` | UI derleme türleri + LockToSerialNumber | yok | **BOŞLUK** (bilgi) | G7 bilgi tabanına işlendi (kaynak_harita.yaml) |
| 16 | `runtime/string_manager.cc:16-105` | STRING_DIRECTORY/entry/VirtualString ömrü | `src/unpack/string_sifre.cpp` (kampanya: SING .data çözümü — farklı alt-sistem) | **FARKLI ALAN** | çapraz-ref yeterli; runtime string table ayrı iş (Faz-7) |
| 17 | `runtime/common.h:206+` FACE_* alanları | loader seçenek bitleri düzeni | yok | **BOŞLUK** | G3/G4 bulgularında seçenek-bit kanıtı olarak kullanılır |
| 18 | `core/pefile.cc:4560-5302` | Protector çıktı/layout üretimi | `src/pe/pe32.cpp` + `bolum.cpp` (analiz tarafı karşılığı) | **KARŞILANIYOR (ters yön)** | üretici kod kopyalanmaz |
| 19 | 3.8+ UI gözlemi (kullanıcı) | VM Default/Compact · Instances 1-10 · Complexity % | yok | **BOŞLUK (profil)** | G8: `profil_38_gozeleme` alanı — unverified etiketiyle (kaynak_harita.yaml'da hazır) |

## Uygulama sırası (kanıtlanmış boşluk → tek ağaca entegrasyon)

1. **G1 loader-meta ayrıştırıcısı** — `runtime/loader.h` şemasıyla sınırları denetlenen okuma: PACKER/SECTION/IAT/DLL+IMPORT/FIXUP/RELOCATION/CRC_INFO tabloları; her kayıt RVA↔dosya-ofset doğrulamalı; çıktı JSON + bulgu. (Rakip-AI'nın 1 numaralı önerisi; ampirik lzma/bolum/import zincirini şemaya bağlar.)
2. **G5 mesaj sınıflandırıcısı** — 5+1 mesajın ANSI/wide taraması + `VMProtectIs*` sorgu API'si çağrı yeri ilişkisi.
3. **G6 SDK işaretleyici tespiti** — Begin*/End çiftleri, LockByKey varyantları; protected-function bölge adayları.
4. **G7 koruma türü sınıflandırması** — Virtualization/Mutation/Ultra ayrımı; Ultra = aynı bölgede mutation+VM bileşik kanıtı hipotezi.
5. **G3 anti-VM statik analizcisi** — kaynak profilli yöntem ailesi taraması (CPUID sabitleri, vendor dizeleri, Sandboxie, DMI yolları), her bulgu yöntem-ailesi+kanıt+yanlış-pozitif notuyla.
6. **G4 anti-debug statik analizcisi** — 13 kontrol haritasının statik izleri (import/metadata/DR erişim desenleri), user/kernel/exception sınıfları.
7. **G2 image/loader-CRC analizcisi** — CRC_INFO tablo taraması + kayıt-aralığı CRC hesabı + Δk/KozCRC zinciriyle aynı rapor modeli.
8. **G8 3.8+ profil** — knowledge alanı hazır; gerçek fixture gelene kadar unverified.

Her adım: modül + başlık + birim/entegrasyon testi + knowledge güncellemesi + CLI komutu + commit/push (STATE §5 disiplini).
