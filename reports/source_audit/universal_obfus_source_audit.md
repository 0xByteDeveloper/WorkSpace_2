# universalObfusPublicSrc Kaynak Denetimi — SSS-Tier Faz 1

**Denetim tarihi:** 2026-12-19 · **ZIP sha256:** `d93ef6faba1d5096c1b9409ef037234b4b99ee29bd4bee003faf4abb33b7a2a4` (rakip-AI beyanıyla birebir)
**Denetçi:** GLM (WorkSpace_2 kanonik ağaç sahibi oturumu) · **Amaç:** SSS-Tier MVP kaynak profili

## 1. Kimlik ve sınır

- Arşiv **571 üye / 525 normal dosya**; third-party 224, birinci taraf 301 dosya — rakip-AI envanteriyle uyumlu.
- `KAYNAK_OKUBENI.txt` ağacı "VMProtect 3.5.1 temizlenmiş kaynak" olarak tanımlar; `core/version.h` ürün sürümü `1.0.0.0` — bunlar aynı ölçek değildir (teyit edildi).
- `_YAMALAR/yamalar.diff` mevcut → ağaç upstream-özdeş kabul edilmez; trial/HWID davranış değişikliği `YAMA_NOTLARI.md`'de beyan ediliyor (kullanım kapsamı denetiminde dikkate alınmalı).
- Ayrı `LICENSE/COPYING/NOTICE` dosyası **yok** — bu ağaçtan koda kopyalama yapılmaz; yalnızca şema/davranış referansı kullanılır (WorkSpace_2 disiplini zaten birebir-port yapmıyor, şema eşleştiriyor).
- `core/*.dll.inc` (~73MB) ve build/test klasörlerinin bir bölümü **kullanıcı tarafından boyut için bilerek temizlendi** — kaynak algoritmalarının incelenmesini engellemez, upstream derlemeyi engeller (kabul).

## 2. Doğrulanan satır referansları (hepsi sed ile tek tek açıldı)

| Kaynak | İçerik | Sonuç |
|---|---|---|
| `core/files.h:308-313` | ctVirtualization/ctMutation/ctUltra/ctNone=0xFF | ✅ birebir |
| `core/core.h:6-31` | ProjectOption bitleri (cpPack…cpLoaderCRC) | ✅ birebir |
| `core/files.cc:634-650` | GetSDKInfo: 14 SDK işlevi + ioLockToKey | ✅ birebir |
| `core/intel.cc:18436-18453` | Compile akışı: Ultra = Mutate+CompileToVM | ✅ birebir |
| `VMProtect/function_dialog.cc:85-92` | UI türleri + LockToSerialNumber | ✅ birebir |
| `runtime/common.h:36-55` | 5+1 mesaj sabiti (Debugger/VM/Corrupted/Serial/HWID/Unregistered) | ✅ birebir |
| `runtime/loader.h:6-80` | 9 loader veri yapısı (CRC/FILE_CRC/SECTION/PACKER/IAT/DLL/IMPORT/FIXUP/RELOCATION_INFO) | ✅ birebir |
| `runtime/loader.cc:840-855` | LoaderProcessFixups | ✅ birebir |
| `runtime/loader.cc:1910-1916` | loader CRC + CRCValueCryptor | ✅ birebir |
| `runtime/loader.cc:2286-2310` | PACKER_INFO + LzmaDecodeProperties/LzmaDecode | ✅ birebir |
| `runtime/loader.cc:2329-2345` | IAT __movsb + DLL/IMPORT çözümleme | ✅ birebir |
| `runtime/loader.cc:2378-2390` | RELOCATION_INFO (IRELATIVE/PC32) | ✅ birebir |
| `runtime/core.cc:168-180` | ExportedIsValidImageCRC + CRCData | ✅ birebir |
| `runtime/core.cc:264-272` | ExportedIsVirtualMachinePresent (CPUID) | ✅ birebir |
| `runtime/core.cc:402-410` | ExportedIsDebuggerPresent (is_patch_detected / /proc/self/status) | ✅ birebir |
| `runtime/crypto.cc:1070-1086` | CalcCRC: init=0 · tablo · ~crc dönüşü | ✅ birebir |
| `runtime/string_manager.cc:16-40` | ExportedDecryptString/FreeString + STRING_DIRECTORY | ✅ birebir |

**Sonuç:** Rakip-AI'nın rehberindeki satır referanslarının tamamı doğru çıktı. Rehberler veri olarak güvenle kullanılabilir.

## 3. WorkSpace_2 ile çapraz doğrulama (en değerli bulgu)

`runtime/crypto.cc` **CalcCRC** = reflected CRC32, init=0, xorout=~0.
WorkSpace_2 `src/unpack/integrity.cpp` **vmp_crc32** = aynı parametreler — V525 kampanyasında ampirik olarak çözülmüş ve R4/R5 regression testleriyle kanıtlanmıştı.
**Kaynak bu bulguyu bağımsız olarak doğrulamaktadır:** kampanya-ampirik çözüm ↔ protector kaynak algoritması eşleşmesi kuruldu. Bu, SSS-Tier "kaynak profili + kanıt" modelinin ilk somut örneklesmesidir.

Benzer eşleşme: `runtime/loader.cc:2286-2310` PACKER_INFO döngüsü ↔ `src/unpack/lzma.cpp` FORMAT_RAW decode zinciri (R2/R3 bayt-özdeş altın unpackler).

## 4. Kullanım sınırı (SSS-Tier §0.2 ile uyum)

Bu kaynak bir **protector** üreticisidir; WorkSpace_2 analiz aracıdır. Kaynaktan:
- ✅ şema bilgisi (loader.h yapıları), yöntem aileleri (anti-VM/anti-debug/CRC), sabitler (mesaj metinleri, SDK adları, seçenek bitleri) → profil/detektör olarak kullanılır.
- ❌ kod kopyalanmaz, `core/intel.cc` gibi üretici motorları taşınmaz, lisans/HWID/aktivasyon atlatma çıktısı üretilmez (§0.2).

## 5. Çıktılar

- `evidence/source_manifest.json` — ZIP kimliği + 24 kilit dosyanın sha256'sı
- `knowledge/kaynak_harita.yaml` — KB'ya yüklenebilir doğrulanmış kaynak haritası
- `reports/matrix/SOURCE_TO_CODE_MATRIX.md` — 19 satırlık eşleştirme matrisi + 8 boşluk (G1-G8)
