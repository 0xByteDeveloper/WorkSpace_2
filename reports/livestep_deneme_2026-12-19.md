# Livestep Deney Kaydı — 19.12.2026

Motor mekaniği kanıtı (MOB = metin2-mobware-v3.dll packed):

| Deneme | Ayar | Sonuç |
|---|---|---|
| 1 | EP'den 2M bütçe, yumuşak bellek yok | 87.029 talimat · UC_ERR_READ_UNMAPPED (shim'siz API erişimi) |
| 2 | + yumuşak sayfa modu | ~111K talimat · null-okuma 0x0 (null-yakını gerçek hata) |
| 3 | + null_sayfa_ac (deterministik LCG dolgu) | **168.579 talimat · doğal son** — API-null üzerinden ret→0 |

Sonuç: motor zinciri (görüntü kurulumu → kod-hook → EBX izleme → yumuşak bellek →
REGPATCH penceresi) çalışıyor. V493 k4 (128M talimat) tekrarı için eksik halka:
**shim katmanı** — 0x400000 minihost-ret bölgesi + sahte API dönüşleri
(Python şablonu: legacy/python/vmp394/emulatu.py 'sahte shim değerleri').
