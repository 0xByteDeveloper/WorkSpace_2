"""vmp394 — VMProtect 3.9.4 aile tespit + statik unpack aracı.

Katmanlar: tespit (saniyeler) → statik unpack (dakikalar) → [V469] devirt
tohum → [V473] import-koçan envanteri + referanslı IAT geri-yazım →
[V474] referanssız devirt (envanter + stub anatomisi + dinamik isim
kayıtları — Aşama H adım-3 ilk dilim) → [V479] Aşama İDATA: FULLUNPACK
çalıştırılabilirliği — .idata yeniden-inşası + TLS + LoadConfig çerez
düzeltmesi (H4-2c dilim-1, Y467-Y473).
Sıfır dış bağımlılık — yalnız Python stdlib.
"""

SURUM = "0.9.0"
