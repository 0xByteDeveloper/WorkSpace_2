#!/bin/bash
# fetch_fixtures.sh — reposeninicin'dan regresyon fixture'larını çeker + sha256 doğrular
# Kaynak: knowledge/samples.yaml (V468/V471/V473 ölçümlü parmak izleri)
set -e
KOK="$(cd "$(dirname "$0")/.." && pwd)"
FX="$KOK/tests/fixtures"
mkdir -p "$FX"
BASE="https://raw.githubusercontent.com/0xByteDeveloper/reposeninicin/main"

cek() {  # cek <repo-yolu> <yerel-ad> <beklenen-sha256>
    local yol="$1" ad="$2" sha="$3"
    if [ -f "$FX/$ad" ]; then
        echo "  ✓ $ad (zaten var)"
        return 0
    fi
    echo "  ↓ $ad …"
    curl -sL --max-time 600 "$BASE/$yol" -o "$FX/$ad"
    local gercek
    gercek=$(sha256sum "$FX/$ad" | cut -d' ' -f1)
    if [ "$gercek" != "$sha" ]; then
        echo "    UYARI: sha uyuşmadı ($gercek) — dosya silindi"
        rm -f "$FX/$ad"
        return 1
    fi
    echo "    ✓ sha doğrulandı"
}

echo "fixture çekimi (reposeninicin):"
cek "work/binaries/metin2-mobware-v3.dll" "metin2-mobware-v3.dll" "60e54e0bdec01c4f58fefd56a462a72b6b50e79ecdc7f3c6f5280fca77e1aadd" || true
cek "work/binaries/Singularity_final.dll" "Singularity_final.dll" "b978bcb6d8760106c5f2ff3bfedb555801a8a14d5cb310ad7a3a281959ace050" || true
cek "work/binaries/Singularity.vmp.dll" "Singularity.vmp.dll" "ec54b642cbf5d166210a8523df3b902750f23bb60ad27ab99e3a49f352dc8832" || true
cek "work/vmpliproje/ImguimDemo.vmp.exe" "ImguimDemo.vmp.exe" "3338c473bc26c066e88c3e9ece938d360a8784ee20639ad013f29e16708e04f7" || true
cek "work/vmpliproje/ImguimDemo.exe" "ImguimDemo.exe" "042d0aff7b6fc5d814e9777ff15646e714159d37a3b44ae2d8db549b108ac56f" || true

# altın (UNPACKED) referansları — yerel kurtarılmış kopyalardan
KAYNAK=/home/z/my-project/work/sandbox_recovered/download
if [ -f "$KAYNAK/metin2-mobware-v3.dll.UNPACKED.dll" ]; then
    cp -n "$KAYNAK/metin2-mobware-v3.dll.UNPACKED.dll" "$FX/" && echo "  ✓ MOB altın (kurtarıldı)"
fi
if [ -f "$KAYNAK/metin2-mobware-v3-loader.V524.exe" ]; then
    cp -n "$KAYNAK/metin2-mobware-v3-loader.V524.exe" "$FX/" && echo "  ✓ loader V524 (KozCRC negatif)"
    cp -n "$KAYNAK/metin2-mobware-v3-loader.V525.exe" "$FX/" && echo "  ✓ loader V525 (KozCRC pozitif)"
fi

echo "durum:"
ls -la "$FX" | tail -n +2
