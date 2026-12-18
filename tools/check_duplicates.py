#!/usr/bin/env python3
"""check_duplicates.py — tek-kanonik-ağaç CI denetimi (kural 1).

Aynı içeriğe (sha256) sahip ikinci kaynak dosya yasak: legacy/ arşivi hariç,
src/ + tests/ + tools/ altında içerik-dublikarı arar. Çıkış 1 = dublikat var.
"""
import hashlib
import sys
from pathlib import Path

KOK = Path(__file__).resolve().parent.parent
HARIC = {"legacy", "tests/fixtures", "build", ".git", "reports", "knowledge"}

def tarama():
    dublikat = []
    gorulen = {}
    for yol in sorted(KOK.rglob("*")):
        if not yol.is_file():
            continue
        rel = yol.relative_to(KOK)
        if any(str(rel).startswith(h) for h in HARIC):
            continue
        if yol.suffix not in {".cpp", ".hpp", ".h", ".c", ".py", ".sh", ".md",
                              ".yaml", ".txt", ".json", ".cmake"}:
            continue
        h = hashlib.sha256(yol.read_bytes()).hexdigest()
        if h in gorulen:
            dublikat.append((str(gorulen[h]), str(rel)))
        else:
            gorulen[h] = rel
    return dublikat

if __name__ == "__main__":
    d = tarama()
    if d:
        print("DUBLIKAT KAYNAK DOSYA (kural 1 ihlali):")
        for a, b in d:
            print(f"  {a} == {b}")
        sys.exit(1)
    print("dublikat yok — tek kanonik ağaç ✓")
