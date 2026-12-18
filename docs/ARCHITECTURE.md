# MİMARİ — vmp-suite

Kaynak: FORENSIC_AUDIT/recovery_plan/cpp_architecture.md (denetim çıktısı) —
uygulama bu planın Faz 1-6'sıdır.

## Veri akışı (unpack boru hattı)

```
girdi dosya (salt-okur, sha256 ile kum havuzu açılır)
   │
   ├─ tespit  (S1-S5 imzaları) ── PACKED değilse kapı: dur
   ├─ lzma    (props → PACKER_INFO → FORMAT_RAW akışları)      [liblzma]
   ├─ surum   (profil parmak izi → KB profilleriyle eşleştirme)
   ├─ bolum   (rsz=0 bölümlerine akış yerleştir → unpacked.exe) [altın kuralı]
   ├─ import  (Mod A düzmetin / Mod B Y17 known-plaintext)
   ├─ oep     (imza adayları + aile-bilinen + sha-anahtarlı 32/32)
   ├─ tohum   (süpürme + kalibre yürüyüş → dispatch-site envanteri) [x86mini]
   ├─ okv     (kayıt dizisi → K önyükleme → referanssız import → FULLUNPACK)
   ├─ idata   (Y467-Y473: .idata inşası + TLS + DD → FULLUNPACK_v3)
   └─ strings (V488 modeli: S ⊕ CYCLE[VA%8])
```

Katı-mod hataları HataRaporu ile (ne/nerede/neden — K8); okv/idata/strings
asla hata üretmez (K13 yumuşak durum raporu).

## Modül bağımlılıkları

- core: miniyaml (kb.py grameri) → KB (zorunlu alan + çapraz doğrulama)
- pe: PE32 (yalnız 32-bit — aile sınıfı)
- vm/x86mini: sıfır-bağımlılık çözücü; uzunluk sınıfı tabloları capstone-skipdata
  hizalı (V469-2) — tohum yürüyüşünün paritesi buna bağlı
- emulator: Unicorn C API (VMP_HAVE_UNICORN=0 → STUB; build hiçbir ortamda kırılmaz)
- runtime: Windows-only hedefler (CMake WIN32 guard'lı)

## Kanıt disiplini

- Her aşama raporuna `kanit` alanı gömülür (Y-no/V-no/Ö-no).
- Regression koşuları tests/vmp_tests.cpp içinde R1-R6 etiketli.
- Knowledge YAML'ları çift-yönlü doğrulanır: yapı (kb_dogrula) + fixture
  ölçümleri (test paketi).
