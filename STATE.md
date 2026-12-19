# STATE — Kaldığın Yerden Eksiksiz Devam Noktası

**Son güncelleme:** 19.12.2026 SSS-Tier oturumu · **Repo:** WorkSpace_2 (tek kanonik C++ ağacı)
**Durum:** SSS-Tier Faz 0+1 + G1 + G5/G6/G7 + G3/G4 TAMAM (96/96 test) · G2 çözüm-API hazır, keşif açık · G8 profil hazır (fixture bekliyor) · Faz-4 livestep shim + Faz-7 hedefleri açık

---

## 1. Bu oturumda bitenler (SSS-Tier — hepsi push'lu)

| Commit | İş | Kanıt |
|---|---|---|
| 3649e2a | **Faz 0 baseline**: HEAD 1d52ca6 bağımsız denetim — build yeşil, 59/59 test, fixture sha256'ları · **Faz 1 kaynak profili**: universalObfusPublicSrc ZIP (d93ef6fa…) doğrulandı, 24 kilit dosya hash'lendi (evidence/source_manifest.json), 19 satırlık SOURCE_TO_CODE_MATRIX (11 karşılanan + 8 boşluk G1-G8), knowledge/kaynak_harita.yaml (KB'ya yüklü, tüm satır aralıkları sed-doğrulanmış) | reports/baseline + reports/matrix |
| d681e52 | **G1 loader-meta**: runtime/loader.h:6-113 şeması (PACKER/SECTION/IAT/DLL+IMPORT/FIXUP/RELOCATION/CRC_INFO) + CRCValueCryptor birebir portu (crypto.h:373-395, ROL7) + crc_tablo_coz (referans-görüntü Hash doğrulaması) + crc_seed_turet. ÖLÇÜM: PACKER MOB@0x22f86c(5) · SING@0x8b8514(5) · IMGUIM@0x26bb5c(8) | 73/73 test |
| c397b55 | **G5+G6+G7 koruma**: 5+1 mesaj sınıflandırıcı (ANSI+UTF-16LE, miniyaml \n normalizasyonu, kampanya runtime-kanıtları bağlı) · 14 SDK işaretleyicisi (tanımlayıcı-sınırlı tarama, ct/lock_to_key) · CompilationType modeli (Ultra=Mutate+CompileToVM) · **menü görünümü** (File/Detection/Additional/Messages/Functions/VM — 18 satır, SSS §6.2) | 87/87 test |
| 88b9dd9 | **G3+G4 anti_analiz**: KATMANLI analiz — paketli dosyada LZMA çöz → decoded katmanda kanıt sayımı. CPUID/VMXh/vendor-dizge/DR/RDTSC/INT2D aileleri, güven modeli (özgün=medium, vm-akışı=low-gürültü, 0 sayım=bulgu yok). ÖLÇÜM: MOB decoded .text 3 CPUID+2 DR+1 INT2D · VM-akışı 161 CPUID (low) · kampanya sabit siteleri VM-akış bölgesinde (0x3d164a/0x71a33d) | 96/96 test |

**Kritik çapraz-kanıtlar bu oturumda:**
- crypto.cc CalcCRC ↔ vmp_crc32 (R4/R5) — kaynak, kampanya buluşunu bağımsız doğruladı
- CRCValueCryptor (crypto.h) = ROL7 geri-besleme — KozCRC'in (disk-CRC, CrcLayout) kardeşi ama FARKLI katman: image/loader/memory CRC tabloları bu cryptor'ı kullanır
- MOB import dizini GEÇERLİ (RVA 0xbba0d0, 320 bayt) — yan-kanıt üretimi doğru çalışıyor (RVA=0'da üretilir)

## 2. Sonraki oturumun İLK İŞLERİ (öncelik sırasıyla)

1. **G2 CRC keşfi (image CRC tablosu)** — crc_tablo_coz API'si hazır (G1). Eksik: tablo KONUMU + seed. Yöntem (kaynak-temelli, brute-force DEĞİL):
   a. Tablo decoded akışların içinde (loader, CRC tablosunu görüntüden okur — core.cc:172
      `image_base + crc_data.Table`). MOB decoded akışlarında 12-bayt kayıt dizileri tara.
   b. Seed geri-kazanımı: crc_seed_turet(sakli[0], aday_Address) — adaylar altın görüntünün
      bölüm başlangıç RVA'ları (CRC kayıtları tipik olarak bölüm aralıklarını kapsar).
   c. Doğrulama: kayıt Hash == vmp_crc32(altın_görüntü[Address..Address+Size]) — 32-bit
      tam eşleşme seed'i kanıtlar.
   d. Bulunursa: loader_crc_info + memory_crc katmanları aynı seed zinciriyle denenir.
2. **Faz-4 livestep shim** (önceki oturumun 1. maddesi — aynen geçerli):
   `src/emulator/livestep.cpp`'de 0x400000 bölgesine minihost-ret sayfaları
   (V493 el-sıkışma 0x042bb869) + import sahte dönüşleri (legacy/python/vmp394/emulatu.py
   şablonu). Hedef: MOB Δk=0x8a231d78 REGPATCH koşusu, 200M bütçe, EBX
   0xf3faa6e0→0x79d9bb98, "File corrupted" HİÇ (V493 k4'ün C++ tekrarı).
3. **KozCRC tam tablo çözümü** (önceki 2. madde): 0x4236ed tablosunun kayıt-alan
   yerleşimi + ROL7 zincir yazım yönü. Elinde: V524/V525 çifti + δ-rotasyon + vmp_crc32.
4. **OKV 262→266** (önceki 3. madde) · **Tohum 824→825** (4.) · **İDATA 186/168 eşiği** (5.)
5. **G8 3.8+ profil**: knowledge alanı hazır; gerçek 3.8+ fixture gelene kadar unverified.

## 3. Bilinen sapmalar (dürüst tablo — güncel)

| Konu | C++ | Python/Referans | Not |
|---|---|---|---|
| OKV import girdisi | 262 | 266 | K-kuyruk uzatma farkı |
| Tohum site (IMGUIM) | 824 | 825 | kenar durumu |
| Tohum site (MOB) | 2970 | 2970 | BİREBİR ✓ |
| İDATA yuva/isim | 186/164 | 168/168 | kümeleme eşiği |
| loader-meta SECTION/IAT/FIXUP/RELOC tabloları | bulunamadı (şema-tarama) | — | tablolar VM-derlenmiş loader blob'un içinde olabilir — G2 keşfiyle birlikte tekrar denenmeli |
| image-CRC tablosu + seed | API hazır, keşif açık | — | madde 2.1 |
| SING 657KB şifreli blok | açık | açık | Faz-7 |
| VMware backdoor (.vmx) | reçete hazır | kullanıcı işlemi | repoya işlenemez |

## 4. Ortam notları (bu sandbox'ta)

- Derleme: `export PATH="$HOME/.local/bin:$PATH"; cmake -B build -DCMAKE_BUILD_TYPE=Release -DUNICORN_HINT=/home/z/my-project/work/deps/unicorn-install && cmake --build build -j2`
- Test: `cd build && LD_LIBRARY_PATH=/home/z/my-project/work/deps/unicorn-install/lib ./vmp_tests ..` (96 test)
- Kaynak arşivi: /home/z/my-project/work/obfus_src/universalObfusPublicSrc (d93ef6fa…)
- Ölçüm probları: /home/z/my-project/scripts/probe_*.cpp (derleme: g++ -std=c++20 -Iinclude -I. … build/libvmp_core.a)
- Kimlik bilgisi: GitHub PAT `.gh-creds` (credential.helper=store, küresel ayarlı) — SOHBETE YAZMA
- Ders (bu oturum): `git add -A` ÖNCE `pwd` doğrula — dış repo kazara commit edildi, reset'le geri alındı; dış .gitignore'a work/ eklendi

## 5. Push disiplini

Her mantıklı adım sonrası commit + push. Commit mesajı: ne + kanıt (test sayısı).
Uzun koşulardan ÖNCE push et. Kullanıcı talimatı: DURMAK YOK — oturum bitmeden
STATE.md'yi güncelle ve push'la.

## 6. Yeni CLI yüzeyi (bu oturumda)

```
vmp_tool loader-meta <dosya>    # G1: şema tabloları (kaynak profili)
vmp_tool koruma <dosya>         # G5-G7: mesaj/SDK/ct + menü görünümü
vmp_tool anti-analiz <dosya>    # G3-G4: katmanlı anti-VM/anti-debug (decoded LZMA)
```

Mevcut: unpack · matris · kozcrc · delta-k · info · livestep-durum · selftest
