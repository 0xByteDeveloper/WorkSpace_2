# DERSLER — 270 mesajlık kampanyadan çıkarılan mühendislik dersleri
# (Yontemler.md + FORENSIC_AUDIT/contradictions.md damıtılmış hali — her madde kanıtlı)

## Katman dersleri (VMP 3.5.1/3.9.4)

1. **PACK katmanı %100 çözülebilir (statik)**: props 5d 00 00 00 01 → PACKER_INFO
   `<Src(RVA)><Dst>` → FORMAT_RAW LZMA1 (dict 1<<24, lc3 lp0 pb2). Akışlar ham
   ofsette okunur; RVA-uzayı görüntüsünden okuma sessizce sıfır döndürür (V335).
2. **Malzemeleştirme kuralı (V468-0d)**: rsz=len(akış) 0x200 hizalı · ham uçtan
   sıralı append · EP DOKUNULMAZ · kabul = sha256 altınla birebir. Packed→altın
   dönüşümde YALNIZCA 8 alan değişir (4 bölümün SizeOfRawData+PointerToRawData).
3. **OEP dword'u packed dosyada YOK** (ne VA ne RVA biçiminde) — imza taraması
   zorunlu: DllMain prolog (2 varyant 6d/7d) veya EXE CRT kuyruk-zinciri
   (e8?? e9?? cccc). Aday çoksa insan onayı (B6) — yanlış EP yazımı engellenir.
4. **Verdict anatomisi**: cmp bayrağı aldatmacadır; gerçek karar `add ebp,ecx`
   (VIP ilerlemesi). Anahtar evrimi `xor ebx,R` mutasyon boru hattıyla
   dosya-başına değişir → Δk dosyaya özgüdür, transfer edilemez.
5. **Y17 import şifresi**: `enc[i] = pt[i] ^ uint8(rotl32(key,i)+i)`; 4-dilim
   saldırı ≥25 bayt bilinen metin ister; kısa kayıtlarda key[1] yapısal olarak
   belirsiz → 3-dilim + brute + zincir-filtre (≥3 ardışık geçerli kayıt).
6. **OKV (import koruması açık profil)**: kayıt dizisi 12-bayt üçlüler
   [dw1:dll-grup][dw2:isim-blob][T:VM-işaret]; isim = blob ⊕ K(i) konumsal
   akış; K referanssız çıkarılır (≥2-farklı-isim × ≥2-farklı-blob çapraz
   desteği + çapa-oylaması + istatistiksel kuyruk). K[0..32] kanıtlı; kuyruk
   sözlük-oylamasıyla düzeltilir (Y467).
7. **CRC = reflected CRC32, init=0, xorout=~0** (zlib'den yalnız init farkı) —
   KozCRC çapraz-kanıtı: ORIGINAL loader kayıt#0 → 0x00946bfb.
8. **Bütünlük yaması yaparken tablo yeniden kodlanır** (V525): içerik yamala
   → CRC yeniden hesapla → ROL7 sarmal zinciri yeniden yaz → ileri-yürüyüş
   doğrula (4/4). "Header'a dokunma" dersi kodlanmıştır (kozcrc modülü).
9. **Anti-VM 5 bacak**: CPUID (2 sabit site) · disk-CRC · firmware (GSFT) ·
   registry/NQSI · VMware backdoor 0x5658. İlk 4'ü kalkanla çözülür; backdoor
   konuk-içi öldürülemez → `.vmx monitor_control.restrict_backdoor="TRUE"`.
10. **Ortam-bağımlı başarı sessizce ölür**: tezgah "geçti" kanıtı yanıltıcı
    olabilir (wine stub'ları gerçek VM'de yakalanıyor — V525 dersi). Her ortam
    değişiminde R2-R6 yeniden koşulur.

## Süreç dersleri (neden dağıldı)

11. Her tur yeni klasör + yeni rapor = sürüm parçalanması (262 rapor, 72 birebir
    kopya, 2 saat ömürlü TEK_PROJE). Çare: tek ağaç + dublikat CI'sı.
12. %100 iddiaları alt-katman yüzdesiydi (PACK %100 = genel çözümün ~%20'si).
    Çare: bileşen yüzdesi yanında ZORUNLU toplam skor.
13. GitHub'a push edilmeyen üretim = kayıp (V481-V529 yalnızca sandbox'ta yaşadı).
    Çare: push disiplini + uzun koşudan önce push.
14. Kayıp betikler kanıt sabitleriyle diriltilir: koz_crc_kesif.py kayboldu ama
    V524/V525 çifti + rapor sabitleri + vmp_crc32 ile bağımsız yeniden üretim
    mümkün oldu (bu repoda örneklendi).
15. A/B/C seviye etiketi olmadan "çözüldü" satırı güvenilmez — her knowledge
    girdisi kanıt zinciri taşır.
