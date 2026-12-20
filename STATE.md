# STATE — Kaldığın Yerden Eksiksiz Devam Noktası

**Son güncelleme:** 20.12.2026 · GOD SSS-TIER oturumu (Tier-0 → A → S → SSS → GOD SSS TAMAM) · **Repo:** WorkSpace_2 (tek kanonik C++ ağacı)
**Durum:** rakip-AI ULTIMATE ROADMAP'inin 5 kademesi de tamamlandı · **404/404 test** · vmp_tool: analyze/lift/verify/unpack/referanssiz-devirt/fonksiyon/matris/kozcrc/delta-k/loader-meta/info/livestep-durum/selftest

---

## TIER YOLCULUĞU (749f625 B+ → GOD SSS)

| Commit | Tier | İş | Test |
|---|---|---|---|
| e68504c | **Tier-0** | 3 kritik hata: NumberOfRvaAndSizes=16 · opt+28→goruntu_tabani64 · Compilation Types↔FunctionAnalyzer | 236/236 |
| 3cc33d8 | **TIER-A** | vmp_profiler (KozDbg motor desenleri 3.3.1-3.12.0: Clustered/Scattered/Api + range-decoder + WOW64 + TF-tuzağı + TitanHide + DbgUiRemoteBreakin; KozVM CPUID store-slice + 8-vendor firmware) · SabitYigin/ConstantStack (Zydis yapılandırılmış operandlar; kısmi yazmaç, alias, tam bayrak modeli, opaque predicate) · CrcLayout (PE-çapalı dinamik keşif + GF(2) geri-yürüyüş + awaitingImage) · NativeCrc (maskeli tablo + x86/x64 döngü kanıtı) · StartupLayout (katı TLS) · disasm op[2] (boyut BİT cinsinden — hata düzeltildi) · CLI analyze sürüm profili | 300/300 |
| 6180175 | **TIER-S 1/2** | find_v39 şifreli PACKER_INFO (ROL32 anahtar, LZMA sondası) + çoklu props (stok 64MB + dosya-içi 5D) · x64 OEP motoru (scrt_seh64/dll_crt64/stub64 skorlama + jmp-zinciri) · LiveStep x64 (GS-TEB, Ldr64 5 modül, ApiSetMap v6 sentetik, SYSCALL/CPUID/RDTSC kancaları, x64 fastcall shim, 8-bayt IAT) | 338/338 |
| f5e681b | **TIER-S 2/2** | find_xfers (CFG kökleri EP/export/.pdata/TLS + örtüşme reddi + doğrusal yedek) · StubEmulator (Unicorn write-rollback 768 sınır; VM-çıkış kancasıyla k_vm_call/k_vm_jmp sınıflama) · referanssız .iat inşası + FF15/FF25/8B yama · strip-vmp | 363/363 |
| (bu) | **TIER-SSS** | BijectiveChain (XOR/ADD/SUB/ROL/ROR/INC/DEC/NOT/NEG/BSWAP/IMUL_ODD; Newton mod-ters 2^k — Öklid 2^64 taşma düzeltmesi; otomatik f⁻¹ + vektör doğrulama) · evrensel string motoru (otomatik CYCLE keşfi P∈{4,8,16,32} null-faz analizi; STRING_DIRECTORY XOR-şema tarayıcı + bindirme-yasak kiremit kanıtı) · MutationCleaner (junk/dead-store/opaque/jump-threading/MBA — 5-tur sabit nokta) | 386/386 |
| (bu) | **TIER-GOD-SSS** | vm_lifter (scan_vmenters: pushfq/push-imm/push-reg + call/jmp→VM; VIP/VSP sezgisi; handler_lifetle semantik kurallarla V_* IR; VirtualCFG çift-hedef; vasm/Pseudo-C/vip_trace/cfg.json) · VerificationEngine (--verify: yapısal PE+IAT+TLS doğrulama + LiveStep OEP koşusu ölçümü + dürüst duruş tanısı) · CLI lift/verify · IMGUIM canlı: 291 vmenter (181 VIP-kanıtlı) | **404/404** |

**Kabul kapıları:** Tier-A %100 ✓ · Tier-S (find_v39 sentetik paket + x64 LiveStep + xfers/stub/.iat sentetik zincir) ✓ · Tier-SSS (BijectiveChain ters-uyuşma + otomatik CYCLE P=8/16 + STRING_DIRECTORY + mutation temizleme) ✓ · Tier-GOD-SSS (vmenter keşfi + IR lifting + CFG üretimi + kapalı döngü verify) ✓

## Kritik dersler (bu oturum)

1. **Zydis `operand.size` BİT cinsindendir** — bayt sanmak tüm operand-genişliği kontrollerini sessizce bozar (Tier-A'nın en derin bug'ı).
2. **std::array<string,N> satır başları**: kısa satırlar başlatılmamış (nullptr) kalır → çökme; satır sonlarına boş dizgi ekle.
3. **KONTROL makrosu vararg değildir** — ekstra argüman %d'ye düşer (UB).
4. **SIB kodlama**: [ecx*4+disp32] → SIB=0x8D (0x86 = [esi+eax*4]).
5. **x64 kayıt aileleri (rax..rsp)** aile tablosuna kök olarak girmezse zincir sessizce boşa düşer.
6. **Unicorn bellek haritaları çakışırsa** uc_mem_map sessizce başarısız olur — bölge seçiminde sayfa aralıklarını denetle (ApiSetMap dersi).
7. **Newton mod-ters** Öklid'den üstündür: 2^64 modülüsünde int64 taşması yok.
8. **LZMA1 raw encoder** tam seçenek ister (lzma_lzma_preset + dict override); decoder kısmi seçenekle çalışır.
9. **mov [moffs64], rax (A3)** x64'te 8-bayt moffs ister — SIB disp32 formunu kullan.
10. **push tek görünür operandı op[0]'da taşır** (op[1]'te değil).

## CLI yüzeyi (güncel — GOD SSS)

```
vmp_tool analyze <dosya> [--cikti-dizin out]   # katman + koruma + anti-analiz + SÜRÜM PROFİLİ + startup/TLS
vmp_tool lift <dosya> [--max-ops N]            # vmenter keşfi + semantik IR + .vasm/_native.c/_vip_trace/_cfg.json
vmp_tool verify <dosya> [--butce N]            # kapalı döngü: yapısal + LiveStep OEP koşusu (dürüst karar)
vmp_tool unpack <dosya> [--stage ...] [--referans ...] [--oep-duzurt]
vmp_tool referanssiz-devirt | fonksiyon | matris | kozcrc | delta-k | loader-meta | koruma | anti-analiz | info | livestep-durum | selftest
```


## TIER-0 + TIER-A (bu oturum — commit e68504c → sonraki)

| Commit | İş | Kanıt |
|---|---|---|
| e68504c | **Tier-0**: livestep NumberOfRvaAndSizes=16 (opt+92); idata/devirt elle opt+28 → merkezi goruntu_tabani64; koruma Compilation Types ↔ FunctionAnalyzer bağlama | 236/236 |
| (bu oturum) | **TIER-A · vmp_profiler**: KozDbg motor parmak izleri (ClusteredSyscalls 3.6 ≥4-site ±0x400 · ScatteredSyscalls 3.8+ push/pushfq/call-rel32 devamlılık · Api 3.3.1-3.5.x dürüst çıkarım), range-decoder sayfası (81 F8+ 00 00 00 01 + 0F B6 + C1 /4 08 + jcc), WOW64 gate (EA .. 33 00), TF-tuzağı (9D 0F 31 90), TitanHide UTF-16, DbgUiRemoteBreakin; KozVM CPUID (0F A2) store-slice doğrulayıcı (sub r64,12 + 89 /r [rsp+{12,8,4,0}] 4-çıktı kanıtı — yalancı CPUID elenir), 8-vendor firmware zincir tarayıcısı (QEMU/Oracle/innotek/VirtualBox/Virtual Platform/VMware/Parallels/777777; 3.9.4+/3.10.1 prolog ayrımı) | 300/300 |
| (bu oturum) | **TIER-A · SabitYigin (ConstantStack)**: Zydis yapılandırılmış operandlarla (Talimat.op[2]) temiz-oda port; kısmi yazmaç birleştirme, yığın bayt modeli + alias geçersizleştirme, add/sub/inc/dec/neg/shl/shr/rol/ror bayrak semantiği, mantık-op ZF/SF/CF tam modeli, xor/sub aynı-kayıt→0 kimliği (opaque predicate), jz/jnz/ja/jb/js/jo dal kararları, sabit-kaydırma imzası (sabit_kaydirma_isareti) | 300/300 |
| (bu oturum) | **TIER-A · CrcLayout**: PE-çapalı dinamik CRC tablosu keşfi (sabit RVA/seed YOK): başlık çapası {1,CheckSum-1} / PE32'de {CheckSum+4,SecurityDir}, GF(2) geri-yürüyüş (gf2_rotl7_coz), tüm Disk/Image tabloları (12-bayt sarmal-ROL7-XOR kayıtları), paketli awaitingImage + unpackEndRva; PE32 + PE32+ | 300/300 |
| (bu oturum) | **TIER-A · NativeCrc**: maskeli CRC32 tablosu (table[i]^mask==kanonik[i], 256 giriş) + x86 döngü-içi referans (mov r32,[idx*4+VA]) + x64 lea rip-göreli referans kanıtı; döngü kanıtı: bayt-okuma→xor indeks,durum→and 0xFF→tablo→shr 8→xor→xor mask→jnz + durum-koruma koşulları (SabitYigin bayrak kararlarıyla) | 300/300 |
| (bu oturum) | **TIER-A · StartupLayout**: katı TLS/başlangıç doğrulama (EP yürütülebilirlikte, callback dizisi sonlandırılmış ≤64, callback≠EP, callback yürütülebilir-görüntüde) — PE32+PE32+ | 300/300 |
| (bu oturum) | **disasm.cpp**: Talimat.op[2] yapılandırılmış operandlar (KAYIT/BELLEK/IMM; taban/indeks/ölçek/sapma/RIP-göreli/imm/bitler — Zydis'ten) — DÜZELTME: operand boyutu BİT cinsindendir (önceki *8 hatası) | 300/300 |
| (bu oturum) | **CLI**: `vmp_tool analyze` → [VMP SÜRÜM PROFİLİ] + [STARTUP/TLS DOĞRULAMASI] bölümleri; MOB canlı: ScatteredSyscalls(3.8+) + WOW64-gate 10 konum + TF-tuzağı 2 konum + 158 CPUID (0 slice — x86 hedef, x64 deseni) ölçüldü | 300/300 |

**Tier-A kabul kapısı (rakip-AI kriterleri):** ConstantStack birim testleri (partial reg · alias · opaque jump) ✓ · CrcLayout dinamik PE32/PE32+ keşfi + awaitingImage ✓ · NativeCrcDiscovery masked tablo + döngü kanıtı (x86+x64) ✓ · KozVM 8-vendor firmware + CPUID handler slice ✓ (+ yalancı-CPUID negatifi) · KozDbg 3.6/3.8+/3.10+ ayrımı ✓ · StartupLayout TLS testleri ✓ — **%100**

**Kritik dersler (Tier-A):** (1) Zydis `operand.size` BİT cinsindendir — bayt sanma; (2) SIB base=101(mod00)=tabansız+disp32, base=100(mod00)=ESP tabanlı (test SIB'i 0x8D olmalıydı, 0x86=[esi+eax*4]); (3) x64 register aileleri (rax..rsp) aile tablosuna kök olarak girmezse kanıt zincirleri sessizce boşa düşer; (4) KONTROL makrosu vararg değildir — ekstra argüman %d'ye düşer (UB).


## FAZ 4.5 — ÜÇ-TARAF DENETİM DÜZELTMELERİ (ChatGPT+Gemini birleşik promptu)

| Commit | İş | Kanıt |
|---|---|---|
| (bu oturum) 965eaf5 | **B1.1**: pe32.cpp x64 FileAlignment opt+36 (eski: opt+32=SectionAlignment); koruma/anti_analiz/idata elle opt+96 → merkezi pe.veri_dizini(); anti_analiz/layer_engine/function_analyzer pe.x64→coz64 yolu; coz_tek(bool x64). PE32+ sentetik test başlığı spesifikasyona düzeltildi (eski test bug'ı gizliyordu) | 189/189 |
| (bu oturum) 9ab412b | **B1.2**: referanssiz.cpp derin-imm TAM benzersiz set — 12/193 → **191/193** (IMGUIM canlı; Python V474 175/182 oran-paritesi) | 190/190 |
| (bu oturum, sıradaki) | **B1.3**: livestep __stdcall ret-imm16 (tek mekanizma — hook ESP'ye dokunmaz); GERÇEK MZ/PE + IMAGE_EXPORT_DIRECTORY; PEB→Ldr üçlü dairesel liste (3 modül); IAT bağlama (7 yuva MOB); duruş tanısı (ölçüm-önce: EIP/RVA/son-talimat/ESP/son-api); MOCKED_EMULATION etiketi; x64 dürüst red. **MOB EP: 101831 'doğal son' → 300001 (bütçe) — stdcall stack kayması 101K duruşun ölçülmüş kök nedeni** | 213/213 |
| (bu oturum) 5eae299 | **B2.1**: LayerEngine GERÇEK iş kuyruğu (std::deque; sha256 dedup + derinlik/512-düğüm sınırı; çözülen katmanda YENİDEN analiz: anti-analiz 537 bulgu + 2 iç string tablosu MOB; iç içe LZMA; FunctionAnalyzer); 'encrypted-or-compressed (unresolved)' dürüst etiketi; boru.cpp [KATMAN] aşaması + katman_grafigi.json. GİZLİ BUG: ifadede json() çift çağrısı → iki geçici → begin/end farklı tampon → length_error (boru.cpp + main.cpp). native-code hipotezine entropi koşulu (rastgele bayt FP'si) | 220/220 |
| (bu oturum) a1b19cd | **B2.2**: FunctionAnalyzer — e8_set döngü dışı; x64 .pdata kesin sınır; ret/dolgu sınır doğrulaması + belirsiz_sinir bayrağı (MOB 3472 fonksiyonda 1285); sabit-dallanma adayı (xor/sub r,r + jcc); çağrı grafiği (MOB 18021 kenar); disasm Talimat.mnemonik dolduruldu; koruma menüsü 5 kanonik durum + Function Inventory satırı (menü↔analiz bağlantısı kapandı) | 235/235 |
| (bu oturum) | **B2.3**: anti_analiz — her bulgu 'doğrusal süpürme (CFG erişilebilirliği doğrulanmadı)' notu taşır; TEKİL CPUID → medium/informational (≥2 veya VM-akışı → high) | 235/235 |

## BÖLÜM 2.4 — ölçüm farkları kök-neden analizi (dürüst tablo — otomatik tamamlandı SAYILMAZ)

| Ölçüm | C++ (bugün, kanıtlı) | Kampanya referansı | Durum / kök-neden |
|---|---|---|---|
| Tohum dispatch site (IMGUIM .Okv) | **824** (ölçüldü; KB karşılaştırması zaten raporda: sapma %−0.1, bant içi) | 825 (imzalar_v2.yaml okv) | AÇIK — 1 site. Tarama desen-sınıfına bağlı aday kümesi farkı adayı; kampanya ölçümü yeniden üretilemiyor (legacy Python DONDURULMUŞ — izleme modülü eksik, koşulamaz). Sapma %0.12 → pratik etkisiz; kapatma yeni bir fixture-ölçümü gerektirir |
| OKV referanssız import (IMGUIM) | **262** (okv.yaml `referanssiz_import_girdisi: 262` — C++ ölçümü KB'ye işli) | 266 (Python V477 kampanyası) | AÇIK — 4 girdi. Kök-neden hipotezi: Python aday kümesi doğrulama filtresinden geçmeyen 4 girdiyi de sayıyordu (yinelenen T / aralık dışı). Kanıtlanamaz: V477 çevrimi koşulamaz. 262, C++ doğrulama zincirinin kanıtlı sonucudur |
| IDATA yuva/isim (SING) | **186 yuva / 164 isim** (ölçüldü) | 168/168 (V479) | AÇIK — 18 fazla yuva + 4 eksik isim. Hipotez: yuva taraması penceresi kampanyadan geniş (IAT-dışı yuvaları da sayıyor — 186>168); isim çözümü 4 yuvayı eşleyemiyor (164<168). Düzeltme, pencereyi kampanya ölçümüyle kalibre etmeyi gerektirir — ölçüm kanıtı olmadan daraltma YAPILMADI (veri uydurma riski) |
| derin-imm benzersizlik (IMGUIM) | **191/193** (B1.2 ile KAPANDI) | 175/182 (Python V474) | KAPANDI — TAM sayım tasarımı; oran paritesi 0.99 vs 0.96 |
| GF(2) çözücü | 1000/1000 sentetik (korundu) | — | KORUNDU — gerçek fixture'ta tablo negatifi dürüstçe raporlanıyor (G2) |

**Disiplin:** Bu üç açık fark sub-yüzde ölçüm deltalarıdır; hiçbiri işlevi
engellemez. Kapatma yalnızca (a) kampanya ölçümünün yeniden üretilebilir
olmasıyla ya da (b) yeni bağımsız fixture kanıtıyla yapılır — tahminle sayı
eşleme (veri uydurma) YASAK.

## 1. Bu oturumda bitenler (hepsi push'lu — sırayla)

| Commit | İş | Kanıt |
|---|---|---|
| e1f6ed5 | **FAZ 0**: rakip-AI denetimi doğrulandı + düzeltildi: CMake tests/ koruması; koruma.cpp sıfır-sahte-çıktı menüsü (Debugger/VM '(profil)' sahte pozitifi kaldırıldı — kanıt zincirli; RUNTIME_KANIT artık ÖRNEK-kapsamlı: sha256 ∈ KB kampanya ikilileri); anti_analiz 0F20=CRx opcode hatası (DR=0F21/0F23, CRx ayrı yan-kanıt ailesi); string_sifre DataBolge parametresi (Singularity sabiti başka dosyada yanlış ofset okuyordu) + tablolari_bul OOB/underflow (gizli SEGV — kapı kalkınca ortaya çıktı); boru.cpp 'packed' kapısı kaldırıldı (Pack=No hedefleri paketsiz analiz modunda girer) | 127/127 |
| 3d8b185 | **FAZ 1**: Zydis 4.1 entegrasyonu (src/core/disasm — x86+x64, DR/CR operand-sınıfından, dallanma/hedef, entropi; zydis'siz dürüst geri dönüş); PE32+ (0x20B) kabul + DataDirectory 16-giriş MERKEZİ parse + bolum_icerigi; anti_analiz TALİMAT-DOĞRULAMALI tarama — MOB'da özgün .text'teki eski '1 DR + 2 CRx' TAMAMI operand gürültüsü çıktı (0 talimat), VM-akışında 27 CPUID + 54 DR + 74 CRx + 47 INT2D FP elendi; LayerEngine (katman DAG: PE→bölümler→LZMA akış düğümleri sha+entropi+hipotez, LOADER_METADATA, STRING_POOL, JSON); vmp_tool analyze komutu | 149/149 |
| 732902a | **FAZ 2**: emulatu SADIK portu (x86-32 alt-küme: seyrek sayfa + yazma günlüğü/geri sarma, tam bayrak semantiği, LEKE/taint, BELİRSİZLİK, DalBelirsiz ÇATAL, coklu_yol_izle geri-sarmalı DFS, stub_izle uzlaşım, bellek_gorseli — Ö56 decoy +Y34-35 VIP=RETADDR + H4 çatal + Ö59 uzlaşım testleri); referanssiz modülü (envanter+anatomi+dinamik isim+emulator aşaması) — IMGUIM PARİTE: 437 aday + 18 DLL (Python V474/Ö57 ile BİREBİR); integrity'ye gf2_rotl7_coz + image_crc_tara/kesif — **probe'taki GF(2) çözücüsünde GİZLİ BUG bulundu ve düzeltildi** (0/1000 → 1000/1000 vektör; G2 hep negatif ürettiği için yakalanmamış); vmp_tool referanssiz-devirt | 170/170 |
| a738867 | **FAZ 3**: FunctionAnalyzer (başlangıç keşfi: e8 hedef + 55 8B EC prolog + EP; temel blok/CFG; özellik: VM çağrıları, junk oranı; sınıflandırma native/mutation-aday/virtualization/ultra-aday dürüst etiketlerle; junk_olc: push-pop çifti, mov r,r, xchg r,r, lea r,[r], nop). MOB ölçüm: 3472 fonksiyon · 236 virtualization · 3234 native (regresyon sabitlendi); vmp_tool fonksiyon | 178/178 |
| f520849 | **FAZ 4**: livestep GDT bootstrap (Unicorn FS_BASE DEPRECATED — gerçek GDT+GDTR+FS seçici; KRİTİK: GDTR kurulunca CS/DS/SS seçicileri null kalırsa push SS:ESP UC_ERR_WRITE_UNMAPPED — izole testle kanıtlandı); TEB@0x7ffdf000/PEB@0x7ffdb000; sahte ntdll/kernel32 (MZ + minimal export dizini) + 32 API shim (arena, ProcessCookie=V525, NtRaiseHardError gözcülü...); ARALIKLI hook'lar (shim bölgesi + PEB okuma); EBX uc_reg_read artık talimat başına DEĞİL (performans); MOB EP duman: 101831 talimat doğal son | 185/185 |
| 8129b4a | **Rapor-2 §6.2**: Y17 3-dilim kademesi AKTİF (ölü kodtu) — 4-dilim başarısızsa ≥17B + key[1] brute + zincir filtresi; dürüst not: b1 yalnız i=24..31'de gözlemlenir (test belgeli) | 187/187 |

**Kritik dersler (bu oturum):** (1) rakibin sayısal bulguları doğrulandı AMA testler eski bug'ları kalıcılaştırmıştı — MOB '2 DR' gerçekte 1 DR + 1 CRx'di, özgün .text'te DR hiç yoktu; (2) GF(2) çözücü hiç doğrulanmamıştı (G2 hep negatif) — sentetik pozitif test bug'ı yakaladı; (3) Unicorn GDTR → segment seçicileri açık kurulmalı.

## 2. Sonraki oturumun İLK İŞLERİ (öncelik sırasıyla — Rapor 1 Faz 5 + Rapor 2)

1. **Rapor-2 §6.3 — OKV referanssız e8→IAT kapatma**: referanssız_devirt'in girisler + emulator VIP bulgularını (src/vm/referanssiz.cpp hazır) okv/idata zincirine bağla; `kocan_geri_yaz`'ın `--referans` zorunluluğunu kaldır (e8 site → çözülen API → .idata slotu → ff15/ff25 geri-yazımı). IMGUIM hedefi: 411 doğrulanmış giriş.
2. **Rapor-2 §6.4 — string otomatik CYCLE/S-kutusu**: periyot P∈{4,8,16,32} null-faz optimizasyonu (v481_1_string_tam_cozum.py modeli), dinamik hasat (string çözücü rutini livestep'te koştur → S %100). CYCLE şu an hardcoded SING ölçümü.
3. **Rapor-2 §6.1 — BijectiveChain** (ValueCryptor tersleyici: XOR/ADD/SUB/ROL/ROR/NOT/NEG/INC/DEC/BSWAP/IMUL_ODD modüler ters) + tools/probe_crc_kesif tam gücü (tablo-hash çapası).
4. **Faz 5 — VM envanter/handler semantiği**: tohum siteleri (MOB 2970) + emulatu VIP izleri → handler blokları → VirtualIR sınıflandırma (V_PUSH/V_NAND/V_JMP...). Y73 referansı.
5. **Rapor-2 §6.2 kademe-3 — Y17 2-dilim**: 16-bit aday + Win32/DirectX DLL-API sözlüğü (kısa DLL adları için).
6. **Rapor-2 Faz 9 — PE rebuild + VerificationEngine**: FULLUNPACK yapısal doğrulama + Unicorn'a yükle + OEP koşusu (livestep shim hazır — kalan: PE-loader emülasyon bağlantısı).
7. **Faz-4 devam**: MOB EP koşusu 101K'da 'doğal son' — V493 Δk REGPATCH (200M bütçe, EBX 0xf3faa6e0→0x79d9bb98, "File corrupted" HİÇ) hedefi için VM-section giriş noktası seçimi + uzun koşu.

## 3. Bilinen sapmalar (dürüst tablo — güncel)

| Konu | C++ | Referans | Not |
|---|---|---|---|
| MOB özgün .text DR | **0** (talimat-doğrulanmış) | eski bayt-taraması 2 | eski sayım operand gürültüsüydü — testler düzeltildi |
| OKV import girdisi | 262 | 266 | K-kuyruk uzatma (Rapor-2 §6.3 ile birlikte ele alınmalı) |
| Tohum site (IMGUIM) | 824 | 825 | kenar durumu |
| İDATA yuva/isim | 186/164 | 168/168 | kümeleme eşiği |
| image-CRC tablosu | dürüst negatif (3 fixture) | — | MP-açık fixture bekleniyor; keşif motoru + GF(2) artık KÜTÜPHANEDE ve testli |
| SING 657KB şifreli blok | açık | açık | Rapor-2 §6.5 (KDF/xref çözümü) |
| derin-imm benzersizlik IMGUIM | 12/193 (C++ ölçüm) | 175/182 (V474 python) | FARK AÇIK — x86mini uzunluk paritesi ya da farklı örneklem; sonraki oturumda kök-neden |

## 4. Ortam notları (bu sandbox'ta)

- Derleme: `cmake -B build -DCMAKE_BUILD_TYPE=Release -DUNICORN_HINT=/home/z/my-project/work/deps/unicorn-install -DZYDIS_HINT=/home/z/my-project/work/deps/zydis-install && cmake --build build -j$(nproc)`
- ZYDIS: work/deps/zydis-install (libZydis.a + libZycore.a + include/Zydis + Zycore — v4.1.0; sistem paketi libzydis-dev var ama kurulum izni yok; ayrica zydis'siz geri dönüş derlemesi de doğrulandı)
- Test: `cd build && LD_LIBRARY_PATH=/home/z/my-project/work/deps/unicorn-install/lib ./vmp_tests ..` (**187 test**)
- Kimlik bilgisi: GitHub PAT `.gh-creds` — SOHBETE YAZMA
- Probe dosyaları: /home/z/my-project/scripts/probe_*.cpp (derleme: g++ -std=c++20 -Iinclude -I. ... build/libvmp_core.a)

## 5. Push disiplini

Her mantıklı adım sonrası commit + push (bu oturum: e1f6ed5 → 3d8b185 → 732902a → a738867 → f520849 → 8129b4a). Uzun koşulardan ÖNCE push. DURMAK YOK.

## 6. CLI yüzeyi (güncel)

```
vmp_tool unpack <dosya> [--stage ...] [--referans ...] [--oep-duzurt]
vmp_tool analyze <dosya> [--cikti-dizin out]     # Faz-1: katman grafiği + koruma + anti-analiz (JSON)
vmp_tool referanssiz-devirt <dosya> [--ornek 40] # Faz-2: envanter+anatomi+isim+emülatör
vmp_tool fonksiyon <dosya>                       # Faz-3: fonksiyon envanteri + CFG + sınıflandırma
vmp_tool loader-meta | koruma | anti-analiz | kozcrc | delta-k | matris | info | livestep-durum | selftest
```
