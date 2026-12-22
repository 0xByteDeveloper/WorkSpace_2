# STATE — Kaldığın Yerden Eksiksiz Devam Noktası

**Son güncelleme:** 22.12.2026 · **FAZ-A.5 (ikili denetim: kullanıcı + Gemini) — yalnız 2 doğrulanmış sınır hatası** · **Repo:** WorkSpace_2 (tek kanonik C++ ağacı) · **Sürüm:** vmp-suite 1.1.0
**Durum:** [1E] pe_rebuilder 5-bayt E8/E9 penceresine 6-bayt FF15/FF25 taşması KAPANDI (kanıtlı talimat penceresi + E8/E9→.tramp trambolini + dürüst atlama sayaçları) · [2] livestep ldr_modul_tabani x64 DllBase uint32_t kesilmesi KAPANDI (uint64_t imza + çağrı zinciri) · **kırıcı regresyon: tests/faz_a5_tests.cpp (49 kontrol) + tier-s S4 gerçek-talimat sınır kontrolleri** · Release Full (Zydis 4.0 + Unicorn 2.1) **607/607** · Release Fallback **396/396** (A5-2 Unicorn'suz ortamda dürüst SKIP) · **ASAN+UBSAN (fallback) 396/396 · 0 sanitizer hatası** (~70 dk koşu; 16 dürüst SKIP satırı) · **KIRICI KANIT: eski pe_rebuilder.cpp ile yeni testler 14 KALDI (sonraki talimat BOZULMADI kontrolleri düşer — taşma gerçekti); yeni kodla 607/607** · derleme uyarısı: bu sandbox'ta (GCC 14.2, -O3) bozulmamış e926a8b **16 uyarı** üretir — bu oturumun diff'i 0 YENİ uyarı ekler (STATE'in eski "0 uyarı" iddiası bu ortamda yeniden üretilemiyor — dürüst düzeltme)

---

## FAZ-A.5 OTURUMU (ikili denetim — "yalnız iki doğrulanmış hata; Faz B/C/D'ye geçme")

Denetim talimatı: "pe_rebuilder 5-bayt E8 üzerine 6-bayt yazması + livestep x64 DllBase kesilmesi. Yeni mimari ya da bağımsız modül oluşturma; mevcut kodu düzelt ve gerçek üretim akışına uygun testlerle kanıtla. Gerçek ölçüm sıfırsa sıfır raporla; testleri yalnızca yeşil göstermek için değiştirme."

| # | Hata (kaynak satırı teyitli) | Düzeltme | Kırıcı test |
|---|---|---|---|
| 1E | **pe_rebuilder.cpp `iat_insaa_ve_yama`** — `resume_rva - xfer_rva == 5` (çıplak 5-bayt E8/E9) durumunda bile 6 bayt (FF15/FF25 + disp32) yazılıyordu → **sonraki talimatın ilk baytı eziliyordu**; tier-s fixture'ındaki 0x90 dolgusu bunu gizliyordu. Ek olarak: k_vm_jmp kayıtlarında `resume-xfer` pencere ile İLGİLİ DEĞİL (VM-çıkış hedefi) → eski `min(gap,16)` NOP dolgusu KANITSIZ 16 bayta kadar yazabilirdi | **Kanıtlı talimat penceresi** `[xfer, xfer+uzunluk)`: uzunluk Zydis'ten `XferKaydi.uzunluk → StubAnaliz.uzunluk → CozulmusKocan.uzunluk` (yeni zincir; k_vm_call için `resume==xfer+uzunluk` eşitliğinden türetme yedekli). resume_rva+ ve xfer-1 (kanıtsız push öneki) ASLA yazılmaz. uzunluk≥6 → yerinde FF15/FF25/8B + pencere sonuna 90 dolgusu · uzunluk==5 → **E8/E9 rel32 → yeni YÜRÜTÜLEBİLİR .tramp bölümü** (0x60000020, 8B/girdi: FF25[slot]+CC CC; x86 abs32 / x64 RIP-rel32, menzil denetimli) · uzunluk<5 ya da kanıt yok ya da kayıtlı resume çelişkili → **dürüst atlama + neden sayacı** (IatInsaaSonuc.atlanan_kocan/trambolin_kocan + notlar). Yan düzeltmeler: x86 5-bayt mov+EAX → A1 moffs32; x64 mov r8..r15 hedefi için REX.R 0x44 (eski kod REX'siz kayit&7 ile r0..r7'ye YAZIYORDU — ölü yol ama yanlış kodlamaydı); bölüm başlığı yer payı 2×40 | faz_a5_tests A5-1 (8 site: 2 trambolin + 1 yerinde + 1 A1 + 4 dürüst atlama; sonraki talimatlar bayt-bayt doğrulanır) · A5-1b (x64 RIP-rel trambolin) · tier-s S4 (koçan sonrası GERÇEK mov/sub talimatları — eski kodda KIRILIR: kanıtlandı) |
| 2 | **livestep.cpp `ldr_modul_tabani(uint32_t&)`** — x64 dalı DllBase'yi 8 bayt okuyup `taban = uint32_t(t)` ile kesiyordu → 0x140000000 tabanlı x64 hedefte 0x40000000 dönüyordu; LoadLibraryA/GetModuleHandle x64 dalı da dar türü kullanıyordu | İmza `uint64_t& taban` (tek kanonik); x64: kesmesiz aktarım · x86: 4 bayt oku + genişlet (davranış aynı) · `shim_cagrisi` LoadLibrary* x64 dalı `uint64_t taban64` ile RAX'a tam taban yazar · 4 test çağrı noktası uint64_t'e taşındı | faz_a5_tests A5-2: (a) doğrudan `ldr_modul_tabani("vmp_target.exe")==0x140000000` (eski kodda 0x40000000) · (b) UÇTAN UCA x64 koşu: `LoadLibraryA("vmp_target.exe")` → RAX=0x140000000 (Ldr→API dönüşü kesilmesiz) · (c) x86 parite: kernel32 tabanı değişmedi |

**Kırıcı-kanıt deneyi (bu oturumda koşuldu):** `src/unpack/pe_rebuilder.cpp` eski (e926a8b) sürümüne döndürülüp yeni test korpusu koşuldu → **tier-s 8 KALDI ("koçan sonrası mov eax,imm32 talimatı BOZULMADI" dahil) + faz-a5 6 KALDI** — 6-bayt taşması gerçek talimat üzerinde GÖZLEMLENDİ. Yeni cpp geri yüklenince 607/607.

**Test korpusundaki yer:** `tests/faz_a5_tests.cpp` (yeni — A5-1/A5-1b/A5-2, full modda 49 kontrol; fallback'te 42 — A5-2 Unicorn-bağımlı dürüst SKIP) + tier-s S4 genişletildi (gerçek talimatlar + E8/E9/tramp doğrulamaları). Mevcut faz_a A2 kayıtlarına kanıtlı `uzunluk=6` alanı eklendi (6-bayt FF15/FF25 aktarımları — assertion'lar değişmedi).

**Kritik dersler (Faz-A.5):**
1. **NOP dolgulu fixture gerçek bug'ı gizler** (Faz-A ders 1'in devamı): 5-bayt taşmayı yakalamak için koçan sonrası bayt 0x90 DEĞİL gerçek talimat ilk baytı olmalı.
2. **PE bölüm adı alanı 8 bayttır** — ".vmptramp" (9 karakter) sessizce ".vmptram" kesilir; ilk derlemede yakalandı (bolum() araması boşa düştü).
3. **Yama penceresi KANITLA sınırlanmalı**: `resume-xfer` gap'i yalnız k_vm_call için pencere bilgisi taşır; k_vm_jmp'ta resume VM-çıkış hedefidir — pencere = Zydis-kanıtlı talimat uzunluğu, başka hiçbir şey.
4. **resume==0 "kayıt yok"tur, "çelişki" değil**: kayıtsız dönüş adresi doğal call semantiğiyle yamanır; yalnız KAYITLI ve talimat sonuyla ÇELİŞEN resume reddedilir (üretim sınıflayıcısı resume'u her zaman kaydeder).
5. **REX önekleri rol bazlıdır**: 8B /r'da hedef REG alanıdır → r8..r15 hedefi REX.R (0x44) ister; REX.B (0x41) RM/tabandır (41 89 /r store-slice'ta doğruydu — aynı 0x41'i load-hedefe kopyalama tuzağı).
6. **Ortam-farkı uyarı gerçekçiliği**: "0 uyarı" iddiası GCC 14.2/-O3 sandbox'ta yeniden üretilemiyor (temiz e926a8b = 16 uyarı, 9'u proje kodu); dürüst rapor = temel-sürüm uyarı seti ile AYNI kalmak (bu oturum: 0 yeni uyarı).

**Sonraki oturum (denetim talimatı doğrultusunda):** Faz B'ye TEK görev olarak başla — T↔e8 VIP köprüsü (emulatu vip_aday/coklu_yol_izle ↔ OKV T-haritası; IMGUIM 411 koçanda gerçek köprüleme oranı ölçülür; 0 çıkarsa 0 raporlanır). k_vm_mov sınıflaması + Y17 2-dilim + x64 İAT/koçan çözümlemesi ardından. Faz C/D yol haritası STATE'in alt bölümlerinde korunuyor.

---

## FAZ-A OTURUMU (üç-rakip-AI ortak denetimi — "eski yamaları değil, x64 ve kalan sorunları kapat")

Denetim konsensüsü: "Üç eski hata ana kodda düzeltilmiş — geri alma. Kalan somut sorunları kapat: modul_yaz64'te 92→108, idata/devirt x64 dürüstlüğü, Compilation Types regresyonu, test bellek güvenliği." Kapatılanlar:

| # | Hata (kaynak satırı teyitli) | Düzeltme | Kırıcı test |
|---|---|---|---|
| 1 | **pe_rebuilder `sozluk[dll][api]=0`** — slot ofseti HİÇ yazılmıyordu → tüm FF15/FF25 yamaları .iat+0'a (descriptor başına) gidiyordu | `sozluk[d][api] = iat_imlec` yazım döngüsünde GERÇEK ofsetle | A2: 6 koçan 6 FARKLI slota + slot içeriği KENDİ API'sinin thunk'ı |
| 1B | **boyut hesabı `apis.size()`** — API sayısını değil ad uzunluklarını toplamalıydı → 30+ API'li dosyada memcpy taşması | ad-uzunluğu toplamı + hizalama | A2: 6 adı 30+ karakterlik API bütünüyle okunur |
| 1C | **tek ILT/IAT sonlandırıcı payı** — 2+ DLL'de diziler birbirini eziyordu | `(toplam_api + n_dll) * işaretçi` her iki diziye | A2: 2 DLL × 3 API, her DLL'in sonlandırıcısı yerinde |
| 1D | **.iat descriptor/thunk değerleri bölüm-içi ofsetti** (tam RVA değil) → import-okuyucu tabloları BULAMAZDI (gevşek test geçiyordu — sıkı okuyucu yakaladı; denetimlerin adını bilemediği GİZLİ 4. bug) | tüm alanlar `va_yeni + ofset` TAM RVA | A2: sıkı import-okuyucu 2 descriptor + 6 isimli thunk çözer |
| 1E | **strip_vmp RVA yeniden-hizalaması DD'leri güncellemiyordu** → tüm referanslar kopuyordu | GÜVENLİ KURAL: özgün bölüm VA'ları KORUNUR (ham düzen compaktlanır); atılan bölüme işaret eden DD girdileri dürüstçe sıfırlanır | A3: .text/.rsrc özgün RVA'da · DD[1]/DD[2] geçerli · DD[5] sıfırlandı |
| 2 | **`kayit[1]>='8' && kayit[1]<='5'`** — ASCII'de ('8'=56>'5'=53) HER ZAMAN false; r8..r15 + r10d..r15b tanınmıyordu (constant_stack.cpp:30 · vmp_profiler.cpp taban_no/kaynak_no) | sayısal ayrıştırma (8..15 + d/w/b sonekleri) + cpuid store-slice REX.B (41 89 /r) formu kabulü | A1: 12 kayıt-ailesi kontrolü · A1b: r8-tabanlı CPUID handler slice-DOĞRULANIR (Zydis) |
| 3 | **modul_yaz64 `w32(92,16)`** — PE32+ NumberOfRvaAndSizes opt+108'dir; 92 SizeOfHeapReserve bölgesini kirletiyor + NumberOfFunctions/Names=0 (boş export) | `PE32PLUS_OFSETLER{108,112}` merkezileştirme + GERÇEK Functions/Names/Ordinals dizileri (shim_adres_ad'den) | A4: opt+108=16 · DD[0]=0x2000 · opt+92 dokunulmaz · sıkı export okuyucu GetProcAddress/LoadLibraryA/LocalAlloc bulur |
| 3B | **x64 shim'de GetProcAddress/LoadLibraryA/VirtualProtect YOKTU** | x86-parite: GPA(RDX isim→stub VA) · LoadLibrary*(Ldr64) · VirtualProtect(R9→eski koruma) · NtProtectVirtualMemory · IsDebuggerPresent · GetCurrentProcess · lstrlenA... | A5: 3 API çağrılır + döner değerler marker'larda doğru |
| 3C | **iat_bagla `rva_ham(ad_rva + 2)`** — DLL adının ilk 2 karakteri kesiliyordu ("kernel32.dll"→"rnel32.dll") | `rva_ham(ad_rva)` | (iyileştirme — ApiSetMap çözümleme zinciri) |
| 3D | **bellek_oku(uint32_t va)** — 4 GB üstü x64 görüntüleri OKUNAMIYORDU (sessiz kesme) | parametre uint64_t | A5 marker okumaları (0x1400010C0) |
| 4 | **idata_asamasi/kocan_envanteri x64'te sessizce yanlış 32-bit sonuç** — uint32_t ImageBase kesmesi + mutlak-VA FF15/FF25 modeli + 4B IAT + sabit .text=0x1000 | AÇIK `UNSUPPORTED_ARCHITECTURE` retleri (IdataRapor.neden + KocanOzet.desteklenmeyen_mimari/mimari_not; boru [v2] satırına taşınır) + .text RVA gerçek bölüm tabanından | A7: x64'te hata+neden metni · x86 yolu değişmedi |
| 5 | **oep64_bul/oep32_stub_tara YETİM** — üretimde hiç çağrılmıyordu | oep_asamasi: x64 → oep64_bul BİRİNCİL (ham-bölüm+akis-üstü-kaplama görüntü); x86 imza boş → oep32_stub_tara YEDEK; ".text akışı yok" erken dönüşü kalktı (ham .text de taranır) | A6: x64 scrt-seh64 gövdesi oep_asamasi'dan aday üretir |
| 6 | **tests/tier_sss_tests.cpp b4[4]'e 12B memcpy** — stack overflow (GCC -Warray-bounds) | b4[12] | derleme uyarısı gitti |
| 6B | **KONTROL printf("%s", std::string)** — UB (5 dosya) | `std::string(mesaj).c_str()` | derleme uyarısı gitti |
| 6C | **x64 fixture'larda opt+92** — vmp_tests:2097 · tier_s_tests:402 · tier_a_tests:96 | 108 (mimariye göre) | fixture'lar PE32+ spesifikasyonuna uygun |
| 6D | **Zydis yokken 14 test FAIL** — bağımlılık yokluğu ≠ algoritma hatası | 3 test fonksiyonuna `disasm::hazir()` SKIP guard'ı | fallback 354/354 (önce 313/14) |
| 7 | **probe_crc_kesif bozuk GF(2) kopyası** — +7 yönü yanlış endeksleme (integrity.cpp Faz-2 notunun belgelediği 0/1000 hatası) | yerel kopya SİLİNDİ → kanonik `vmp::gf2_rotl7_coz` | repoda ikinci çözücü kalmadı |
| 8 | **boru.cpp text_p_ptr uninitialized** (GCC -Wmaybe-uninitialized) — bazı akışlarda hiç atanmadan kocan_geri_yaz'a | nullptr başlangıç + dürüst atlama mesajı | derleme uyarısı gitti |
| 9 | **2 unused-but-set warning (main.cpp)** | dürüst `(void)` + açıklama notu | 0 warning |

**Build/test matrisi (bu oturum):** Release full (Zydis 4.0 + Unicorn 2.1): **549/549** · Release fallback (ZYDIS=0/UNICORN=0): **354/354** (14 gerçek-fail → 0; Zydis testleri dürüst SKIP) · **ASAN+UBSAN (fallback): 354/354 · 0 sanitizer hatası** (ilk koşuda yakalanan 4 UBSan shift hatası — emulatu.cpp `cf<<32` rcl/rcr + `1u<<32` rel32 işaret-uzatması — 64-bit aritmetikle kapatıldı; rel32 geriye sıçramalar Python-pariteye döndü) · compiler warning: **0** · sürüm 1.0.0→**1.1.0**

**Test korpusundaki yer:** `tests/faz_a_tests.cpp` (yeni — A1/A1b/A2/A3/A4/A5/A6/A7) + mevcut 456 testin tümü yeşil. FAZ-A: full modda 92 kontrol, fallback'te 72 kontrol (Zydis/Unicorn-bağımlılar SKIP).

**Kritik dersler (Faz-A):**
1. **Gevşek test gerçek bug'ı gizler**: eski .iat testi "descriptor alanları dolu" diye geçiyordu — alanlar DOLU ama YANLIŞ (bölüm-içi ofset) idi. Sıkı okuyucu (değeri geri çözümle) yazmadan gizli bug görülmez.
2. **Modrm kodlaması**: `41 89 45 0C` = `[r13+0xC]` değil `[r8+0xC]` — rm=000+REX.B gerekiyordu (modrm 0x40). Test fixture'ı yazan da yanılabilir; çözümleme dökümüyle doğrula.
3. **uint32_t API parametreleri x64'te sessiz kesme üretir** — bellek_oku(va) 4GB üstünde çalışmaz; parametre tipi mimariyle birlikte genişletilmeli.
4. **PE32+ opsiyonel başlık ofsetleri farklıdır** — 92 (x86 NumberOfRvaAndSizes) ≠ 108 (PE32+); merkezileştirilmiş sabit struct bu sınıf hatayı kökten engeller.
5. **ASCII aralık karşılaştırmaları** `c>='8' && c<='5'` derleyici uyarısız geçebilir (mantık hatası) — karakter-sınıfı kontrollerinde sayısal ayrıştırma daha güvenli.

---

## P0/P1 ENTEGRASYON OTURUMU (rakip-AI denetim kapanışı)

Rakip-AI: "Yeni özellik eklemekten önce mevcut modüllerin birbirine bağlanmasını tamamlayalım." — kapatılan eksikler:

| Öncelik | Kapatılan | Kanıt |
|---|---|---|
| **P0** | **CrcLayout/NativeCrc/image-CRC üretim hattına bağlandı** (`butunluk_envanteri`): analyze [BÜTÜNLÜK] bölümü + unpack [BÜTÜNLÜK] aşaması + butunluk.json artifact. IMGUIM canlı: **3 tablo · 315 kayıt · 315 eşleşti · seed 0x5bd6038** (bu tablolar dosyadaydı; modüller test-düzeyinde kalmıştı) | integrasyon_p0_tests 9 test + canlı ölçüm |
| **P0** | **"File corrupted" ÜÇ-DURUM raporu**: 1) statik tarama (UTF-16LE+ANSI, ham→RVA→VA eşlemesi) 2) CRC kapısı (eşleşme/uyuşmazlık dürüst — izinli kipte kısmi keşif tutulur, bozuk kayıt ASLA gizlenmez) 3) emülasyon gözcüsü (verify artık gozlec_va'yi OTOMATİK kurar — önce hiçbir çağıran kurmuyordu) + 'garanti edilmez' dürüstlük çerçevesi | 12 test + verify üç-durum bölümü |
| **P1** | **13 anti-debug kontrolü + 5 anti-VM bacağı TAM envanteri** (`analiz_envanteri_cikar`): her kontrol BULUNDU/BULUNAMADI/ALGILAMA-SINIRLI/UYGULAMA-DIŞI etiketli; YENİ statik desenler: PEB fs:[0x30]/gs:[0x60]+[reg+2]/[reg+0x68] 2-adım, NtGlobalFlag, 0xC0000353, RSMB sabiti, RegOpenKeyEx/vmci/vmtools, INT3, OutputDebugString, CloseHandle(sinirli) | 15 test; IMGUIM canlı: DR 34 · INT2D 13 · RDTSC 187 · CPUID 164 · CRC 315 |
| **P1** | **string_evrensel (CYCLE + STRING_DIRECTORY) LayerEngine + boru'ya bağlandı** (önce YALNIZ testlerde çağrılıyordu): katman kuyruğunda 1MB/katman bütçeli tarama. IMGUIM canlı: **CYCLE P=32 · 1352 null kanıtı** otomatik keşfedildi (lzma-akis#2) | katman olay günlüğü + [STRINGS-EVRENSEL] aşaması |
| **P1** | **pe_rebuilder .iat zinciri ÜRETİM çağrı yeri** (önce yalnız testlerde): unpack [İAT-ZİNCİRİ] aşaması = find_xfers → StubEmulator (T-öncelikli örnekleme, 48 bütçe) → OKV isim → iat_insaa_ve_yama → FULLUNPACK_v4 + `--strip-vmp` CLI (VM-aile bölümleri atılır, standart bölümler KORUNUR). SING canlı: aktarım 1218 · sınıflanan 48/48 · strip .fyb0 → 17.4MB | İAT-ZİNCİRİ satırları + STRIPPED.exe |
| **P1** | **KozDbg eklentisizleştirme (kozVmprot.zip)**: x64dbg eklenti çekirdeğinin eklenti-bağımsız algoritmaları kütüphaneye alındı — kozScanChunks parçalı süpürme (256KB+64B) + SSN komşuluk deseni (mov eax,SSN + syscall + sınıf imm'i mov edx/ecx) 5 NT-API kontrolüne kanıt sağlar; eklenti katmanları (bpm/bph/DR/kanca) KASITLI taşınmadı (güvenlik sınırı) — bkz. docs/TEMIZ_ODA_ATIFLARI.md | 2 test + belge tablosu |

**Bilinen açık (dürüst):** İAT-ZİNCİRİ isim köprüsü — OKV T değerleri VM-içi per-import girişleridir (0x76xxxxx), e8 hedefleri ise 9 ortak dispatch girişidir (0x7a-0xaaxxxx); köprü VM yürütme semantiği (VIP izleme) gerektirir → gerçek örneklerde isim çözülen 0 (sınıflandırma 48/48 çalışır; zincir yapısal olarak hazır). IMGUIM 411 koçan hedefi bu köprüye bağlı. SING 657KB bloğu ENCRYPTED_DATA (unresolved) dürüst etiketiyle katman grafiğinde. İDATA 186/164 farkı artık çapraz-teyit kırılımıyla açıklanır (tarama penceresi üst sınır + IAT-yürüyüş teyidi ayrı raporlanır — kampanya ölçümü olmadan daraltma YAPILMAZ disiplini korunur).

**Kritik dersler (bu oturum):**
1. **Operand'a std::string segment alanı eklemek** Talimat başına +64B — 18MB akışta 1GB+ artış → 4GB kum havuzunda OOM. Segment önekleri bool (segment_fs/segment_gs) olarak taşınmalı.
2. **image_crc_tara konum×boyut çarpımı** ham bölümlerde kontrolsüz büyür (18MB dosya → milyarlarca işlem): yalnız çözülen akışlar + akış başına 1MB + ≤2MB dosyalarda ham bölüm bütçesi şart.
3. **native_crc_kesfet bayt-başına tekil-çözümlemesi** dev EP bölümlerinde (18MB) yavaş: kod_tarama_siniri parametresi (2MB) + dürüst sınır notu.
4. **Asamalar::yalniz() yeni aşamaları sıfırlamıyordu** — katman/butunluk/iat bayrakları gizlice açık kalıyordu ('--stage strings' gizlice katlan motoru çalıştırıyordu). TÜM aşamalar sıfırlanıp istenen açılır.
5. **Zydis INT3 ayrı mnemoniktir** (int imm DEĞİL) — int_numarasi=3 el ile atanmalı.
6. **fixture PE başlık ofsetleri**: opsiyonel başlık lfanew+24'te başlar; ImageBase opt+28, SectionAlignment opt+32, SizeOfImage opt+56 — el yapımı üreticide tek ofset hatası tüm zinciri sessizce bozar (veri bölümü eşlenmez → ham→RVA→VA zinciri çöker).
7. **CRC keşfi izinli kipinde kısmi sonuç TUTULMALI**: tüm-ya-da-hiç denetimi bozuk kayıtların dürüst raporlanmasını engelliyordu (izinli=true yalnız negatif-fixture içindi; artık bütünlük envanteri de kullanır).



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
vmp_tool unpack <dosya> [--stage all|...|butunluk|iat] [--referans ...] [--oep-duzurt] [--strip-vmp]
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

## 2. Sonraki oturumun İLK İŞLERİ (Gemini ULTIMATE GUIDE sırası — Faz B/C/D)

1. **FAZ B (Tier-S kapanışı) — T↔e8 VIP köprüsü**: StubEmulator VM-çıkışında duruyor; emulatu::coklu_yol_izle zaten stub'ı yürütebiliyor. Her XferKaydi için VM-içi EIP/VIP adaylarını (vip_iz_seti + vip_aday + sabit_tohumlari + ret_hedef) topla → OKV T anahtar kümesiyle (T ± decoy_kayma) eşleştiğinde stub→T→dll!api köprüsünü kur. IMGUIM 411 VM-yönelen koçanında köprüleme oranını ölç (hedef ≥%80; çözemeyenler dürüst sayıyla).
2. **FAZ B — k_vm_mov sınıflaması + Y17 2-dilim**: StubEmulator'a k_vm_mov (IAT adresini yazmaca yükleyen VM-stub) + import.cpp Y17 Kademe-3 (2-dilim 16-bit + geniş Win32/DirectX sözlük + V334 zincir filtresi).
3. **FAZ B — referanssız FULLUNPACK_v4 --verify**: iat_insaa_ve_yama çıktısındaki tüm yamalı slotların gerçek .iat yuvalarına işaret ettiği VerificationEngine ile doğrulanır (Faz-A'daki [1A]/[1D] düzeltmeleri bu kapıyı mümkün kıldı).
4. **FAZ C (Tier-SSS) — MutationCleaner gerçek dönüşüm**: MBA/constant-folding YENİDEN YAZIMI (yalnız sayma değil) + dead-block pruning + FunctionAnalyzer mutation-aday fonksiyonlarında otomatik çalıştırma + sadeleşme oranı raporu.
5. **FAZ C — BijectiveChain üretim bağlantısı**: handler içi xor/add/sub/rol/ror/not/neg/bswap/imul_odd dizilerinden otomatik zincir çıkar + f⁻¹ hesapla (rolling-key evrimi).
6. **FAZ C — dinamik string hasadı**: CYCLE havuzuna xref veren çözücü alt-rutinleri bul → LiveStep'te çağır → plaintext hasat → S ters tablosunu genişlet (SING 9-harf kilidi).
7. **FAZ C — SING 657KB KDF hattı**: ENCRYPTED_DATA düğümlerine kod xref'i ara; BijectiveChain/LiveStep yürüyüşüyle çözmeyi dene; entropi düşüşü olursa kuyruğa al (başarısızsa dürüst unresolved).
8. **FAZ D (GOD-SSS) — gerçek Unicorn-izli VM Lifter**: vm_lifter'ın doğrusal E8 yürüyüşü yerine tohum+Unicorn trace (VIP/VSP/rolling-key keşfi + mutation_temizle + semantik V_* lifting + VirtualCFG + .vasm/_native.c + %100 çözülenlerde .devirt).
9. **Sabit kalıntılar**: IMGUIM 411 hedef · OKV 262/266 · tohum 824/825 · İDATA 186/164 · SING 657KB — tümü dürüst tabloda.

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
vmp_tool unpack <dosya> [--stage all|...|butunluk|iat] [--referans ...] [--oep-duzurt] [--strip-vmp]
vmp_tool analyze <dosya> [--cikti-dizin out]     # Faz-1: katman grafiği + koruma + anti-analiz (JSON)
vmp_tool referanssiz-devirt <dosya> [--ornek 40] # Faz-2: envanter+anatomi+isim+emülatör
vmp_tool fonksiyon <dosya>                       # Faz-3: fonksiyon envanteri + CFG + sınıflandırma
vmp_tool loader-meta | koruma | anti-analiz | kozcrc | delta-k | matris | info | livestep-durum | selftest
```
