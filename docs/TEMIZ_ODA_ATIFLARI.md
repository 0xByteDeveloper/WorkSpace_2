# Temiz-Oda Atıfları (Clean-Room Attribution)

Bu belge, WorkSpace_2'ye dış açık kaynak projelerden **yalnızca algoritmik
yapı bilgisi** alınarak yazılan modülleri kayıt altına alır. Hiçbir GPL/MIT
kod bloğu birebir kopyalanmamıştır; tüm uygulamalar WorkSpace_2'nin kendi
C++20 veri yapıları (`disasm::Talimat` yapılandırılmış operandlar, `PE32`,
`SabitYigin`) üzerine yeniden yazılmıştır.

## Kaynak Projeler ve Lisansları

| Proje | Lisans | Kapsam |
|---|---|---|
| VMProtect-Unpacker-main | GPLv3 | algoritma/ yapı bilgisi (Tier S+) |
| KozVM-main | GPLv2 | algoritma/ yapı bilgisi (Tier A) |
| KozDbg-main | MIT | algoritma/ yapı bilgisi (Tier A) |
| KozCRC-main | MIT ruhu (header-only keşif kütüphanesi) | algoritma/ yapı bilgisi (Tier A) |

## Tier A — Alınan Algoritmalar ve Yazılım Biçimi

| WorkSpace_2 modülü | Kaynak algoritma | Temiz-oda uygulama farkları |
|---|---|---|
| `src/analysis/constant_stack.cpp` (`SabitYigin`) | KozCRC `NativeCrcDiscovery.h::ConstantStack` | x64dbg `BASIC_INSTRUCTION_INFO` metin ayrıştırması yerine Zydis yapılandırılmış operandlar; `xor/sub aynı-kayıt → 0` kimlik kuralı ve mantık-op ZF/SF/CF tam modeli eklendi (opaque predicate kanıtı); `jz/jnz` dal kararları eklendi |
| `src/analysis/vmp_profiler.cpp` | KozDbg `direct_syscalls.inl::scanSyscalls` (Clustered/Scattered motor ayrımı, rangeDecoderPage), `x86_syscalls.inl` (WOW64 gate), TF-tuzağı `9D 0F 31 90`; KozVM `plugin.cpp::handler` (CPUID store-slice), `plugin.cpp::firmwareSignature` (8-vendor) | x64dbg DbgMemRead/bpm hook'ları yerine salt-okunur PE bölüm taraması; talimat-doğrulamalı syscall sayımı (Zydis); canlı süreç müdahalesi YOK — yalnız statik tespit; API motoru çıkarımı dürüst ön-koşula bağlandı (rsz=0 bölüm kanıtı) |
| `src/unpack/crc_layout.cpp` | KozCRC `CrcLayout.h::discoverFixtureLayout` (PE-çapalı keşif, previousRollingKey geri-yürüyüş, awaitingImage) | Windows API türleri yerine WorkSpace_2 `PE32`/`Bytes`; GF(2) çözümü mevcut `gf2_rotl7_coz` üzerinden; hem PE32 hem PE32+ |
| `src/unpack/native_crc.cpp` | KozCRC `NativeCrcDiscovery.h::discoverCrcLoop` (x64), `discoverX32CrcLoop` (x86), maskeli tablo keşfi | Talimat düğümleri `disasm::Talimat`'tan; kayıt ailesi karşılaştırmaları `kayit_ailesi()` ile; x64dbg graf-yürüyüş geri dönüşü dürüst notlarla sınırlı |
| `src/pe/startup_layout.cpp` | KozCRC `StartupLayout.h::readStartupLayout` | `PE32` sınıfı + mimari-nötr işaretçi genişliği; `IMAGE_*` sabitleri yerine ham ofsetler |

## Kapsam Sınırı (Tüm Tier'lar)

WorkSpace_2 bir **analiz, koruma-tespit, katman çözümleme, IR lifting ve
kontrollü Unicorn emülasyon platformudur**:

- Canlı süreç/debugger kanca atma, bellek koruma değiştirme, lisans/DRM/
  anti-cheat atlatma ÖZELLİĞİ YOKTUR (KozDbg/KozVM'deki bpm/bph/hardware
  kanca katmanlarının HİÇBİRİ taşınmadı — yalnız tespit imzaları).
- Tüm emülasyon izole Unicorn kum havuzunda, kullanıcının kendi yetkili/
  sentetik örneklerinde çalışır.
- Analiz çıktıları kanıt zincirli dürüst etiketler taşır ("Static
  candidate", "MOCKED_EMULATION", ölçüm-vs-hipotez ayrımı).

## P0/P1 Entegrasyon Oturumu — KozDbg Eklentisizleştirme (De-pluginization)

Rakip-AI denetiminin kapatılması için KozDbg (x64dbg eklentisi) kaynak
kodundaki **eklentiye bağlı olmayan algoritmik çekirdek** kütüphane
biçimine taşındı. Eklentiye bağlı katmanlar (`_plugins.h`, BRIDGEBP,
DbgFunctions, bpm/bph kanca kurma, VirtualQueryEx sayfa koruma dansı,
WOW64 thread-context geri yükleme) KASITLI olarak taşınmadı — bunlar canlı
süreç müdahalesi kategorisindedir ve WorkSpace_2'nin güvenlik sınırı
dışındadır.

| KozDbg kaynağı | Eklenti-bağımlılığı | WorkSpace_2 karşılığı | Not |
|---|---|---|---|
| `scan_chunks.h::kozScanChunks` | yok (saf algoritma) | `analiz_envanter.cpp` parçalı süpürme (256KB dilim + 64B örtüşme) | sabit bellek disiplini birebir korundu |
| `direct_syscalls.inl::syscallNumber` | DbgMemRead (canlı ntdll) | `analiz_envanter.cpp` SSN komşuluk deseni: `mov eax,imm32` + `syscall` (≤6 talimat) + sınıf imm'i (`mov edx/ecx,imm`) | eklenti SSN'i CANLI ntdll'den çözer; statik analizde SSN değeri Windows-sürüm-bağımlı olduğundan yalnız komşuluk + sınıf kanıtı raporlanır (SSN tablosu taşınmadı) |
| `direct_syscalls.inl::rangeDecoderPage` | DbgMemRead | `vmp_profiler.cpp` range-decoder sayfası (önceden portlu) | — |
| `plugin.cpp::profiles` (3.3.1→3.10.1 motor matrisi) | yok | `vmp_profiler.cpp` sürüm profili (önceden portlu) | — |
| `module_hardware.inl`, `debug_event_tail.inl`, `x86_gate_calls.inl` (kanca/DR/bağlam katmanı) | x64dbg + canlı süreç | **TAŞINMADI** (güvenlik sınırı: canlı debugger müdahalesi) | yalnız davranış modelleri bilgi olarak kullanıldı |

Kozvmprot.zip içeriği (KozCRC/KozDbg/KozVM/VMProtect-Unpacker) ana projeye
**eklenti olarak değil, yukarıdaki temiz-oda tablosuyla kütüphane
modülleri olarak** entegre edilmiştir.
