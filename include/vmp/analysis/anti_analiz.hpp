// vmp/analysis/anti_analiz.hpp — G3+G4: anti-VM / anti-debug katmanlı analizci.
//
// Kaynak şema (DOĞRULANMIŞ — universalObfusPublicSrc d93ef6fa…):
//   runtime/core.cc:264-400  → ExportedIsVirtualMachinePresent (CPUID leaf 1
//                              ECX bit31 · Hyper-V kök-bölüm · vendor · DMI)
//   runtime/core.cc:402-914  → ExportedIsDebuggerPresent (PEB · debug port ·
//                              DR · kernel-debugger · istisna)
//   runtime/loader.cc:2463-2648 → loader VM-kontrol ayağı
//   runtime/loader.cc:2425-2462 → loader debugger-kontrol ayağı
//
// KATMANLI DİSİPLİN (kullanıcı gereksinimi: 'lzma gibi şeyler varsa katmanlı
// algıla'): paketli dosyada raw bayt sayımları SIKIŞTIRILMIŞ veridir —
// kanıt DEĞİLDİR. Analizci önce LZMA akışlarını çözer, KANITI decoded
// katmanda sayar; VM-akış bölümlerindeki sayımlar ayrı (düşük güven) etiketi
// taşır. Uydurma 'tetiklendi' üretilmez — statik kanıt ≠ runtime tetik.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct AntiBulgu {
    std::string kategori;         // "anti-vm" | "anti-debug"
    std::string yontem_ailesi;    // "CPUID hypervisor kontrolü"
    std::string katman;           // "raw" | "decoded-özgün" | "decoded-vm-akışı"
    uint32_t dst_rva = 0;         // decoded akış hedef RVA'sı
    int adet = 0;
    std::vector<uint32_t> konumlar;  // katman-içi ilk konumlar
    std::string guven;            // "low" | "medium" | "high"
    std::string kaynak;           // kaynak profil referansı
    std::string kampanya;         // kampanya çapraz-kanıtı
    std::string notlar;
};

struct AntiAnalizRapor {
    bool paketli = false;
    std::string teshis;
    int lzma_akis = 0;
    bool import_dizini_yok = false;   // RVA=0 — import koruması yan-kanıtı
    std::vector<AntiBulgu> bulgular;
    std::vector<std::string> ozet_satirlari;
};

/// Katmanlı anti-VM/anti-debug analizi. Salt-okunur.
/// Paketli dosyada: teşhis → LZMA çöz → decoded katman taraması.
/// Paketli değilse: raw .text taraması.
AntiAnalizRapor anti_analiz(const PE32& pe, const KB& kb);

/// Faz-4.5 (LayerEngine kuyruğu): serbest tampon üzerinde talimat-
/// doğrulamalı anti-analiz taraması (PE bağlamı gerektirmez — katman
/// içeriği için; kanıt üretir, hüküm vermez).
std::vector<AntiBulgu> katman_tara_dis(const Bytes& icerik, uint32_t dst_rva,
                                       const std::string& katman_adi,
                                       bool x64_kip);

}  // namespace vmp
