// vmp/unpack/oep64.hpp — Tier-S: skorlu x64 OEP motoru + x86 CRT-stub taraması.
//
// Temiz-oda portu: VMProtect-Unpacker/module/oep.cxx (find_oep/scan_crt64/
// score_scrt_seh64/score_dll_crt64/valid_stub64/follow_jmps). Kod kopyası
// yok — WorkSpace_2 PE32/Bytes yapılarıyla yeniden yazıldı
// (docs/TEMIZ_ODA_ATIFLARI.md).
//
// x64 desenleri (MSVC):
//   __scrt_common_main_seh : mov [rsp+8],rbx [mov [rsp+10],rsi] push rdi
//     sub rsp,20/28/30/38 · mov ecx,1 · call __scrt_initialize_crt ·
//     test al,al · ... · mov [rip+disp],1/2 · lea çiftleri · _initterm
//   _DllMainCRTStartup     : ... mov rdi,r8 · mov ebx,edx · mov rsi,rcx ·
//     cmp edx,1 · jne · call __security_init_cookie · geri-yükleme · jmp
//   mainCRTStartup-stub    : sub rsp,28 · call cookie · add rsp,28 · jmp seh
//   __security_init_cookie : 0x00002B992DDFA232 sabiti
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct Oep64Sonuc {
    uint32_t oep_rva = 0;
    std::string giris_turu;  // "scrt-seh64"|"dll-crt64"|"main-crt-stub64"|
                             // "stub32"|"mevcut-ep"
    int skor = 0;
    bool hizali_16 = false;
    std::string kanit;
};

/// x64 OEP bul. goruntu: bölüm-yerleşik (RVA adresli) görüntü.
/// dll_mi: DLL görüntüsü (DLL_PROCESS_ATTACH tercihi).
Oep64Sonuc oep64_bul(const PE32& pe, const Bytes& goruntu, bool dll_mi);

/// x86 CRT-stub taraması (call security_cookie; jmp __scrt_common_main_seh
/// zinciri — mevcut imza-tabanlı oep_asamasi'na tamamlayıcı).
Oep64Sonuc oep32_stub_tara(const PE32& pe, const Bytes& goruntu);

/// jmp/eb zincirini takip et (90/CC atlamalı; ≤8 adım) — Tier-S.
uint32_t jmp_zinciri_takip(const Bytes& goruntu, uint32_t rva);

}  // namespace vmp
