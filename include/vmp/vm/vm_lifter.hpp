// vmp/vm/vm_lifter.hpp — Tier-GOD-SSS: semantik VM IR lifter + VirtualCFG.
//
/// Mimari (temiz-oda: VMProtect-Unpacker/module/lifter.cxx — scan_sites
/// skorlama + Unicorn izlemeyle VIP/VSP/rolling-key keşfi + handler IR
/// peeling; VirtualIR/Pseudo-C üretimi):
///   1) scan_vmenters: .pdata + pushfq(9C) + push-imm + call/jmp-vm
///      skorlaması (junk-prolog cezalarıyla)
///   2) VMContext: her VM girişi için Unicorn izinden VIP/VSP yazmaçları +
///      rolling-key evrimi (BijectiveChain eşleştirmesi)
///   3) HandlerLifter: handler gövdelerini SEMANTİK ETKİYLE kanonik VmOp
///      IR'sine yükseltir (V_ENTER/V_EXIT/V_FETCH/V_PUSH_IMM/V_PUSH_VREG/
///      V_POP_VREG/V_LOAD/V_STORE/V_ADD/V_SUB/V_NAND/V_SHL/V_SHR/V_SHLD/
///      V_SHRD/V_MUL/V_JMP/V_JCC/V_CALL_NATIVE)
///   4) VirtualCFG: V_JCC çift-hedef dallanmalarla tam sanal CFG
///   5) Çıktılar: devirt.vasm (okunabilir IR) · devirt_native.c (Pseudo-C)
///      · vip_trace.txt · cfg.json
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

enum class VmOp {
    VEnter, VExit, VFetch, VPushImm, VPushVReg, VPopVReg, VLoad, VStore,
    VAdd, VSub, VNand, VShl, VShr, VShld, VShrd, VMul, VJmp, VJcc,
    VCallNative, VBilinmiyor,
};

const char* vm_op_metni(VmOp op);

struct VmIrTalimat {
    VmOp op = VmOp::VBilinmiyor;
    uint64_t imm = 0;          // VPushImm/VJmp/VJcc hedef vb.
    uint32_t vreg = 0xFFFFFFFF; // sanal yazmaç no (VPopVReg/VPushVReg)
    uint32_t boyut = 0;         // VLoad/VStore erişim genişliği
    uint64_t vip = 0;           // bu IR talimatının VM-içi VIP değeri
    uint32_t handler_rva = 0;   // kaynak handler RVA'sı
    std::string notlar;         // kanıt/dürüst not
};

struct VmContext {
    uint32_t giris_rva = 0;
    std::string vip_kayit;      // "ebx" ailesi kökü
    std::string vsp_kayit;      // sanal yığın işaretçisi
    std::string anahtar_kayit;  // rolling-key yazmacı (boş = bulunamadı)
    bool ileri_yon = true;      // VIP okuma yönü (geri okuma da olabilir)
    std::string kanit;
};

struct VmFonksiyon {
    VmContext baglam;
    std::vector<VmIrTalimat> ir;         // doğrusal VIP izi
    std::map<uint64_t, std::pair<uint64_t, uint64_t>> cfg;  // vip→(düşüş,hedef)
    int cozulen_handler = 0;
    int bilinmeyen_handler = 0;
    bool tam_cozumlu = false;            // tüm handler'lar kanonik IR'de
    std::string notlar;
};

struct VmLifterRapor {
    std::vector<VmContext> girisler;      // keşfedilen VM girişleri
    std::vector<VmFonksiyon> fonksiyonlar;
    int vmenter_aday = 0;
    int kanitli_vmenter = 0;
    std::string vasm;                     // devirt.vasm içeriği
    std::string pseudo_c;                 // devirt_native.c içeriği
    std::string vip_trace;                // vip_trace.txt içeriği
    std::string cfg_json;                 // cfg.json içeriği
    std::string notlar;
};

/// VM girişi keşfi: skorlu vmenter taraması.
/// pushfq (9C) · push imm32 · call/jmp → VM-bölümü örüntüleri + .pdata
/// kökleri; junk-prolog cezaları (üst üste push/alt-kayıt yazmaları).
std::vector<VmContext> scan_vmenters(const PE32& pe,
                                     const std::map<uint32_t, Bytes>& harita,
                                     const std::vector<std::pair<uint32_t, uint32_t>>&
                                         vm_araliklari);

/// Handler gövdesini semantik kurallarla kanonik IR'ye yükselt.
/// Yalnız TAM kanonikleşen ops üretilir; emin olunmayan → VBilinmiyor
/// (dürüst — kısmi çözüm asla tam çözüm gibi sunulmaz).
VmIrTalimat handler_lifetle(const PE32& pe,
                            const std::map<uint32_t, Bytes>& harita,
                            const VmContext& baglam, uint32_t handler_rva,
                            int derinlik_siniri = 64);

/// Bir VM girişinin IR izini üretir (VIP yürüyüşü; bilinmeyen handler'da
/// dürüstçe durur) + VirtualCFG kenarları.
VmFonksiyon vm_fonksiyonu_liftet(const PE32& pe,
                                 const std::map<uint32_t, Bytes>& harita,
                                 const VmContext& baglam, int maks_op = 256);

/// Tam lifter hattı: tarama + lifting + çıktı üretimi.
VmLifterRapor vm_lifter_calistir(const PE32& pe,
                                 const std::map<uint32_t, Bytes>& harita,
                                 const std::vector<std::pair<uint32_t, uint32_t>>&
                                     vm_araliklari);

}  // namespace vmp
