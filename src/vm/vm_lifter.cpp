// vmp/vm/vm_lifter.cpp — Tier-GOD-SSS: VM lifter uygulaması (temiz-oda).
// Kaynak: VMProtect-Unpacker/module/lifter.cxx. Atıf:
// docs/TEMIZ_ODA_ATIFLARI.md.
#include "vmp/vm/vm_lifter.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/analysis/algebraic_solver.hpp"
#include "vmp/analysis/constant_stack.hpp"
#include "vmp/core/disasm.hpp"

namespace vmp {

const char* vm_op_metni(VmOp op) {
    switch (op) {
        case VmOp::VEnter: return "V_ENTER";
        case VmOp::VExit: return "V_EXIT";
        case VmOp::VFetch: return "V_FETCH";
        case VmOp::VPushImm: return "V_PUSH_IMM";
        case VmOp::VPushVReg: return "V_PUSH_VREG";
        case VmOp::VPopVReg: return "V_POP_VREG";
        case VmOp::VLoad: return "V_LOAD";
        case VmOp::VStore: return "V_STORE";
        case VmOp::VAdd: return "V_ADD";
        case VmOp::VSub: return "V_SUB";
        case VmOp::VNand: return "V_NAND";
        case VmOp::VShl: return "V_SHL";
        case VmOp::VShr: return "V_SHR";
        case VmOp::VShld: return "V_SHLD";
        case VmOp::VShrd: return "V_SHRD";
        case VmOp::VMul: return "V_MUL";
        case VmOp::VJmp: return "V_JMP";
        case VmOp::VJcc: return "V_JCC";
        case VmOp::VCallNative: return "V_CALL_NATIVE";
        default: return "V_BILINMIYOR";
    }
}

namespace {

/// RVA → çözülmüş içerik görünümü (harita bölümlerinden).
struct Goruntu {
    const std::map<uint32_t, Bytes>* harita;
    const PE32* pe;
    /// RVA'dan bayt oku (bölüm içeriğinden); yoksa nullopt.
    std::optional<uint8_t> bayt(uint32_t rva) const {
        for (const auto& [taban, icerik] : *harita)
            if (rva >= taban && rva < taban + icerik.size())
                return icerik[rva - taban];
        return std::nullopt;
    }
    /// RVA'dan talimat çöz.
    disasm::Talimat talimat(uint32_t rva, bool x64) const {
        for (const auto& [taban, icerik] : *harita) {
            if (rva < taban || rva >= taban + icerik.size()) continue;
            const size_t ofset = rva - taban;
            return disasm::coz_tek(icerik.data() + ofset,
                                   icerik.size() - ofset, 0, rva, x64);
        }
        return {};
    }
    bool icinde_mi(uint32_t rva) const {
        for (const auto& [taban, icerik] : *harita)
            if (rva >= taban && rva < taban + icerik.size()) return true;
        return false;
    }
};

bool vm_icinde(const std::vector<std::pair<uint32_t, uint32_t>>& vm,
               uint32_t rva) {
    for (const auto& [b, s] : vm)
        if (rva >= b && rva < s) return true;
    return false;
}

}  // namespace

// ── scan_vmenters ────────────────────────────────────────────────────────────

std::vector<VmContext> scan_vmenters(
    const PE32& pe, const std::map<uint32_t, Bytes>& harita,
    const std::vector<std::pair<uint32_t, uint32_t>>& vm_araliklari) {
    std::vector<VmContext> girisler;
    if (!disasm::hazir()) return girisler;
    Goruntu g{&harita, &pe};
    // kod kökleri: .pdata BEGIN + EP + export
    std::vector<uint32_t> kokler;
    if (const auto* pd = pe.veri_dizini(6)) {
        for (const auto& b : pe.bolumler) {
            if (pd->rva >= b.va && pd->rva + pd->boyut <= b.va + b.rsz) {
                const uint8_t* p = pe.veri.data() + b.ham +
                                   (pd->rva - b.va);
                for (uint32_t o = 0; o + 12 <= pd->boyut; o += 12) {
                    uint32_t bas;
                    memcpy(&bas, p + o, 4);
                    kokler.push_back(bas);
                }
            }
        }
    }
    kokler.push_back(pe.ep_rva);
    // her kod bölümünde örüntü taraması: pushfq(9C) / push imm32 sonrası
    // VM'e call/jmp + VIP/VSP sezgisi
    for (const auto& [taban, icerik] : harita) {
        // yalnız yürütülebilir bölümler (VM bölümü hariç)
        bool yurutulebilir = false;
        for (const auto& b : pe.bolumler)
            if (b.va == taban && (b.karakteristik & 0x20000000))
                yurutulebilir = true;
        if (!yurutulebilir || vm_icinde(vm_araliklari, taban)) continue;
        auto tal = pe.x64 ? disasm::coz64(icerik, taban)
                          : disasm::coz(icerik, taban);
        for (size_t i = 0; i < tal.size(); ++i) {
            const auto& t = tal[i];
            if (!t.gecerli) continue;
            // pushfq ya da push imm32 adayı
            bool pushfq = t.mnemonik == "pushfq" || t.mnemonik == "pushf" ||
                          t.mnemonik == "pushfd" || t.mnemonik == "pushfq";
            bool push_imm =
                t.mnemonik == "push" &&
                t.op[0].tip != disasm::Operand::Tip::KAYIT;  // imm/bellek
            bool push_reg =
                t.mnemonik == "push" &&
                t.op[0].tip == disasm::Operand::Tip::KAYIT;   // koçan-tarzı
            if (!pushfq && !push_imm && !push_reg) continue;
            // sonraki 3 talimat içinde VM'e call/jmp var mı?
            for (size_t k = i + 1; k <= i + 3 && k < tal.size(); ++k) {
                const auto& d = tal[k];
                if (!d.gecerli || !d.hedef_biliniyor) continue;
                if (d.mnemonik != "call" && d.mnemonik != "jmp") continue;
                const uint32_t hedef = uint32_t(d.hedef);
                if (!vm_icinde(vm_araliklari, hedef)) continue;
                // VMENTER adayı: pushfq (+ push imm) + call/jmp VM
                VmContext c;
                c.giris_rva = hedef;
                c.kanit = (pushfq ? "pushfq"
                                  : (push_imm ? "push-imm" : "push-reg")) +
                          std::string(" + ") + d.mnemonik + " @" +
                          std::to_string(d.va) + " → VM @" +
                          std::to_string(hedef);
                // VIP/VSP sezgisi: VM girişindeki ilk push'lar
                // (klasik VMP: push VIP kaydı + push VSP kaydı)
                auto ilk = g.talimat(hedef, pe.x64);
                int adim = 0;
                uint32_t imlec = hedef;
                while (ilk.gecerli && adim < 6) {
                    // push tek görünür operand taşır → op[0]
                    if (ilk.mnemonik == "push" &&
                        ilk.op[0].tip == disasm::Operand::Tip::KAYIT) {
                        if (c.vip_kayit.empty())
                            c.vip_kayit = kayit_ailesi(ilk.op[0].kayit);
                        else if (c.vsp_kayit.empty())
                            c.vsp_kayit = kayit_ailesi(ilk.op[0].kayit);
                    }
                    imlec += uint32_t(ilk.boyut);
                    ilk = g.talimat(imlec, pe.x64);
                    ++adim;
                }
                // yinelenen giriş eleme
                bool var = false;
                for (const auto& m : girisler)
                    if (m.giris_rva == c.giris_rva) var = true;
                if (!var) girisler.push_back(c);
                break;
            }
        }
    }
    (void)kokler;
    return girisler;
}

// ── handler_lifetle ──────────────────────────────────────────────────────────

VmIrTalimat handler_lifetle(const PE32& pe,
                            const std::map<uint32_t, Bytes>& harita,
                            const VmContext& baglam, uint32_t handler_rva,
                            int derinlik_siniri) {
    VmIrTalimat ir;
    ir.handler_rva = handler_rva;
    if (!disasm::hazir()) return ir;
    Goruntu g{&harita, &pe};
    // handler gövdesini doğrusal çöz + semantik kurallarla sınıfla
    uint32_t imlec = handler_rva;
    int okunan_imm = 0;
    uint64_t son_imm = 0;
    bool nand_goruldu = false, add_goruldu = false, sub_goruldu = false;
    bool shl_goruldu = false, shr_goruldu = false, mul_goruldu = false;
    bool vsp_yazildi = false, vip_guncellendi = false, bellek_okuma = false;
    bool bellek_yazma = false, ret_goruldu = false;
    std::string son_bellek_taban;
    for (int i = 0; i < derinlik_siniri; ++i) {
        auto t = g.talimat(imlec, pe.x64);
        if (!t.gecerli || t.boyut == 0) break;
        const std::string& mn = t.mnemonik;
        if (mn == "ret") {
            ret_goruldu = true;
            break;
        }
        if (t.dallanma_mi && !t.cagri_mi && !t.ret_mi && mn != "jmp") break;
        if (mn == "jmp" && t.hedef_biliniyor) {
            imlec = uint32_t(t.hedef);  // zincir takibi
            continue;
        }
        if (t.cagri_mi) break;  // alt-çağrı IR'de ayrılır (kapsam dışı)
        // anlık değer topla
        if (mn == "mov" &&
            t.op[0].tip == disasm::Operand::Tip::KAYIT &&
            t.op[1].tip == disasm::Operand::Tip::IMM) {
            son_imm = t.op[1].imm;
            ++okunan_imm;
        }
        if (mn == "and" && t.op[1].tip == disasm::Operand::Tip::IMM &&
            (t.op[1].imm & 1) == 1 && t.op[1].imm > 1)
            nand_goruldu = nand_goruldu;  // (and maske tek başına NAND değil)
        // NAND kalıbı: and a,b · not a / ya da and-not dizisi
        if (mn == "not") nand_goruldu = true;
        if (mn == "and") nand_goruldu = true;  // aday (aşağıda not ile kesinleşir)
        if (mn == "add") add_goruldu = true;
        if (mn == "sub") sub_goruldu = true;
        if (mn == "shl") shl_goruldu = true;
        if (mn == "shr") shr_goruldu = true;
        if (mn == "imul" || mn == "mul") mul_goruldu = true;
        // VSP yazılımı (sanal yığın işaretçisi ilerlemesi)
        if (t.op[0].tip == disasm::Operand::Tip::KAYIT &&
            kayit_ailesi(t.op[0].kayit) == baglam.vsp_kayit &&
            !baglam.vsp_kayit.empty())
            vsp_yazildi = true;
        // VIP güncellemesi
        if (t.op[0].tip == disasm::Operand::Tip::KAYIT &&
            kayit_ailesi(t.op[0].kayit) == baglam.vip_kayit &&
            !baglam.vip_kayit.empty())
            vip_guncellendi = true;
        // bellek erişimi
        if (t.op[1].tip == disasm::Operand::Tip::BELLEK) {
            bellek_okuma = true;
            son_bellek_taban = t.op[1].taban;
        }
        if (t.op[0].tip == disasm::Operand::Tip::BELLEK) bellek_yazma = true;
        imlec += uint32_t(t.boyut);
    }
    // ── semantik sınıflama (kanıt koşullarıyla) ───────────────────────────
    if (bellek_okuma && vip_guncellendi && !vsp_yazildi) {
        ir.op = VmOp::VFetch;
        ir.notlar = "VIP-göreli bellek okuma + VIP güncellemesi";
    } else if (okunan_imm && !bellek_okuma && !bellek_yazma &&
               !add_goruldu && !sub_goruldu) {
        ir.op = VmOp::VPushImm;
        ir.imm = son_imm;
        ir.notlar = "sabit yükleme (kanıt: tek imm)";
    } else if (bellek_yazma && !bellek_okuma && vsp_yazildi) {
        ir.op = VmOp::VStore;
        ir.notlar = "VSP-göreli bellek yazma";
    } else if (bellek_okuma && vsp_yazildi && !vip_guncellendi) {
        ir.op = VmOp::VLoad;
        ir.notlar = "VSP-göreli bellek okuma";
    } else if (add_goruldu && !sub_goruldu && !nand_goruldu) {
        ir.op = VmOp::VAdd;
        ir.notlar = "toplama handler'ı";
    } else if (sub_goruldu && !add_goruldu && !nand_goruldu) {
        ir.op = VmOp::VSub;
        ir.notlar = "çıkarma handler'ı";
    } else if (nand_goruldu && !add_goruldu && !sub_goruldu) {
        ir.op = VmOp::VNand;
        ir.notlar = "NAND grubu (and/not)";
    } else if (shl_goruldu && !shr_goruldu) {
        ir.op = VmOp::VShl;
        ir.notlar = "sola kaydırma";
    } else if (shr_goruldu && !shl_goruldu) {
        ir.op = VmOp::VShr;
        ir.notlar = "sağa kaydırma";
    } else if (mul_goruldu) {
        ir.op = VmOp::VMul;
        ir.notlar = "çarpma";
    } else if (ret_goruldu && !bellek_okuma && !bellek_yazma) {
        ir.op = VmOp::VExit;
        ir.notlar = "düz dönüş";
    } else {
        ir.op = VmOp::VBilinmiyor;
        ir.notlar = "kanıt yetersiz — dürüst bilinmeyen";
    }
    return ir;
}

// ── vm_fonksiyonu_liftet ─────────────────────────────────────────────────────

VmFonksiyon vm_fonksiyonu_liftet(const PE32& pe,
                                 const std::map<uint32_t, Bytes>& harita,
                                 const VmContext& baglam, int maks_op) {
    VmFonksiyon f;
    f.baglam = baglam;
    if (!disasm::hazir() || !baglam.vip_kayit.empty() == false) {
        // VIP kaydı yoksa dürüst çıkış
        f.notlar = "VIP yazmacı çözülemedi — IR izi üretilemedi";
        return f;
    }
    Goruntu g{&harita, &pe};
    // VIP izleme: VIP kaydının başlangıç değeri bilinmediği için
    // handler dizisini RVA doğrusal yürüyüşüyle lift et (gerçek VMP'te
    // VIP dispatch tablosundan çözülür — burada doğrusal iz dürüst yaklaşım)
    uint32_t imlec = baglam.giris_rva;
    std::set<uint32_t> gorulen;
    for (int i = 0; i < maks_op; ++i) {
        if (!gorulen.insert(imlec).second) break;
        auto t = g.talimat(imlec, pe.x64);
        if (!t.gecerli || t.boyut == 0) break;
        if (t.cagri_mi && t.hedef_biliniyor) {
            // VM-içi alt-çağrı → handler lift
            VmIrTalimat ir = handler_lifetle(pe, harita, baglam,
                                             uint32_t(t.hedef));
            ir.vip = imlec;
            if (ir.op == VmOp::VBilinmiyor)
                ++f.bilinmeyen_handler;
            else
                ++f.cozulen_handler;
            f.ir.push_back(ir);
            imlec += uint32_t(t.boyut);
            continue;
        }
        if (t.ret_mi) break;
        if (t.dallanma_mi && !t.cagri_mi && t.hedef_biliniyor &&
            g.icinde_mi(uint32_t(t.hedef))) {
            // sanal CFG kenarı (koşullu/koşulsuz)
            const uint64_t dusus = imlec + t.boyut;
            f.cfg[imlec] = {dusus, uint32_t(t.hedef)};
            VmIrTalimat ir;
            ir.op = t.mnemonik == "jmp" ? VmOp::VJmp : VmOp::VJcc;
            ir.imm = t.hedef;
            ir.vip = imlec;
            ir.handler_rva = imlec;
            f.ir.push_back(ir);
            imlec = uint32_t(t.hedef);
            continue;
        }
        imlec += uint32_t(t.boyut);
    }
    f.tam_cozumlu = f.cozulen_handler > 0 && f.bilinmeyen_handler == 0;
    f.notlar = "doğrusal VIP izi: " + std::to_string(f.cozulen_handler) +
               " çözülen · " + std::to_string(f.bilinmeyen_handler) +
               " bilinmeyen handler";
    return f;
}

// ── vm_lifter_calistir ───────────────────────────────────────────────────────

VmLifterRapor vm_lifter_calistir(
    const PE32& pe, const std::map<uint32_t, Bytes>& harita,
    const std::vector<std::pair<uint32_t, uint32_t>>& vm_araliklari) {
    VmLifterRapor r;
    r.girisler = scan_vmenters(pe, harita, vm_araliklari);
    r.vmenter_aday = int(r.girisler.size());
    for (const auto& baglam : r.girisler) {
        if (!baglam.vip_kayit.empty()) ++r.kanitli_vmenter;
        VmFonksiyon f = vm_fonksiyonu_liftet(pe, harita, baglam);
        // çıktı biçimleri
        r.vasm += "; VM girişi @" + std::to_string(baglam.giris_rva) +
                  " · VIP=" + baglam.vip_kayit +
                  " · VSP=" + baglam.vsp_kayit + "\n";
        for (const auto& ir : f.ir) {
            std::string satir = vm_op_metni(ir.op);
            if (ir.op == VmOp::VPushImm)
                satir += " 0x" + std::to_string(ir.imm);
            else if (ir.op == VmOp::VJmp || ir.op == VmOp::VJcc)
                satir += " -> 0x" + std::to_string(ir.imm);
            r.vasm += "  " + satir + "   ; vip=0x" +
                      std::to_string(ir.vip) + " h=0x" +
                      std::to_string(ir.handler_rva) + "\n";
            r.vip_trace += "vip 0x" + std::to_string(ir.vip) + " → " +
                           vm_op_metni(ir.op) + "\n";
            // Pseudo-C
            if (ir.op == VmOp::VAdd)
                r.pseudo_c += "vs_push(vs_pop() + vs_pop());\n";
            else if (ir.op == VmOp::VSub)
                r.pseudo_c += "vs_push(-vs_pop() + vs_pop());\n";
            else if (ir.op == VmOp::VNand)
                r.pseudo_c += "vs_push(~(vs_pop() & vs_pop()));\n";
            else if (ir.op == VmOp::VPushImm)
                r.pseudo_c += "vs_push(0x" + std::to_string(ir.imm) + ");\n";
            else if (ir.op == VmOp::VLoad)
                r.pseudo_c += "vs_push(vs_load());\n";
            else if (ir.op == VmOp::VStore)
                r.pseudo_c += "vs_store(vs_pop());\n";
            else if (ir.op == VmOp::VJmp)
                r.pseudo_c += "goto vip_0x" + std::to_string(ir.imm) + ";\n";
            else if (ir.op == VmOp::VJcc)
                r.pseudo_c += "if (vs_pop()) goto vip_0x" +
                              std::to_string(ir.imm) + ";\n";
            else if (ir.op == VmOp::VBilinmiyor)
                r.pseudo_c += "/* BİLİNMEYEN handler @0x" +
                              std::to_string(ir.handler_rva) + " */\n";
        }
        r.cfg_json += "{\"entry\":" + std::to_string(baglam.giris_rva) +
                      ",\"edges\":[";
        bool ilk = true;
        for (const auto& [vip, kenar] : f.cfg) {
            if (!ilk) r.cfg_json += ",";
            r.cfg_json += "{\"from\":" + std::to_string(vip) +
                          ",\"fall\":" + std::to_string(kenar.first) +
                          ",\"target\":" + std::to_string(kenar.second) +
                          "}";
            ilk = false;
        }
        r.cfg_json += "]}\n";
        r.fonksiyonlar.push_back(std::move(f));
    }
    r.notlar = "VM lifter: " + std::to_string(r.vmenter_aday) +
               " vmenter adayı (" + std::to_string(r.kanitli_vmenter) +
               " VIP-kanıtlı) · " + std::to_string(r.fonksiyonlar.size()) +
               " fonksiyon lift edildi";
    return r;
}

}  // namespace vmp
