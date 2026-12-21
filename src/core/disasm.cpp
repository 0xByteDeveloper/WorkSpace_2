// vmp/core/disasm.cpp — Zydis sarmalayıcı (Faz-1). VMP_HAVE_ZYDIS=0 → geri dönüş.
#include "vmp/core/disasm.hpp"

#include <cmath>
#include <cstring>

#if VMP_HAVE_ZYDIS
#include <Zydis/Zydis.h>
#endif

namespace vmp {
namespace disasm {

#if VMP_HAVE_ZYDIS

namespace {

/// Zydis decoder'ı thread-local tut (yeniden başlatma maliyeti yok).
ZydisDecoder& decoder_32() {
    thread_local ZydisDecoder d = [] {
        ZydisDecoder dec;
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32,
                         ZYDIS_STACK_WIDTH_32);
        return dec;
    }();
    return d;
}

ZydisDecoder& decoder_64() {
    thread_local ZydisDecoder d = [] {
        ZydisDecoder dec;
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64,
                         ZYDIS_STACK_WIDTH_64);
        return dec;
    }();
    return d;
}

ZydisFormatter& bicimlendirici() {
    thread_local ZydisFormatter f = [] {
        ZydisFormatter fmt;
        ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);
        return fmt;
    }();
    return f;
}

void talimat_siniflandir(ZydisDecoder& dec, const uint8_t* veri,
                         size_t boyut, size_t ofset, uint64_t va,
                         Talimat& out) {
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus st =
        ZydisDecoderDecodeFull(&dec, veri + ofset, boyut - ofset, &ins, ops);
    if (!ZYAN_SUCCESS(st)) return;  // gecerli=false kalır
    out.va = va;
    out.ofset = ofset;
    out.boyut = ins.length;
    out.gecerli = true;

    char tampon[128];
    if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
            &bicimlendirici(), &ins, ops, ins.operand_count_visible, tampon,
            sizeof(tampon), va, ZYAN_NULL))) {
        out.metin = tampon;
    }
    // Faz-4.5 (denetim B1.1 kalanı): mnemonik alanı doldurulur —
    // talimat-aile taramaları (sabit-dallanma deseni, jmp/kuyruk-dal
    // ayrımı) metin ayrıştırmadan güvenilir yapılır.
    const char* mn = ZydisMnemonicGetString(ins.mnemonic);
    if (mn) out.mnemonik = mn;

    switch (ins.mnemonic) {
        case ZYDIS_MNEMONIC_CPUID: out.cpuid_mi = true; break;
        case ZYDIS_MNEMONIC_RDTSC:
        case ZYDIS_MNEMONIC_RDTSCP: out.rdtsc_mi = true; break;
        case ZYDIS_MNEMONIC_INT:
            out.int_mi = true;
            if (ins.operand_count_visible > 0 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                out.int_numarasi = uint8_t(ops[0].imm.value.u);
            break;
        // 0xCC/0xF1 tek-baytlık istisna talimatları 'int' mnemoniği DEĞİL —
        // ayrı mnemoniktir; imm operandı yoktur. int_numarasi yine 3/1.
        case ZYDIS_MNEMONIC_INT3:
            out.int_mi = true;
            out.int_numarasi = 3;
            break;
        case ZYDIS_MNEMONIC_INT1:
            out.int_mi = true;
            out.int_numarasi = 1;
            break;
        case ZYDIS_MNEMONIC_RET:
        case ZYDIS_MNEMONIC_IRET:
        case ZYDIS_MNEMONIC_IRETD:
        case ZYDIS_MNEMONIC_IRETQ:
            out.ret_mi = true;
            out.dallanma_mi = true;
            break;
        default:
            break;
    }
    if (ins.mnemonic == ZYDIS_MNEMONIC_MOV &&
        ins.operand_count_visible >= 2 &&
        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        // DR/CR erişimi: operand kayıt sınıfından (opcode bayt çiftinden DEĞİL).
        // v4.1 enum adları: REGCLASS_DEBUG (DR) · REGCLASS_CONTROL (CR)
        ZydisRegisterClass rc0 = ZydisRegisterGetClass(ops[0].reg.value);
        ZydisRegisterClass rc1 = ZydisRegisterGetClass(ops[1].reg.value);
        if (rc0 == ZYDIS_REGCLASS_DEBUG || rc1 == ZYDIS_REGCLASS_DEBUG)
            out.dr_erisimi = true;
        if (rc0 == ZYDIS_REGCLASS_CONTROL || rc1 == ZYDIS_REGCLASS_CONTROL)
            out.cr_erisimi = true;
    }
    // Tier-A: yapılandırılmış operandlar — ilk 2 görünür operand doldurulur
    // (ConstantStack / CPUID-slice / CRC döngü kanıtlayıcıları için).
    for (int i = 0; i < 2 && i < int(ins.operand_count_visible); ++i) {
        const auto& o = ops[i];
        Operand& d = out.op[i];
        d.bitler = o.size;  // Zydis: operand boyutu BİT cinsindendir
        switch (o.type) {
            case ZYDIS_OPERAND_TYPE_REGISTER: {
                d.tip = Operand::Tip::KAYIT;
                const char* rn = ZydisRegisterGetString(o.reg.value);
                if (rn) d.kayit = rn;
                break;
            }
            case ZYDIS_OPERAND_TYPE_MEMORY: {
                d.tip = Operand::Tip::BELLEK;
                // kesim öneki (fs/gs — PEB erişim taramaları için)
                if (ins.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_FS)
                    d.segment_fs = true;
                else if (ins.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_GS)
                    d.segment_gs = true;
                if (o.mem.base != ZYDIS_REGISTER_NONE) {
                    const char* bn = ZydisRegisterGetString(o.mem.base);
                    if (bn) {
                        d.taban = bn;
                        if (o.mem.base == ZYDIS_REGISTER_RIP) d.rip_goreli = true;
                    }
                }
                if (o.mem.index != ZYDIS_REGISTER_NONE) {
                    const char* in = ZydisRegisterGetString(o.mem.index);
                    if (in) d.indeks = in;
                    d.olcek = o.mem.scale ? o.mem.scale : 1;
                }
                d.sapma = o.mem.disp.has_displacement ? o.mem.disp.value : 0;
                break;
            }
            case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
                d.tip = Operand::Tip::IMM;
                d.imm_isaretli = o.imm.is_signed;
                d.imm = o.imm.is_signed ? uint64_t(o.imm.value.s)
                                        : o.imm.value.u;
                break;
            }
            default:
                break;
        }
    }
    if (ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
        ins.meta.category == ZYDIS_CATEGORY_COND_BR ||
        ins.meta.category == ZYDIS_CATEGORY_CALL)
        out.dallanma_mi = true;
    if (ins.mnemonic == ZYDIS_MNEMONIC_CALL) out.cagri_mi = true;
    if ((out.dallanma_mi || out.cagri_mi) && ins.operand_count_visible > 0 &&
        ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        if (ops[0].imm.is_relative) {
            out.hedef = uint64_t(int64_t(va) + int64_t(ins.length) +
                                 int64_t(ops[0].imm.value.s));
            out.hedef_biliniyor = true;
        } else {
            out.hedef = ops[0].imm.value.u;
            out.hedef_biliniyor = true;
        }
    }
}

std::vector<Talimat> coz_mod(const uint8_t* veri, size_t boyut,
                             uint64_t bas_va, size_t maks_talimat,
                             bool x64) {
    std::vector<Talimat> out;
    if (veri == nullptr || boyut == 0) return out;
    ZydisDecoder& dec = x64 ? decoder_64() : decoder_32();
    size_t ofset = 0;
    while (ofset < boyut && (maks_talimat == 0 || out.size() < maks_talimat)) {
        Talimat t;
        talimat_siniflandir(dec, veri, boyut, ofset, bas_va + ofset, t);
        if (!t.gecerli) {
            t.va = bas_va + ofset;
            t.ofset = ofset;
            t.boyut = 1;  // 1-bayt atlama ile yeniden eşzamanla
        }
        out.push_back(std::move(t));
        ofset += out.back().boyut;
    }
    return out;
}

}  // namespace

bool hazir() { return true; }

std::vector<Talimat> coz(const uint8_t* veri, size_t boyut, uint64_t bas_va,
                         size_t maks_talimat) {
    return coz_mod(veri, boyut, bas_va, maks_talimat, false);
}

std::vector<Talimat> coz64(const uint8_t* veri, size_t boyut, uint64_t bas_va,
                           size_t maks_talimat) {
    return coz_mod(veri, boyut, bas_va, maks_talimat, true);
}

std::vector<Talimat> coz(const Bytes& veri, uint64_t bas_va,
                         size_t maks_talimat) {
    if (veri.empty()) return {};
    return coz(veri.data(), veri.size(), bas_va, maks_talimat);
}

std::vector<Talimat> coz64(const Bytes& veri, uint64_t bas_va,
                           size_t maks_talimat) {
    if (veri.empty()) return {};
    return coz64(veri.data(), veri.size(), bas_va, maks_talimat);
}

Talimat coz_tek(const uint8_t* veri, size_t boyut, size_t ofset,
                uint64_t va, bool x64_kip) {
    Talimat t;
    if (veri == nullptr || ofset >= boyut) return t;
    if (x64_kip)
        talimat_siniflandir(decoder_64(), veri, boyut, ofset, va, t);
    else
        talimat_siniflandir(decoder_32(), veri, boyut, ofset, va, t);
    if (!t.gecerli) {
        t.va = va;
        t.ofset = ofset;
        t.boyut = 1;
    }
    return t;
}

std::vector<size_t> suz(const std::vector<Talimat>& talimatlar,
                        bool (*kosul)(const Talimat&)) {
    std::vector<size_t> out;
    for (size_t i = 0; i < talimatlar.size(); ++i)
        if (talimatlar[i].gecerli && kosul && kosul(talimatlar[i]))
            out.push_back(talimatlar[i].ofset);
    return out;
}

#else  // !VMP_HAVE_ZYDIS — geri dönüş modu (dürüst boş dönüş)

bool hazir() { return false; }
std::vector<Talimat> coz(const uint8_t*, size_t, uint64_t, size_t) {
    return {};
}
std::vector<Talimat> coz64(const uint8_t*, size_t, uint64_t, size_t) {
    return {};
}
std::vector<Talimat> coz(const Bytes&, uint64_t, size_t) { return {}; }
std::vector<Talimat> coz64(const Bytes&, uint64_t, size_t) { return {}; }
Talimat coz_tek(const uint8_t*, size_t, size_t, uint64_t, bool) { return {}; }
std::vector<size_t> suz(const std::vector<Talimat>&, bool (*)(const Talimat&)) {
    return {};
}

#endif  // VMP_HAVE_ZYDIS

double entropi(const uint8_t* veri, size_t boyut) {
    if (veri == nullptr || boyut == 0) return 0.0;
    uint64_t adet[256] = {0};
    for (size_t i = 0; i < boyut; ++i) ++adet[veri[i]];
    double h = 0.0;
    for (uint64_t a : adet) {
        if (a == 0) continue;
        double p = double(a) / double(boyut);
        h -= p * std::log2(p);
    }
    return h;
}

}  // namespace disasm
}  // namespace vmp
