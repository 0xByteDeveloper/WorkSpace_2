// vmp/analysis/constant_stack.hpp — Tier-A: soyut yığın + bayrak çözücüsü.
//
// Temiz-oda portu: KozCRC/src/NativeCrcDiscovery.h::ConstantStack algoritmasının
// WorkSpace_2'nin Zydis tabanlı disasm::Talimat yapılarına uyarlanmış hali.
// (KozCRC x64dbg BASIC_INSTRUCTION_INFO metin ayrıştırmasıyla çalışıyordu;
// burada yapılandırılmış operandlar doğrudan Zydis'ten gelir.)
//
// Model: x86/x64 kısmi yazmaç birleştirme (32-bit yazma üst bitleri KORUR —
// yalnız 32-bit okuma yolları kullanıldığından muhafazakâr-güvenli),
// yığın baytları ([rsp+disp] sabit yazmaları), bellek alias geçersizleştirme,
// add/sub/inc/dec/neg/shl/shr/rol/ror/xor/and/or/test bayrak semantiği ve
// sabit-dallanma (opaque predicate) kanıtlama.
//
// Bilinmeyen değerler -1 / silinmiş baytlar olarak temsil edilir; model
// emin olmadığı hiçbir dal hakkında hüküm vermez.
#pragma once
#include <cstdint>
#include <map>
#include <string>

#include "vmp/core/disasm.hpp"

namespace vmp {

/// Kayıt ailesi kökü: "eax"/"ax"/"al"/"ah" → "eax" ailesi kökü döner
/// ("rax"). x64 R8-R15 aileleri "r8".."r15" köküne iner. Bilinmeyen → "".
std::string kayit_ailesi(const std::string& kayit);

/// Yazmacın bit genişliği (8/16/32/64); bilinmeyen → 0.
unsigned kayit_bitleri(const std::string& kayit);

/// "ah"/"bh"/"ch"/"dh" yüksek-bayt kaydı mı?
bool yuksek_bayt_kaydi(const std::string& kayit);

/// Kayıt adı dword (32-bit) mi?
bool dword_kaydi(const std::string& kayit);

/// Sabit yığın + kayıt/bayrak yorumlayıcı (ConstantStack portu).
class SabitYigin {
   public:
    /// isaretci_bayti: 4 (x86) ya da 8 (x64).
    explicit SabitYigin(unsigned isaretci_bayti = 8)
        : isaretci_bayti_(isaretci_bayti),
          yigin_kaydi_(isaretci_bayti == 4 ? "esp" : "rsp") {}

    // Bayraklar: -1 bilinmiyor, 0/1 kanıtlanmış değer.
    int carry = -1;
    int zero = -1;
    int sign = -1;
    int overflow = -1;

    /// Koşullu dallanma kararı (mnemonik → 0/1 kanıt, -1 bilinmiyor).
    int dal_karari(const std::string& mnemonik) const;

    /// Bir talimatı uygula. sonraki_va: call'ın yığına yazacağı dönüş adresi.
    void uygula(const disasm::Talimat& t, uint64_t sonraki_va);

    /// Model hâlâ tutarlı mı? (rsp'yi belirsiz biçimde değiştiren kod → false)
    bool gecerli() const { return gecerli_; }
    int64_t sp() const { return sp_; }

    /// Yığın ofsetinden sabit değeri oku (tamamı biliniyorsa).
    bool oku(int64_t ofset, unsigned boyut, uint64_t& deger) const;

   private:
    void yaz(int64_t ofset, unsigned boyut, uint64_t deger, bool biliniyor);
    void tekli_bayraklar(const std::string& mn, uint64_t orijinal,
                         uint64_t deger, unsigned bitler);
    bool yer_degistirme(const disasm::Operand& op, int64_t& ofset) const;

    std::map<int64_t, uint8_t> baytlar_;
    std::map<std::string, uint32_t> kayitlar_;
    int64_t sp_ = 0;
    bool gecerli_ = true;
    unsigned isaretci_bayti_;
    std::string yigin_kaydi_;
};

/// Bit-döndürme imzası: 'mov r32, imm' + komşu 'sar/shr alt_kayıt, imm'
/// çiftinin ürettiği SF işareti (0/1); kanıtlanamazsa -1.
/// (KozCRC constantShiftSign — js/jns opaque predicate kanıtları için.)
int sabit_kaydirma_isareti(const disasm::Talimat& atama,
                           const disasm::Talimat& kaydirma);

}  // namespace vmp
