// vmp/vm/emulatu.cpp — x86-32 alt-küme emülatörü (H4) —
// legacy/python/vmp394/emulatu.py sadık C++ portu (Faz-2).
#include "vmp/vm/emulatu.hpp"

#include <algorithm>
#include <cstring>
#include <set>

#include "vmp/core/hexutil.hpp"

namespace vmp {
namespace emulatu {

const char* const REG32[8] = {"eax", "ecx", "edx", "ebx",
                              "esp", "ebp", "esi", "edi"};

namespace {

// Python _PARITE paritesi: bin(i).count('1') % 2 == 0 (çift sayıda 1-biti)
inline bool parite_mi(uint8_t v) { return __builtin_popcount(v) % 2 == 0; }

// koşul → bayrak bağımlılığı (H4 çatal denetimi)
const int KOSUL_BAYRAK[16][3] = {
    {OF, -1, -1}, {OF, -1, -1}, {CF, -1, -1}, {CF, -1, -1}, {ZF, -1, -1},
    {ZF, -1, -1}, {CF, ZF, -1}, {CF, ZF, -1}, {SF, -1, -1}, {SF, -1, -1},
    {PF, -1, -1}, {PF, -1, -1}, {SF, OF, -1}, {SF, OF, -1},
    {SF, OF, ZF}, {SF, OF, ZF}};

inline uint32_t maske_of(int boy) {
    return boy == 32 ? 0xFFFFFFFFu : ((1u << boy) - 1);
}

inline int isaret_bit(int boy) { return boy - 1; }

inline int64_t isaretli(uint32_t v, int boy) {
    v &= maske_of(boy);
    int64_t yari = int64_t(1) << (boy - 1);
    return v >= uint64_t(yari) ? int64_t(v) - (int64_t(1) << boy) : int64_t(v);
}

}  // namespace

// ═══════════════════════════════ Bellek ═════════════════════════════════════

std::vector<uint8_t>& Bellek::sayfa_al(uint32_t va, bool& yumusak_acildi) {
    uint32_t p = va & ~0xFFFu;
    auto it = sayfalar_.find(p);
    if (it == sayfalar_.end()) {
        if (!yumusak)
            throw EmulasyonHata("haritalanmamış bellek 0x" +
                                hex0x(va & 0xFFFFFFFFu));
        it = sayfalar_.emplace(p, std::vector<uint8_t>(0x1000, 0)).first;
        rastgele_sayfalar_.push_back(p);
        rastgele_anahtarlar_[p] = true;
        yumusak_acildi = true;
    }
    yumusak_acildi = false;
    return it->second;
}

void Bellek::ata(uint32_t va, const uint8_t* veri, size_t uzunluk) {
    // Python 'ata': sayfaları DOĞRUDAN oluşturur (yumuşak mod denetimi ve
    // yazma günlüğü YOK — kurulum/yükleme yazması).
    for (size_t k = 0; k < uzunluk; ++k) {
        uint32_t a = (va + uint32_t(k)) & 0xFFFFFFFFu;
        uint32_t p = a & ~0xFFFu;
        auto it = sayfalar_.find(p);
        if (it == sayfalar_.end())
            it = sayfalar_.emplace(p, std::vector<uint8_t>(0x1000, 0)).first;
        it->second[a & 0xFFF] = veri[k];
    }
}

uint8_t Bellek::oku8(uint32_t va) {
    va &= 0xFFFFFFFFu;
    if (va < 0x10000)
        throw EmulasyonHata("null-yakını okuma 0x" + hex0x(va));
    bool yd;
    auto& s = sayfa_al(va, yd);
    return s[va & 0xFFF];
}

uint16_t Bellek::oku16(uint32_t va) {
    va &= 0xFFFFFFFFu;
    return uint16_t(oku8(va) | (oku8(va + 1) << 8));
}

uint32_t Bellek::oku32(uint32_t va) {
    va &= 0xFFFFFFFFu;
    return uint32_t(oku8(va)) | (uint32_t(oku8(va + 1)) << 8) |
           (uint32_t(oku8(va + 2)) << 16) | (uint32_t(oku8(va + 3)) << 24);
}

void Bellek::oku_blob(uint32_t va, size_t n, uint8_t* cikti) {
    va &= 0xFFFFFFFFu;
    for (size_t k = 0; k < n; ++k) cikti[k] = oku8(va + uint32_t(k));
}

void Bellek::yaz8(uint32_t va, uint8_t v) {
    va &= 0xFFFFFFFFu;
    if (va < 0x10000)
        throw EmulasyonHata("null-yakını yazma 0x" + hex0x(va));
    uint32_t p = va & ~0xFFFu;
    bool yd;
    auto& s = sayfa_al(va, yd);
    if (gunluk_) gunluk_->push_back({p, uint16_t(va & 0xFFF), s[va & 0xFFF]});
    s[va & 0xFFF] = v;
}

void Bellek::yaz16(uint32_t va, uint16_t v) {
    yaz8(va, uint8_t(v));
    yaz8(va + 1, uint8_t(v >> 8));
}

void Bellek::yaz32(uint32_t va, uint32_t v) {
    for (int k = 0; k < 4; ++k) yaz8(va + k, uint8_t(v >> (8 * k)));
}

void Bellek::gunluk_geri_sar(size_t uzunluk) {
    if (!gunluk_) return;
    while (gunluk_->size() > uzunluk) {
        auto kayit = gunluk_->back();
        gunluk_->pop_back();
        auto it = sayfalar_.find(kayit.sayfa_taban);
        if (it != sayfalar_.end())
            it->second[kayit.ofset] = kayit.eski;
    }
}

void Bellek::rastgele_doldur(std::mt19937& rng) {
    for (uint32_t p : rastgele_sayfalar_) {
        auto it = sayfalar_.find(p);
        if (it == sayfalar_.end()) continue;
        for (size_t i = 0; i + 3 < it->second.size(); i += 4) {
            uint32_t v = rng();
            it->second[i] = uint8_t(v);
            it->second[i + 1] = uint8_t(v >> 8);
            it->second[i + 2] = uint8_t(v >> 16);
            it->second[i + 3] = uint8_t(v >> 24);
        }
    }
}

// ═════════════════════════════ Emulator ════════════════════════════════════

Emulator::Emulator(Bellek& bellek, uint32_t giris_va, uint32_t donus_va,
                   uint32_t yigin_va, uint32_t guvenli_va, uint32_t butce,
                   std::optional<uint32_t> arguman)
    : b_(bellek) {
    eip = giris_va;
    this->butce = butce;
    this->guvenli_va = guvenli_va;
    donus_va_ = donus_va;
    // yığın + güvenli sayfa kurulumu (Y34 K-zinciri ilkesi: gerçekçi ortam)
    for (uint32_t p = yigin_va; p < yigin_va + 0x20000; p += 0x1000)
        bellek.sayfa_hazirla(p);
    for (uint32_t p = guvenli_va; p < guvenli_va + 0x10000; p += 0x1000)
        bellek.sayfa_hazirla(p);
    r[4] = yigin_va + 0x18000;  // esp
    if (arguman) {
        push32_(*arguman);
        push_leke_(r[4], 0);
    }
    push32_(donus_va);
    // dönüş adresinin lekesi: tam (32 bit) — kimlik zinciri tohumu
    push_leke_(r[4], 0xFFFFFFFF);
    // belirsizlik (H4): çağıran yazmaçları — gerçek değerleri statikte
    // bilinmez (yalnız esp bilinir: emülatörün kendisi kurar)
    for (int k = 0; k < 8; ++k) belirsiz[k] = 1;
    belirsiz[4] = 0;
    // çağıran yazmaçları: güvenli sayfayı gösteren zararsız değerler
    for (int k : {0, 1, 2, 3, 5, 6, 7}) r[k] = guvenli_va;
}

// yardımcı: (kaldırıldı — sayfa_hazirla kullanılıyor)

void Emulator::push32_(uint32_t v) {
    r[4] = (r[4] - 4) & 0xFFFFFFFFu;
    b_.yaz32(r[4], v);
}

uint32_t Emulator::pop32_() {
    uint32_t v = b_.oku32(r[4]);
    r[4] = (r[4] + 4) & 0xFFFFFFFFu;
    return v;
}

void Emulator::push_leke_(uint32_t va, uint32_t lk) {
    ylk_[va & ~3u] = lk;
}

uint32_t Emulator::pop_leke_(uint32_t va) {
    auto it = ylk_.find(va & ~3u);
    uint32_t v = (it != ylk_.end()) ? it->second : 0;
    ylk_.erase(va & ~3u);
    return v;
}

// ── bayrak yardımcıları ─────────────────────────────────────────────────────

void Emulator::bayrak_belirsiz_guncelle_() {
    uint8_t toplam = girdi_belirsiz_.first | girdi_belirsiz_.second;
    if (toplam)
        for (int f : {CF, PF, AF, ZF, SF, OF}) fl_belirsiz[f] = 1;
}

void Emulator::mantik_bayrak_(uint32_t sonuc, uint32_t maske) {
    sonuc &= maske;
    fl[ZF] = (sonuc == 0) ? 1 : 0;
    fl[SF] = int((sonuc >> isaret_bit(32)) & 1u) != 0 ? 1 : 0;
    // maske.bit_length()-1: 8→7, 16→15, 32→31
    int isaret = 7;
    if (maske == 0xFFFF) isaret = 15;
    else if (maske == 0xFFFFFFFFu) isaret = 31;
    fl[SF] = int((sonuc >> isaret) & 1u);
    fl[PF] = parite_mi(uint8_t(sonuc & 0xFF)) ? 1 : 0;
    bayrak_belirsiz_guncelle_();
}

uint32_t Emulator::toplama_bayrak_(uint32_t a, uint32_t b, uint32_t tasan,
                                    uint32_t maske) {
    uint64_t tam = uint64_t(a) + b + tasan;
    uint32_t sonuc = uint32_t(tam & maske);
    int isaret = (maske == 0xFFFF) ? 15 : (maske == 0xFFFFFFFFu ? 31 : 7);
    fl[CF] = (tam > maske) ? 1 : 0;
    fl[OF] = int(((~(a ^ b)) & (a ^ sonuc)) >> isaret) & 1;
    fl[AF] = int((a ^ b ^ sonuc) >> 4) & 1;
    mantik_bayrak_(sonuc, maske);
    bayrak_belirsiz_guncelle_();
    return sonuc;
}

uint32_t Emulator::cikarma_bayrak_(uint32_t a, uint32_t b, uint32_t borc,
                                    uint32_t maske) {
    uint64_t tam = uint64_t(a) - b - borc;
    uint32_t sonuc = uint32_t(tam & maske);
    int isaret = (maske == 0xFFFF) ? 15 : (maske == 0xFFFFFFFFu ? 31 : 7);
    fl[CF] = (a < uint64_t(b) + borc) ? 1 : 0;
    fl[OF] = int(((a ^ b) & (a ^ sonuc)) >> isaret) & 1;
    fl[AF] = int((a ^ b ^ sonuc) >> 4) & 1;
    mantik_bayrak_(sonuc, maske);
    bayrak_belirsiz_guncelle_();
    return sonuc;
}

bool Emulator::sart_(uint8_t kod) {
    switch (kod) {
        case 0: return fl[OF] != 0;
        case 1: return fl[OF] == 0;
        case 2: return fl[CF] != 0;
        case 3: return fl[CF] == 0;
        case 4: return fl[ZF] != 0;
        case 5: return fl[ZF] == 0;
        case 6: return fl[CF] != 0 || fl[ZF] != 0;
        case 7: return fl[CF] == 0 && fl[ZF] == 0;
        case 8: return fl[SF] != 0;
        case 9: return fl[SF] == 0;
        case 10: return fl[PF] != 0;
        case 11: return fl[PF] == 0;
        case 12: return fl[SF] != fl[OF];
        case 13: return fl[SF] == fl[OF];
        case 14: return fl[ZF] != 0 || (fl[SF] != fl[OF]);
        default: return fl[ZF] == 0 && fl[SF] == fl[OF];  // 15
    }
}

// ── modrm/sib çözümleme ─────────────────────────────────────────────────────

uint8_t Emulator::bayt_(size_t of) {
    if (of < sizeof(tampon_)) return tampon_[of];
    return b_.oku8(eip + of);
}

Emulator::ModrmSonuc Emulator::modrm_(size_t i) {
    // Dönüş: i sonda reg; rm bellek_mi=false → yazmaç, true → rm_va
    uint8_t modrm = bayt_(i);
    ++i;
    ModrmSonuc m;
    m.reg = (modrm >> 3) & 7;
    uint8_t mod = modrm >> 6;
    uint8_t rm = modrm & 7;
    if (mod == 3) {
        m.i = i;
        m.bellek_mi = false;
        m.rm_reg = rm;
        m.rm_va = 0;
        return m;
    }
    if (mod == 0 && rm == 5) {  // disp32 mutlak
        m.rm_va = bayt_(i) | (uint32_t(bayt_(i + 1)) << 8) |
                  (uint32_t(bayt_(i + 2)) << 16) |
                  (uint32_t(bayt_(i + 3)) << 24);
        m.i = i + 4;
        m.bellek_mi = true;
        return m;
    }
    uint64_t of;
    if (rm == 4) {  // SIB
        uint8_t sib = bayt_(i);
        ++i;
        uint32_t olcek = 1u << (sib >> 6);
        uint8_t indeks = (sib >> 3) & 7;
        uint8_t taban = sib & 7;
        uint32_t baz = (taban == 5 && mod == 0) ? 0 : r[taban];
        of = uint64_t(baz) +
             uint64_t(indeks != 4 ? r[indeks] : 0) * olcek;
    } else {
        of = r[rm];
    }
    if (mod == 1) {
        uint8_t d = bayt_(i);
        of += int32_t(d >= 128 ? int32_t(d) - 256 : int32_t(d));
        ++i;
    } else if (mod == 2) {
        of += bayt_(i) | (uint32_t(bayt_(i + 1)) << 8) |
              (uint32_t(bayt_(i + 2)) << 16) | (uint32_t(bayt_(i + 3)) << 24);
        i += 4;
    }
    m.i = i;
    m.bellek_mi = true;
    m.rm_va = uint32_t(of & 0xFFFFFFFFu);
    return m;
}

uint32_t Emulator::yazmac_oku_(uint8_t idx, int boy) {
    if (boy == 32) return r[idx];
    if (boy == 16) return r[idx] & 0xFFFF;
    return (r[idx & 3] >> (idx & 4 ? 8 : 0)) & 0xFF;
}

void Emulator::yazmac_yaz_(uint8_t idx, uint32_t v, int boy,
                           std::optional<uint32_t> leke) {
    if (boy == 32) {
        r[idx] = v & 0xFFFFFFFFu;
    } else if (boy == 16) {
        r[idx] = (r[idx] & 0xFFFF0000u) | (v & 0xFFFF);
    } else {
        uint32_t mevcut = r[idx & 3];
        int kaydir = (idx & 4) ? 8 : 0;
        r[idx & 3] = (mevcut & ~(0xFFu << kaydir)) |
                     ((v & 0xFF) << kaydir);
    }
    if (leke) {
        if (boy == 32) this->leke[idx] = *leke;
        else this->leke[idx] |= *leke;
    }
}

uint32_t Emulator::isle_oku_(const ModrmSonuc& m, int boy) {
    if (!m.bellek_mi) return yazmac_oku_(m.rm_reg, boy);
    if (boy == 32) return b_.oku32(m.rm_va);
    if (boy == 16) return b_.oku16(m.rm_va);
    return b_.oku8(m.rm_va);
}

void Emulator::isle_yaz_(const ModrmSonuc& m, uint32_t v, int boy,
                         std::optional<uint32_t> leke) {
    if (!m.bellek_mi) {
        yazmac_yaz_(m.rm_reg, v, boy, leke);
        return;
    }
    if (boy == 32) b_.yaz32(m.rm_va, v);
    else if (boy == 16) b_.yaz16(m.rm_va, uint16_t(v));
    else b_.yaz8(m.rm_va, uint8_t(v));
    // bellek lekesi: dönüş adresi yığıt yuvalarında yaşar (Ö56/Ö59)
    if (leke) ylk_[m.rm_va & ~3u] = *leke;
}

uint32_t Emulator::isle_leke_(const ModrmSonuc& m) {
    if (!m.bellek_mi) return leke[m.rm_reg];
    auto it = ylk_.find(m.rm_va & ~3u);
    return it != ylk_.end() ? it->second : 0;
}

uint8_t Emulator::isle_belirsiz_(const ModrmSonuc& m,
                                 std::optional<uint32_t> deger) {
    if (!m.bellek_mi) return belirsiz[m.rm_reg];
    uint32_t v = deger ? *deger : isle_oku_(m, 32);
    if (v == 0 || b_.yumusak_sayfa_mi(m.rm_va)) return 1;
    return 0;
}

// ── ALU/kaydırma ────────────────────────────────────────────────────────────

uint32_t Emulator::alu_(uint8_t op, uint32_t a, uint32_t b, int boy,
                        std::optional<uint8_t> ba, std::optional<uint8_t> bb) {
    if (ba) girdi_belirsiz_ = {*ba, bb ? *bb : uint8_t(0)};
    uint32_t maske = maske_of(boy);
    uint32_t sonuc = 0;
    switch (op) {
        case 0: sonuc = toplama_bayrak_(a, b, 0, maske); break;      // add
        case 1:                                                       // or
            sonuc = a | b;
            fl[CF] = fl[OF] = fl[AF] = 0;
            mantik_bayrak_(sonuc, maske);
            break;
        case 2: sonuc = toplama_bayrak_(a, b, uint32_t(fl[CF]), maske); break;
        case 3: sonuc = cikarma_bayrak_(a, b, uint32_t(fl[CF]), maske); break;
        case 4:                                                       // and
            sonuc = a & b;
            fl[CF] = fl[OF] = fl[AF] = 0;
            mantik_bayrak_(sonuc, maske);
            break;
        case 5: sonuc = cikarma_bayrak_(a, b, 0, maske); break;      // sub
        case 6:                                                       // xor
            sonuc = a ^ b;
            fl[CF] = fl[OF] = fl[AF] = 0;
            mantik_bayrak_(sonuc, maske);
            break;
        default: sonuc = cikarma_bayrak_(a, b, 0, maske); break;     // cmp
    }
    return sonuc & maske;
}

uint32_t Emulator::kaydir_(uint8_t op, uint32_t v, uint32_t sayi, int boy) {
    // grp2: 0=rol 1=ror 2=rcl 3=rcr 4=shl 5=shr 6=sal 7=sar
    uint32_t maske = maske_of(boy);
    v &= maske;
    if (op <= 3) {  // döndürmeler
        int genislik = boy + ((op == 2 || op == 3) ? 1 : 0);
        sayi %= genislik;
        if (sayi == 0) {
            fl[OF] = 0;
            return v;
        }
        uint32_t sonuc;
        if (op == 0) {  // rol
            sonuc = ((v << sayi) | (v >> (boy - sayi))) & maske;
            fl[CF] = int(sonuc & 1);
            fl[OF] = int((sonuc >> (boy - 1)) & 1) ^ fl[CF];
        } else if (op == 1) {  // ror
            sonuc = ((v >> sayi) | (v << (boy - sayi))) & maske;
            fl[CF] = int((sonuc >> (boy - 1)) & 1);
            fl[OF] = int(((sonuc >> (boy - 1)) ^ (sonuc >> (boy - 2))) & 1);
        } else {  // rcl/rcr
            // Faz-A (UBSan bulgusu): `cf << 32` (boy=32) uint32'te UB idi —
            // tum 64-bit taşınır; değerler birebir aynı, UB yok
            uint32_t cf = uint32_t(fl[CF]);
            uint64_t tum = uint64_t(v) | (uint64_t(cf) << boy);  // boy+1 bit
            if (op == 2) {
                sonuc = uint32_t((tum << sayi) | (tum >> (genislik - sayi))) &
                        maske;
                fl[CF] = int((tum >> (genislik - sayi)) & 1);
            } else {
                sonuc = uint32_t((tum >> sayi) | (tum << (genislik - sayi))) &
                        maske;
                fl[CF] = sayi ? int((tum >> (sayi - 1)) & 1) : int(cf);
            }
            fl[OF] = int((sonuc >> (boy - 1)) & 1) ^ fl[CF];
        }
        return sonuc;
    }
    sayi &= 31;
    if (sayi == 0) return v;
    int isaret = (v >> (boy - 1)) & 1;
    uint32_t sonuc;
    if (op == 4 || op == 6) {  // shl/sal
        sonuc = (v << sayi) & maske;
        fl[CF] = (sayi <= uint32_t(boy)) ? int((v >> (boy - sayi)) & 1) : 0;
        fl[OF] = int((sonuc >> (boy - 1)) & 1) ^ fl[CF];
    } else if (op == 5) {  // shr
        sonuc = v >> sayi;
        fl[CF] = int((v >> (sayi - 1)) & 1);
        fl[OF] = isaret;
    } else {  // sar
        int64_t s = int64_t(v) - (int64_t(isaret) << boy);
        sonuc = uint32_t((s >> sayi) & maske);
        fl[CF] = int((s >> (sayi - 1)) & 1);
        fl[OF] = 0;
    }
    mantik_bayrak_(sonuc, maske);
    return sonuc;
}

std::pair<size_t, uint32_t> Emulator::imm_(size_t i, int boy) {
    if (boy == 32)
        return {i + 4, bayt_(i) | (uint32_t(bayt_(i + 1)) << 8) |
                           (uint32_t(bayt_(i + 2)) << 16) |
                           (uint32_t(bayt_(i + 3)) << 24)};
    if (boy == 16)
        return {i + 2, bayt_(i) | (uint32_t(bayt_(i + 1)) << 8)};
    return {i + 1, bayt_(i)};
}

std::pair<size_t, int32_t> Emulator::imm_isaretli_(size_t i, int boy) {
    auto [i2, v] = imm_(i, boy);
    uint32_t yari = 1u << (boy - 1);
    // Faz-A (UBSan bulgusu): `1u << 32` UB idi ve x86 donanım maskelemesiyle
    // 1 üretiyordu → v-1 (Python paritesindeki v-2^32 DEĞİL) — rel32 geriye
    // sıçramalar 1 bayt kayıyordu. 64-bit aritmetikle Python-parite düzeltildi
    return {i2, v >= yari
                    ? int32_t(uint64_t(v) - (uint64_t(1) << boy))
                    : int32_t(v)};
}

std::pair<size_t, uint32_t> Emulator::rel_(size_t i, int boy,
                                            uint32_t sonraki) {
    auto [i2, d] = imm_isaretli_(i, boy);
    return {i2, uint32_t(int32_t(eip) + int32_t(sonraki) + d) & 0xFFFFFFFFu};
}

void Emulator::dal_denetle_(uint8_t kod, uint32_t hedef, size_t i) {
    if (!catal_modu) return;
    for (int k = 0; k < 3; ++k) {
        int f = KOSUL_BAYRAK[kod][k];
        if (f < 0) break;
        if (fl_belirsiz[f]) throw DalBelirsiz(hedef, uint32_t(eip + i));
    }
}

bool Emulator::ret_devam_(uint32_t hedef) {
    if (hedef == donus_va_) return false;
    if (!kod_alani) return false;
    return kod_alani->first <= hedef && hedef < kod_alani->second;
}

uint32_t Emulator::bayraklar() const {
    return ((uint32_t(fl[CF])) | 2 | (uint32_t(fl[PF]) << 2) |
            (uint32_t(fl[AF]) << 4) | (uint32_t(fl[ZF]) << 6) |
            (uint32_t(fl[SF]) << 7) | (uint32_t(fl[DF]) << 10) |
            (uint32_t(fl[OF]) << 11) | 0xF002u) &
           0xFFFF;
}

void Emulator::bayraklar_ata(uint32_t v) {
    fl[CF] = int(v & 1);
    fl[PF] = int((v >> 2) & 1);
    fl[AF] = int((v >> 4) & 1);
    fl[ZF] = int((v >> 6) & 1);
    fl[SF] = int((v >> 7) & 1);
    fl[DF] = int((v >> 10) & 1);
    fl[OF] = int((v >> 11) & 1);
}

EmulatorAnlik Emulator::anlik() const {
    EmulatorAnlik a;
    memcpy(a.r, r, sizeof(r));
    a.eip = eip;
    memcpy(a.fl, fl, sizeof(fl));
    memcpy(a.leke, leke, sizeof(leke));
    memcpy(a.belirsiz, belirsiz, sizeof(belirsiz));
    memcpy(a.fl_belirsiz, fl_belirsiz, sizeof(fl_belirsiz));
    memcpy(a.yuk_kaynak, yuk_kaynak, sizeof(yuk_kaynak));
    a.ylk = ylk_;
    a.adim_sayisi = adim_sayisi;
    a.gunluk_uzunluk = 0;  // Bellek'e erişim yok — coklu_yol doldurur
    a.dallar_uzunluk = dallar.size();
    return a;
}

void Emulator::geri_sar(const EmulatorAnlik& a) {
    memcpy(r, a.r, sizeof(r));
    eip = a.eip;
    memcpy(fl, a.fl, sizeof(fl));
    memcpy(leke, a.leke, sizeof(leke));
    memcpy(belirsiz, a.belirsiz, sizeof(belirsiz));
    memcpy(fl_belirsiz, a.fl_belirsiz, sizeof(a.fl_belirsiz));
    memcpy(yuk_kaynak, a.yuk_kaynak, sizeof(yuk_kaynak));
    ylk_ = a.ylk;
    adim_sayisi = a.adim_sayisi;
    dallar.resize(a.dallar_uzunluk);
}

// ═══════════════ tek adım: talimat çöz ve yürüt (Python adim sadık portu) ═══
Emulator::AdimSonuc Emulator::adim() {
    AdimSonuc sonuc;
    ++adim_sayisi;
    if (adim_sayisi > butce) {
        durum = "butce";
        throw EmulasyonHata("talimat bütçesi aşıldı");
    }
    b_.oku_blob(eip, 16, tampon_);
    uint8_t op = tampon_[0];
    int boy = 32;
    size_t i = 1;
    // önekler
    while (true) {
        if (op == 0x66) {
            boy = 16;
        } else if (op == 0x26 || op == 0x2E || op == 0x36 || op == 0x3E ||
                   op == 0xF0) {
            // bölüm/kilitle — yoksay
        } else if (op == 0x64 || op == 0x65 || op == 0x67) {
            throw EmulasyonHata("segment/adres öneki — destek dışı");
        } else {
            break;
        }
        op = bayt_(i);
        ++i;
    }
    char ad_b[8];
    snprintf(ad_b, sizeof(ad_b), "%02x", op);
    sonuc.ad = ad_b;

    // ── 0F iki-bayt ─────────────────────────────────────────────────────────
    if (op == 0x0F) {
        uint8_t op2 = bayt_(i);
        ++i;
        snprintf(ad_b, sizeof(ad_b), "0f%02x", op2);
        sonuc.ad = ad_b;
        if (op2 >= 0x80 && op2 <= 0x8F) {  // jcc rel16/32
            int rel_boy = (boy == 32) ? 4 : 2;
            auto [i2, hedef] = rel_(i, boy, uint32_t(i + rel_boy));
            i = i2;
            dal_denetle_(op2 & 15, hedef, i);
            if (sart_(op2 & 15)) {
                dallar.push_back(hedef);
                eip = hedef;
                sonuc.hedef_var = true;
                sonuc.hedef = hedef;
                return sonuc;
            }
            eip += i;
            return sonuc;
        }
        if (op2 >= 0x90 && op2 <= 0x9F) {  // setcc rm8
            auto m = modrm_(i);
            i = m.i;
            isle_yaz_(m, sart_(op2 & 15) ? 1 : 0, 8);
        } else if (op2 >= 0x40 && op2 <= 0x4F) {  // cmovcc
            auto m = modrm_(i);
            i = m.i;
            bool kosul_belirsiz = false;
            for (int k = 0; k < 3; ++k) {
                int f = KOSUL_BAYRAK[op2 & 15][k];
                if (f < 0) break;
                if (fl_belirsiz[f]) kosul_belirsiz = true;
            }
            if (sart_(op2 & 15)) {
                uint32_t lk = isle_leke_(m);
                yazmac_yaz_(m.reg, isle_oku_(m, boy), boy, lk);
                if (!m.bellek_mi)
                    belirsiz[m.reg] = uint8_t(
                        belirsiz[m.rm_reg] | (kosul_belirsiz ? 1 : 0));
                else
                    belirsiz[m.reg] = kosul_belirsiz ? 1 : 0;
            }
        } else if (op2 == 0xAF) {  // imul r,rm
            auto m = modrm_(i);
            i = m.i;
            uint32_t a = yazmac_oku_(m.reg, boy), b2 = isle_oku_(m, boy);
            int64_t tam = isaretli(a, boy) * isaretli(b2, boy);
            uint32_t r = uint32_t(tam) & maske_of(boy);
            bool tasan = tam < -(int64_t(1) << (boy - 1)) ||
                         tam >= (int64_t(1) << (boy - 1));
            fl[CF] = fl[OF] = tasan ? 1 : 0;
            yazmac_yaz_(m.reg, r, boy, leke[m.reg] | isle_leke_(m));
        } else if (op2 == 0xB6 || op2 == 0xBE || op2 == 0xB7 || op2 == 0xBF) {
            auto m = modrm_(i);  // movzx/movsx
            i = m.i;
            int kaynak_boy = (op2 == 0xB6 || op2 == 0xBE) ? 8 : 16;
            uint32_t v = isle_oku_(m, kaynak_boy);
            if (op2 == 0xBE || op2 == 0xBF) {  // işaret-uzat
                uint32_t yari = 1u << (kaynak_boy - 1);
                if (v >= yari) v -= (1u << kaynak_boy);
            }
            yazmac_yaz_(m.reg, v & 0xFFFFFFFFu, boy, isle_leke_(m));
        } else if (op2 == 0xC0 || op2 == 0xC1) {  // xadd rm8/r32, r
            auto m = modrm_(i);
            i = m.i;
            int b_boy = (op2 == 0xC0) ? 8 : boy;
            uint32_t a = isle_oku_(m, b_boy);
            uint32_t b2 = yazmac_oku_(m.reg, b_boy);
            uint32_t r = alu_(0, a, b2, b_boy);
            uint32_t lk = isle_leke_(m) | leke[m.reg];
            isle_yaz_(m, r, b_boy);
            yazmac_yaz_(m.reg, a, b_boy, lk);
        } else if (op2 == 0xB0 || op2 == 0xB1) {  // cmpxchg
            auto m = modrm_(i);
            i = m.i;
            int b_boy = (op2 == 0xB0) ? 8 : boy;
            uint32_t akum = yazmac_oku_(0, b_boy);
            uint32_t a = isle_oku_(m, b_boy);
            alu_(7, akum, a, b_boy);  // cmp akum, rm
            if (fl[ZF])
                isle_yaz_(m, yazmac_oku_(m.reg, b_boy), b_boy);
            else
                yazmac_yaz_(0, a, b_boy, isle_leke_(m));
        } else if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB) {
            auto m = modrm_(i);  // bt/bts/btr/btc
            i = m.i;
            if (!m.bellek_mi) {
                uint32_t bit = yazmac_oku_(m.reg, boy) & 31;
                uint32_t v = yazmac_oku_(m.rm_reg, boy);
                fl[CF] = int((v >> bit) & 1);
                if (op2 == 0xAB) v |= (1u << bit);
                else if (op2 == 0xB3) v &= ~(1u << bit);
                else if (op2 == 0xBB) v ^= (1u << bit);
                yazmac_yaz_(m.rm_reg, v & 0xFFFFFFFFu, boy, leke[m.rm_reg]);
            } else {
                uint32_t bit = yazmac_oku_(m.reg, boy);
                uint32_t va = uint32_t((uint64_t(m.rm_va) + 4ull * (bit / 32)) &
                                       0xFFFFFFFFu);
                uint32_t v = b_.oku32(va);
                fl[CF] = int((v >> (bit % 32)) & 1);
                if (op2 == 0xAB) b_.yaz32(va, v | (1u << (bit % 32)));
                else if (op2 == 0xB3) b_.yaz32(va, v & ~(1u << (bit % 32)));
                else if (op2 == 0xBB) b_.yaz32(va, v ^ (1u << (bit % 32)));
            }
        } else if (op2 == 0xBA) {  // grp8 bt rm,imm8
            auto m = modrm_(i);
            i = m.i;
            uint32_t bit = bayt_(i);
            ++i;
            uint32_t v = isle_oku_(m, boy);
            fl[CF] = int((v >> (bit & 31)) & 1);
            if (m.reg == 5) isle_yaz_(m, v | (1u << (bit & 31)), boy);
            else if (m.reg == 6) isle_yaz_(m, v & ~(1u << (bit & 31)), boy);
            else if (m.reg == 7) isle_yaz_(m, v ^ (1u << (bit & 31)), boy);
        } else if (op2 >= 0xC8 && op2 <= 0xCF) {  // bswap
            uint8_t ridx = op2 & 7;
            uint32_t v = r[ridx];
            r[ridx] = ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
                      ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF);
        } else if (op2 == 0xA0 || op2 == 0xA1 || op2 == 0xA8 || op2 == 0xA9) {
            throw EmulasyonHata("fs/gs talimatı");
        } else if (op2 == 0x0B) {
            throw EmulasyonHata("ud2");
        } else {
            throw EmulasyonHata("bilinmeyen 0f opcode");
        }
        eip += i;
        return sonuc;
    }

    // ── tek-bayt opcode'lar ─────────────────────────────────────────────────
    if (op <= 0x3F && (op & 7) < 6 &&
        !(op == 0x06 || op == 0x07 || op == 0x0E || op == 0x16 || op == 0x17 ||
          op == 0x1E || op == 0x1F || op == 0x27 || op == 0x2F || op == 0x37 ||
          op == 0x3F)) {
        uint8_t tur = op >> 3;
        uint8_t alt = op & 7;
        if (alt == 0 || alt == 1) {  // ALU r/m, r
            auto m = modrm_(i);
            i = m.i;
            int b_boy = (alt == 0 && boy == 32) ? 8 : boy;
            uint32_t lk = isle_leke_(m) | leke[m.reg];
            // xor/sub reg,kendisi → sonuç kesin 0 → leke sıfırlanır
            if ((tur == 5 || tur == 6) && !m.bellek_mi && m.rm_reg == m.reg)
                lk = 0;
            uint32_t va = isle_oku_(m, b_boy), vb = yazmac_oku_(m.reg, b_boy);
            uint8_t ba = isle_belirsiz_(m, va), bb = belirsiz[m.reg];
            uint32_t r = alu_(tur, va, vb, b_boy, ba, bb);
            if (tur != 7) isle_yaz_(m, r, b_boy, lk);
        } else if (alt == 2 || alt == 3) {  // ALU r, r/m
            auto m = modrm_(i);
            i = m.i;
            int b_boy = (alt == 2 && boy == 32) ? 8 : boy;
            uint32_t lk = leke[m.reg] | isle_leke_(m);
            if ((tur == 5 || tur == 6) && !m.bellek_mi && m.rm_reg == m.reg)
                lk = 0;
            uint32_t va = yazmac_oku_(m.reg, b_boy), vb = isle_oku_(m, b_boy);
            uint8_t ba = belirsiz[m.reg], bb = isle_belirsiz_(m, vb);
            uint32_t r = alu_(tur, va, vb, b_boy, ba, bb);
            if (tur != 7) {
                yazmac_yaz_(m.reg, r, b_boy, lk);
                if (!m.bellek_mi)
                    belirsiz[m.reg] =
                        (ba == 0 && bb == 0) ? 0 : uint8_t(ba | bb);
                else
                    belirsiz[m.reg] = uint8_t(ba | bb);
            }
        } else if (alt == 4) {  // AL, imm8
            auto [i2, imm] = imm_(i, 8);
            i = i2;
            uint32_t r = alu_(tur, yazmac_oku_(0, 8), imm, 8, belirsiz[0],
                              uint8_t(0));
            if (tur != 7) yazmac_yaz_(0, r, 8, leke[0]);
        } else {  // eAX, imm (alt == 5)
            auto [i2, imm] = imm_(i, boy);
            i = i2;
            uint32_t r = alu_(tur, yazmac_oku_(0, boy), imm, boy, belirsiz[0],
                              uint8_t(0));
            if (tur != 7) yazmac_yaz_(0, r, boy, leke[0]);
        }
    } else if (op == 0x06 || op == 0x0E || op == 0x16 || op == 0x1E) {
        throw EmulasyonHata("push seg");
    } else if (op == 0x07 || op == 0x17 || op == 0x1F) {
        throw EmulasyonHata("pop seg (priv.)");
    } else if (op == 0x27 || op == 0x2F || op == 0x37 || op == 0x3F) {
        throw EmulasyonHata("bcd");
    } else if (op >= 0x40 && op <= 0x47) {  // inc r32 (CF korunur)
        uint8_t ridx = op & 7;
        int eski_cf = fl[CF];
        uint32_t v = alu_(0, r[ridx], 1, boy, belirsiz[ridx], uint8_t(0));
        r[ridx] = v & 0xFFFFFFFFu;
        fl[CF] = eski_cf;
    } else if (op >= 0x48 && op <= 0x4F) {  // dec r32 (CF korunur)
        uint8_t ridx = op & 7;
        int eski_cf = fl[CF];
        uint32_t v = alu_(5, r[ridx], 1, boy, belirsiz[ridx], uint8_t(0));
        r[ridx] = v & 0xFFFFFFFFu;
        fl[CF] = eski_cf;
    } else if (op >= 0x50 && op <= 0x57) {  // push r32
        uint8_t ridx = op & 7;
        push32_(r[ridx]);
        push_leke_(r[4], leke[ridx]);
    } else if (op >= 0x58 && op <= 0x5F) {  // pop r32
        uint8_t ridx = op & 7;
        uint32_t v = pop32_();
        r[ridx] = v;
        leke[ridx] = pop_leke_(r[4] - 4);
    } else if (op == 0x60 || op == 0x61) {
        throw EmulasyonHata("pushad/popad — desteklenmedi");
    } else if (op == 0x68) {  // push imm32
        auto [i2, imm] = imm_(i, boy);
        i = i2;
        push32_(imm);
        push_leke_(r[4], 0);
    } else if (op == 0x6A) {  // push imm8 (işaretli)
        auto [i2, imm] = imm_isaretli_(i, 8);
        i = i2;
        push32_(uint32_t(imm));
        push_leke_(r[4], 0);
    } else if (op == 0x69 || op == 0x6B) {  // imul r,rm,imm
        auto m = modrm_(i);
        i = m.i;
        uint32_t imm;
        if (op == 0x69) {
            auto [i2, v] = imm_(i, boy);
            i = i2;
            imm = v;
        } else {
            auto [i2, v] = imm_isaretli_(i, 8);
            i = i2;
            imm = uint32_t(v);
        }
        uint32_t a = isle_oku_(m, boy);
        int64_t tam = isaretli(a, boy) * isaretli(imm, 32);
        uint32_t r = uint32_t(tam) & maske_of(boy);
        bool tasan = tam < -(int64_t(1) << (boy - 1)) ||
                     tam >= (int64_t(1) << (boy - 1));
        fl[CF] = fl[OF] = tasan ? 1 : 0;
        yazmac_yaz_(m.reg, r, boy, isle_leke_(m));
    } else if (op >= 0x70 && op <= 0x7F) {  // jcc rel8
        auto [i2, hedef] = rel_(i, 8, uint32_t(i + 1));
        i = i2;
        dal_denetle_(op & 15, hedef, i);
        if (sart_(op & 15)) {
            dallar.push_back(hedef);
            eip = hedef;
            sonuc.hedef_var = true;
            sonuc.hedef = hedef;
            return sonuc;
        }
    } else if (op == 0x80 || op == 0x82) {  // grp1 rm8, imm8
        auto m = modrm_(i);
        i = m.i;
        uint8_t tur = m.reg;
        auto [i2, imm] = imm_(i, 8);
        i = i2;
        uint32_t lk = isle_leke_(m);
        uint32_t va = isle_oku_(m, 8);
        uint32_t r = alu_(tur, va, imm, 8, isle_belirsiz_(m, va),
                          uint8_t(0));
        if (tur != 7) isle_yaz_(m, r, 8, lk);
    } else if (op == 0x81) {  // grp1 rm, imm32
        auto m = modrm_(i);
        i = m.i;
        uint8_t tur = m.reg;
        auto [i2, imm] = imm_(i, boy);
        i = i2;
        uint32_t lk = isle_leke_(m) | 0xFFFFFFFF;  // sabit girdisi → tohum
        uint32_t va = isle_oku_(m, boy);
        uint32_t r = alu_(tur, va, imm, boy, isle_belirsiz_(m, va),
                          uint8_t(0));
        if (tur != 7) isle_yaz_(m, r, boy, lk);
    } else if (op == 0x83) {  // grp1 rm, imm8 (işaretli)
        auto m = modrm_(i);
        i = m.i;
        uint8_t tur = m.reg;
        auto [i2, imm] = imm_isaretli_(i, 8);
        i = i2;
        uint32_t lk = isle_leke_(m);
        uint32_t va = isle_oku_(m, boy);
        uint32_t r = alu_(tur, va, uint32_t(imm) & maske_of(boy), boy,
                          isle_belirsiz_(m, va), uint8_t(0));
        if (tur != 7) isle_yaz_(m, r, boy, lk);
    } else if (op == 0x84 || op == 0x85) {  // test
        auto m = modrm_(i);
        i = m.i;
        int b_boy = (op == 0x84) ? 8 : boy;
        uint32_t va = isle_oku_(m, b_boy), vb = yazmac_oku_(m.reg, b_boy);
        alu_(4, va, vb, b_boy, isle_belirsiz_(m, va), belirsiz[m.reg]);
    } else if (op == 0x86 || op == 0x87) {  // xchg rm,r
        auto m = modrm_(i);
        i = m.i;
        int b_boy = (op == 0x86) ? 8 : boy;
        uint32_t a = isle_oku_(m, b_boy);
        uint32_t b2 = yazmac_oku_(m.reg, b_boy);
        uint32_t la = isle_leke_(m), lb = leke[m.reg];
        uint8_t ba = isle_belirsiz_(m, a), bb = belirsiz[m.reg];
        isle_yaz_(m, b2, b_boy, lb);
        yazmac_yaz_(m.reg, a, b_boy, la);
        if (!m.bellek_mi) {
            belirsiz[m.rm_reg] = bb;
            belirsiz[m.reg] = ba;
        } else {
            belirsiz[m.reg] = ba;
        }
    } else if (op == 0x88 || op == 0x89) {  // mov rm,r
        auto m = modrm_(i);
        i = m.i;
        int b_boy = (op == 0x88) ? 8 : boy;
        isle_yaz_(m, yazmac_oku_(m.reg, b_boy), b_boy, leke[m.reg]);
    } else if (op == 0x8A || op == 0x8B) {  // mov r,rm
        auto m = modrm_(i);
        i = m.i;
        int b_boy = (op == 0x8A) ? 8 : boy;
        uint32_t v = isle_oku_(m, b_boy);
        yazmac_yaz_(m.reg, v, b_boy, isle_leke_(m));
        if (!m.bellek_mi) {
            belirsiz[m.reg] = belirsiz[m.rm_reg];
        } else {
            belirsiz[m.reg] = (v == 0 || b_.yumusak_sayfa_mi(m.rm_va)) ? 1 : 0;
        }
        yuk_kaynak[m.reg] = m.bellek_mi ? m.rm_va : 0;
    } else if (op == 0x8D) {  // lea r,m
        auto m = modrm_(i);
        i = m.i;
        if (!m.bellek_mi) throw EmulasyonHata("lea yazmaç işleneni");
        yazmac_yaz_(m.reg, m.rm_va, boy, 0);
        belirsiz[m.reg] = 0;
        yuk_kaynak[m.reg] = 0;
    } else if (op == 0x8F) {  // pop rm
        auto m = modrm_(i);
        i = m.i;
        uint32_t v = pop32_();
        uint32_t lk = pop_leke_(r[4] - 4);
        isle_yaz_(m, v, boy, lk);
    } else if (op == 0x90) {  // nop
    } else if (op >= 0x91 && op <= 0x97) {  // xchg eax,r
        uint8_t ridx = op & 7;
        std::swap(r[0], r[ridx]);
        std::swap(leke[0], leke[ridx]);
    } else if (op == 0x98) {  // cwde
        r[0] = uint32_t(isaretli(r[0] & 0xFFFF, 16)) & 0xFFFFFFFFu;
    } else if (op == 0x99) {  // cdq
        r[2] = (r[0] & 0x80000000u) ? 0xFFFFFFFFu : 0;
    } else if (op == 0x9C) {  // pushfd
        push32_(bayraklar());
        push_leke_(r[4], 0);
    } else if (op == 0x9D) {  // popfd
        bayraklar_ata(pop32_());
        pop_leke_(r[4] - 4);
    } else if (op == 0x9E) {  // sahf
        uint32_t ah = (r[0] >> 8) & 0xFF;
        fl[SF] = int(ah >> 7) & 1;
        fl[ZF] = int(ah >> 6) & 1;
        fl[AF] = int(ah >> 4) & 1;
        fl[PF] = int(ah >> 2) & 1;
        fl[CF] = int(ah & 1);
    } else if (op == 0x9F) {  // lahf
        uint32_t ah = (uint32_t(fl[SF]) << 7) | (uint32_t(fl[ZF]) << 6) |
                      (uint32_t(fl[AF]) << 4) | (uint32_t(fl[PF]) << 2) | 2 |
                      fl[CF];
        yazmac_yaz_(4, ah, 8);
    } else if (op >= 0xA0 && op <= 0xA3) {  // mov moffs
        auto [i2, va] = imm_(i, 32);
        i = i2;
        if (op == 0xA0) yazmac_yaz_(0, b_.oku8(va), 8);
        else if (op == 0xA1) yazmac_yaz_(0, b_.oku32(va), boy);
        else if (op == 0xA2) b_.yaz8(va, uint8_t(yazmac_oku_(0, 8)));
        else b_.yaz32(va, yazmac_oku_(0, boy));
    } else if (op == 0xA8 || op == 0xA9) {  // test AL/eAX,imm
        if (op == 0xA8) {
            auto [i2, imm] = imm_(i, 8);
            i = i2;
            alu_(4, yazmac_oku_(0, 8), imm, 8);
        } else {
            auto [i2, imm] = imm_(i, boy);
            i = i2;
            alu_(4, yazmac_oku_(0, boy), imm, boy);
        }
    } else if (op >= 0xB0 && op <= 0xB7) {  // mov r8,imm8
        auto [i2, imm] = imm_(i, 8);
        i = i2;
        yazmac_yaz_(op & 7, imm, 8, imm ? 0xFFFFFFFFu : 0u);
        belirsiz[op & 7] = 0;
    } else if (op >= 0xB8 && op <= 0xBF) {  // mov r32,imm32
        auto [i2, imm] = imm_(i, boy);
        i = i2;
        // H4: kopya-başına benzersiz sabit (Ö59) → kimlik tohumu
        yazmac_yaz_(op & 7, imm, boy, 0xFFFFFFFFu);
        belirsiz[op & 7] = 0;
        sabit_tohumlari.push_back({eip, imm, op & 7});
    } else if (op == 0xC0 || op == 0xC1) {  // grp2 rm,imm8
        auto m = modrm_(i);
        i = m.i;
        uint8_t tur = m.reg;
        auto [i2, imm] = imm_(i, 8);
        i = i2;
        uint32_t lk = isle_leke_(m);
        int b_boy = (op == 0xC0) ? 8 : boy;
        uint32_t r = kaydir_(tur, isle_oku_(m, b_boy), imm, b_boy);
        isle_yaz_(m, r, b_boy, lk);
    } else if (op == 0xC2) {  // ret imm16
        auto [i2, imm] = imm_(i, 16);
        i = i2;
        uint32_t hedef = pop32_();
        uint32_t lk = pop_leke_(r[4] - 4);
        r[4] = (r[4] + imm) & 0xFFFFFFFFu;
        eip = hedef;
        if (ret_devam_(hedef)) {
            dallar.push_back(hedef);
            sonuc.hedef_var = true;
            sonuc.hedef = hedef;
            return sonuc;
        }
        durum = "ret";
        donus_leke = lk;
        sonuc.hedef_var = true;
        sonuc.hedef = hedef;
        return sonuc;
    } else if (op == 0xC3) {  // ret
        uint32_t hedef = pop32_();
        uint32_t lk = pop_leke_(r[4] - 4);
        eip = hedef;
        if (ret_devam_(hedef)) {
            dallar.push_back(hedef);
            sonuc.hedef_var = true;
            sonuc.hedef = hedef;
            return sonuc;
        }
        durum = "ret";
        donus_leke = lk;
        sonuc.hedef_var = true;
        sonuc.hedef = hedef;
        return sonuc;
    } else if (op == 0xC6 || op == 0xC7) {  // mov rm,imm
        auto m = modrm_(i);
        i = m.i;
        int b_boy = (op == 0xC6) ? 8 : boy;
        auto [i2, imm] = imm_(i, b_boy);
        i = i2;
        isle_yaz_(m, imm, b_boy, 0);
    } else if (op == 0xC9) {  // leave
        r[4] = r[5];
        r[5] = pop32_();
    } else if (op == 0xCC || op == 0xCD || op == 0xF4) {
        throw EmulasyonHata("kesme/durdurma");
    } else if (op >= 0xD0 && op <= 0xD3) {  // grp2 (1/cl)
        auto m = modrm_(i);
        i = m.i;
        uint8_t tur = m.reg;
        int b_boy = (op == 0xD0 || op == 0xD2) ? 8 : boy;
        uint32_t sayi = (op == 0xD0 || op == 0xD1)
                            ? 1
                            : yazmac_oku_(1, 8);
        uint32_t lk = isle_leke_(m);
        uint32_t r = kaydir_(tur, isle_oku_(m, b_boy), sayi, b_boy);
        isle_yaz_(m, r, b_boy, lk);
    } else if (op == 0xD4) {  // aam imm8
        auto [i2, taban] = imm_(i, 8);
        i = i2;
        if (taban == 0) throw EmulasyonHata("aam 0 bölme");
        uint32_t al = yazmac_oku_(0, 8);
        yazmac_yaz_(4, al / taban, 8, 0);
        yazmac_yaz_(0, al % taban, 8, 0);
        fl[ZF] = (al % taban == 0) ? 1 : 0;
        fl[SF] = (al % taban) & 0x80 ? 1 : 0;
        fl[PF] = parite_mi(uint8_t(al % taban)) ? 1 : 0;
    } else if (op == 0xD5) {  // aad imm8
        auto [i2, taban] = imm_(i, 8);
        i = i2;
        uint32_t al = yazmac_oku_(0, 8);
        uint32_t ah = yazmac_oku_(4, 8);
        uint32_t r = (al + ah * taban) & 0xFF;
        yazmac_yaz_(0, r, 8, 0);
        yazmac_yaz_(4, 0, 8, 0);
        fl[ZF] = (r == 0) ? 1 : 0;
        fl[SF] = r & 0x80 ? 1 : 0;
        fl[PF] = parite_mi(uint8_t(r)) ? 1 : 0;
    } else if (op == 0xD7) {  // xlat
        yazmac_yaz_(0,
                    b_.oku8(uint32_t((uint64_t(r[3]) + yazmac_oku_(0, 8)) &
                                     0xFFFFFFFFu)), 8);
    } else if (op == 0xE0 || op == 0xE1 || op == 0xE2) {  // loopne/loope/loop
        auto [i2, hedef] = rel_(i, 8, uint32_t(i + 1));
        i = i2;
        r[1] = (r[1] - 1) & 0xFFFFFFFFu;
        if (catal_modu && (belirsiz[1] ||
                           (op != 0xE2 && fl_belirsiz[ZF])))
            throw DalBelirsiz(hedef, uint32_t(eip + i));
        bool al = (r[1] != 0);
        if (op == 0xE0) al = al && !fl[ZF];
        else if (op == 0xE1) al = al && fl[ZF] != 0;
        if (al) {
            dallar.push_back(hedef);
            eip = hedef;
            sonuc.hedef_var = true;
            sonuc.hedef = hedef;
            return sonuc;
        }
    } else if (op == 0xE3) {  // jecxz
        auto [i2, hedef] = rel_(i, 8, uint32_t(i + 1));
        i = i2;
        if (catal_modu && belirsiz[1])
            throw DalBelirsiz(hedef, uint32_t(eip + i));
        if (r[1] == 0) {
            dallar.push_back(hedef);
            eip = hedef;
            sonuc.hedef_var = true;
            sonuc.hedef = hedef;
            return sonuc;
        }
    } else if (op == 0xE8) {  // call rel32
        auto [i2, hedef] = rel_(i, 32, uint32_t(i + 4));
        i = i2;
        uint32_t geri = uint32_t(eip + i) & 0xFFFFFFFFu;
        push32_(geri);
        push_leke_(r[4], 0);
        dallar.push_back(hedef);
        eip = hedef;
        iz.push_back({hedef, 0, 0, 0});
        sonuc.hedef_var = true;
        sonuc.hedef = hedef;
        return sonuc;
    } else if (op == 0xE9) {  // jmp rel32
        auto [i2, hedef] = rel_(i, boy, uint32_t(boy == 32 ? i + 4 : i + 2));
        i = i2;
        dallar.push_back(hedef);
        eip = hedef;
        sonuc.hedef_var = true;
        sonuc.hedef = hedef;
        return sonuc;
    } else if (op == 0xEB) {  // jmp rel8
        auto [i2, hedef] = rel_(i, 8, uint32_t(i + 1));
        i = i2;
        dallar.push_back(hedef);
        eip = hedef;
        sonuc.hedef_var = true;
        sonuc.hedef = hedef;
        return sonuc;
    } else if (op == 0xF5) {  // cmc
        fl[CF] ^= 1;
    } else if (op == 0xF6 || op == 0xF7) {  // grp3
        auto m = modrm_(i);
        i = m.i;
        uint8_t tur = m.reg;
        int b_boy = (op == 0xF6) ? 8 : boy;
        if (tur == 0 || tur == 1) {  // test rm,imm
            auto [i2, imm] = imm_(i, b_boy);
            i = i2;
            alu_(4, isle_oku_(m, b_boy), imm, b_boy);
        } else if (tur == 2) {  // not (bayrak yok)
            isle_yaz_(m, ~isle_oku_(m, b_boy), b_boy, isle_leke_(m));
        } else if (tur == 3) {  // neg
            uint32_t v = isle_oku_(m, b_boy);
            uint32_t lk = isle_leke_(m);
            uint32_t r = cikarma_bayrak_(0, v, 0, maske_of(b_boy));
            isle_yaz_(m, r, b_boy, lk);
        } else if (tur == 4 || tur == 5) {  // mul/imul
            uint32_t a = isle_oku_(m, b_boy);
            bool tasan;
            if (b_boy == 32) {
                uint64_t tam = uint64_t(r[0]) * a;
                r[0] = uint32_t(tam);
                r[2] = uint32_t(tam >> 32);
                tasan = r[2] != 0;
            } else {
                uint32_t tam = (r[0] & 0xFF) * a;
                yazmac_yaz_(0, tam & 0xFF, 8);
                yazmac_yaz_(4, (tam >> 8) & 0xFF, 8);
                tasan = tam > 0xFF;
            }
            fl[CF] = fl[OF] = tasan ? 1 : 0;
        } else {  // div/idiv (tur 6,7)
            uint32_t a = isle_oku_(m, b_boy);
            if (a == 0) throw EmulasyonHata("div 0");
            if (b_boy == 32) {
                uint64_t bolunen = (uint64_t(r[2]) << 32) | r[0];
                uint64_t q = bolunen / a, rr = bolunen % a;
                if (q > 0xFFFFFFFFull) throw EmulasyonHata("div taşma");
                r[0] = uint32_t(q);
                r[2] = uint32_t(rr);
            } else {
                uint32_t bolunen = (yazmac_oku_(4, 8) << 8) | yazmac_oku_(0, 8);
                yazmac_yaz_(0, bolunen / a, 8);
                yazmac_yaz_(4, bolunen % a, 8);
            }
        }
    } else if (op == 0xF8) {
        fl[CF] = 0;
    } else if (op == 0xF9) {
        fl[CF] = 1;
    } else if (op == 0xFA || op == 0xFB) {
        throw EmulasyonHata("cli/sti (priv.)");
    } else if (op == 0xFC) {
        fl[DF] = 0;
    } else if (op == 0xFD) {
        fl[DF] = 1;
    } else if (op == 0xFE) {  // grp4 inc/dec rm8
        auto m = modrm_(i);
        i = m.i;
        int eski_cf = fl[CF];
        uint32_t v = isle_oku_(m, 8);
        uint32_t r = alu_(m.reg == 0 ? 0 : 5, v, 1, 8);
        fl[CF] = eski_cf;
        if (m.reg == 0 || m.reg == 1)
            isle_yaz_(m, r, 8, isle_leke_(m));
        else
            throw EmulasyonHata("grp4 geçersiz /reg");
    } else if (op == 0xFF) {  // grp5
        auto m = modrm_(i);
        i = m.i;
        uint8_t tur = m.reg;
        if (tur == 0 || tur == 1) {  // inc/dec rm32
            int eski_cf = fl[CF];
            uint32_t v = isle_oku_(m, boy);
            uint32_t r = alu_(tur == 0 ? 0 : 5, v, 1, boy);
            fl[CF] = eski_cf;
            isle_yaz_(m, r, boy, isle_leke_(m));
        } else if (tur == 2) {  // call rm32
            uint32_t hedef = isle_oku_(m, 32);
            if (kod_alani && kod_alani->first <= hedef &&
                hedef < kod_alani->second) {
                // kod-içi dolaylı çağrı: çözümleyici zinciri — SÜR
                uint32_t geri = uint32_t(eip + i) & 0xFFFFFFFFu;
                push32_(geri);
                push_leke_(r[4], 0);
                dallar.push_back(hedef);
                eip = hedef;
                sonuc.hedef_var = true;
                sonuc.hedef = hedef;
                return sonuc;
            }
            durum = "dolaylı-call";
            vip_aday = hedef;
            vip_slot = m.bellek_mi
                           ? std::optional<uint32_t>(m.rm_va)
                           : std::nullopt;
            vip_belirsiz = isle_belirsiz_(m, hedef);
            vip_leke = isle_leke_(m);
            throw EmulasyonHata("dolaylı call — VIP/aday duruşu");
        } else if (tur == 3) {
            throw EmulasyonHata("callf desteklenmedi");
        } else if (tur == 4) {  // jmp rm32
            uint32_t hedef = isle_oku_(m, 32);
            if (kod_alani && kod_alani->first <= hedef &&
                hedef < kod_alani->second) {
                // kod-içi dolaylı atlama: zincir halkası — SÜR
                dallar.push_back(hedef);
                eip = hedef;
                sonuc.hedef_var = true;
                sonuc.hedef = hedef;
                return sonuc;
            }
            durum = "dolaylı-jmp";
            vip_aday = hedef;
            if (m.bellek_mi)
                vip_slot = m.rm_va;
            else
                vip_slot = yuk_kaynak[m.rm_reg];
            vip_belirsiz = isle_belirsiz_(m, hedef);
            vip_leke = isle_leke_(m);
            throw EmulasyonHata("dolaylı jmp — VIP/aday duruşu");
        } else if (tur == 5) {
            throw EmulasyonHata("jmpf desteklenmedi");
        } else if (tur == 6) {  // push rm32
            push32_(isle_oku_(m, 32));
            push_leke_(r[4], isle_leke_(m));
        } else {
            throw EmulasyonHata("grp5 geçersiz /reg");
        }
    } else {
        throw EmulasyonHata("bilinmeyen opcode");
    }

    eip = uint32_t(eip + i) & 0xFFFFFFFFu;
    return sonuc;
}

Emulator::Ozet Emulator::calis() {
    Ozet o;
    try {
        while (adim_sayisi < butce) adim();
    } catch (const EmulasyonHata& e) {
        if (durum == nullptr) {
            durum = "hata";
            hata = e.what();
        }
    }
    o.durum = durum ? durum : "butce";
    o.vip_aday = vip_aday;
    o.vip_slot = vip_slot;
    o.hata = hata;
    o.adim = adim_sayisi;
    o.eip = eip;
    for (int k = 0; k < 8; ++k)
        if (leke[k])
            o.kimlik_yazmaclar.push_back(
                {REG32[k], hex0x(r[k]), hex0x(leke[k])});
    o.dallar = dallar;
    std::set<uint32_t> benzersiz(dallar.begin(), dallar.end());
    o.dallar_benzersiz = benzersiz.size();
    return o;
}

// ═════════════════════ H4 entegrasyon katmanı ═══════════════════════════════

std::pair<Bellek, uint32_t> bellek_gorseli(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>& akislar,
    std::optional<uint32_t> ib) {
    if (!ib) ib = pak_pe.goruntu_tabani;
    Bellek b;
    b.yumusak = true;
    // PE başlığı (ilk 0x1000)
    size_t bas = std::min<size_t>(0x1000, pak_pe.veri.size());
    b.ata(*ib, pak_pe.veri.data(), bas);
    for (const auto& blg : pak_pe.bolumler) {
        Bytes ic;
        auto it = akislar.find(blg.va);
        if (it != akislar.end()) {
            ic = it->second;
        } else if (blg.rsz && blg.ham < pak_pe.veri.size()) {
            size_t son = std::min<size_t>(size_t(blg.ham) + blg.rsz,
                                          pak_pe.veri.size());
            ic.assign(pak_pe.veri.begin() + blg.ham,
                      pak_pe.veri.begin() + son);
        }
        if (ic.size() < blg.vsz) ic.resize(blg.vsz, 0);
        if (ic.size() > blg.vsz) ic.resize(blg.vsz);
        b.ata(*ib + blg.va, ic);
    }
    return {std::move(b), *ib};
}

namespace {

struct TerminalKaydi {
    std::string durum;
    std::optional<uint32_t> vip_aday, vip_slot;
    std::optional<uint8_t> vip_belirsiz;
    std::string hata;
    uint32_t adim = 0;
    std::vector<std::array<std::string, 3>> kimlik;
    uint32_t leke = 0;
    std::optional<uint32_t> ret_hedef;
};

TerminalKaydi terminal_kaydi(const Emulator& e) {
    TerminalKaydi t;
    t.durum = e.durum ? e.durum : "butce";
    t.vip_aday = e.vip_aday;
    t.vip_slot = e.vip_slot;
    t.vip_belirsiz = e.vip_belirsiz;
    t.hata = e.hata;
    t.adim = e.adim_sayisi;
    for (int k = 0; k < 8; ++k)
        if (e.leke[k])
            t.kimlik.push_back({REG32[k], hex0x(e.r[k]), hex0x(e.leke[k])});
    uint32_t maks = 0;
    for (int k = 0; k < 8; ++k) maks = std::max(maks, e.leke[k]);
    t.leke = maks;
    if (e.durum && std::string(e.durum) == "ret") t.ret_hedef = e.eip;
    return t;
}

}  // namespace

StubIzlemeSonuc stub_izle(Bellek& bellek, uint32_t ib, uint32_t vm_rva,
                          uint32_t e8_rva,
                          const std::pair<uint32_t, uint32_t>& kod_alani,
                          int kosu, uint32_t butce, uint32_t tohum) {
    StubIzlemeSonuc sonuc;
    std::vector<TerminalKaydi> terminaller;
    for (int n = 0; n < kosu; ++n) {
        std::mt19937 rng((tohum ? tohum : 1u) * 1000u + uint32_t(n));
        Emulator e(bellek, ib + vm_rva, ib + e8_rva + 5, 0x00190000,
                   0x00210000, butce, rng());
        e.kod_alani = kod_alani;
        for (int k : {0, 1, 2, 3, 5, 6, 7}) e.r[k] = rng();
        // yumuşak sayfaları her koşuda yeniden rastgele doldur (Ö59)
        bellek.rastgele_doldur(rng);
        auto r = e.calis();
        (void)r;
        terminaller.push_back(terminal_kaydi(e));
    }
    auto anahtar = [](const TerminalKaydi& t) {
        if (t.durum == "dolaylı-call" || t.durum == "dolaylı-jmp")
            return std::string("dolaylı:") +
                   (t.vip_slot ? hex0x(*t.vip_slot) : "-");
        if (t.durum == "ret")
            return std::string("ret:") +
                   (t.ret_hedef ? hex0x(*t.ret_hedef) : "-");
        return t.durum;
    };
    std::map<std::string, int> sayim;
    for (const auto& t : terminaller) ++sayim[anahtar(t)];
    std::string en_iyi;
    int oylar = 0;
    for (const auto& [k, v] : sayim)
        if (v > oylar) {
            oylar = v;
            en_iyi = k;
        }
    double uzlasim = double(oylar) / double(terminaller.size());
    const TerminalKaydi* temsil = nullptr;
    for (const auto& t : terminaller)
        if (anahtar(t) == en_iyi) {
            temsil = &t;
            break;
        }
    // leke-eşik: leke taşıyan terminal varsa onu seç (kimlik kanıtı)
    const TerminalKaydi* lekeli = nullptr;
    for (const auto& t : terminaller)
        if (!t.kimlik.empty()) {
            lekeli = &t;
            break;
        }
    if (lekeli && temsil && anahtar(*lekeli) != en_iyi) {
        temsil = lekeli;
        en_iyi = anahtar(*lekeli);
        int l_oy = 0;
        for (const auto& t : terminaller)
            if (anahtar(t) == en_iyi) ++l_oy;
        uzlasim = double(l_oy) / double(terminaller.size());
    }
    std::map<std::string, int> dagilim;
    for (const auto& t : terminaller) ++dagilim[t.durum];
    if (temsil) {
        sonuc.durum = temsil->durum;
        sonuc.vip_aday = temsil->vip_aday;
        sonuc.vip_slot = temsil->vip_slot;
        sonuc.adim = temsil->adim;
        sonuc.kimlik = temsil->kimlik;
    }
    sonuc.uzlasim = double(int(uzlasim * 100)) / 100.0;
    sonuc.kosu = kosu;
    sonuc.durum_dagilimi = dagilim;
    sonuc.anahtar = en_iyi;
    return sonuc;
}

CokluYolSonuc coklu_yol_izle(Bellek& bellek, uint32_t ib, uint32_t vm_rva,
                             uint32_t e8_rva,
                             const std::pair<uint32_t, uint32_t>& kod_alani,
                             uint32_t yol_butce, uint32_t toplam_butce,
                             int catal_siniri) {
    bellek.gunluk_ac();
    size_t baslangic_gunluk = bellek.gunluk_uzunluk();
    CokluYolSonuc sonuc;

    Emulator e(bellek, ib + vm_rva, ib + e8_rva + 5, 0x00190000, 0x00210000,
               yol_butce, 0x5A5A5A5Au);
    e.kod_alani = kod_alani;
    e.catal_modu = true;
    for (int k : {0, 1, 2, 3, 5, 6, 7}) {
        e.r[k] = 0x5A5A5A5Au;
        e.belirsiz[k] = 1;
    }
    e.belirsiz[4] = 0;  // esp — emülatörün kendisi kurar

    auto anlik = [&]() {
        EmulatorAnlik a = e.anlik();
        a.gunluk_uzunluk = bellek.gunluk_uzunluk();
        return a;
    };
    auto geri_sar = [&](const EmulatorAnlik& a) {
        bellek.gunluk_geri_sar(a.gunluk_uzunluk);
        e.geri_sar(a);
    };

    std::vector<EmulatorAnlik> yigin;
    std::vector<TerminalKaydi> terminaller;
    yigin.push_back(anlik());
    uint32_t toplam_adim = 0;
    int catal = 0;
    while (!yigin.empty() && toplam_adim < toplam_butce &&
           catal < catal_siniri) {
        EmulatorAnlik durum = yigin.back();
        yigin.pop_back();
        geri_sar(durum);
        try {
            while (toplam_adim < toplam_butce) {
                ++toplam_adim;
                e.adim();
                if (e.durum) {
                    terminaller.push_back(terminal_kaydi(e));
                    e.durum = nullptr;
                    e.hata.clear();
                    e.vip_aday.reset();
                    e.vip_slot.reset();
                    break;
                }
            }
        } catch (const DalBelirsiz& d) {
            ++catal;
            // jcc yazmaç/bayrak/bellek değiştirmez — iki anlık-görüntü aynı
            // durumu paylaşır; yalnız eip ayrışır (LIFO: hedef önce)
            e.eip = d.sonraki;
            yigin.push_back(anlik());
            e.eip = d.hedef;
            yigin.push_back(anlik());
        } catch (const EmulasyonHata&) {
            terminaller.push_back(terminal_kaydi(e));
        } catch (const std::exception& ex) {
            TerminalKaydi t;
            t.durum = "istisna";
            t.hata = ex.what();
            terminaller.push_back(t);
        }
    }
    if (terminaller.empty()) terminaller.push_back(terminal_kaydi(e));
    bellek.gunluk_geri_sar(baslangic_gunluk);
    bellek.gunluk_kapat();

    // terminal seçimi: deterministik dolaylı (kimlik kanıtı — belirsizlik
    // sıfır) > herhangi bir dolaylı > leke taşıyan > ilk
    const TerminalKaydi* secilen = &terminaller[0];
    const TerminalKaydi* ilk_dolayli = nullptr;
    const TerminalKaydi* ilk_deterministik = nullptr;
    const TerminalKaydi* ilk_lekeli = nullptr;
    for (const auto& t : terminaller) {
        bool dolayli = t.durum == "dolaylı-call" || t.durum == "dolaylı-jmp";
        if (dolayli && !ilk_dolayli) ilk_dolayli = &t;
        if (dolayli && t.vip_belirsiz && !*t.vip_belirsiz &&
            !ilk_deterministik)
            ilk_deterministik = &t;
        if ((!t.kimlik.empty() || t.leke) && !ilk_lekeli) ilk_lekeli = &t;
    }
    if (ilk_deterministik) secilen = ilk_deterministik;
    else if (ilk_dolayli) secilen = ilk_dolayli;
    else if (ilk_lekeli) secilen = ilk_lekeli;

    sonuc.durum = secilen->durum;
    sonuc.vip_aday = secilen->vip_aday;
    sonuc.vip_slot = secilen->vip_slot;
    sonuc.vip_belirsiz = secilen->vip_belirsiz;
    sonuc.hata = secilen->hata;
    sonuc.adim = secilen->adim;
    sonuc.kimlik = secilen->kimlik;
    sonuc.leke = secilen->leke;
    sonuc.ret_hedef = secilen->ret_hedef;
    sonuc.yol_sayisi = int(terminaller.size());
    sonuc.catal = catal;
    sonuc.toplam_adim = toplam_adim;
    for (const auto& t : terminaller) {
        bool dolayli = t.durum == "dolaylı-call" || t.durum == "dolaylı-jmp";
        if (dolayli) ++sonuc.dolayli_terminal;
        if (dolayli && t.vip_belirsiz && !*t.vip_belirsiz)
            ++sonuc.deterministik_terminal;
        if (!t.kimlik.empty() || t.leke) ++sonuc.lekeli_terminal;
    }
    return sonuc;
}

}  // namespace emulatu
}  // namespace vmp
