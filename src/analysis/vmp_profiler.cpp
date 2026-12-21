// vmp/analysis/vmp_profiler.cpp — Tier-A uygulama (temiz-oda).
#include "vmp/analysis/vmp_profiler.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>

#include "vmp/core/disasm.hpp"

namespace vmp {

const char* vmp_motor_metni(VmpMotor m) {
    switch (m) {
        case VmpMotor::Api: return "Api (3.3.1-3.5.x)";
        case VmpMotor::KumeliSyscall: return "ClusteredSyscalls (3.6)";
        case VmpMotor::DaginikSyscall: return "ScatteredSyscalls (3.8+)";
        default: return "Bilinmiyor";
    }
}

namespace {

/// Bölüm listesindeki yürütülebilir RVA aralıkları.
struct KodAraligi {
    uint32_t bas, son;
    bool icinde(uint32_t rva) const { return rva >= bas && rva < son; }
};

std::vector<KodAraligi> kod_araliklari(const PE32& pe) {
    std::vector<KodAraligi> out;
    for (const auto& b : pe.bolumler) {
        if (!(b.karakteristik & 0x20000000)) continue;  // IMAGE_SCN_MEM_EXECUTE
        uint32_t son = b.va + std::max(b.vsz, b.rsz);
        if (b.rsz == 0 || b.ham >= pe.veri.size()) continue;
        out.push_back({b.va, son});
    }
    return out;
}

/// Talimat-doğrulamalı syscall (0F 05) taraması: Zydis doğrusal süpürmeyle
/// talimat sınırlarında 'syscall' mnemoniği arar (operand içindeki ölü
/// '0f 05' bayt çiftleri SAYILMAZ — KozDbg disiplini).
std::vector<uint32_t> syscall_siteleri(const PE32& pe, bool x64,
                                       bool& zydis_dogrulamali) {
    std::vector<uint32_t> out;
    if (disasm::hazir()) {
        zydis_dogrulamali = true;
        for (const auto& b : pe.bolumler) {
            if (!(b.karakteristik & 0x20000000)) continue;
            Bytes icerik = pe.bolum_icerigi(b);
            if (icerik.empty()) continue;
            auto tal = x64 ? disasm::coz64(icerik, b.va)
                           : disasm::coz(icerik, b.va);
            for (const auto& t : tal)
                if (t.gecerli && t.mnemonik == "syscall")
                    out.push_back(uint32_t(t.va));
        }
    } else {
        // dürüst geri dönüş: ham bayt taraması (talimat sınırı DOĞRULANAMADI)
        zydis_dogrulamali = false;
        for (const auto& b : pe.bolumler) {
            if (!(b.karakteristik & 0x20000000)) continue;
            Bytes icerik = pe.bolum_icerigi(b);
            for (size_t i = 0; i + 1 < icerik.size(); ++i)
                if (icerik[i] == 0x0F && icerik[i + 1] == 0x05)
                    out.push_back(b.va + uint32_t(i));
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

/// 3.6 kümelenme testi: ±0x400 içinde ≥4 site.
bool kume_testi(const std::vector<uint32_t>& siteler, int& kume_sayisi,
                int& kume_icindeki_site) {
    kume_sayisi = 0;
    kume_icindeki_site = 0;
    if (siteler.size() < 4) return false;
    for (size_t i = 0; i < siteler.size(); ++i) {
        int komsu = 0;
        for (size_t j = 0; j < siteler.size(); ++j)
            if (int64_t(siteler[j]) - int64_t(siteler[i]) >= -0x400 &&
                int64_t(siteler[j]) - int64_t(siteler[i]) <= 0x400)
                ++komsu;
        if (komsu >= 4) ++kume_icindeki_site;
    }
    kume_sayisi = kume_icindeki_site > 0 ? 1 : 0;  // kume var/yok (sayım)
    return kume_icindeki_site > 0;
}

/// 3.8+ devamlılık testi: syscall sonrası push (50-57/68/6A/9C/41 50-57)
/// ya da kod-aralığına düşen call rel32.
bool devamlilik_testi(const PE32& pe, const std::vector<uint32_t>& siteler,
                      const std::vector<KodAraligi>& kod,
                      int& devamsiz_sayi) {
    devamsiz_sayi = 0;
    bool herhangi = false;
    for (uint32_t site : siteler) {
        auto ham = pe.rva_ham(site);
        if (!ham || *ham + 7 > pe.veri.size()) {
            ++devamsiz_sayi;
            continue;
        }
        const uint8_t* kuyruk = pe.veri.data() + *ham + 2;
        bool devam = false;
        const uint8_t b0 = kuyruk[0];
        if ((b0 >= 0x50 && b0 <= 0x57) || b0 == 0x68 || b0 == 0x6A ||
            b0 == 0x9C || (b0 == 0x41 && kuyruk[1] >= 0x50 && kuyruk[1] <= 0x57))
            devam = true;
        if (!devam && b0 == 0xE8) {
            int32_t rel;
            memcpy(&rel, kuyruk + 1, 4);
            uint32_t hedef = site + 7 + uint32_t(rel);
            for (const auto& ar : kod)
                if (ar.icinde(hedef)) {
                    devam = true;
                    break;
                }
        }
        if (devam)
            herhangi = true;
        else
            ++devamsiz_sayi;
    }
    return herhangi;
}

/// Range-decoder sayfa kalıbı (KozDbg rangeDecoderPage): cmp reg32,1<<24
/// (81 F8..FF 00 00 00 01) + pencerede movzx (0F B6) + shr r,8 (C1 E8.. 08)
/// + koşullu dal (70..7F / 0F 80..8F).
bool range_decoder_tara(const PE32& pe, std::vector<uint32_t>& rvalar) {
    bool bulundu = false;
    for (const auto& b : pe.bolumler) {
        if (!(b.karakteristik & 0x20000000)) continue;
        Bytes icerik = pe.bolum_icerigi(b);
        if (icerik.empty()) continue;
        for (size_t i = 0; i + 6 < icerik.size(); ++i) {
            if (icerik[i] != 0x81 || icerik[i + 1] < 0xF8 ||
                icerik[i + 2] != 0 || icerik[i + 3] != 0 ||
                icerik[i + 4] != 0 || icerik[i + 5] != 1)
                continue;
            bool bayt_yukle = false, kaydir_sekiz = false, kosullu = false;
            const size_t son = std::min(icerik.size(), i + 102);
            for (size_t j = i + 6; j + 2 < son; ++j) {
                if (icerik[j] == 0x0F && icerik[j + 1] == 0xB6) bayt_yukle = true;
                if (icerik[j] == 0xC1 && (icerik[j + 1] & 0xF8) == 0xE0 &&
                    icerik[j + 2] == 8)
                    kaydir_sekiz = true;
                if ((icerik[j] >= 0x70 && icerik[j] <= 0x7F) ||
                    (icerik[j] == 0x0F && icerik[j + 1] >= 0x80 &&
                     icerik[j + 1] <= 0x8F))
                    kosullu = true;
            }
            if (bayt_yukle && kaydir_sekiz && kosullu) {
                bulundu = true;
                if (rvalar.size() < 32) rvalar.push_back(b.va + uint32_t(i));
            }
        }
    }
    return bulundu;
}

/// Basit bayt deseni tarayıcı (yürütülebilir bölümlerde).
bool desen_tara(const PE32& pe, const uint8_t* desen, size_t boyut,
                std::vector<uint32_t>& rvalar, size_t limit) {
    bool bulundu = false;
    for (const auto& b : pe.bolumler) {
        if (!(b.karakteristik & 0x20000000)) continue;
        Bytes icerik = pe.bolum_icerigi(b);
        if (icerik.size() < boyut) continue;
        for (size_t i = 0; i + boyut <= icerik.size(); ++i) {
            if (memcmp(icerik.data() + i, desen, boyut) != 0) continue;
            bulundu = true;
            if (rvalar.size() < limit) rvalar.push_back(b.va + uint32_t(i));
        }
    }
    return bulundu;
}

/// WOW64 far-jump gate: EA <imm32> 33 00 (x86 hedeflerde).
bool wow64_kapi_tara(const PE32& pe, std::vector<uint32_t>& rvalar) {
    bool bulundu = false;
    for (const auto& b : pe.bolumler) {
        if (!(b.karakteristik & 0x20000000)) continue;
        Bytes icerik = pe.bolum_icerigi(b);
        if (icerik.size() < 7) continue;
        for (size_t i = 0; i + 7 <= icerik.size(); ++i) {
            if (icerik[i] == 0xEA && icerik[i + 5] == 0x33 &&
                icerik[i + 6] == 0) {
                bulundu = true;
                if (rvalar.size() < 32) rvalar.push_back(b.va + uint32_t(i));
            }
        }
    }
    return bulundu;
}

/// Dosya geneli UTF-16LE / ASCII dizge arama (TitanHide, DbgUiRemoteBreakin).
bool dizge_ara(const Bytes& veri, const std::string& dizge, bool utf16) {
    if (utf16) {
        std::string u16;
        for (char c : dizge) {
            u16.push_back(c);
            u16.push_back('\0');
        }
        return std::search(veri.begin(), veri.end(), u16.begin(), u16.end()) !=
               veri.end();
    }
    return std::search(veri.begin(), veri.end(), dizge.begin(), dizge.end()) !=
           veri.end();
}

// ── KozVM CPUID handler doğrulayıcı (temiz-oda) ─────────────────────────────
//
// 0F A2 (cpuid) talimatından ileriye sınırlı yürüyüş (≤64 talimat, ≤4 doğrudan
// dal): yığın ayarı (48/49 81 /5 imm32=0xC) ile taban kaydı bulunur; tüm 4
// çıktı kaydının (EAX→+12 · EBX→+8 · ECX→+4 · EDX→+0) [taban+disp]'e yazıldığı
// kanıtlanır. Yazılamayan → yalancı CPUID (gürültü).

/// CPUID sonrası talimat akışından tek talimat çöz (ham bayt okuma + Zydis).
bool cpuid_handler_dogrula(const PE32& pe, uint32_t cpuid_rva,
                           uint32_t kod_bas, uint32_t kod_son) {
    if (!disasm::hazir()) return false;
    uint32_t imlec = cpuid_rva + 2;  // 0F A2 sonrası
    unsigned taban = 16, bulunan = 0, dallar = 0;
    std::vector<uint32_t> ziyaret;
    for (unsigned n = 0; n < 64; ++n) {
        if (imlec < kod_bas || imlec >= kod_son ||
            std::find(ziyaret.begin(), ziyaret.end(), imlec) != ziyaret.end())
            return false;
        ziyaret.push_back(imlec);
        auto ham = pe.rva_ham(imlec);
        if (!ham) return false;
        size_t kalan = pe.veri.size() - *ham;
        if (kalan > 64) kalan = 64;
        auto t = disasm::coz_tek(pe.veri.data() + *ham, kalan, 0, imlec, true);
        if (!t.gecerli || t.boyut == 0 || t.boyut > 15) return false;
        if (t.mnemonik.rfind("ret", 0) == 0) return false;
        if (t.dallanma_mi && !t.cagri_mi) {
            if (++dallar > 4) return false;
            if (!t.hedef_biliniyor) return false;
            imlec = uint32_t(t.hedef);
            continue;
        }
        // yığın ayarı: sub r64, 0xC (REX.W 81 /5 imm32=12)
        const uint8_t* bayt = pe.veri.data() + *ham;
        if (t.boyut >= 7 && (bayt[0] == 0x48 || bayt[0] == 0x49) &&
            bayt[1] == 0x81 && (bayt[2] & 0xF8) == 0xE8 && bayt[3] == 12 &&
            !bayt[4] && !bayt[5] && !bayt[6]) {
            if (taban != 16) return false;
            taban = (bayt[2] & 7) + ((bayt[0] & 1) ? 8 : 0);
        }
        // store-slice: mov [taban+disp], r32 — opcode 89 /r.
        // Rakip-AI denetimi (r8..r15): REX.B'li form (41 89 /r — taban
        // r8..r15) artık kabul edilir; REX.R'li formlar (44/45 89 — kaynak
        // genişletilmiş) CPUID-çıktı (eax..edx) modeline uymadığından
        // dışlanır; REX.W 64-bit kaynak src.bitler==32 ile elenir.
        const bool op89_gecerli =
            bayt[0] == 0x89 ||                       // REX'siz
            (bayt[0] == 0x41 && bayt[1] == 0x89);    // REX.B (r8..r15 taban)
        if (taban != 16 && op89_gecerli &&
            t.op[0].tip == disasm::Operand::Tip::BELLEK) {
            // Zydis operandından: taban kaydı + sapma + kaynak kaydı
            const auto& mem = t.op[0];
            const auto& src = t.op[1];
            if (src.tip == disasm::Operand::Tip::KAYIT && src.bitler == 32 &&
                mem.indeks.empty()) {
                // taban numarasını yazmaç adından çöz — r8..r15 dahil
                // (REX.B'li kodlamada taban 8..15 olabilir; eski koşul
                // 'ad[1]>=\'8\'&&ad[1]<=\'5\'' ASCII'de hep yanlıştı)
                auto taban_no = [](const std::string& ad) -> unsigned {
                    static const char* adlar8[] = {"rax", "rcx", "rdx", "rbx",
                                                   "rsp", "rbp", "rsi", "rdi"};
                    for (unsigned i = 0; i < 8; ++i)
                        if (ad == adlar8[i]) return i;
                    if (ad.size() >= 2 && ad[0] == 'r' &&
                        ad.find_first_not_of("0123456789", 1) ==
                            std::string::npos) {
                        const unsigned no = unsigned(std::atoi(ad.c_str() + 1));
                        if (no >= 8 && no <= 15 && ad.size() <= 3) return no;
                    }
                    return 16;
                };
                unsigned rm = taban_no(mem.taban);
                if (rm == taban && mem.sapma >= 0) {
                    auto kaynak_no = [](const std::string& ad) -> unsigned {
                        static const char* adlar8[] = {"eax", "ecx", "edx",
                                                       "ebx", "esp", "ebp",
                                                       "esi", "edi"};
                        for (unsigned i = 0; i < 8; ++i)
                            if (ad == adlar8[i]) return i;
                        // r8d..r15d (REX.R kaynak) → 8..15; CPUID slice
                        // eşlemesinde muhafazakar davran (reg<4 koşulu bunları
                        // eler — yanlış pozitif üretmez)
                        if (ad.size() >= 3 && ad[0] == 'r' &&
                            ad.back() == 'd' &&
                            ad.substr(1, ad.size() - 2)
                                    .find_first_not_of("0123456789") ==
                                std::string::npos) {
                            const unsigned no =
                                unsigned(std::atoi(ad.c_str() + 1));
                            if (no >= 8 && no <= 15 && ad.size() <= 4)
                                return no;
                        }
                        return 16;
                    };
                    unsigned reg = kaynak_no(src.kayit);
                    if (reg < 4) {
                        const int istenen = reg == 0 ? 12 : reg == 3 ? 8 : reg == 1 ? 4 : 0;
                        if (mem.sapma == istenen) bulunan |= 1u << reg;
                    }
                }
            }
        }
        if (bulunan == 15) return true;
        imlec += uint32_t(t.boyut);
    }
    return false;
}

// ── KozVM firmware tarayıcı (temiz-oda) ─────────────────────────────────────

const char* VENDOR_MARKERLER[] = {"QEMU",      "Oracle",   "innotek",
                                  "VirtualBox", "Virtual Platform",
                                  "VMware",    "Parallels", "777777"};

/// 48 89 (mov [rsp+8], rbx) prologu + 8 vendor karşılaştırma zinciri:
/// ilk bayt '41 80 39 <c>', sonraki baytlar '41 80 7C 08 <i> <c>'.
bool firmware_imzasi(const Bytes& b, size_t konum, const char* prolog,
                     size_t prolog_boyu, std::vector<std::string>& vendorler) {
    if (konum + prolog_boyu > b.size()) return false;
    if (memcmp(b.data() + konum, prolog, prolog_boyu) != 0) return false;
    if (b.size() - konum < 64) return false;
    const size_t pencere = std::min<size_t>(b.size() - konum, 1400);
    const uint8_t* p = b.data() + konum;
    for (const char* marker : VENDOR_MARKERLER) {
        size_t kon = 0;
        bool tamam = true;
        for (size_t i = 0; marker[i]; ++i) {
            uint8_t ilk[] = {0x41, 0x80, 0x39,
                             uint8_t(marker[i])};
            uint8_t devam[] = {0x41, 0x80, 0x7C, 0x08,
                               uint8_t(i), uint8_t(marker[i])};
            const uint8_t* desen = i ? devam : ilk;
            const size_t uzunluk = i ? sizeof(devam) : sizeof(ilk);
            const uint8_t* eslesen =
                std::search(p + kon, p + pencere, desen, desen + uzunluk);
            if (eslesen == p + pencere) {
                tamam = false;
                break;
            }
            kon = size_t(eslesen - p) + uzunluk;
        }
        if (!tamam) return false;
        vendorler.push_back(marker);
    }
    return !vendorler.empty();
}

}  // namespace

VmpProfilerRapor vmp_profili_cikar(const PE32& pe) {
    VmpProfilerRapor r;
    const bool x64 = pe.x64;
    auto kod = kod_araliklari(pe);

    // ── 1) syscall motoru ────────────────────────────────────────────────────
    auto siteler = syscall_siteleri(pe, x64, r.zydis_dogrulamali);
    r.syscall_sayisi = int(siteler.size());
    for (size_t i = 0; i < siteler.size() && i < 16; ++i)
        r.syscall_rvalar.push_back(siteler[i]);
    int kume_sayisi = 0, kume_site = 0;
    r.kumeleme = kume_testi(siteler, kume_sayisi, kume_site);
    r.kume_site_sayisi = kume_site;
    int devamsiz = 0;
    r.daginik_devamlilik =
        devamlilik_testi(pe, siteler, kod, devamsiz);
    r.devamsiz_site = devamsiz;
    // VMP-paketçi kanıtı: rsz=0 yürütülebilir bölüm (unpack hedefi) —
    // Api motoru çıkarımı için dürüst ön-koşul (3.6+ her zaman syscall
    // gömer; paketli ikilide site YOKSA motor Api'dir).
    bool vmp_paketcisi = false;
    for (const auto& b : pe.bolumler)
        if ((b.karakteristik & 0x20000000) && b.rsz == 0 && b.vsz > 0)
            vmp_paketcisi = true;
    if (!siteler.empty()) {
        if (r.kumeleme) {
            r.motor = VmpMotor::KumeliSyscall;
            r.kanitlar.push_back(
                std::to_string(siteler.size()) +
                " syscall sitesi; " + std::to_string(kume_site) +
                " site ±0x400 penceresinde ≥4 komşuyla kümeleniyor (3.6 motor)");
        } else if (r.daginik_devamlilik) {
            r.motor = VmpMotor::DaginikSyscall;
            r.kanitlar.push_back(
                std::to_string(siteler.size()) +
                " syscall sitesi; devamlılık (push/pushfq/call rel32) kanıtlandı"
                " (3.8+ motor)");
        }
    } else if (vmp_paketcisi) {
        r.motor = VmpMotor::Api;
        r.kanitlar.push_back(
            "VMP-paketçi kanıtı (rsz=0 yürütülebilir bölüm) + syscall sitesi "
            "YOK → Api motoru (3.3.1-3.5.x: 3.6+ paketleyici syscall gömer)");
    }

    // ── 2) yan kalıplar ──────────────────────────────────────────────────────
    r.range_decoder_sayfasi = range_decoder_tara(pe, r.range_decoder_rvalar);
    if (r.range_decoder_sayfasi)
        r.kanitlar.push_back("range-decoder sayfa kalıbı (cmp 1<<24 + movzx + "
                             "shr 8 + jcc): " +
                             std::to_string(r.range_decoder_rvalar.size()) +
                             " konum");
    r.wow64_kapi = wow64_kapi_tara(pe, r.wow64_rvalar);
    if (r.wow64_kapi)
        r.kanitlar.push_back("WOW64 far-jump gate (EA .. 33 00): " +
                             std::to_string(r.wow64_rvalar.size()) + " konum");
    {
        const uint8_t TF_DESEN[] = {0x9D, 0x0F, 0x31, 0x90};
        r.tf_tuzagi = desen_tara(pe, TF_DESEN, 4, r.tf_rvalar, 16);
    }
    if (r.tf_tuzagi)
        r.kanitlar.push_back("POPFD+RDTSC+NOP TF-tuzağı (9D 0F 31 90): " +
                             std::to_string(r.tf_rvalar.size()) + " konum");
    r.titanhide = dizge_ara(pe.veri, "\\??\\TitanHide", true);
    if (r.titanhide)
        r.kanitlar.push_back("UTF-16 '\\??\\TitanHide' aygıt adı (NtOpenFile "
                             "kalıbı — TitanHide karşı-tarama)");
    r.dbgui_remote_breakin = dizge_ara(pe.veri, "DbgUiRemoteBreakin", false);
    if (r.dbgui_remote_breakin)
        r.kanitlar.push_back("'DbgUiRemoteBreakin' dizgesi (attach koruması "
                             "gözcüsü)");

    // ── 3) CPUID siteleri + handler doğrulaması (KozVM) ──────────────────────
    if (disasm::hazir()) {
        for (const auto& b : pe.bolumler) {
            if (!(b.karakteristik & 0x20000000)) continue;
            Bytes icerik = pe.bolum_icerigi(b);
            if (icerik.empty()) continue;
            auto tal = x64 ? disasm::coz64(icerik, b.va)
                           : disasm::coz(icerik, b.va);
            for (const auto& t : tal) {
                if (!t.gecerli || !t.cpuid_mi) continue;
                ++r.cpuid_site_sayisi;
                if (x64 && cpuid_handler_dogrula(pe, uint32_t(t.va), b.va,
                                                 b.va + uint32_t(icerik.size()))) {
                    ++r.dogrulanmis_cpuid_handler;
                    if (r.dogrulanmis_cpuid_rvalar.size() < 16)
                        r.dogrulanmis_cpuid_rvalar.push_back(uint32_t(t.va));
                }
            }
        }
        if (r.cpuid_site_sayisi > 0)
            r.kanitlar.push_back(std::to_string(r.cpuid_site_sayisi) +
                                 " CPUID sitesi (" +
                                 std::to_string(r.dogrulanmis_cpuid_handler) +
                                 " slice-doğrulanmış — 4 çıktı yazma kanıtı)");
    }

    // ── 4) firmware tarayıcı (KozVM — x64) ──────────────────────────────────
    if (x64) {
        const uint8_t PROLOG_394[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x45,
                                      0x33, 0xC0, 0x48, 0x85, 0xD2};
        const uint8_t PROLOG_3101[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x45,
                                       0x2B, 0xC0, 0xF9, 0x48, 0x85, 0xD2};
        for (const auto& b : pe.bolumler) {
            if (!(b.karakteristik & 0x20000000)) continue;
            Bytes icerik = pe.bolum_icerigi(b);
            if (icerik.size() < 64) continue;
            for (size_t j = 0; j + 1 < icerik.size(); ++j) {
                if (icerik[j] != 0x48 || icerik[j + 1] != 0x89) continue;
                std::vector<std::string> vendorler;
                if (firmware_imzasi(icerik, j, (const char*)PROLOG_394,
                                    sizeof(PROLOG_394), vendorler)) {
                    r.firmware_tarayici = true;
                    r.firmware_rva = b.va + uint32_t(j);
                    r.firmware_prolog = "3.9.4+";
                    r.vendor_zincirleri = std::move(vendorler);
                    break;
                }
                if (firmware_imzasi(icerik, j, (const char*)PROLOG_3101,
                                    sizeof(PROLOG_3101), vendorler)) {
                    r.firmware_tarayici = true;
                    r.firmware_rva = b.va + uint32_t(j);
                    r.firmware_prolog = "3.10.1";
                    r.vendor_zincirleri = std::move(vendorler);
                    break;
                }
            }
            if (r.firmware_tarayici) break;
        }
        if (r.firmware_tarayici) {
            std::string vendorler;
            for (const auto& v : r.vendor_zincirleri)
                vendorler += (vendorler.empty() ? "" : ", ") + v;
            r.kanitlar.push_back("8-vendor firmware tarayıcı bloğu @+" +
                                 std::to_string(r.firmware_rva) + " (prolog " +
                                 r.firmware_prolog + "; zincirler: " +
                                 vendorler + ")");
        }
    }

    // ── 5) sürüm kararı (kanıt zincirinden) ──────────────────────────────────
    if (r.motor == VmpMotor::DaginikSyscall) {
        r.surum_araligi = r.firmware_prolog == "3.10.1"
                              ? std::string("3.8+ (≥3.10.1 gözlemi)")
                              : std::string("3.8 - 3.12.0");
    } else if (r.motor == VmpMotor::KumeliSyscall) {
        r.surum_araligi = "≈3.6";
    } else if (r.motor == VmpMotor::Api) {
        r.surum_araligi = "3.3.1 - 3.5.x";
    } else {
        r.surum_araligi = "kanıt yok";
    }
    r.surum_profili = std::string("motor=") + vmp_motor_metni(r.motor) +
                      " · sürüm-aralığı=" + r.surum_araligi;
    if (!r.zydis_dogrulamali)
        r.surum_profili += " · UYARI: zydis yok — bayt-taraması (talimat "
                           "sınırı doğrulanmadı)";
    return r;
}

}  // namespace vmp
