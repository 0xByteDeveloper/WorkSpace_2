// vmp/unpack/oep64.cpp — Tier-S: skorlu OEP motoru (temiz-oda portu).
// Kaynak algoritma: VMProtect-Unpacker/module/oep.cxx. Atıf:
// docs/TEMIZ_ODA_ATIFLARI.md.
#include "vmp/unpack/oep64.hpp"

#include <algorithm>
#include <cstring>

namespace vmp {

namespace {

constexpr uint64_t SECURITY_COOKIE = 0x00002B992DDFA232ull;

bool goruntude(const Bytes& g, uint32_t rva, size_t n) {
    return rva < g.size() && size_t(g.size() - rva) >= n;
}

uint32_t rd32(const Bytes& g, uint32_t rva) {
    uint32_t v = 0;
    if (rva + 4 <= g.size()) memcpy(&v, g.data() + rva, 4);
    return v;
}

/// rel32 hedefi: (rva + uzunluk) + işaretli disp.
uint32_t rel32(const Bytes& g, uint32_t ofset, uint32_t rva, uint32_t uzunluk) {
    if (ofset + 4 > g.size()) return 0;
    int32_t d;
    memcpy(&d, g.data() + ofset, 4);
    return uint32_t(int64_t(rva) + uzunluk + d);
}

struct Aralik {
    uint32_t bas, son;
};

/// VM bölümü mü? (vmp/then bölgeleri — OEP araması atlar)
bool vm_bolum_adi(const std::string& ad) {
    if (ad.size() >= 4 && ad.compare(0, 4, ".vmp") == 0) return true;
    // VMP sürümleri rastgele kısa isimler de kullanır; klasik .text/.code
    // ailesi DEĞİLSE ve tek-karakter/nokta-dışıysa şüpheli sayma — burada
    // yalnız bilinen .vmp* önekini atlıyoruz (dürüst dar kapsam).
    return false;
}

std::vector<Aralik> yurutulebilir_araliklar(const PE32& pe, const Bytes& g) {
    std::vector<Aralik> out;
    for (const auto& b : pe.bolumler) {
        if (!(b.karakteristik & 0x20000000)) continue;  // EXECUTE
        if (vm_bolum_adi(b.ad)) continue;
        const uint32_t span = std::max(b.vsz, b.rsz);
        if (!span || b.va >= g.size()) continue;
        Aralik r;
        r.bas = b.va;
        r.son = uint32_t(std::min<size_t>(g.size(), size_t(b.va) + span));
        out.push_back(r);
    }
    return out;
}

bool yurutulebilir_mi(const std::vector<Aralik>& araliklar, uint32_t rva) {
    for (const auto& r : araliklar)
        if (rva >= r.bas && rva < r.son) return true;
    return false;
}

bool pencerede(const uint8_t* p, size_t n, const uint8_t* d, size_t dn) {
    if (n < dn) return false;
    for (size_t i = 0; i + dn <= n; ++i)
        if (memcmp(p + i, d, dn) == 0) return true;
    return false;
}

bool icinde_u64(const uint8_t* p, size_t n, uint64_t v) {
    if (n < 8) return false;
    for (size_t i = 0; i + 8 <= n; ++i) {
        uint64_t x;
        memcpy(&x, p + i, 8);
        if (x == v) return true;
    }
    return false;
}

bool guvenlik_cerezi64(const Bytes& g, uint32_t rva) {
    if (!goruntude(g, rva, 32)) return false;
    return icinde_u64(g.data() + rva,
                      std::min<size_t>(g.size() - rva, 64), SECURITY_COOKIE);
}

/// Kullanıcı main'i mi? (xor rax,rsp — stack-cookie prologu)
bool kullanici_main64(const Bytes& g, uint32_t rva) {
    if (!goruntude(g, rva, 16)) return false;
    const size_t n = std::min<size_t>(g.size() - rva, 24);
    const uint8_t* p = g.data() + rva;
    for (size_t i = 0; i + 5 < n; ++i)
        if (p[i] == 0x48 && p[i + 1] == 0x33 && p[i + 2] == 0xC4) return true;
    return false;
}

/// mainCRTStartup stub: sub rsp,28 · call cookie · add rsp,28 · call/jmp seh
bool main_crt64(const Bytes& g, uint32_t rva) {
    if (!goruntude(g, rva, 18)) return false;
    const uint8_t* p = g.data() + rva;
    if (p[0] != 0x48 || p[1] != 0x83 || p[2] != 0xEC || p[3] != 0x28) return false;
    if (p[4] != 0xE8) return false;
    if (p[9] != 0x48 || p[10] != 0x83 || p[11] != 0xC4 || p[12] != 0x28)
        return false;
    if (p[13] != 0xE8 && p[13] != 0xE9) return false;
    if (g.size() - rva >= 19 && p[18] != 0xCC && p[18] != 0x90 && p[18] != 0x00)
        return false;
    return true;
}

// ── skorlama: __scrt_common_main_seh ────────────────────────────────────────

int skor_scrt_seh64(const Bytes& g, uint32_t rva) {
    if (!goruntude(g, rva, 40)) return 0;
    const uint8_t* p = g.data() + rva;
    const size_t n = g.size() - rva;
    size_t i = 0;
    // mov [rsp+8], rbx
    if (p[0] != 0x48 || p[1] != 0x89 || p[2] != 0x5C || p[3] != 0x24 ||
        p[4] != 0x08)
        return 0;
    i = 5;
    int skor = 2;
    // opsiyonel: mov [rsp+10], rsi
    if (n >= 10 && p[5] == 0x48 && p[6] == 0x89 && p[7] == 0x74 &&
        p[8] == 0x24 && p[9] == 0x10) {
        i = 10;
        ++skor;
    }
    // push rdi
    if (i >= n || p[i] != 0x57) return 0;
    ++i;
    ++skor;
    // sub rsp, 20/28/30/38
    if (i + 4 > n || p[i] != 0x48 || p[i + 1] != 0x83 || p[i + 2] != 0xEC)
        return 0;
    const uint8_t cerceve = p[i + 3];
    if (cerceve != 0x20 && cerceve != 0x28 && cerceve != 0x30 && cerceve != 0x38)
        return 0;
    i += 4;
    ++skor;
    // mov ecx, 1 · call __scrt_initialize_crt
    if (i + 10 > n) return 0;
    if (p[i] != 0xB9 || p[i + 1] != 0x01 || p[i + 2] != 0x00 ||
        p[i + 3] != 0x00 || p[i + 4] != 0x00)
        return 0;
    i += 5;
    if (p[i] != 0xE8) return 0;
    i += 5;
    skor += 4;
    // test al, al
    if (i + 2 <= n && p[i] == 0x84 && p[i + 1] == 0xC0) {
        i += 2;
        skor += 3;
    }
    // gövde penceresi
    const size_t govde_n = std::min<size_t>(n, 0x180);
    const uint8_t INITTERM_FAIL[] = {0xB8, 0xFF, 0x00, 0x00, 0x00};
    const uint8_t XOR_DIL[] = {0x40, 0x32, 0xFF};
    if (pencerede(p, govde_n, INITTERM_FAIL, sizeof(INITTERM_FAIL))) skor += 4;
    if (pencerede(p, govde_n, XOR_DIL, sizeof(XOR_DIL))) skor += 1;
    bool durum1 = false, durum2 = false;
    int lea_ciftleri = 0, init_cagrilari = 0;
    for (size_t k = 0; k + 10 < govde_n; ++k) {
        if (p[k] == 0xC7 && p[k + 1] == 0x05) {
            uint32_t imm;
            memcpy(&imm, p + k + 6, 4);
            if (imm == 1) durum1 = true;
            if (imm == 2) durum2 = true;
        }
        if (p[k] == 0x48 && p[k + 1] == 0x8D &&
            (p[k + 2] == 0x15 || p[k + 2] == 0x0D)) {
            if (k + 12 < govde_n && p[k + 7] == 0x48 && p[k + 8] == 0x8D &&
                (p[k + 9] == 0x0D || p[k + 9] == 0x15) && p[k + 14] == 0xE8) {
                ++lea_ciftleri;
                ++init_cagrilari;
            }
        }
    }
    if (durum1) skor += 4;
    if (durum2) skor += 4;
    skor += std::min(lea_ciftleri, 2) * 3;
    if (init_cagrilari) skor += 2;
    return skor;
}

// ── skorlama: _DllMainCRTStartup ────────────────────────────────────────────

int skor_dll_crt64(const Bytes& g, uint32_t rva) {
    if (!goruntude(g, rva, 48)) return 0;
    const uint8_t* p = g.data() + rva;
    const size_t n = g.size() - rva;
    if (p[0] != 0x48 || p[1] != 0x89 || p[2] != 0x5C || p[3] != 0x24 ||
        p[4] != 0x08)
        return 0;
    size_t i = 5;
    int skor = 1;
    if (p[5] == 0x48 && p[6] == 0x89 && p[7] == 0x74 && p[8] == 0x24 &&
        p[9] == 0x10) {
        i = 10;
        skor += 2;
    }
    if (i >= n || p[i] != 0x57) return 0;
    ++i;
    ++skor;
    if (i + 4 > n || p[i] != 0x48 || p[i + 1] != 0x83 || p[i + 2] != 0xEC)
        return 0;
    const uint8_t cerceve = p[i + 3];
    if (cerceve != 0x20 && cerceve != 0x28 && cerceve != 0x30) return 0;
    i += 4;
    ++skor;
    bool r8_kayitli = false, edx_kayitli = false, rcx_kayitli = false;
    bool neden_karsilastirma = false, cerez_cagrisi = false;
    int geri_yuklenen = 0;
    bool epilog_dal = false;
    const size_t sinir = std::min<size_t>(n, 0x80);
    while (i + 6 <= sinir) {
        if (p[i] == 0x49 && p[i + 1] == 0x8B && p[i + 2] == 0xF8) {
            r8_kayitli = true;  // mov rdi, r8
            i += 3;
            continue;
        }
        if (p[i] == 0x8B && p[i + 1] == 0xDA) {  // mov ebx, edx
            edx_kayitli = true;
            i += 2;
            continue;
        }
        if (p[i] == 0x48 && p[i + 1] == 0x8B && p[i + 2] == 0xF1) {  // mov rsi,rcx
            rcx_kayitli = true;
            i += 3;
            continue;
        }
        if (p[i] == 0x83 && p[i + 1] == 0xFA && p[i + 2] == 0x01) {  // cmp edx,1
            neden_karsilastirma = true;
            i += 3;
            continue;
        }
        if (p[i] == 0x75 && i + 2 < sinir) {  // jne
            i += 2;
            continue;
        }
        if (p[i] == 0x0F && p[i + 1] == 0x85 && i + 6 <= sinir) {  // jne rel32
            i += 6;
            continue;
        }
        if (p[i] == 0xE8) {  // call __security_init_cookie
            cerez_cagrisi = true;
            i += 5;
            continue;
        }
        if (p[i] == 0x4C && p[i + 1] == 0x8B && p[i + 2] == 0xC7) {  // mov r8,rdi
            ++geri_yuklenen;
            i += 3;
            continue;
        }
        if (p[i] == 0x8B && p[i + 1] == 0xD3) {  // mov edx,ebx
            ++geri_yuklenen;
            i += 2;
            continue;
        }
        if (p[i] == 0x48 && p[i + 1] == 0x8B && p[i + 2] == 0xCE) {  // mov rcx,rsi
            ++geri_yuklenen;
            i += 3;
            continue;
        }
        if (p[i] == 0x48 && p[i + 1] == 0x8B && p[i + 2] == 0x5C &&
            p[i + 3] == 0x24) {  // mov rbx,[rsp+..]
            i += 5;
            continue;
        }
        if (p[i] == 0x48 && p[i + 1] == 0x8B && p[i + 2] == 0x74 &&
            p[i + 3] == 0x24) {  // mov rsi,[rsp+..]
            i += 5;
            continue;
        }
        if (p[i] == 0x48 && p[i + 1] == 0x83 && p[i + 2] == 0xC4) {  // add rsp
            i += 4;
            continue;
        }
        if (p[i] == 0x5F) {  // pop rdi
            ++i;
            continue;
        }
        if (p[i] == 0xE9 || p[i] == 0xE8) {  // jmp/call dllmain_dispatch
            epilog_dal = true;
            break;
        }
        if (p[i] == 0xC3) {
            epilog_dal = true;
            break;
        }
        break;
    }
    if (r8_kayitli) skor += 3;
    if (edx_kayitli) skor += 3;
    if (rcx_kayitli) skor += 3;
    if (neden_karsilastirma) skor += 5;
    if (cerez_cagrisi) skor += 3;
    skor += std::min(geri_yuklenen, 3) * 2;
    if (epilog_dal) skor += 2;
    if (skor_scrt_seh64(g, rva) >= 16) return 0;  // seh öncelikli
    return skor;
}

bool scrt_seh64_mi(const Bytes& g, uint32_t rva) {
    return skor_scrt_seh64(g, rva) >= 16;
}

bool dll_crt64_mi(const Bytes& g, uint32_t rva) {
    return skor_dll_crt64(g, rva) >= 18;
}

bool gecerli_stub64(const PE32& pe, const Bytes& g,
                    const std::vector<Aralik>& araliklar, uint32_t rva) {
    if (!goruntude(g, rva, 18) || !main_crt64(g, rva)) return false;
    if (kullanici_main64(g, rva)) return false;
    const uint32_t cagri = rel32(g, rva + 5, rva, 9);
    const uint32_t dal = rel32(g, rva + 14, rva, 18);
    if (cagri == dal || cagri == rva || dal == rva) return false;
    if (!yurutulebilir_mi(araliklar, cagri) || !yurutulebilir_mi(araliklar, dal))
        return false;
    if (!goruntude(g, cagri, 32) || !goruntude(g, dal, 32)) return false;
    if (kullanici_main64(g, dal)) return false;
    if (!guvenlik_cerezi64(g, cagri)) return false;
    return scrt_seh64_mi(g, dal);
}

// ── x86 stub ────────────────────────────────────────────────────────────────

bool scrt_seh32_mi(const Bytes& g, uint32_t rva) {
    if (!goruntude(g, rva, 8)) return false;
    const uint8_t* p = g.data() + rva;
    if (p[0] != 0x55 || p[1] != 0x8B || p[2] != 0xEC) return false;
    return (p[3] == 0x6A && p[4] == 0xFF && p[5] == 0x68) ||
           (p[3] == 0x83 && p[4] == 0xEC);
}

bool gecerli_stub32(const PE32& pe, const Bytes& g,
                    const std::vector<Aralik>& araliklar, uint32_t rva) {
    (void)pe;
    if (!goruntude(g, rva, 10)) return false;
    const uint8_t* p = g.data() + rva;
    if (p[0] != 0xE8 || p[5] != 0xE9) return false;
    const uint32_t cagri = rel32(g, rva + 1, rva, 5);
    const uint32_t dal = rel32(g, rva + 6, rva, 10);
    if (cagri == dal || !yurutulebilir_mi(araliklar, cagri) ||
        !yurutulebilir_mi(araliklar, dal))
        return false;
    if (!goruntude(g, cagri, 16) || !goruntude(g, dal, 16)) return false;
    return scrt_seh32_mi(g, dal);
}

}  // namespace

uint32_t jmp_zinciri_takip(const Bytes& g, uint32_t rva) {
    uint32_t su_an = rva;
    for (int i = 0; i < 8; ++i) {
        if (!goruntude(g, su_an, 5)) break;
        uint32_t atla = 0;
        while (atla < 8 && goruntude(g, su_an + atla, 1)) {
            const uint8_t b = g[su_an + atla];
            if (b == 0x90 || b == 0xCC)
                ++atla;
            else
                break;
        }
        if (!goruntude(g, su_an + atla, 5)) break;
        const uint8_t* p = g.data() + su_an + atla;
        if (p[0] == 0xE9) {
            su_an = rel32(g, su_an + atla + 1, su_an + atla, 5);
            continue;
        }
        if (p[0] == 0xEB && goruntude(g, su_an + atla, 2)) {
            su_an = uint32_t(int64_t(su_an + atla + 2) + int8_t(p[1]));
            continue;
        }
        break;
    }
    return su_an;
}

namespace {

struct Aday {
    uint32_t rva;
    int skor;
    bool hizali;
};

bool daha_iyi(const Aday& a, const Aday& b) {
    if (a.skor != b.skor) return a.skor > b.skor;
    if (a.hizali != b.hizali) return a.hizali;
    return a.rva < b.rva;
}

uint32_t crt64_tara(const PE32& pe, const Bytes& g, bool dll_tercih,
                    Aday* en_iyi_stub, Aday* en_iyi_exe, Aday* en_iyi_dll,
                    int* en_iyi_seh_skor, int* en_iyi_dll_skor) {
    const auto araliklar = yurutulebilir_araliklar(pe, g);
    *en_iyi_stub = {0, 0, false};
    *en_iyi_exe = {0, 0, false};
    *en_iyi_dll = {0, 0, false};
    *en_iyi_seh_skor = 0;
    *en_iyi_dll_skor = 0;
    for (const auto& r : araliklar) {
        if (r.son <= r.bas + 18) continue;
        for (uint32_t rva = r.bas; rva + 18 <= r.son; ++rva) {
            if (g[rva] != 0x48 && g[rva] != 0xE8) continue;
            if (gecerli_stub64(pe, g, araliklar, rva)) {
                Aday h{rva, 100, (rva & 0xF) == 0};
                if (daha_iyi(h, *en_iyi_stub)) *en_iyi_stub = h;
            }
            if (rva + 40 <= r.son) {
                const int seh = skor_scrt_seh64(g, rva);
                if (seh >= 16) {
                    Aday h{rva, seh, (rva & 0xF) == 0};
                    if (daha_iyi(h, *en_iyi_exe)) {
                        *en_iyi_exe = h;
                        *en_iyi_seh_skor = seh;
                    }
                }
                const int dll = skor_dll_crt64(g, rva);
                if (dll >= 18) {
                    Aday h{rva, dll, (rva & 0xF) == 0};
                    if (daha_iyi(h, *en_iyi_dll)) {
                        *en_iyi_dll = h;
                        *en_iyi_dll_skor = dll;
                    }
                }
            }
        }
    }
    if (dll_tercih) {
        if (en_iyi_dll->rva) return en_iyi_dll->rva;
        if (en_iyi_exe->rva) return en_iyi_exe->rva;
        return en_iyi_stub->rva;
    }
    if (en_iyi_exe->rva) return en_iyi_exe->rva;
    if (en_iyi_stub->rva) return en_iyi_stub->rva;
    return en_iyi_dll->rva;
}

}  // namespace

Oep64Sonuc oep64_bul(const PE32& pe, const Bytes& g, bool dll_mi) {
    Oep64Sonuc sonuc;
    const uint32_t mevcut_ep = pe.ep_rva;
    const auto araliklar = yurutulebilir_araliklar(pe, g);
    const uint32_t inen = jmp_zinciri_takip(g, mevcut_ep);
    // 1) EP (jmp zinciriyle) doğrudan desenli mi?
    if (goruntude(g, inen, 40)) {
        if (dll_mi && dll_crt64_mi(g, inen)) {
            sonuc.oep_rva = inen;
            sonuc.giris_turu = "dll-crt64 (_DllMainCRTStartup)";
            sonuc.skor = skor_dll_crt64(g, inen);
            sonuc.kanit = "EP→jmp-zinciri→_DllMainCRTStartup deseni (skor " +
                          std::to_string(sonuc.skor) + ")";
            return sonuc;
        }
        if (scrt_seh64_mi(g, inen)) {
            sonuc.oep_rva = inen;
            sonuc.giris_turu = "scrt-seh64 (__scrt_common_main_seh)";
            sonuc.skor = skor_scrt_seh64(g, inen);
            sonuc.kanit = "EP→jmp-zinciri→__scrt_common_main_seh deseni (skor " +
                          std::to_string(sonuc.skor) + ")";
            return sonuc;
        }
        if (gecerli_stub64(pe, g, araliklar, inen)) {
            sonuc.oep_rva = inen;
            sonuc.giris_turu = "main-crt-stub64 (sub rsp,28; call cookie; jmp seh)";
            sonuc.skor = 100;
            sonuc.kanit = "EP→jmp-zinciri→mainCRTStartup stub (cookie+seh kanıtı)";
            return sonuc;
        }
    }
    // 2) ham EP desenli mi?
    if (goruntude(g, mevcut_ep, 40)) {
        if (dll_mi && dll_crt64_mi(g, mevcut_ep)) {
            sonuc.oep_rva = mevcut_ep;
            sonuc.giris_turu = "dll-crt64 (_DllMainCRTStartup)";
            sonuc.skor = skor_dll_crt64(g, mevcut_ep);
            sonuc.kanit = "EP=_DllMainCRTStartup deseni (skor " +
                          std::to_string(sonuc.skor) + ")";
            return sonuc;
        }
        if (scrt_seh64_mi(g, mevcut_ep)) {
            sonuc.oep_rva = mevcut_ep;
            sonuc.giris_turu = "scrt-seh64 (__scrt_common_main_seh)";
            sonuc.skor = skor_scrt_seh64(g, mevcut_ep);
            sonuc.kanit = "EP=__scrt_common_main_seh deseni (skor " +
                          std::to_string(sonuc.skor) + ")";
            return sonuc;
        }
        if (gecerli_stub64(pe, g, araliklar, mevcut_ep)) {
            sonuc.oep_rva = mevcut_ep;
            sonuc.giris_turu = "main-crt-stub64";
            sonuc.skor = 100;
            sonuc.kanit = "EP=mainCRTStartup stub";
            return sonuc;
        }
    }
    // 3) tam tarama
    Aday stub, exe, dll;
    int seh_skor = 0, dll_skor = 0;
    const uint32_t taranan = crt64_tara(pe, g, dll_mi, &stub, &exe, &dll,
                                        &seh_skor, &dll_skor);
    if (taranan) {
        sonuc.oep_rva = taranan;
        sonuc.hizali_16 = (taranan & 0xF) == 0;
        if (taranan == dll.rva && dll.rva) {
            sonuc.giris_turu = "dll-crt64 (tarama)";
            sonuc.skor = dll_skor;
        } else if (taranan == exe.rva && exe.rva) {
            sonuc.giris_turu = "scrt-seh64 (tarama)";
            sonuc.skor = seh_skor;
        } else {
            sonuc.giris_turu = "main-crt-stub64 (tarama)";
            sonuc.skor = 100;
        }
        sonuc.kanit = "yürütülebilir bölüm taraması: en yüksek skorlu aday " +
                      std::to_string(sonuc.skor);
        return sonuc;
    }
    sonuc.oep_rva = mevcut_ep;
    sonuc.giris_turu = "mevcut-ep (kanıt yok — dürüst dönüş)";
    sonuc.kanit = "x64 CRT deseni bulunamadı; EP değiştirilmedi";
    return sonuc;
}

Oep64Sonuc oep32_stub_tara(const PE32& pe, const Bytes& g) {
    Oep64Sonuc sonuc;
    const auto araliklar = yurutulebilir_araliklar(pe, g);
    const uint32_t inen = jmp_zinciri_takip(g, pe.ep_rva);
    if (gecerli_stub32(pe, g, araliklar, inen)) {
        sonuc.oep_rva = inen;
        sonuc.giris_turu = "stub32 (call cookie; jmp seh)";
        sonuc.skor = 100;
        sonuc.kanit = "EP→jmp-zinciri→CRT stub32";
        return sonuc;
    }
    if (gecerli_stub32(pe, g, araliklar, pe.ep_rva)) {
        sonuc.oep_rva = pe.ep_rva;
        sonuc.giris_turu = "stub32";
        sonuc.skor = 100;
        sonuc.kanit = "EP=CRT stub32";
        return sonuc;
    }
    // tam tarama: hizalı önce
    uint32_t hizali = 0, herhangi = 0;
    for (const auto& r : araliklar) {
        if (r.son <= r.bas + 10) continue;
        for (uint32_t rva = r.bas; rva + 10 <= r.son; ++rva) {
            if (!gecerli_stub32(pe, g, araliklar, rva)) continue;
            if ((rva & 0xF) == 0) {
                if (!hizali) hizali = rva;
            } else if (!herhangi) {
                herhangi = rva;
            }
        }
    }
    const uint32_t bulunan = hizali ? hizali : herhangi;
    if (bulunan) {
        sonuc.oep_rva = bulunan;
        sonuc.giris_turu = "stub32 (tarama)";
        sonuc.skor = 100;
        sonuc.hizali_16 = (bulunan & 0xF) == 0;
        sonuc.kanit = "yürütülebilir bölüm taraması: CRT stub32 zinciri";
        return sonuc;
    }
    sonuc.oep_rva = pe.ep_rva;
    sonuc.giris_turu = "mevcut-ep (kanıt yok — dürüst dönüş)";
    sonuc.kanit = "stub32 deseni bulunamadı; EP değiştirilmedi";
    return sonuc;
}

}  // namespace vmp
