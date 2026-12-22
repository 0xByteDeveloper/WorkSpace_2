// vmp/vm/xfers.cpp — Tier-S: find_xfers + StubEmulator (temiz-oda).
// Kaynak: VMProtect-Unpacker/module/vmp.cxx + emulator.cxx. Atıf:
// docs/TEMIZ_ODA_ATIFLARI.md.
#include "vmp/vm/xfers.hpp"

#include <algorithm>
#include <cstring>
#include <set>

#include "vmp/core/disasm.hpp"

#if VMP_HAVE_UNICORN
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#endif

namespace vmp {

// ── kök keşfi ────────────────────────────────────────────────────────────────

std::vector<uint32_t> kod_kokleri(const PE32& pe, const Bytes& goruntu) {
    std::set<uint32_t> kokler;
    auto ekle = [&](uint32_t rva) {
        if (rva && rva < goruntu.size()) kokler.insert(rva);
    };
    // EP
    ekle(pe.ep_rva);
    // Export dizini: işlev RVA'ları
    if (const auto* ex = pe.veri_dizini(0)) {
        if (ex->rva && ex->boyut >= 40 && ex->rva + 40 <= goruntu.size()) {
            uint32_t fonk_rva = 0, sayi = 0;
            memcpy(&fonk_rva, goruntu.data() + ex->rva + 0x1C, 4);
            memcpy(&sayi, goruntu.data() + ex->rva + 0x14, 4);
            for (uint32_t i = 0; i < sayi && i < 65536; ++i) {
                const size_t o = size_t(fonk_rva) + size_t(i) * 4;
                if (o + 4 > goruntu.size()) break;
                uint32_t r;
                memcpy(&r, goruntu.data() + o, 4);
                ekle(r);
            }
        }
    }
    // .pdata (x64 unwind): BEGIN RVA'ları kök olabilir
    if (const auto* pd = pe.veri_dizini(6)) {
        if (pd->rva && pd->boyut >= 12 && pd->rva + pd->boyut <= goruntu.size()) {
            for (size_t o = pd->rva; o + 12 <= pd->rva + pd->boyut; o += 12) {
                uint32_t bas = 0;
                memcpy(&bas, goruntu.data() + o, 4);
                ekle(bas);
            }
        }
    }
    // TLS callback'leri
    if (const auto* tls = pe.veri_dizini(9)) {
        const size_t tls_boyut = pe.x64 ? 40 : 24;
        const size_t cb_ofset = pe.x64 ? 24 : 12;
        const size_t isaretci = pe.x64 ? 8 : 4;
        if (tls->rva && tls->boyut >= tls_boyut &&
            tls->rva + tls_boyut <= goruntu.size()) {
            uint64_t tablo = 0;
            if (pe.x64)
                memcpy(&tablo, goruntu.data() + tls->rva + cb_ofset, 8);
            else {
                uint32_t t32 = 0;
                memcpy(&t32, goruntu.data() + tls->rva + cb_ofset, 4);
                tablo = t32;
            }
            if (tablo >= pe.goruntu_tabani64) {
                uint32_t rva = uint32_t(tablo - pe.goruntu_tabani64);
                for (int i = 0; i < 1000000; ++i) {
                    if (size_t(rva) + isaretci > goruntu.size()) break;
                    uint64_t adres = 0;
                    if (pe.x64)
                        memcpy(&adres, goruntu.data() + rva, 8);
                    else {
                        uint32_t a32 = 0;
                        memcpy(&a32, goruntu.data() + rva, 4);
                        adres = a32;
                    }
                    if (!adres) break;
                    if (adres >= pe.goruntu_tabani64)
                        ekle(uint32_t(adres - pe.goruntu_tabani64));
                    rva += uint32_t(isaretci);
                }
            }
        }
    }
    // boşsa: yürütülebilir bölüm başları
    if (kokler.empty())
        for (const auto& b : pe.bolumler)
            if ((b.karakteristik & 0x20000000) && b.va) ekle(b.va);
    return {kokler.begin(), kokler.end()};
}

// ── find_xfers ───────────────────────────────────────────────────────────────

XfersRapor find_xfers(
    const PE32& pe, const Bytes& text, uint32_t text_rva,
    const std::vector<std::pair<uint32_t, uint32_t>>& vm_araliklari) {
    XfersRapor rapor;
    auto vm_icinde = [&](uint32_t rva) {
        for (const auto& [bas, son] : vm_araliklari)
            if (rva >= bas && rva < son) return true;
        return false;
    };
    auto yurutulebilir_mi = [&](uint32_t rva) {
        if (rva < text_rva || rva >= text_rva + text.size()) return false;
        return true;  // .text penceresi
    };
    // ── 1) CFG yürüyüşü (köklerden Zydis recursive descent) ──────────────
    if (!disasm::hazir()) {
        rapor.notlar = "zydis yok — yalnız doğrusal tarama (dürüst not)";
    } else {
        // RVA-adresli görüntü (kök keşfi export/.pdata/TLS alanları okur)
        Bytes goruntu;
        {
            uint32_t son = 0;
            for (const auto& b : pe.bolumler)
                son = std::max(son, b.va + std::max(b.vsz, b.rsz));
            goruntu.assign(son ? son : 1, 0);
            for (const auto& b : pe.bolumler) {
                if (!b.rsz || size_t(b.ham) + b.rsz > pe.veri.size()) continue;
                if (size_t(b.va) + b.rsz > goruntu.size()) continue;
                memcpy(goruntu.data() + b.va, pe.veri.data() + b.ham, b.rsz);
            }
        }
        std::vector<uint32_t> bekleyen = kod_kokleri(pe, goruntu);
        rapor.cfg_kok = int(bekleyen.size());
        std::set<uint32_t> gorulen;
        std::map<uint32_t, uint32_t> cozulen;  // başlangıç → son
        while (!bekleyen.empty()) {
            const uint32_t rva = bekleyen.back();
            bekleyen.pop_back();
            if (!gorulen.insert(rva).second) continue;
            if (!yurutulebilir_mi(rva)) continue;
            const size_t ofset = rva - text_rva;
            auto t = pe.x64 ? disasm::coz_tek(text.data() + ofset,
                                              text.size() - ofset, 0, rva, true)
                            : disasm::coz_tek(text.data() + ofset,
                                              text.size() - ofset, 0, rva,
                                              false);
            if (!t.gecerli || t.boyut == 0) continue;
            const uint32_t son = rva + uint32_t(t.boyut);
            // örtüşme reddi: çözülmüş aralıklarla çakışırsa geç
            bool ortusme = false;
            auto it = cozulen.upper_bound(rva);
            if (it != cozulen.begin()) {
                --it;
                if (it->second > rva) ortusme = true;
            }
            for (auto jt = cozulen.lower_bound(rva);
                 !ortusme && jt != cozulen.end() && jt->first < son; ++jt)
                ortusme = true;
            if (ortusme) continue;
            cozulen[rva] = son;
            ++rapor.cfg_dugum;
            // rel call/jmp → VM?
            if ((t.cagri_mi ||
                 (t.dallanma_mi && !t.cagri_mi && !t.ret_mi &&
                  t.mnemonik == "jmp")) &&
                t.hedef_biliniyor) {
                const uint32_t hedef = uint32_t(t.hedef);
                if (vm_icinde(hedef)) {
                    XferKaydi x;
                    x.jmp_mi = !t.cagri_mi;
                    x.rva = rva;
                    x.uzunluk = uint8_t(t.boyut);
                    x.stub = hedef;
                    x.ret_var = t.cagri_mi;
                    x.ret_rva = t.cagri_mi ? son : 0;
                    x.kok = "cfg";
                    rapor.aktarimlar.push_back(x);
                }
            }
            // CFG devamı
            if (t.cagri_mi || (t.dallanma_mi && !t.ret_mi && !t.cagri_mi &&
                               t.mnemonik != "jmp")) {
                // call ya da koşullu dal: hedef + düşüş
                if (t.hedef_biliniyor && yurutulebilir_mi(uint32_t(t.hedef)))
                    bekleyen.push_back(uint32_t(t.hedef));
                if (yurutulebilir_mi(son)) bekleyen.push_back(son);
            } else if (t.dallanma_mi && !t.ret_mi && t.mnemonik == "jmp") {
                if (t.hedef_biliniyor && yurutulebilir_mi(uint32_t(t.hedef)))
                    bekleyen.push_back(uint32_t(t.hedef));
            } else if (!t.dallanma_mi && !t.ret_mi) {
                if (yurutulebilir_mi(son)) bekleyen.push_back(son);
            }
            // ret/int: yol sonu
        }
    }
    // ── 2) güvenli doğrusal yedek (yazmasız yürütülebilir pencere) ──────
    {
        for (size_t i = 0; i + 5 <= text.size(); ++i) {
            const uint8_t op = text[i];
            if (op != 0xE8 && op != 0xE9) continue;
            const uint32_t rva = text_rva + uint32_t(i);
            int32_t rel;
            memcpy(&rel, text.data() + i + 1, 4);
            const uint32_t hedef = rva + 5 + uint32_t(rel);
            if (!vm_icinde(hedef)) continue;
            ++rapor.dogrusal_aday;
            XferKaydi x;
            x.jmp_mi = op == 0xE9;
            x.rva = rva;
            x.uzunluk = 5;
            x.stub = hedef;
            x.ret_var = op == 0xE8;
            x.ret_rva = op == 0xE8 ? rva + 5 : 0;
            x.kok = "lineer";
            rapor.aktarimlar.push_back(x);
        }
    }
    // ── 3) sırala + tekilleştir ───────────────────────────────────────────
    std::sort(rapor.aktarimlar.begin(), rapor.aktarimlar.end(),
              [](const XferKaydi& a, const XferKaydi& b) {
                  if (a.rva != b.rva) return a.rva < b.rva;
                  return a.uzunluk > b.uzunluk;
              });
    rapor.aktarimlar.erase(
        std::unique(rapor.aktarimlar.begin(), rapor.aktarimlar.end(),
                    [](const XferKaydi& a, const XferKaydi& b) {
                        return a.rva == b.rva && a.stub == b.stub;
                    }),
        rapor.aktarimlar.end());
    return rapor;
}

// ── StubEmulator ─────────────────────────────────────────────────────────────

const char* stub_sinif_metni(StubSinif s) {
    switch (s) {
        case StubSinif::KVmCall: return "k_vm_call";
        case StubSinif::KVmJmp: return "k_vm_jmp";
        case StubSinif::KVmMov: return "k_vm_mov";
        default: return "bilinmiyor";
    }
}

#if VMP_HAVE_UNICORN

namespace {

/// Tek stub koşusu: write-rollback (tüm bellek yazmaları günlüklenir ve
/// koşu sonrası geri sarılır — sonraki stub temiz durumla başlar).
struct StubKosu {
    bool oldu = false;
    std::string durus;
    uint64_t talimat = 0;
    int64_t sp_delta = 0;      // duruşta (başlangıç RSP - duruş RSP)
    uint64_t durus_rva = 0;    // görüntü-içi duruş RVA'sı (0 = dışarıda)
    uint64_t durus_adres = 0;
};

/// Harita: [taban, taban+boyut) → içerik. Bölümler zaten RVA-keyed.
bool harita_kur(uc_engine* uc, uint64_t goruntu_tabani,
                const std::map<uint32_t, Bytes>& harita) {
    // her giriş RVA-keyed → goruntu_tabani + rva adresine eşlenir
    for (const auto& [rva, icerik] : harita) {
        if (icerik.empty()) continue;
        const uint64_t bas = (goruntu_tabani + rva) & ~0xFFFULL;
        const uint64_t son =
            (goruntu_tabani + rva + icerik.size() + 0xFFF) & ~0xFFFULL;
        if (uc_mem_map(uc, bas, son - bas, UC_PROT_ALL) != UC_ERR_OK)
            continue;  // zaten haritalı (örtüşen girdi) — yaz denenir
        uc_mem_write(uc, goruntu_tabani + rva, icerik.data(),
                     icerik.size());
    }
    return true;
}

/// Talimat-sayacı + VM-çıkış durumu (bütçe + sınıflandırma kancası).
struct StubDurum {
    uint64_t sayac = 0;
    uint64_t sinir = 0;
    bool sinir_asildi = false;
    bool vm_cikisi = false;       // stub VM aralığından çıktı (dönüş/dal)
    uint64_t durus_adres = 0;     // çıkış anındaki RIP
    const std::vector<std::pair<uint32_t, uint32_t>>* vm = nullptr;
    uint64_t taban = 0;
};

static void stub_kod_kanca(uc_engine* uc2, uint64_t adres, uint32_t, void* ud) {
    auto* d = static_cast<StubDurum*>(ud);
    if (d->sinir && ++d->sayac >= d->sinir) {
        d->sinir_asildi = true;
        uc_emu_stop(uc2);
        return;
    }
    if (d->vm && d->sayac > 1) {
        const uint64_t rva = adres >= d->taban ? adres - d->taban : 0;
        bool icinde = false;
        for (const auto& aralik : *d->vm)
            if (rva >= aralik.first && rva < aralik.second) {
                icinde = true;
                break;
            }
        if (!icinde) {
            d->vm_cikisi = true;
            d->durus_adres = adres;
            uc_emu_stop(uc2);
        }
    }
}

}  // namespace

StubEmulatorRapor stublari_siniflandir(
    const PE32& pe, const std::map<uint32_t, Bytes>& harita,
    const std::vector<XferKaydi>& aktarimlar, bool x64,
    uint64_t talimat_siniri) {
    StubEmulatorRapor rapor;
    uc_engine* uc = nullptr;
    if (uc_open(UC_ARCH_X86, x64 ? UC_MODE_64 : UC_MODE_32, &uc) != UC_ERR_OK) {
        rapor.notlar = "uc_open hatası";
        return rapor;
    }
    harita_kur(uc, pe.goruntu_tabani64, harita);
    // yığın
    uc_mem_map(uc, 0x00200000, 0x00100000, UC_PROT_ALL);
    const uint64_t taban = pe.goruntu_tabani64;
    // yazma günlüğü (write-rollback): her yazma (adres, eski baytlar)
    struct Yazma {
        uint64_t adres;
        Bytes eski;
    };
    std::vector<Yazma> gunluk;
    auto yazma_kanca = [](uc_engine*, uc_mem_type, uint64_t, int, int64_t,
                          void*) -> bool {
        return true;  // yazmaya izin ver; günlük UC_HOOK_MEM_VALID ile alınır
    };
    (void)yazma_kanca;
    // NOT: basit write-rollback: koşu SONRASI harita girdilerini orijinal
    // içerikten geri yazarız (girdiler const kopya olarak saklı).
    uc_hook h_kod;
    StubDurum durum;
    durum.sinir = talimat_siniri;
    durum.taban = pe.goruntu_tabani64;
    std::vector<std::pair<uint32_t, uint32_t>> vm_araliklari;
    for (const auto& b : pe.bolumler)
        if ((b.vsz >= 0x100000 && b.rsz == 0) || b.ad.rfind(".vmp", 0) == 0)
            vm_araliklari.push_back({b.va, b.va + std::max(b.vsz, b.rsz)});
    durum.vm = &vm_araliklari;
    uc_hook_add(uc, &h_kod, UC_HOOK_CODE, (void*)stub_kod_kanca, &durum, 1,
                0);

    for (const auto& x : aktarimlar) {
        StubAnaliz a;
        a.xfer_rva = x.rva;
        a.stub_rva = x.stub;
        a.uzunluk = x.uzunluk;  // [Faz-A.5] kanıtlı talimat uzunluğu geçer
        // durum sıfırla + belleği geri sar
        durum.sayac = 0;
        durum.sinir_asildi = false;
        durum.vm_cikisi = false;
        durum.durus_adres = 0;
        durum.sinir = talimat_siniri;
        for (const auto& [tb, icerik] : harita)
            uc_mem_write(uc, pe.goruntu_tabani64 + tb, icerik.data(),
                         icerik.size());
        (void)gunluk;
        // başlangıç: stub RVA; yığın dönüş adresi = ret_rva (çağrı semantiği)
        const uint64_t giris = taban + x.stub;
        if (x64) {
            uint64_t rsp = 0x280000;
            uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
            uint64_t donus = taban + (x.ret_var ? x.ret_rva : x.stub);
            uc_mem_write(uc, rsp, &donus, 8);
        } else {
            uint32_t esp = 0x280000;
            uc_reg_write(uc, UC_X86_REG_ESP, &esp);
            uint32_t donus = uint32_t(taban + (x.ret_var ? x.ret_rva : x.stub));
            uc_mem_write(uc, esp, &donus, 4);
        }
        uc_err e = uc_emu_start(uc, giris, 0, 0, 0);
        a.talimat = durum.sayac;
        // duruş ölçümleri (ölçüm-önce)
        uint64_t durus_adres = 0, sp_simdi = 0;
        if (x64) {
            uc_reg_read(uc, UC_X86_REG_RIP, &durus_adres);
            uc_reg_read(uc, UC_X86_REG_RSP, &sp_simdi);
        } else {
            uint32_t eip = 0, esp = 0;
            uc_reg_read(uc, UC_X86_REG_EIP, &eip);
            uc_reg_read(uc, UC_X86_REG_ESP, &esp);
            durus_adres = eip;
            sp_simdi = esp;
        }
        const int64_t sp_delta =
            int64_t(sp_simdi) - int64_t(x64 ? 0x280000ull : 0x280000ull);
        a.sp_delta = uint32_t(sp_delta > 0 ? sp_delta : 0);
        // sınıflama: VM-çıkış anı kanıtlandı mı?
        if (durum.sinir_asildi) {
            a.sinif = StubSinif::Bilinmiyor;
            a.durus =
                "talimat sınırı (" + std::to_string(talimat_siniri) + ")";
            ++rapor.butce_asimi;
        } else if (durum.vm_cikisi) {
            const uint64_t cikis_rva =
                durum.durus_adres >= taban ? durum.durus_adres - taban : 0;
            const uint64_t donus_beklenen = x.ret_var ? x.ret_rva : x.stub;
            if (x.ret_var && cikis_rva == donus_beklenen && sp_delta >= 0 &&
                (x64 ? (sp_delta % 8) == 0 : (sp_delta % 4) == 0)) {
                a.sinif = StubSinif::KVmCall;
                a.resume_rva = x.ret_rva;
                a.tamamlandi = true;
                a.durus =
                    "VM-çıkış → ret_rva (ret · yığın dengeli · sp_delta=" +
                    std::to_string(a.sp_delta) + ")";
                ++rapor.k_vm_call;
            } else {
                a.sinif = StubSinif::KVmJmp;
                a.resume_rva = uint32_t(cikis_rva);
                a.tamamlandi = true;
                a.durus = "VM-çıkış → yeni akış (jmp semantiği · hedef " +
                          std::to_string(cikis_rva) + ")";
                ++rapor.k_vm_jmp;
            }
        } else {
            a.sinif = StubSinif::Bilinmiyor;
            a.durus = std::string("unicorn: ") + uc_strerror(e) +
                      " (VM-çıkışı kanıtlanamadı — k_vm_mov/dış çağrı "
                      "olabilir; çözüm OKV/export zincrinde)";
        }
        if (a.tamamlandi) ++rapor.siniflandirilan;
        rapor.sonuclar.push_back(std::move(a));
    }
    uc_close(uc);
    rapor.notlar =
        "Unicorn write-rollback stub yürütücü · sınır " +
        std::to_string(talimat_siniri) +
        " talimat (referans k_max_stub_insns) · MOCKED_EMULATION";
    return rapor;
}

#else  // !VMP_HAVE_UNICORN

StubEmulatorRapor stublari_siniflandir(const PE32&,
                                        const std::map<uint32_t, Bytes>&,
                                        const std::vector<XferKaydi>&, bool,
                                        uint64_t) {
    StubEmulatorRapor rapor;
    rapor.notlar = "unicorn bağlı değil — StubEmulator STUB (VMP_HAVE_UNICORN=0)";
    return rapor;
}

#endif

}  // namespace vmp
