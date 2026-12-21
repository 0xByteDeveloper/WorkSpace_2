// vmp/analysis/analiz_envanter.cpp — P1-a: 13 anti-debug kontrolü + 5 anti-VM
// bacağının tam envanteri. Mevcut kanıtları (anti_analiz + vmp_profiler +
// butunluk) birleştirir, EKSİK statik taramaları çalıştırır ve her kontrolün
// durumunu dürüst taksonomiyle raporlar. 'Bulunamadı' asla 'koruma yok'
// olarak sunulmaz; statik kanıtlanamayan kontroller ALGILAMA-SINIRLI kalır.
#include "vmp/analysis/analiz_envanter.hpp"

#include <algorithm>
#include <cstring>

#include "vmp/core/disasm.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/analysis/tespit.hpp"
#include "vmp/unpack/lzma.hpp"

namespace vmp {

const char* env_durum_metni(EnvDurum d) {
    switch (d) {
        case EnvDurum::BULUNDU: return "BULUNDU";
        case EnvDurum::BULUNAMADI: return "BULUNAMADI";
        case EnvDurum::ALGILAMA_SINIRLI: return "ALGILAMA-SINIRLI";
        case EnvDurum::UYGULAMA_DISI: return "UYGULAMA-DIŞI";
    }
    return "?";
}

namespace {

/// Tam dosyada ANSI + UTF-16LE dizge ara (konumlar RVA'ya eşlenir).
struct DizgeBuluntu {
    int adet = 0;
    bool utf16 = false;
    std::vector<uint32_t> konumlar;  // RVA'lar
};

DizgeBuluntu dosyada_ara(const PE32& pe, const std::string& ne) {
    DizgeBuluntu b;
    Bytes ansi(ne.begin(), ne.end());
    Bytes u16;
    for (char c : ne) {
        u16.push_back(uint8_t(c));
        u16.push_back(0);
    }
    auto topla = [&](const Bytes& desen, bool u16_mi) {
        int64_t o = ara(pe.veri, desen, 0);
        while (o >= 0 && b.konumlar.size() < 8) {
            ++b.adet;
            b.utf16 = b.utf16 || u16_mi;
            auto rva = pe.ham_rva(uint32_t(o));
            b.konumlar.push_back(rva.value_or(uint32_t(o)));
            o = ara(pe.veri, desen, o + 1);
        }
        // sayıma devam (konum listesi dolmuş olabilir — adet tam olsun)
        while (o >= 0) {
            ++b.adet;
            o = ara(pe.veri, desen, o + 1);
        }
    };
    topla(ansi, false);
    topla(u16, true);
    return b;
}

/// Tam dosyada küçük-endian 4-bayt sabit ara.
DizgeBuluntu sabit_ara(const PE32& pe, uint32_t deger) {
    DizgeBuluntu b;
    Bytes desen(4);
    memcpy(desen.data(), &deger, 4);
    int64_t o = ara(pe.veri, desen, 0);
    while (o >= 0 && b.konumlar.size() < 8) {
        ++b.adet;
        auto rva = pe.ham_rva(uint32_t(o));
        b.konumlar.push_back(rva.value_or(uint32_t(o)));
        o = ara(pe.veri, desen, o + 1);
    }
    while (o >= 0) {
        ++b.adet;
        o = ara(pe.veri, desen, o + 1);
    }
    return b;
}

/// Taranabilir kod bölgeleri: paketli → çözülen akışlar; değil → ham .text.
struct KodBolge {
    Bytes icerik;
    uint32_t rva = 0;
    std::string ad;
};

std::vector<KodBolge> kod_bolgeleri(const PE32& pe,
                                    const std::map<uint32_t, Bytes>& akislar,
                                    bool paketli) {
    std::vector<KodBolge> out;
    if (paketli) {
        for (const auto& [dst, icerik] : akislar)
            if (!icerik.empty())
                out.push_back({icerik, dst, "lzma@" + hex0x(dst)});
    } else {
        const Bolum* mt = pe.metin_bolumu();
        if (mt && mt->rsz > 0) {
            Bytes b = pe.bolum_icerigi(*mt);
            if (!b.empty()) out.push_back({std::move(b), mt->va, ".text"});
        }
    }
    return out;
}

/// PEB erişim desenleri: fs:[0x30] (x86) / gs:[0x60] (x64) yüklemesi + takip
/// eden ≤8 talimat içinde [reg+2] bayt (BeingDebugged) ya da [reg+0x68/0xBC]
/// dword (NtGlobalFlag). Talimat-doğrulamalı yerel desen (2-adım).
/// Aynı süpürme INT3 (0xCC) talimatlarını da sayar (kontrol-12).
/// HAFİZA BÜTÇESİ: bölge 256KB'lık dilimlere bölünür (64-bayt örtüşme ile —
/// 2-adım deseni penceresi ≤8 talimat ≈ ≤64 bayt) → Talimat vektörü
/// sabit boyutta kalır (tam-süpürme 18MB akışta ~1GB vektör üretiyordu).
struct PebTarama {
    int peb_yukleme = 0;
    int being_debugged = 0;
    int nt_global_flag = 0;
    int int3_adet = 0;
    std::vector<uint32_t> bd_konumlar;
    std::vector<uint32_t> ngf_konumlar;
    std::vector<uint32_t> peb_konumlar;
    // ── SSN kanıtı (temiz-oda: KozDbg direct_syscalls.inl — x64dbg eklentisi
    //    olmayan hali: 'mov eax,SSN' + 'syscall' komşuluğu + sınıf imm'i.
    //    Eklenti bunu CANLI ntdll'den çözer; statik analizde SSN değeri
    //    Windows sürümüne göre değiştiğinden yalniz KOMŞULUK kanıtı ve
    //    sınıf imm'leri raporlanır (SSN tablosu gerekmez).
    int ssn_site = 0;                        // mov eax,imm + syscall komşuluğu
    std::map<uint32_t, int> ssn_histogram;   // SSN değeri → site sayısı
    // sınıf imm'i kanıtı: syscall penceresinde mov edx/ecx, imm32
    std::map<uint32_t, int> edx_sinif;       // 2. arg (Nt*InformationProcess)
    std::map<uint32_t, int> ecx_sinif;       // 1. arg (NtQuerySystemInformation)
};

PebTarama peb_tara(const KodBolge& bolge, bool x64) {
    PebTarama t;
    if (!disasm::hazir()) return t;
    const int64_t peb_disp = x64 ? 0x60 : 0x30;
    const int64_t ngf_disp = x64 ? 0xBC : 0x68;
    constexpr size_t DILIM = 256 * 1024;
    constexpr size_t ORTUSME = 64;
    for (size_t bas = 0; bas < bolge.icerik.size(); bas += DILIM) {
        const size_t uzunluk =
            std::min(DILIM + ORTUSME, bolge.icerik.size() - bas);
        const uint8_t* veri = bolge.icerik.data() + bas;
        auto tal = x64 ? disasm::coz64(veri, uzunluk, bolge.rva + bas)
                       : disasm::coz(veri, uzunluk, bolge.rva + bas);
        for (size_t i = 0; i < tal.size(); ++i) {
            const auto& ins = tal[i];
            if (!ins.gecerli) continue;
            if (ins.int_mi && ins.int_numarasi == 3) ++t.int3_adet;
            // SSN kanıtı: 'mov eax, imm32' (B8) — ≤6 geçerli talimat içinde
            // 'syscall' (0F 05) varsa site kaydedilir; penceredeki
            // mov edx/ecx imm32 sınıf kanıtı olarak toplanır
            if (ins.mnemonik == "mov" &&
                ins.op[0].tip == disasm::Operand::Tip::KAYIT &&
                ins.op[1].tip == disasm::Operand::Tip::IMM &&
                (ins.op[0].kayit == "eax" || ins.op[0].kayit == "rax")) {
                const uint32_t ssn = uint32_t(ins.op[1].imm);
                int adim = 0;
                bool syscall_var = false;
                for (size_t j = i + 1; j < tal.size() && adim < 6; ++j) {
                    const auto& nxt = tal[j];
                    if (!nxt.gecerli) continue;
                    ++adim;
                    if (nxt.mnemonik == "syscall") {
                        syscall_var = true;
                        break;
                    }
                }
                if (syscall_var && ssn != 0 && ssn < 0x1000) {
                    ++t.ssn_site;
                    ++t.ssn_histogram[ssn];
                    // sınıf imm'leri: pencere içinde mov edx/ecx, imm32
                    adim = 0;
                    for (size_t j = i + 1; j < tal.size() && adim < 6; ++j) {
                        const auto& nxt = tal[j];
                        if (!nxt.gecerli) continue;
                        ++adim;
                        if (nxt.mnemonik != "mov" ||
                            nxt.op[0].tip != disasm::Operand::Tip::KAYIT ||
                            nxt.op[1].tip != disasm::Operand::Tip::IMM)
                            continue;
                        const uint32_t imm = uint32_t(nxt.op[1].imm);
                        if (imm > 0x100) continue;  // sınıf değerleri küçük
                        if (nxt.op[0].kayit == "edx" ||
                            nxt.op[0].kayit == "rdx")
                            ++t.edx_sinif[imm];
                        if (nxt.op[0].kayit == "ecx" ||
                            nxt.op[0].kayit == "rcx")
                            ++t.ecx_sinif[imm];
                    }
                }
            }
            // PEB yüklemesi: mov reg, [fs:0x30] / [gs:0x60]
            if (ins.mnemonik == "mov" &&
                ins.op[0].tip == disasm::Operand::Tip::KAYIT &&
                ins.op[1].tip == disasm::Operand::Tip::BELLEK) {
                const bool fs30 = !x64 && ins.op[1].segment_fs &&
                                  ins.op[1].sapma == peb_disp;
                const bool gs60 = x64 && ins.op[1].segment_gs &&
                                  ins.op[1].sapma == peb_disp;
                if (fs30 || gs60) {
                    const std::string hedef_reg = ins.op[0].kayit;
                    ++t.peb_yukleme;
                    if (t.peb_konumlar.size() < 8)
                        t.peb_konumlar.push_back(uint32_t(ins.va));
                    // takip eden ≤8 geçerli talimat: [reg+2] byte →
                    // BeingDebugged; [reg+ngf_disp] dword → NtGlobalFlag
                    int adim = 0;
                    for (size_t j = i + 1; j < tal.size() && adim < 8; ++j) {
                        const auto& nxt = tal[j];
                        if (!nxt.gecerli) continue;
                        ++adim;
                        for (int k = 0; k < 2; ++k) {
                            const auto& o = nxt.op[k];
                            if (o.tip != disasm::Operand::Tip::BELLEK) continue;
                            if (o.taban != hedef_reg) continue;
                            if (o.sapma == 2 && o.bitler == 8) {
                                ++t.being_debugged;
                                if (t.bd_konumlar.size() < 8)
                                    t.bd_konumlar.push_back(uint32_t(nxt.va));
                            } else if (o.sapma == ngf_disp && o.bitler == 32) {
                                ++t.nt_global_flag;
                                if (t.ngf_konumlar.size() < 8)
                                    t.ngf_konumlar.push_back(uint32_t(nxt.va));
                            }
                        }
                    }
                }
            }
        }
    }
    return t;
}

void durum_yaz(EnvKontrol& k, EnvDurum d, int adet, const std::string& kanit,
               std::vector<uint32_t> konumlar, const std::string& notlar) {
    k.durum = d;
    k.adet = adet;
    k.kanit = kanit;
    if (konumlar.size() > 8) konumlar.resize(8);
    k.konumlar = std::move(konumlar);
    k.notlar = notlar;
}

}  // namespace

AnalizEnvanter analiz_envanteri_cikar(
    const PE32& pe, const std::map<uint32_t, Bytes>& akislar,
    const AntiAnalizRapor* aa, const VmpProfilerRapor* vp,
    const ButunlukRapor* bt) {
    AnalizEnvanter env;

    // ── kanıt bölgeleri ─────────────────────────────────────────────────────
    bool paketli = aa ? aa->paketli : false;
    auto bolgeler = kod_bolgeleri(pe, akislar, paketli);
    // PEB desen taraması (talimat-doğrulamalı — yeni, eksik kalan kontrol)
    PebTarama peb_toplam;
    for (const auto& b : bolgeler) {
        auto t = peb_tara(b, pe.x64);
        peb_toplam.peb_yukleme += t.peb_yukleme;
        peb_toplam.being_debugged += t.being_debugged;
        peb_toplam.nt_global_flag += t.nt_global_flag;
        peb_toplam.int3_adet += t.int3_adet;
        peb_toplam.ssn_site += t.ssn_site;
        for (const auto& [v, n] : t.ssn_histogram) peb_toplam.ssn_histogram[v] += n;
        for (const auto& [v, n] : t.edx_sinif) peb_toplam.edx_sinif[v] += n;
        for (const auto& [v, n] : t.ecx_sinif) peb_toplam.ecx_sinif[v] += n;
        for (auto v : t.peb_konumlar) peb_toplam.peb_konumlar.push_back(v);
        for (auto v : t.bd_konumlar) peb_toplam.bd_konumlar.push_back(v);
        for (auto v : t.ngf_konumlar) peb_toplam.ngf_konumlar.push_back(v);
    }

    // mevcut anti_analiz bulgularından aile sayıları çıkar
    auto aile_adet = [aa](const char* icerik_arama) {
        int toplam = 0;
        std::vector<uint32_t> konumlar;
        if (!aa) return std::pair<int, std::vector<uint32_t>>{0, konumlar};
        for (const auto& b : aa->bulgular) {
            if (b.yontem_ailesi.find(icerik_arama) == std::string::npos)
                continue;
            toplam += b.adet;
            for (auto k : b.konumlar) konumlar.push_back(b.dst_rva + k);
            if (konumlar.size() > 8) konumlar.resize(8);
        }
        return std::pair<int, std::vector<uint32_t>>{toplam, konumlar};
    };
    // SSN/sınıf-imm kanıt metni (KozDbg temiz-oda SSN komşuluk deseni):
    // edx-sınıfı = Nt*InformationProcess ailesi (2. arg),
    // ecx-sınıfı = NtQuerySystemInformation (1. arg)
    auto sinif_kanit = [peb_toplam](uint32_t sinif, bool edx_mi) {
        const auto& kaynak = edx_mi ? peb_toplam.edx_sinif
                                    : peb_toplam.ecx_sinif;
        auto it = kaynak.find(sinif);
        if (it == kaynak.end()) return std::string();
        return " · syscall-site sınıf imm'i " +
               std::to_string(it->second) + " kez (mov " +
               (edx_mi ? "edx" : "ecx") + "," + std::to_string(sinif) +
               " + syscall komşuluğu — SSN kanıt deseni)";
    };
    auto [cpuid_adet, cpuid_konum] = aile_adet("CPUID");
    auto [dr_adet, dr_konum] = aile_adet("Debug-register");
    auto [rdtsc_adet, rdtsc_konum] = aile_adet("RDTSC");
    auto [int2d_adet, int2d_konum] = aile_adet("INT 2Dh");
    auto [vmxh_adet, vmxh_konum] = aile_adet("VMXh");
    auto [vendor_adet, vendor_konum] = aile_adet("VM sağlayıcı");

    // ── 13 anti-debug kontrolü (anti_debug.yaml sırası) ──────────────────────
    {
        // 1) PEB BeingDebugged
        EnvKontrol k;
        k.ad = "PEB BeingDebugged";
        auto isdbg = dosyada_ara(pe, "IsDebuggerPresent");
        int toplam = peb_toplam.being_debugged + isdbg.adet;
        if (peb_toplam.being_debugged > 0) {
            durum_yaz(k, EnvDurum::BULUNDU, toplam,
                      std::string("mov reg,[fs:0x30]/[gs:0x60] + ≤8 talimat "
                      "içinde [reg+2] bayt yüklemesi (talimat-doğrulamalı "
                      "2-adım desen)") +
                          (isdbg.adet ? " · IsDebuggerPresent İHA" : ""),
                      peb_toplam.bd_konumlar,
                      "yerel desen — PEB yüklemesinden dallanma varsa kaçabilir");
        } else if (isdbg.adet > 0) {
            durum_yaz(k, EnvDurum::BULUNDU, toplam,
                      "IsDebuggerPresent API adı (İHA/UTF-16)",
                      isdbg.konumlar,
                      "yalnız API referansı — çağrı bağlamı statik kanıtlanmaz");
        } else {
            durum_yaz(k, EnvDurum::BULUNAMADI, 0, "",
                      {},
                      "PEB deseni + IsDebuggerPresent adı tarandı (yokluk "
                      "kanıtı DEĞİL — şifreli katman possible)");
        }
        env.kontrol_13.push_back(std::move(k));

        // 2) PEB NtGlobalFlag
        EnvKontrol k2;
        k2.ad = "PEB NtGlobalFlag";
        if (peb_toplam.nt_global_flag > 0) {
            durum_yaz(k2, EnvDurum::BULUNDU, peb_toplam.nt_global_flag,
                      "PEB yüklemesi + [reg+0x68]/[reg+0xBC] dword yüklemesi",
                      peb_toplam.ngf_konumlar, "2-adım yerel desen");
        } else {
            durum_yaz(k2, EnvDurum::BULUNAMADI, 0, "", {},
                      "desen tarandı; PEB yüklemesi sayısı: " +
                          std::to_string(peb_toplam.peb_yukleme));
        }
        env.kontrol_13.push_back(std::move(k2));

        // yardımcı: NT sorgu API'leri (dinamik çözümleme notu ortak)
        auto nt_api_bul = [&](const char* ad) {
            auto b = dosyada_ara(pe, ad);
            return b;
        };
        const bool syscall_var = vp && vp->syscall_sayisi > 0;

        // 3) NtSetInformationProcess(0x28)
        {
            EnvKontrol k3;
            k3.ad = "NtSetInformationProcess(0x28)";
            auto b = nt_api_bul("NtSetInformationProcess");
            if (b.adet > 0) {
                durum_yaz(k3, EnvDurum::BULUNDU, b.adet,
                          "API adı referansı (ANSI/UTF-16)", b.konumlar,
                          "ProcessInstrumentationCallback sınıfı 0x28 — çağrı "
                          "bağımsız değişkeni yalnız çalışma-zamanında "
                          "kanıtlanır");
            } else if (!sinif_kanit(0x28, true).empty()) {
                durum_yaz(k3, EnvDurum::BULUNDU, 1,
                          "SSN komşuluk deseni" + sinif_kanit(0x28, true),
                          {},
                          "sınıf imm'i kanıtı — SSN değeri Windows "
                          "sürümüne göre değişir (canlı ntdll eşlemesi "
                          "gerekir; KozDbg temiz-oda deseni)");
            } else if (syscall_var) {
                durum_yaz(k3, EnvDurum::ALGILAMA_SINIRLI, 0,
                          "syscall tabanlı çağrı olasılığı (" +
                              std::to_string(vp->syscall_sayisi) + " site)",
                          {},
                          "API adı yok — dinamik çözümleme/syscall sınıf "
                          "imm'i statik taramayla kanıtlanamaz");
            } else {
                durum_yaz(k3, EnvDurum::BULUNAMADI, 0, "", {},
                          "API adı tarandı");
            }
            env.kontrol_13.push_back(std::move(k3));
        }
        // 4) TitanHide
        {
            EnvKontrol k4;
            k4.ad = "TitanHide aygıtı (/dev/titanhide)";
            auto b = dosyada_ara(pe, "/dev/titanhide");
            auto b2 = dosyada_ara(pe, "TitanHide");
            int toplam = b.adet + b2.adet;
            if (vp && vp->titanhide) ++toplam;
            if (toplam > 0) {
                durum_yaz(k4, EnvDurum::BULUNDU, toplam,
                          "/dev/titanhide ya da TitanHide dizgisi (UTF-16/ANSI)"
                          " · sürüm-profilinden de katkı",
                          b.adet ? b.konumlar : b2.konumlar,
                          "aygıt AÇILIP açılmadığı statik kanıtlanamaz");
            } else {
                durum_yaz(k4, EnvDurum::BULUNAMADI, 0, "", {},
                          "dizgi tarandı");
            }
            env.kontrol_13.push_back(std::move(k4));
        }
        // 5) ProcessDebugPort=7 · 6) ProcessDebugObjectHandle=0x1E
        {
            EnvKontrol k5;
            k5.ad = "NtQueryInformationProcess(ProcessDebugPort=7)";
            auto b = nt_api_bul("NtQueryInformationProcess");
            if (!sinif_kanit(7, true).empty()) {
                durum_yaz(k5, EnvDurum::BULUNDU, 1,
                          "SSN komşuluk deseni" + sinif_kanit(7, true), {},
                          "mov edx,7 + syscall — DebugPort sınıf kanıtı "
                          "(SSN sürüm-bağımlı)");
            } else if (b.adet > 0) {
                durum_yaz(k5, EnvDurum::BULUNDU, b.adet,
                          "API adı referansı", b.konumlar,
                          "sınıf=7 bağımsız değişkeni çalışma-zamanı kanıtı");
            } else if (syscall_var) {
                durum_yaz(k5, EnvDurum::ALGILAMA_SINIRLI, 0,
                          "syscall sitesi olasılığı", {},
                          "dinamik çözümleme — sınıf imm'i statik kanıtlanamaz");
            } else {
                durum_yaz(k5, EnvDurum::BULUNAMADI, 0, "", {}, "API adı tarandı");
            }
            env.kontrol_13.push_back(std::move(k5));

            EnvKontrol k6;
            k6.ad = "NtQueryInformationProcess(ProcessDebugObjectHandle=0x1E)";
            auto durum = dosyada_ara(pe, "NtQueryInformationProcess");
            auto c0000353 = sabit_ara(pe, 0xC0000353u);
            if (!sinif_kanit(0x1E, true).empty()) {
                durum_yaz(k6, EnvDurum::BULUNDU, 1,
                          "SSN komşuluk deseni" + sinif_kanit(0x1E, true), {},
                          "mov edx,0x1E + syscall — DebugObjectHandle sınıf "
                          "kanıtı");
            } else if (c0000353.adet > 0) {
                durum_yaz(k6, EnvDurum::BULUNDU, c0000353.adet,
                          "STATUS_DEBUGGER_INACTIVE sabiti 0xC0000353",
                          c0000353.konumlar,
                          "beklenen-durum karşılaştırması — yanlış-pozitif "
                          "olasılığı düşük (özel NTSTATUS)");
            } else if (durum.adet > 0) {
                durum_yaz(k6, EnvDurum::ALGILAMA_SINIRLI, durum.adet,
                          "NtQueryInformationProcess adı var", durum.konumlar,
                          "0x1E sınıf çağrısı statik ayrıştırılamadı");
            } else {
                durum_yaz(k6, EnvDurum::BULUNAMADI, 0, "", {},
                          "sabit + API adı tarandı");
            }
            env.kontrol_13.push_back(std::move(k6));
        }
        // 7) NtQuerySystemInformation(KERNEL_DEBUGGER_INFORMATION)
        {
            EnvKontrol k7;
            k7.ad = "NtQuerySystemInformation(KERNEL_DEBUGGER_INFORMATION)";
            auto b = nt_api_bul("NtQuerySystemInformation");
            if (!sinif_kanit(0x23, false).empty()) {
                durum_yaz(k7, EnvDurum::BULUNDU, 1,
                          "SSN komşuluk deseni" + sinif_kanit(0x23, false), {},
                          "mov ecx,0x23 + syscall — "
                          "SystemKernelDebuggerInformation sınıf kanıtı "
                          "(1. arg ecx)");
            } else if (b.adet > 0) {
                durum_yaz(k7, EnvDurum::BULUNDU, b.adet,
                          "API adı referansı", b.konumlar,
                          "sınıf 35 (0x23) bağımsız değişkeni "
                          "çalışma-zamanı kanıtı");
            } else if (syscall_var) {
                durum_yaz(k7, EnvDurum::ALGILAMA_SINIRLI, 0,
                          "syscall sitesi olasılığı", {},
                          "dinamik çözümme — sınıf imm'i statik kanıtlanamaz");
            } else {
                durum_yaz(k7, EnvDurum::BULUNAMADI, 0, "", {}, "API adı tarandı");
            }
            env.kontrol_13.push_back(std::move(k7));
        }
        // 8) DR0-DR7
        {
            EnvKontrol k8;
            k8.ad = "hardware DR kayıtları (DR0-DR7)";
            if (dr_adet > 0) {
                durum_yaz(k8, EnvDurum::BULUNDU, dr_adet,
                          "mov r32,DRx / mov DRx,r32 talimatları (Zydis "
                          "operand-sınıf doğrulaması)",
                          dr_konum, "talimat-doğrulamalı sayım");
            } else {
                durum_yaz(k8, EnvDurum::BULUNAMADI, 0, "", {},
                          "tüm kod bölgeleri talimat-doğrulamalı tarandı");
            }
            env.kontrol_13.push_back(std::move(k8));
        }
        // 9) ProcessCookie=0x1A
        {
            EnvKontrol k9;
            k9.ad = "NtQueryInformationProcess(ProcessCookie=0x1A)";
            auto api = dosyada_ara(pe, "NtQueryInformationProcess");
            auto imm = sabit_ara(pe, 0x1Au);  // zayıf — 26 sayısı yaygın
            if (!sinif_kanit(0x1A, true).empty()) {
                durum_yaz(k9, EnvDurum::BULUNDU, 1,
                          "SSN komşuluk deseni" + sinif_kanit(0x1A, true), {},
                          "mov edx,0x1A + syscall — ProcessCookie sınıf "
                          "kanıtı (cookie fırtınası deseni)");
            } else if (api.adet > 0 && imm.adet > 0) {
                durum_yaz(k9, EnvDurum::BULUNDU, imm.adet,
                          "API adı + 0x1A sabiti (birleşik kanıt)",
                          imm.konumlar,
                          "0x1A tek başına zayıf — API adıyla birlikte "
                          "değerlendirildi (cookie fırtınası: sıkı döngü "
                          "sorgusu)");
            } else if (api.adet > 0) {
                durum_yaz(k9, EnvDurum::ALGILAMA_SINIRLI, api.adet,
                          "API adı var, 0x1A sabiti ayrıştırılamadı",
                          api.konumlar,
                          "sınıf imm'i çağrı yerinden statik çıkarılamadı");
            } else {
                durum_yaz(k9, EnvDurum::BULUNAMADI, 0, "", {},
                          "API adı + sabit tarandı");
            }
            env.kontrol_13.push_back(std::move(k9));
        }
        // 10) OutputDebugString
        {
            EnvKontrol k10;
            k10.ad = "OutputDebugString tuzakları";
            auto a1 = dosyada_ara(pe, "OutputDebugStringA");
            auto a2 = dosyada_ara(pe, "OutputDebugStringW");
            int toplam = a1.adet + a2.adet;
            if (toplam > 0) {
                durum_yaz(k10, EnvDurum::BULUNDU, toplam,
                          "OutputDebugStringA/W adı referansı",
                          a1.adet ? a1.konumlar : a2.konumlar,
                          "tuzak (GetLastError karşılaştırması) çağrı "
                          "bağlamında kanıtlanır");
            } else {
                durum_yaz(k10, EnvDurum::BULUNAMADI, 0, "", {}, "API adı tarandı");
            }
            env.kontrol_13.push_back(std::move(k10));
        }
        // 11) CloseHandle(INVALID_HANDLE)
        {
            EnvKontrol k11;
            k11.ad = "CloseHandle(INVALID_HANDLE) işaret denemesi";
            auto api = dosyada_ara(pe, "CloseHandle");
            if (api.adet > 0) {
                durum_yaz(k11, EnvDurum::ALGILAMA_SINIRLI, api.adet,
                          "CloseHandle adı mevcut", api.konumlar,
                          "CloseHandle yaygın API — 0xFFFFFFFF bağımsız "
                          "değişkeniyle çağrı YALNIZ emülasyonda kanıtlanır "
                          "(statik ayırt etme güvenilir değil)");
            } else {
                durum_yaz(k11, EnvDurum::BULUNAMADI, 0, "", {},
                          "API adı tarandı");
            }
            env.kontrol_13.push_back(std::move(k11));
        }
        // 12) int 2d / int 3
        {
            EnvKontrol k12;
            k12.ad = "int 2d / int 3 taramaları";
            // INT3 sayımı peb_tara'nın birleşik süpürmesinden gelir
            // (ayrı tam-süpürme YOK — hafiza butcesi)
            int int3_adet = peb_toplam.int3_adet;
            if (int2d_adet > 0) {
                durum_yaz(k12, EnvDurum::BULUNDU, int2d_adet + int3_adet,
                          "INT 2Dh talimat-doğrulamalı sayım" +
                              (int3_adet
                                   ? " · INT3 " + std::to_string(int3_adet)
                                   : ""),
                          int2d_konum,
                          "INT3 dolgu (0xCC) gürültüsü olabilir — talimat "
                          "sınırıyla sayıldı");
            } else if (int3_adet > 0) {
                durum_yaz(k12, EnvDurum::ALGILAMA_SINIRLI, int3_adet,
                          "yalnız INT3 (" + std::to_string(int3_adet) + ")",
                          {}, "INT2D yok — INT3 dolgu/istisna ayrımı statik "
                              "yapılamaz");
            } else {
                durum_yaz(k12, EnvDurum::BULUNAMADI, 0, "", {},
                          "INT2D + INT3 tarandı");
            }
            env.kontrol_13.push_back(std::move(k12));
        }
        // 13) RDTSC timing
        {
            EnvKontrol k13;
            k13.ad = "timing denetimleri (RDTSC deltası)";
            if (rdtsc_adet >= 2) {
                durum_yaz(k13, EnvDurum::BULUNDU, rdtsc_adet,
                          "RDTSC/RDTSCP talimatları (≥2 — delta çifti adayı)",
                          rdtsc_konum,
                          "çift-okuma delta deseni CFG yürüyüşüyle "
                          "doğrulanmadı (aday sayım)");
            } else if (rdtsc_adet == 1) {
                durum_yaz(k13, EnvDurum::ALGILAMA_SINIRLI, 1,
                          "TEKİL RDTSC", rdtsc_konum,
                          "tek okuma timing kontrolü için yetersiz — genel "
                          "performans ölçümü de olabilir");
            } else {
                durum_yaz(k13, EnvDurum::BULUNAMADI, 0, "", {},
                          "RDTSC/RDTSCP tarandı");
            }
            env.kontrol_13.push_back(std::move(k13));
        }
    }

    // ── 5 anti-VM bacağı (anti_vm.yaml sırası) ──────────────────────────────
    {
        // 1) CPUID yaprak taraması
        EnvKontrol b1;
        b1.ad = "bacak-1 CPUID yaprak taraması";
        int dogrulanmis = vp ? vp->dogrulanmis_cpuid_handler : 0;
        if (cpuid_adet > 0) {
            durum_yaz(b1, EnvDurum::BULUNDU, cpuid_adet,
                      "CPUID talimat sayımı" +
                          (dogrulanmis
                               ? " · " + std::to_string(dogrulanmis) +
                                     " handler slice-doğrulanmış"
                               : ""),
                      cpuid_konum,
                      dogrulanmis ? ""
                                  : "slice doğrulaması x64 deseni — x86 "
                                    "hedeflerde yalnız sayım");
        } else {
            durum_yaz(b1, EnvDurum::BULUNAMADI, 0, "", {},
                      "CPUID talimatları tarandı");
        }
        env.bacak_5.push_back(std::move(b1));

        // 2) disk-CRC tablosu
        EnvKontrol b2;
        b2.ad = "bacak-2 disk-CRC tablosu doğrulaması";
        if (bt) {
            if (bt->tablo_bulundu) {
                int es = 0, uy = 0;
                for (const auto& t : bt->tablolar) {
                    es += t.eslesen();
                    uy += t.uyusmayan();
                }
                durum_yaz(b2, EnvDurum::BULUNDU, es,
                          "CrcLayout keşfi: " +
                              std::to_string(bt->tablolar.size()) +
                              " tablo · seed " + hex0x(bt->tablolar.empty()
                                                          ? 0
                                                          : bt->tablolar[0].seed),
                          {},
                          uy ? (std::to_string(uy) + " kayıt UYUŞMUYOR — "
                               "bütünlük ihlali kanıtı (dürüst rapor)")
                             : "tüm kayıtlar eşleşiyor");
            } else {
                durum_yaz(b2, EnvDurum::BULUNAMADI, 0, "",
                          {},
                          "CrcLayout çapası bulunamadı — " + bt->kesif_hata);
            }
        } else {
            durum_yaz(b2, EnvDurum::UYGULAMA_DISI, 0,
                      "bütünlük envanteri çalıştırılmadı", {},
                      "butunluk_envanteri çağrısı gerekli (bkz. [BÜTÜNLÜK])");
        }
        env.bacak_5.push_back(std::move(b2));

        // 3) firmware (GetSystemFirmwareTable / RSMB)
        EnvKontrol b3;
        b3.ad = "bacak-3 firmware (GetSystemFirmwareTable/RSMB)";
        {
            auto api = dosyada_ara(pe, "GetSystemFirmwareTable");
            auto rsmb = sabit_ara(pe, 0x52534D42u);  // 'RSMB' LE
            int toplam = api.adet + rsmb.adet +
                         (vp && vp->firmware_tarayici ? 1 : 0);
            if (toplam > 0) {
                std::string kanit;
                if (api.adet) kanit += "API adı ×" + std::to_string(api.adet);
                if (rsmb.adet)
                    kanit += (kanit.empty() ? "" : " · ") +
                             std::string("'RSMB' sabiti ×") +
                             std::to_string(rsmb.adet);
                if (vp && vp->firmware_tarayici)
                    kanit += (kanit.empty() ? std::string("") : std::string(" · ")) +
                             std::string("sürüm-profil firmware tarayıcı (") +
                             vp->firmware_prolog + " · " +
                             std::to_string(vp->vendor_zincirleri.size()) +
                             " vendor zinciri)";
                durum_yaz(b3, EnvDurum::BULUNDU, toplam, kanit,
                          api.adet ? api.konumlar : rsmb.konumlar,
                          "SMBIOS taraması çalışma-zamanında sonucu belirler");
            } else {
                durum_yaz(b3, EnvDurum::BULUNAMADI, 0, "", {},
                          "API adı + RSMB sabiti + firmware deseni tarandı");
            }
        }
        env.bacak_5.push_back(std::move(b3));

        // 4) registry (NQSI-76 + RegOpenKeyEx + vmware/vmtools/vmci)
        EnvKontrol b4;
        b4.ad = "bacak-4 registry (RegOpenKeyEx + vmware/vmtools/vmci)";
        {
            auto reg = dosyada_ara(pe, "RegOpenKeyEx");
            auto vmci = dosyada_ara(pe, "vmci");
            auto vmtools = dosyada_ara(pe, "vmtools");
            int toplam = reg.adet + vmci.adet + vmtools.adet;
            if (toplam > 0) {
                durum_yaz(b4, EnvDurum::BULUNDU, toplam,
                          "RegOpenKeyEx adı / vmci·vmtools anahtar dizgileri",
                          reg.adet ? reg.konumlar : vmci.konumlar,
                          "anahtar AÇILIP açılmadığı statik kanıtlanamaz");
            } else {
                durum_yaz(b4, EnvDurum::BULUNAMADI, 0, "", {},
                          "API adı + kayıt anahtarı dizgileri tarandı");
            }
        }
        env.bacak_5.push_back(std::move(b4));

        // 5) VMware backdoor (VMXh / port 0x5658)
        EnvKontrol b5;
        b5.ad = "bacak-5 VMware backdoor (VMXh · port 0x5658)";
        {
            // doğrudan sabit taraması (push 0x564D5868 = 68 58 4D 56 68
            // ve mov eax,0x564D5868 = B8 58 4D 56 68 biçimleri) + aa katkısı
            const uint8_t push_vmxh[] = {0x68, 0x58, 0x4d, 0x56};
            const uint8_t mov_vmxh[] = {0xb8, 0x58, 0x4d, 0x56, 0x68};
            int dogrudan = 0;
            std::vector<uint32_t> konumlar;
            for (const auto* desen : {push_vmxh, mov_vmxh}) {
                const size_t n = desen == push_vmxh ? 4 : 5;
                Bytes d(desen, desen + n);
                int64_t o = ara(pe.veri, d, 0);
                while (o >= 0) {
                    ++dogrudan;
                    if (konumlar.size() < 8) {
                        auto rva = pe.ham_rva(uint32_t(o));
                        konumlar.push_back(rva.value_or(uint32_t(o)));
                    }
                    o = ara(pe.veri, d, o + 1);
                }
            }
            int toplam = dogrudan + vmxh_adet;
            if (toplam > 0) {
                durum_yaz(b5, EnvDurum::BULUNDU, toplam,
                          "VMXh sabiti 0x564D5868 (push imm32 / mov eax,imm32 "
                          "biçimleri — doğrudan bayt taraması)",
                          konumlar.empty() ? vmxh_konum : konumlar,
                          "IN EAX,DX (0xED) port erişimiyle birleşik kanıt — "
                          "konuk-içi öldürülemez (anti_vm.yaml)");
            } else {
                durum_yaz(b5, EnvDurum::BULUNAMADI, 0, "", {},
                          "VMXh sabiti tarandı (bayt deseni + aa katkısı)");
            }
        }
        env.bacak_5.push_back(std::move(b5));
    }

    // ── özet ────────────────────────────────────────────────────────────────
    for (const auto& k : env.kontrol_13) {
        if (k.durum == EnvDurum::BULUNDU) ++env.bulundu_kontrol;
        if (k.durum == EnvDurum::ALGILAMA_SINIRLI) ++env.sinirli_kontrol;
    }
    for (const auto& b : env.bacak_5)
        if (b.durum == EnvDurum::BULUNDU) ++env.bulundu_bacak;
    env.ozet_satirlari.push_back(
        "13 anti-debug kontrolü: " + std::to_string(env.bulundu_kontrol) +
        " BULUNDU · " + std::to_string(env.sinirli_kontrol) +
        " ALGILAMA-SINIRLI · " +
        std::to_string(13 - env.bulundu_kontrol - env.sinirli_kontrol) +
        " BULUNAMADI");
    env.ozet_satirlari.push_back(
        "5 anti-VM bacağı: " + std::to_string(env.bulundu_bacak) +
        " BULUNDU · " + std::to_string(5 - env.bulundu_bacak) +
        " diğer (BULUNAMADI/UYGULAMA-DIŞI)");
    {
        std::string ssn_satir =
            "SSN deseni: " + std::to_string(peb_toplam.ssn_site) +
            " syscall-site (mov eax,SSN + syscall komşuluğu — KozDbg "
            "temiz-oda portu)";
        if (!peb_toplam.ssn_histogram.empty())
            ssn_satir += " · benzersiz SSN " +
                         std::to_string(peb_toplam.ssn_histogram.size());
        env.ozet_satirlari.push_back(ssn_satir);
    }
    env.ozet_satirlari.push_back(
        "disiplin: BULUNAMADI = yokluk-kanıtı DEĞİL (şifreli katman "
        "olasılığı açık) · ALGILAMA-SINIRLI = statik ayırt etme güvenilir "
        "değil, emülasyon gerekir");
    return env;
}

}  // namespace vmp
