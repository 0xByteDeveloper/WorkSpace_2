// vmp/analysis/anti_analiz.cpp — G3+G4: katmanlı anti-VM/anti-debug analizcisi.
// Kanıt modeli: kaynak-profili (universalObfus) + kampanya (anti_vm.yaml 5
// bacak · anti_debug.yaml 13 kontrol) + decoded-katman sayımları. Statik
// bulgu asla 'runtime'da tetiklendi' olarak sunulmaz.
#include "vmp/analysis/anti_analiz.hpp"

#include <cstring>

#include "vmp/analysis/tespit.hpp"
#include "vmp/core/disasm.hpp"
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/lzma.hpp"

namespace vmp {

namespace {

// Katman-içi 2-bayt önek sayımı + ilk konumlar
std::pair<int, std::vector<uint32_t>> sayim(const Bytes& v, uint8_t b0,
                                            uint8_t b1,
                                            size_t mak_konum = 6) {
    int adet = 0;
    std::vector<uint32_t> konumlar;
    for (size_t i = 0; i + 1 < v.size(); ++i) {
        if (v[i] == b0 && v[i + 1] == b1) {
            ++adet;
            if (konumlar.size() < mak_konum) konumlar.push_back(uint32_t(i));
        }
    }
    return {adet, konumlar};
}

std::pair<int, std::vector<uint32_t>> string_sayim(const Bytes& v,
                                                   const char* s,
                                                   size_t mak = 4) {
    int adet = 0;
    std::vector<uint32_t> konumlar;
    size_t n = strlen(s);
    if (n == 0) return {0, konumlar};
    Bytes desen(s, s + n);
    int64_t o = ara(v, desen, 0);
    while (o >= 0) {
        ++adet;
        if (konumlar.size() < mak) konumlar.push_back(uint32_t(o));
        o = ara(v, desen, o + 1);
    }
    return {adet, konumlar};
}

// VMware backdoor: VMXh sabiti (0x564D5868) — push (68 58 4D 56) veya
// mov-eax (B8 58 4D 56 68) biçimleri. Kaynak: anti_vm.yaml bacak-5
// (port 0x5658 · IN EAX,DX — konuk-içi öldürülemez).
std::pair<int, std::vector<uint32_t>> vmxh_sayim(const Bytes& v,
                                                 size_t mak = 4) {
    int adet = 0;
    std::vector<uint32_t> konumlar;
    const uint8_t push_vmxh[] = {0x68, 0x58, 0x4d, 0x56};
    const uint8_t mov_vmxh[] = {0xb8, 0x58, 0x4d, 0x56, 0x68};
    Bytes d1(push_vmxh, push_vmxh + 4);
    Bytes d2(mov_vmxh, mov_vmxh + 5);
    for (const auto& d : {d1, d2}) {
        int64_t o = ara(v, d, 0);
        while (o >= 0) {
            ++adet;
            if (konumlar.size() < mak) konumlar.push_back(uint32_t(o));
            o = ara(v, d, o + 1);
        }
    }
    return {adet, konumlar};
}

void bulgu_ekle(std::vector<AntiBulgu>& out, const char* kategori,
                const char* aile, const char* katman, uint32_t dst_rva,
                int adet, std::vector<uint32_t> konumlar, const char* guven,
                const char* kaynak, const std::string& kampanya,
                const std::string& notlar) {
    if (adet == 0) return;  // dürüst: 0 sayım → bulgu satırı üretme
    AntiBulgu b;
    b.kategori = kategori;
    b.yontem_ailesi = aile;
    b.katman = katman;
    b.dst_rva = dst_rva;
    b.adet = adet;
    b.konumlar = std::move(konumlar);
    b.guven = guven;
    b.kaynak = kaynak;
    b.kampanya = kampanya;
    // Faz-4.5 (denetim B6): tarama-yöntemi dürüst notu — katman_tara
    // DOĞRUSAL süpürme yapar; bulgunun CFG'den ERİŞİLEBİLİR olduğu
    // doğrulanMADI (ölü kod/veri içinde de olabilir).
    b.notlar =
        notlar +
        " · tarama: doğrusal süpürme (CFG erişilebilirliği doğrulanmadı)";
    out.push_back(std::move(b));
}

// Akış hedefi 'özgün kod' bölgesi mi (metin-benzeri bölüm), VM-akışı mı?
// .text ham rsz=0 + akış dst'si düşük RVA → özgün; büyük/paketli bölüm
// hedefi → VM-akışı. PE bölüm adı ailesinden karar verilir.
std::string akis_katmani(const PE32& pe, uint32_t dst_rva) {
    for (const auto& b : pe.bolumler) {
        if (dst_rva >= b.va && dst_rva < b.va + std::max(b.vsz, b.rsz)) {
            if (b.ad.find("retard") != std::string::npos ||
                b.ad.find("Okv") != std::string::npos ||
                b.ad.find("UzA") != std::string::npos)
                return "decoded-vm-akışı";
            return "decoded-özgün";
        }
    }
    return "decoded";
}

void katman_tara(std::vector<AntiBulgu>& bulgular, const Bytes& katman_veri,
                 uint32_t dst_rva, const std::string& katman,
                 const std::string& kampanya_cpuid,
                 const std::string& kampanya_dr, bool x64_kip) {
    bool vm_akisi = katman.find("vm-akışı") != std::string::npos;
    const char* guven = vm_akisi ? "low" : "medium";

    // ── Faz-1: TALİMAT-DOĞRULAMALI tarama (Zydis) ──────────────────────────
    // Ham bayt çifti taraması operand/veri içindeki baytları da sayar.
    // Zydis varsa talimat sınırları doğrulanır: bulgu sayıları ÇÖZÜLMÜŞ
    // talimatlardan gelir; ham-bayt sayısı yalnız karşılaştırma notu olarak
    // kalır. Zydis yoksa ham-bayt sayımı kullanılır (üst sınır — dürüst not).
    bool talimat_hazir = disasm::hazir();
    std::vector<disasm::Talimat> tal;
    // Faz-4.5 (denetim B3): mimariye göre coz/coz64 - PE32+ hedeflerde
    // artık 64-bit kip çözülüyor (eski kod hep x86 çözüyordu).
    if (talimat_hazir && !katman_veri.empty())
        tal = x64_kip
                  ? disasm::coz64(katman_veri.data(), katman_veri.size(),
                                  dst_rva)
                  : disasm::coz(katman_veri.data(), katman_veri.size(),
                                dst_rva);
    auto talimat_say = [&](bool (*kosul)(const disasm::Talimat&)) {
        int adet = 0;
        std::vector<uint32_t> konumlar;
        for (const auto& x : tal) {
            if (!x.gecerli || !kosul(x)) continue;
            ++adet;
            if (konumlar.size() < 8) konumlar.push_back(uint32_t(x.ofset));
        }
        return std::make_pair(adet, konumlar);
    };
    auto mod_notu = [&](int ham_sayim, int dogrulanmis) {
        if (!talimat_hazir)
            return std::string("ham-bayt taraması (zydis yok — ÜST SINIR, "
                               "operand yanlış-pozitifi mümkün)");
        return "talimat-doğrulanmış (zydis) · ham-bayt " +
               std::to_string(ham_sayim) + " → talimat " +
               std::to_string(dogrulanmis) + " · " +
               std::to_string(ham_sayim > dogrulanmis
                                  ? ham_sayim - dogrulanmis
                                  : 0) +
               " operand-yanlış-pozitifi elendi";
    };

    // ── anti-VM ────────────────────────────────────────────────────────────
    {
        auto [ham_n, ham_k] = sayim(katman_veri, 0x0f, 0xa2);  // CPUID (bayt)
        int n = ham_n;
        std::vector<uint32_t> k = ham_k;
        if (talimat_hazir) {
            static auto kosul_cpu = [](const disasm::Talimat& x) {
                return x.cpuid_mi;
            };
            auto [vn, vk] = talimat_say(kosul_cpu);
            n = vn;
            k = vk;
        }
        std::string notlar =
            std::string(vm_akisi
                            ? "VM-akışı bölgesi: kampanyanın 2 sabit CPUID "
                              "sitesi bu bölgededir (MOB RVA 0x3d164a/"
                              "0x71a33d) — handler gürültüsü de olabilir"
                            : "özgün kod bölgesi: programın kendi CPUID "
                              "kullanımı — VMP CPUID kontrolleri VM-akış "
                              "bölgesindedir") +
            " · " + mod_notu(ham_n, n);
        // Faz-4.5 (denetim B6): TEKİL CPUID tek başına anti-VM KANITI
        // DEĞİL — CPUID genel-amaçlı da kullanılır (sistem bilgisi, memcpy
        // yayılımı). ≥2 adet VEYA VM-akışı bölgesi → high (kampanya çapası);
        // tekil özgün-kod → medium (informational).
        bool coklu_veya_vm = n >= 2 || vm_akisi;
        std::string seviye =
            talimat_hazir ? (coklu_veya_vm ? "high" : "medium") : guven;
        if (talimat_hazir && !coklu_veya_vm)
            notlar += " · TEKİL CPUID — informational (genel-amaçlı kullanım "
                      "olasılığı açık)";
        bulgu_ekle(
            bulgular, "anti-vm", "CPUID talimatı (hypervisor kontrolü adayı)",
            katman.c_str(), dst_rva, n, k, seviye.c_str(),
            "runtime/core.cc:264-272 — __cpuid yaprak 1, ECX bit 31",
            kampanya_cpuid, notlar);
    }
    {
        auto [n, k] = vmxh_sayim(katman_veri);
        bulgu_ekle(bulgular, "anti-vm",
                   "VMware backdoor VMXh sabiti (0x564D5868)", katman.c_str(),
                   dst_rva, n, k, "high",
                   "anti_vm.yaml bacak-5 (port 0x5658 · IN EAX,DX)",
                   "V529: backdoor konuk-içi öldürülemez — .vmx reçetesi "
                   "hipervisor tarafı", "sabit 4-bayt imza — yanlış-pozitif "
                   "riski düşük");
    }
    {
        auto [n, k] = string_sayim(katman_veri, "VMware");
        auto [n2, k2] = string_sayim(katman_veri, "VirtualBox");
        auto [n3, k3] = string_sayim(katman_veri, "SbieDll");
        int toplam = n + n2 + n3;
        std::vector<uint32_t> kk = k;
        kk.insert(kk.end(), k2.begin(), k2.end());
        kk.insert(kk.end(), k3.begin(), k3.end());
        bulgu_ekle(bulgular, "anti-vm",
                   "VM sağlayıcı/Sandboxie dizgeleri (VMware·VirtualBox·SbieDll)",
                   katman.c_str(), dst_rva, toplam, kk, guven,
                   "runtime/core.cc:125-145 — vendor kalıbı taraması + "
                   "FACE_SBIEDLL_NAME (common.h)",
                   "anti_vm.yaml bacak envanteri (kalkan tarafı çözülmüş)",
                   "plaintext dizge — şifreli katmanda bulunamaz (string "
                   "manager); bulgu=şifresiz durum");
    }
    // ── anti-debug ─────────────────────────────────────────────────────────
    // x86 opcode doğruluğu (Faz-0 düzeltmesi — Intel SDM Vol.2A):
    //   MOV r32,DRx = 0F 21 · MOV DRx,r32 = 0F 23 (DRx ailesi)
    //   MOV r32,CRx = 0F 20 · MOV CRx,r32 = 0F 22 (CRx — ayrı yan-kanıt ailesi)
    {
        auto [ham1, ham1k] = sayim(katman_veri, 0x0f, 0x21);
        auto [ham2, ham2k] = sayim(katman_veri, 0x0f, 0x23);
        int ham_toplam = ham1 + ham2;
        int n = ham_toplam;
        std::vector<uint32_t> kk = ham1k;
        kk.insert(kk.end(), ham2k.begin(), ham2k.end());
        if (talimat_hazir) {
            static auto kosul_dr = [](const disasm::Talimat& x) {
                return x.dr_erisimi;
            };
            auto [vn, vk] = talimat_say(kosul_dr);
            n = vn;
            kk = vk;
        }
        std::string notlar =
            std::string(vm_akisi ? "VM-akışı: bayt çifti gürültüsü olabilir"
                                 : "özgün kod: DR erişimi güçlü göstergedir") +
            " · " + mod_notu(ham_toplam, n);
        bulgu_ekle(bulgular, "anti-debug",
                   "Debug-register erişimi (mov r32,drX=0F21 / mov drX,r32=0F23)",
                   katman.c_str(), dst_rva, n, kk,
                   talimat_hazir ? "high" : guven,
                   "runtime/core.cc:402-914 — DR kayıt kontrolü", kampanya_dr,
                   notlar.c_str());
    }
    {
        // Kontrol-yazmaçları ayrı aile — anti-debug kanıtı DEĞİL (yan-kanıt).
        auto [ham1, ham1k] = sayim(katman_veri, 0x0f, 0x20);
        auto [ham2, ham2k] = sayim(katman_veri, 0x0f, 0x22);
        int ham_toplam = ham1 + ham2;
        int n = ham_toplam;
        std::vector<uint32_t> kk = ham1k;
        kk.insert(kk.end(), ham2k.begin(), ham2k.end());
        if (talimat_hazir) {
            static auto kosul_cr = [](const disasm::Talimat& x) {
                return x.cr_erisimi;
            };
            auto [vn, vk] = talimat_say(kosul_cr);
            n = vn;
            kk = vk;
        }
        std::string notlar =
            std::string("CRx erişimi ring-0/başlatma göstergesi — tek başına "
                        "anti-debug kanıtı DEĞİL (ayrı kategori) · ") +
            mod_notu(ham_toplam, n);
        bulgu_ekle(bulgular, "anti-analiz-yan-kanıt",
                   "Control-register erişimi (mov r32,crX=0F20 / mov crX,r32=0F22)",
                   katman.c_str(), dst_rva, n, kk,
                   talimat_hazir ? "medium" : "low",
                   "x86 SDM: CR0-CR7 erişimi (0F 20/0F 22) — DRx komutları "
                   "0F 21/0F 23'ten FARKLI",
                   "", notlar.c_str());
    }
    {
        auto [ham_n, ham_k] = sayim(katman_veri, 0x0f, 0x31);  // RDTSC (bayt)
        int n = ham_n;
        std::vector<uint32_t> k = ham_k;
        if (talimat_hazir) {
            static auto kosul_rdtsc = [](const disasm::Talimat& x) {
                return x.rdtsc_mi;
            };
            auto [vn, vk] = talimat_say(kosul_rdtsc);
            n = vn;
            k = vk;
        }
        std::string notlar =
            std::string("RDTSC performans ölçümünde de kullanılır — tek "
                        "başına anti-debug kanıtı DEĞİL · ") +
            mod_notu(ham_n, n);
        bulgu_ekle(bulgular, "anti-debug", "RDTSC zamanlama kontrolü adayı",
                   katman.c_str(), dst_rva, n, k, "low",
                   "anti_debug.yaml kontrol#13 (RDTSC deltası)",
                   "V526-V528 timing dersleri", notlar.c_str());
    }
    {
        auto [ham_n, ham_k] = sayim(katman_veri, 0xcd, 0x2d);  // INT 2Dh (bayt)
        int n = ham_n;
        std::vector<uint32_t> k = ham_k;
        if (talimat_hazir) {
            static auto kosul_int2d = [](const disasm::Talimat& x) {
                return x.int_mi && x.int_numarasi == 0x2d;
            };
            auto [vn, vk] = talimat_say(kosul_int2d);
            n = vn;
            k = vk;
        }
        std::string notlar =
            std::string(vm_akisi ? "VM-akışı: gürültü olasılığı yüksek"
                                 : "özgün kod: debugger istisna tuzağı adayı") +
            " · " + mod_notu(ham_n, n);
        bulgu_ekle(bulgular, "anti-debug", "INT 2Dh istisna kontrolü adayı",
                   katman.c_str(), dst_rva, n, k,
                   talimat_hazir ? "high" : guven,
                   "anti_debug.yaml kontrol#12 (int 2d/3 taramaları)", "",
                   notlar.c_str());
    }
}

}  // namespace

// Faz-4.5: LayerEngine kuyruğu için dış tarama — aynı talimat-doğrulamalı
// motor (katman_tara), PE bağlamı olmadan. Kampanya dizeleri genel referans.
std::vector<AntiBulgu> katman_tara_dis(const Bytes& icerik, uint32_t dst_rva,
                                       const std::string& katman_adi,
                                       bool x64_kip) {
    std::vector<AntiBulgu> bulgular;
    katman_tara(bulgular, icerik, dst_rva, katman_adi,
                "anti_vm.yaml bacak-1 (katman taraması — genel referans)",
                "anti_debug.yaml 13-kontrol haritası (katman taraması)",
                x64_kip);
    return bulgular;
}

AntiAnalizRapor anti_analiz(const PE32& pe, const KB& kb) {
    AntiAnalizRapor r;
    TespitRapor t = tespit_asamasi(pe, kb);
    r.teshis = t.teshis;
    r.paketli = t.packed_mi();

    // ── Import dizini yan-kanıtı: RVA=0 → import koruması göstergesi ───────
    // Faz-4.5 (denetim B2): merkezi pe.veri_dizini(1) — eski kod elle
    // opt+96 hesaplıyordu → PE32+ (opt+112) hedeflerde yanlış dizin.
    {
        const VeriDiziniGirdisi* imp = pe.veri_dizini(1);
        if (imp && imp->rva == 0 && imp->boyut == 0) {
            r.import_dizini_yok = true;
            AntiBulgu b;
            b.kategori = "anti-analiz-yan-kanıt";
            b.yontem_ailesi = "Import dizini yok (RVA=0, boyut=0)";
            b.katman = "raw";
            b.guven = "medium";
            b.kaynak = "core.h:11 cpImportProtection (0x200) etkisi";
            b.kampanya = "Y17/OKV — referanssız import kırma zinciri";
            b.notlar = "statik import çözümleme imkânsız — çözüm okv "
                       "aşamasında (referanssız import kırma)";
            r.bulgular.push_back(std::move(b));
        }
    }

    if (!r.paketli) {
        // ── Paketli değil: raw .text taraması (özgün kod) ──────────────────
        const Bolum* mt = pe.metin_bolumu();
        if (mt && mt->rsz > 0) {
            Bytes katman(pe.veri.begin() + mt->ham,
                         pe.veri.begin() + mt->ham + mt->rsz);
            katman_tara(r.bulgular, katman, mt->va, "raw-özgün",
                        "anti_vm.yaml bacak-1 (CPUID sabit siteleri)",
                        "anti_debug.yaml 13-kontrol haritası", pe.x64);
        }
    } else {
        // ── Paketli: LZMA çöz → decoded katman taraması (katmanlı algıla) ──
        try {
            LzmaDetay detay;
            auto akislar = lzma_asamasi(pe, kb, detay);
            r.lzma_akis = int(akislar.size());
            for (const auto& [dst, icerik] : akislar) {
                std::string katman = akis_katmani(pe, dst);
                katman_tara(r.bulgular, icerik, dst, katman,
                            "anti_vm.yaml bacak-1: MOB 2 sabit site (RVA "
                            "0x3d164a/0x71a33d) — V523/V524 çift-site kesme",
                            "anti_debug.yaml 13-kontrol haritası (V525-V528)", pe.x64);
            }
        } catch (const HataRaporu&) {
            // LZMA çözülemedi — dürüst rapor, raw tarama yapılmaz (gürültü)
            r.ozet_satirlari.push_back(
                "LZMA katmanı çözülemedi — decoded tarama yapılmadı "
                "(raw tarama sıkıştırılmış veride kanıt DEĞİLDİR)");
        }
    }

    // ── özet ────────────────────────────────────────────────────────────────
    int vm = 0, dbg = 0;
    for (const auto& b : r.bulgular) {
        if (b.kategori == "anti-vm") ++vm;
        else if (b.kategori == "anti-debug") ++dbg;
    }
    r.ozet_satirlari.push_back(
        "teşhis: " + r.teshis + " · LZMA akışı: " +
        std::to_string(r.lzma_akis));
    r.ozet_satirlari.push_back(
        "anti-VM bulguları: " + std::to_string(vm) +
        " · anti-debug bulguları: " + std::to_string(dbg) +
        (r.import_dizini_yok ? " · import dizini yok (yan-kanıt)" : ""));
    r.ozet_satirlari.push_back(
        "disiplin: statik bulgu ≠ runtime tetik — tetik kanıtı yalnız "
        "livestep/kalkan koşularında (V493/V529 kanıt modeli)");
    r.ozet_satirlari.push_back(
        "sınır: ham bayt taraması talimat sınırı sökmez — operand/veri "
        "içindeki önekler yanlış-pozitif olabilir (güven etiketleri bunu "
        "yansıtır; tam çözüm = disassembler katmanı, Faz-1)");
    return r;
}

}  // namespace vmp
