// vmp/analysis/tespit.cpp — asama_tespit.py davranış-korur çeviri.
#include "vmp/core/hexutil.hpp"
#include "vmp/analysis/tespit.hpp"

namespace vmp {

TespitRapor tespit_asamasi(const PE32& pe, const KB& kb) {
    TespitRapor r;

    const Dugum* imzalar = kb.dosya("imzalar");
    if (!imzalar) throw KBHata("knowledge/imzalar.yaml yok");
    Bytes lzma_props = bayt_dizisi(imzalar->mecbur("lzma_props_bayt").metin);
    std::vector<std::string> ad_aileleri;
    if (const Dugum* liste = imzalar->al("ad_aileleri"))
        for (const auto& o : liste->liste) ad_aileleri.push_back(o.metin);

    const Bytes& veri = pe.veri;

    // S1: RSZ=0 deseni
    auto rsz0 = pe.rsz0_bolumler();
    bool s1 = rsz0.size() >= 3;

    // S2: LZMA props konumları
    std::vector<int64_t> lzma_konum;
    {
        int64_t k = ara(veri, lzma_props, 0);
        while (k >= 0) {
            lzma_konum.push_back(k);
            k = ara(veri, lzma_props, k + 1);
        }
    }
    bool s2 = !lzma_konum.empty();

    // S3: EP dev ham-veri bölgesi içinde
    const Bolum* ep_bolum = pe.ep_bolumu();
    const Bolum* vm_akis = pe.vm_akis_bolumu();
    bool s3 = ep_bolum && vm_akis && ep_bolum->ad == vm_akis->ad;

    // S4: bölüm ad ailesi
    std::vector<std::string> ad_eslesme;
    for (const auto& b : pe.bolumler)
        for (const auto& aile : ad_aileleri)
            if (ile_baslar(b.ad, aile)) {
                ad_eslesme.push_back(b.ad);
                break;
            }
    bool s4 = !ad_eslesme.empty();

    // S5: 32-bit DLL
    bool s5 = pe.dll;

    r.S1_rsz0_deseni = s1;
    r.S2_lzma_props = s2;
    r.S3_ep_vm_akisinda = s3;
    r.S4_ad_ailesi = s4;
    r.S5_32bit_dll = s5;
    int skor = int(s1) + int(s2) + int(s3) + int(s4) + int(s5);

    if (skor >= 4 && s1)
        r.teshis = "PACKED — VMProtect 3.9.4 AİLESİ";
    else if (skor >= 3 && s1)
        r.teshis = "PACKED — VMProtect ailesi (muhtemel)";
    else if (!s1 && s2 && vm_akis && !ad_eslesme.empty())
        r.teshis =
            "ACILMIS — bölümler maddeleşmiş, VM akışı hâlâ paketli "
            "(önceden unpack edilmiş kopya)";
    else
        r.teshis = "TEMIZ / FARKLI PACKER";

    r.guven = std::to_string(skor) + "/5";

    r.ep_rva_hex = hex0x(pe.ep_rva);
    r.ep_bolumu = ep_bolum ? ep_bolum->ad : "";
    for (size_t i = 0; i < lzma_konum.size() && i < 3; ++i)
        r.lzma_props_konum.push_back(hex0x(uint64_t(lzma_konum[i])));
    for (auto* b : rsz0) r.rsz0_bolumler.push_back(b->ad);
    if (vm_akis)
        r.vm_akis_bolumu =
            vm_akis->ad + " rsz=" + hex0x(vm_akis->rsz);
    r.ad_ailesi_eslesme = ad_eslesme;

    // IAT ipucu (SING .UzA1 düzeni)
    for (const auto& b : pe.bolumler) {
        if (0x400 <= b.rsz && b.rsz <= 0x2000 && b.rsz > 0 && b.vsz < 0x2000) {
            if (b.ad != ".reloc" && b.ad != ".rsrc") {
                r.iat_ipucu = b.ad + " boyut=" + hex0x(b.rsz) +
                              " — ham-verili küçük bölüm — IAT adayı "
                              "(SING .UzA1 düzeni)";
                break;
            }
        }
    }
    return r;
}

}  // namespace vmp
