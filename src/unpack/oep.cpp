// vmp/unpack/oep.cpp — asama_oep.py çevirisi.
#include "vmp/core/hexutil.hpp"
#include "vmp/unpack/oep.hpp"

#include <cstring>

// Faz-A (rakip-AI denetimi): yetim kalan Tier-S motorları üretim hattına
// bağlanır — oep64_bul (x64 skorlu OEP) ve oep32_stub_tara (x86 yedek aday
// üreticisi) eskiden YALNIZ testlerden çağrılıyordu.
#include "vmp/unpack/crc_layout.hpp"  // pe_goruntuye_esle
#include "vmp/unpack/oep64.hpp"

namespace vmp {

static std::optional<std::string> profil_bul(const PE32& pe) {
    for (const auto& b : pe.bolumler) {
        if (ile_baslar(b.ad, ".retard")) return std::string("MOB");
        if (ile_baslar(b.ad, ".UzA")) return std::string("SING");
    }
    return std::nullopt;
}

OepRapor oep_asamasi(const PE32& pe, const std::map<uint32_t, Bytes>& akislar,
                     const KB& kb, const std::string& girdi_sha) {
    OepRapor rapor;
    const Bolum* metin = pe.metin_bolumu();
    if (!metin) {
        rapor.durum = ".text bölümü yok — OEP taraması atlandı";
        rapor.kanit = "BL_04";
        return rapor;
    }
    // Faz-A (rakip-AI denetimi): .text'i LZMA akışı yerine HAM bölge taşıyan
    // (paketlenmemiş / x64 test) görüntüler de taranır — akış yoksa imza
    // taraması boş küme üzerinde çalışır, x64/ stub-zincir yolları yine koşar.
    const bool akis_var = akislar.count(metin->va) != 0;
    const Bytes bos_akis;
    const Bytes& akis = akis_var ? akislar.at(metin->va) : bos_akis;
    bool exe_mi = !pe.dll;

    const Dugum* oep_kb = kb.dosya("oep");
    if (!oep_kb) throw KBHata("knowledge/oep.yaml yok");

    // --- imza seçimi: DLL → DllMain prolog · EXE → CRT kuyruk-zinciri ------
    std::string desen;
    if (exe_mi) {
        desen = oep_kb->mecbur("exe_crt_imzasi").mecbur("bayt").metin;
        rapor.giris_turu = "exe-crt (MSVC CRT kuyruk-zincir girişi — V471-0c Ö41)";
    } else {
        desen = oep_kb->mecbur("dllmain_prolog_imzasi").mecbur("bayt").metin;
        rapor.giris_turu = "dllmain (DLL_PROCESS_ATTACH prologu — V468-0c Ö9)";
    }
    for (size_t k : kb.desen_ara(akis, desen))
        rapor.adaylar.push_back(metin->va + uint32_t(k));

    // --- Faz-A (rakip-AI denetimi): yetim Tier-S motorlarının üretim
    // bağlantısı — oep64_bul x64 girişte BİRİNCİL yol, oep32_stub_tara
    // x86 imza taraması boş kaldığında YEDEK aday üreticisidir ----------
    {
        // RVA-adresli görüntü: ÖNCE ham bölümler, ÜSTÜNE çözülen akışlar
        // (paketli .text akışta, VM kodu ham bölgede yaşar)
        Bytes goruntu;
        size_t checksum_ofset = 0;
        const bool goruntu_ok =
            pe_goruntuye_esle(pe.veri, goruntu, checksum_ofset);
        if (goruntu_ok) {
            for (const auto& [va, stream] : akislar) {
                if (size_t(va) + stream.size() > goruntu.size())
                    goruntu.resize(size_t(va) + stream.size(), 0);
                if (size_t(va) < goruntu.size())
                    memcpy(goruntu.data() + va, stream.data(),
                           std::min(stream.size(), goruntu.size() - va));
            }
        }
        if (pe.x64 && goruntu_ok) {
            Oep64Sonuc o64 = oep64_bul(pe, goruntu, pe.dll);
            if (o64.oep_rva && o64.skor > 0) {
                bool zaten = false;
                for (uint32_t a : rapor.adaylar)
                    if (a == o64.oep_rva) zaten = true;
                if (!zaten) rapor.adaylar.push_back(o64.oep_rva);
                rapor.giris_turu += " + " + o64.giris_turu +
                                    " (Tier-S skorlu x64 OEP · skor " +
                                    std::to_string(o64.skor) + ")";
                rapor.kanit += " + oep64_bul";
            }
        } else if (!pe.x64 && goruntu_ok && rapor.adaylar.empty()) {
            // x86: imza-tabanlı tarama boş → CRT-stub zincir taraması
            Oep64Sonuc o32 = oep32_stub_tara(pe, goruntu);
            if (o32.oep_rva && o32.skor > 0) {
                rapor.adaylar.push_back(o32.oep_rva);
                rapor.giris_turu += " + " + o32.giris_turu +
                                    " (Tier-S x86 stub-zincir yedeği · skor " +
                                    std::to_string(o32.skor) + ")";
                rapor.kanit += " + oep32_stub_tara";
            }
        }
    }

    // --- yol 1: aile-bilinen değer ---------------------------------------
    auto profil = profil_bul(pe);
    rapor.profil = profil.value_or("");
    std::optional<uint32_t> bilinen;
    if (profil) {
        if (const Dugum* d = oep_kb->al("aile_bilinen_degerler")) {
            if (const Dugum* p = d->al(*profil)) {
                bilinen = uint32_t(hex_int(p->mecbur("oep_rva").metin));
            }
        }
    }
    if (bilinen) {
        for (uint32_t a : rapor.adaylar)
            if (a == *bilinen) {
                rapor.bilinen_adayda = true;
                break;
            }
    }

    // --- 32/32 doğrulama (KB referans baytları) ---------------------------
    if (bilinen && rapor.bilinen_adayda) {
        size_t off = *bilinen - metin->va;
        if (off + 32 <= akis.size()) {
            rapor.olculen_32_hex = hex_yaz(akis.data() + off, 32, false);
            if (const Dugum* ref = oep_kb->al("olculmus_32bayt_v468")) {
                std::string anahtar = *profil + "_" + hex0x(*bilinen).substr(2);
                if (const Dugum* beklenen = ref->al(anahtar)) {
                    Bytes referans = bayt_dizisi(beklenen->metin);
                    rapor.dogrulama_32_yapildi = true;
                    rapor.dogrulama_32_birebir =
                        memcmp(akis.data() + off, referans.data(), 32) == 0;
                }
            }
        }
    }

    // --- yol 2: sha-anahtarlı bilinen-dosya (V471) ------------------------
    if (!girdi_sha.empty()) {
        if (const Dugum* bd = oep_kb->al("bilinen_dosyalar")) {
            for (const auto& ad : bd->siralama) {
                const Dugum* blg = bd->al(ad);
                if (blg->metin_veya("sha256") == girdi_sha) {
                    BilinenDosya b;
                    b.ad = ad;
                    b.oep_rva = uint32_t(hex_int(blg->mecbur("oep_rva").metin));
                    if (const Dugum* crt = blg->al("crt_rva"))
                        b.crt_rva = uint32_t(hex_int(crt->metin));
                    b.dogrulama_32bayt =
                        bayt_dizisi(blg->mecbur("dogrulama_32bayt").metin);
                    rapor.bilinen_dosya = b;
                    break;
                }
            }
        }
    }
    if (rapor.bilinen_dosya) {
        const auto& bd = *rapor.bilinen_dosya;
        uint32_t dog_rva = bd.crt_rva.value_or(bd.oep_rva);
        size_t off = size_t(dog_rva) - metin->va;
        bool birebir = off + 32 <= akis.size() &&
                       memcmp(akis.data() + off, bd.dogrulama_32bayt.data(),
                              32) == 0;
        bool adayda = false;
        for (uint32_t a : rapor.adaylar)
            if (a == (bd.crt_rva.value_or(bd.oep_rva))) {
                adayda = true;
                break;
            }
        if (!bilinen) {
            bilinen = bd.oep_rva;
            rapor.bilinen_adayda = birebir && adayda;
            rapor.dogrulama_32_yapildi = true;
            rapor.dogrulama_32_birebir = birebir;
            if (off + 32 <= akis.size())
                rapor.olculen_32_hex = hex_yaz(akis.data() + off, 32, false);
        }
        // durum metni EXE yolunda bilinen-dosya ile netleşir
        if (exe_mi && rapor.bilinen_adayda)
            rapor.durum = "DOĞRULANDI — sha-anahtarlı bilinen-dosya + CRT 32/32 "
                          "birebir; EP yazımı özgün başlık değeriyle";
    }

    // --- durum hükmü -------------------------------------------------------
    if (rapor.durum.empty()) {
        if (exe_mi && !rapor.adaylar.empty())
            rapor.durum = std::to_string(rapor.adaylar.size()) +
                          " aday (exe-crt imzası) — bilinen-dosya eşleşmesi "
                          "yok; EP yazımı için insan onayı gerekir (B6 adım 3)";
        else if (exe_mi)
            rapor.durum = "adaya rastlanmadı — .text içinde CRT kuyruk-zinciri yok";
        else if (rapor.bilinen_adayda)
            rapor.durum = "DOĞRULANDI — prolog adayı aile-bilinen değerle eşleşti" +
                          std::string(rapor.dogrulama_32_birebir
                                          ? " ve 32/32 birebir"
                                          : "");
        else if (!rapor.adaylar.empty())
            rapor.durum = std::to_string(rapor.adaylar.size()) +
                          " aday — aile-bilinen değerle eşleşme YOK; "
                          "EP yazımı için insan onayı gerekir (B6 adım 4)";
        else
            rapor.durum = "adaya rastlanmadı — .text içinde DllMain prologu yok";
    }
    rapor.aile_bilinen_oep = bilinen;
    rapor.kanit =
        "Y18/Y60/Y63/B6 + V468-0c Ö9 + V471-0c Ö31/Ö41 · doc/BL_04_OEP.md";
    return rapor;
}

Bytes ep_duzelt(Bytes veri, uint32_t oep_rva) {
    uint32_t e;
    memcpy(&e, veri.data() + 0x3c, 4);
    memcpy(veri.data() + e + 24 + 16, &oep_rva, 4);
    return veri;
}

}  // namespace vmp
