// vmp/vm/devirt.cpp — asama_devirt.py::kocan_envanteri/geri_yaz + okv::kocan_geri_yaz çevirisi.
#include "vmp/core/hexutil.hpp"
#include "vmp/vm/devirt.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <set>

namespace vmp {

// Tier-0 (denetim): eski elle opt+0x18+0x1c (ImageBase) okuma KALDIRILDI —
// PE32+'ta opt+28 yüksek dword'dur; merkezi PE32::goruntu_tabani64 kullanılır.

std::map<uint32_t, std::string> iat_slot_tablosu(const PE32& orj_pe) {
    std::map<uint32_t, std::string> sonuc;
    // Mimari kapısı (rakip-AI denetimi): thunk çözümleme 4 baytlıktır;
    // x64'te IAT girdileri 8 bayt olduğundan sessiz yanlış tablo üretmek
    // yerine boş döner (kocan_envanteri x64'ü zaten reddeder).
    if (orj_pe.x64) return sonuc;
    const Bytes& d = orj_pe.veri;
    const Bolum* idat = nullptr;
    for (const auto& b : orj_pe.bolumler)
        if (b.ad == ".idata") {
            idat = &b;
            break;
        }
    if (!idat) return sonuc;
    const uint8_t* ham = d.data() + idat->ham;
    size_t ham_uz = std::min<size_t>(idat->rsz, d.size() - idat->ham);
    uint32_t base = idat->va;

    auto rva_oku = [&](uint32_t rva) -> std::optional<uint32_t> {
        int64_t o = int64_t(rva) - base;
        if (o < 0 || size_t(o) + 4 > ham_uz) return std::nullopt;
        uint32_t v;
        memcpy(&v, ham + o, 4);
        return v;
    };
    auto isim_oku = [&](uint32_t rva) -> std::string {
        int64_t o = int64_t(rva) - base;
        if (o < 0 || o >= int64_t(ham_uz)) return "";
        std::string s;
        while (o < int64_t(ham_uz) && ham[o]) {
            s += char(ham[o]);
            ++o;
        }
        return s;
    };
    auto dll_ismi_mi = [&](const std::string& s) {
        if (s.size() < 4 || s.size() > 44) return false;
        for (char c : s)
            if (!(std::isalnum(unsigned(c)) || c == '_' || c == '-' || c == '.'))
                return false;
        std::string k = kucrelt(s);
        return ile_biter(k, ".dll") || ile_biter(k, ".exe");
    };

    // descriptor başlangıcı: ilk geçerli (oft/nrva + DLL-adı) beşlisi
    std::optional<size_t> desc;
    for (size_t i = 0; i + 20 <= ham_uz; i += 4) {
        uint32_t oft, ts, fc, nrva, iatrva;
        memcpy(&oft, ham + i, 4);
        memcpy(&ts, ham + i + 4, 4);
        memcpy(&fc, ham + i + 8, 4);
        memcpy(&nrva, ham + i + 12, 4);
        memcpy(&iatrva, ham + i + 16, 4);
        if (oft == 0 && nrva == 0) continue;
        std::string ad = isim_oku(nrva);
        if (dll_ismi_mi(ad)) {
            desc = i;
            break;
        }
    }
    if (!desc) return sonuc;

    for (int j = 0; j < 64; ++j) {
        size_t konum = *desc + size_t(j) * 20;
        if (konum + 20 > ham_uz) break;
        uint32_t oft, ts, fc, nrva, iatrva;
        memcpy(&oft, ham + konum, 4);
        memcpy(&ts, ham + konum + 4, 4);
        memcpy(&fc, ham + konum + 8, 4);
        memcpy(&nrva, ham + konum + 12, 4);
        memcpy(&iatrva, ham + konum + 16, 4);
        if (oft == 0 && nrva == 0 && iatrva == 0) break;
        std::string dll = isim_oku(nrva);
        for (uint32_t thunk_rva : {oft, iatrva}) {
            if (!thunk_rva) continue;
            for (int k = 0;; ++k) {
                auto val = rva_oku(thunk_rva + uint32_t(k) * 4);
                if (!val || *val == 0) break;
                uint32_t slot = thunk_rva + uint32_t(k) * 4;
                if (sonuc.count(slot)) break;
                if (*val & 0x80000000) {
                    sonuc[slot] = dll + "#" + std::to_string(*val & 0xFFFF);
                } else {
                    std::string api = isim_oku(*val + 2);  // hint/name +2
                    sonuc[slot] = dll + "!" + api;
                }
            }
        }
    }
    return sonuc;
}

std::pair<std::vector<Kocan>, KocanOzet> kocan_envanteri(const Bytes& text_p,
                                                          const Bytes& text_o,
                                                          const PE32& orj_pe,
                                                          const PE32& pak_pe) {
    std::vector<Kocan> kocanlar;
    KocanOzet ozet;
    // Mimari kapısı (rakip-AI denetimi): koçan analizi x86 mutlak-VA
    // FF15/FF25 modeline bağlıdır (IB uint32_t kesme + sabit .text=0x1000
    // varsayımı x64'te yanlış sonuç üretirdi) — dürüst reddet.
    if (orj_pe.x64 || pak_pe.x64) {
        ozet.desteklenmeyen_mimari = true;
        ozet.mimari_not =
            "UNSUPPORTED_ARCHITECTURE — koçan envanteri x86 mutlak-VA "
            "FF15/FF25 modeli gerektirir; x64 RIP-göreli analizi henüz "
            "uygulanmadı";
        return {std::move(kocanlar), ozet};
    }
    // Tier-0: merkezi mimari-farkındalıklı ImageBase (x64: tam değer,
    // x86: opt+28) — elle opt+28 okuma PE32+'ta yanlış sonuç veriyordu.
    const uint32_t IB = uint32_t(orj_pe.goruntu_tabani64);
    // Rakip-AI denetimi: sabit .text=0x1000 varsayımı yerine GERÇEK bölüm
    // tabanından al (k.rva hesabı)
    const Bolum* mt_orj = orj_pe.metin_bolumu();
    const uint32_t text_va = mt_orj ? mt_orj->va : 0x1000;
    auto IAT = iat_slot_tablosu(orj_pe);
    // Python kocan_envanteri kuralı: İLK vsz>=0x100000 bölümü (bölüm-tablosu
    // sırası — IMGUIM'de .Okv, '.]9M'den önce gelir; max-VA yanlış seçerdi)
    const Bolum* okv = nullptr;
    for (const auto& b : pak_pe.bolumler)
        if (b.vsz >= 0x100000) {
            okv = &b;
            break;
        }

    // özgün ff25/ff15 (VA-operandlı) konumları
    std::vector<std::pair<std::string, size_t>> adaylar;
    for (const auto& [desen, tip] :
         std::vector<std::pair<std::string, std::string>>{
             {"\xff\x25", "ff25"}, {"\xff\x15", "ff15"}}) {
        Bytes d = {uint8_t(desen[0]), uint8_t(desen[1])};
        int64_t i = ara(text_o, d, 0);
        while (i >= 0) {
            if (size_t(i) + 6 <= text_o.size())
                adaylar.push_back({tip, size_t(i)});
            i = ara(text_o, d, i + 2);
        }
    }
    std::sort(adaylar.begin(), adaylar.end(),
              [](auto& a, auto& b) { return a.second < b.second; });
    ozet.ff_toplam = int(adaylar.size());

    for (const auto& [tip, ofset] : adaylar) {
        uint32_t va;
        memcpy(&va, text_o.data() + ofset + 2, 4);
        uint32_t slot = va - IB;
        auto it = IAT.find(slot);
        if (it == IAT.end()) continue;
        Kocan k;
        k.tip = tip;
        k.rva = text_va + uint32_t(ofset);  // gerçek .text tabanı (sabit 0x1000 değil)
        k.ofset = ofset;
        k.slot = slot;
        k.api = it->second;
        k.paketli_ayni =
            ofset + 6 <= text_p.size() &&
            memcmp(text_p.data() + ofset, text_o.data() + ofset, 6) == 0;
        if (!k.paketli_ayni && okv) {
            for (int delta = -8; delta < 24; ++delta) {
                int64_t j = int64_t(ofset) + delta;
                if (j < 0 || size_t(j) + 5 > text_p.size()) continue;
                if (text_p[size_t(j)] == 0xe8) {
                    int32_t rel;
                    memcpy(&rel, text_p.data() + j + 1, 4);
                    uint32_t hedef = 0x1000 + uint32_t(j) + 5 + uint32_t(rel);
                    if (okv->va <= hedef && hedef < okv->va + okv->vsz) {
                        VmGiris v;
                        v.e8_rva = 0x1000 + uint32_t(j);
                        v.vm_rva = hedef;
                        v.kayma = delta;
                        k.vm_girisleri.push_back(v);
                    }
                }
            }
            if (k.vm_girisleri.size() > 4) k.vm_girisleri.resize(4);
        }
        kocanlar.push_back(std::move(k));
    }
    ozet.gecerli_slotlu = int(kocanlar.size());
    int vm_liler = 0;
    std::set<uint32_t> benzersiz;
    for (const auto& k : kocanlar) {
        if (k.paketli_ayni) ++ozet.ayni_kalan;
        else if (!k.vm_girisleri.empty()) {
            ++vm_liler;
            for (const auto& v : k.vm_girisleri) benzersiz.insert(v.vm_rva);
        } else {
            ++ozet.e8_bulunamayan;
        }
    }
    ozet.vm_yonlenen = vm_liler;
    ozet.benzersiz_vm_giris = int(benzersiz.size());
    return {std::move(kocanlar), ozet};
}

KocanGeriYazSonuc kocan_geri_yaz(const Bytes& text_fu, const Bytes& text_o,
                                 const Bytes& text_p, const PE32& orj_pe,
                                 const PE32& pak_pe, const PE32& fu_pe) {
    KocanGeriYazSonuc s;
    auto [kocanlar, ozet] = kocan_envanteri(text_p, text_o, orj_pe, pak_pe);
    s.vm_yonlenen = ozet.vm_yonlenen;
    s.desteklenmeyen_mimari = ozet.desteklenmeyen_mimari;
    s.mimari_not = ozet.mimari_not;
    // gerçek .text tabanı (sabit 0x1000 değil — rakip-AI denetimi)
    const Bolum* mt_grw = orj_pe.metin_bolumu();
    const uint32_t text_va = mt_grw ? mt_grw->va : 0x1000;
    if (ozet.desteklenmeyen_mimari) {
        // x64 girişte geri-yazım YAPILMAZ (yanlış koçan eşleşmesi riski);
        // fark_once yine dürüstçe ölçülür ve not yukarı taşınır.
    }

    // fark ÖNCE: restore uygulanmadan ölçülür (V476: önce 2284)
    size_t karsilastirma0 = std::min(text_o.size(), text_fu.size());
    long fark_once = 0;
    for (size_t i = 0; i < karsilastirma0; ++i)
        if (text_o[i] != text_fu[i]) ++fark_once;

    Bytes restore = text_fu;
    if (restore.size() > text_o.size()) restore.resize(text_o.size());
    int kapanan = 0;
    for (const auto& k : kocanlar) {
        if (k.paketli_ayni || k.vm_girisleri.empty()) continue;
        size_t o = k.ofset;
        if (o + 6 > restore.size() || o + 6 > text_o.size()) continue;
        memcpy(restore.data() + o, text_o.data() + o, 6);
        if (memcmp(restore.data() + o, text_o.data() + o, 6) == 0) ++kapanan;
        // e8 + önceki push 6 bayt (okv.kocan_geri_yaz V473-3 kuralı)
        for (const auto& v : k.vm_girisleri) {
            int64_t e8_off = int64_t(v.e8_rva) - text_va;
            int64_t bas = std::max<int64_t>(0, e8_off - 1);
            if (size_t(bas) + 6 <= restore.size() &&
                size_t(bas) + 6 <= text_o.size())
                memcpy(restore.data() + bas, text_o.data() + bas, 6);
        }
    }
    s.kapanan = kapanan;

    size_t karsilastirma = std::min(text_o.size(), restore.size());
    for (size_t i = 0; i < karsilastirma; ++i)
        if (text_o[i] != restore[i]) ++s.fark_sonra;

    // kalan fark bölgeleri (16-bayt boşlukla kümeleme — rapor için)
    std::vector<size_t> kalan;
    for (size_t i = 0; i < karsilastirma; ++i)
        if (text_o[i] != restore[i]) kalan.push_back(i);
    if (!kalan.empty()) {
        size_t bas = kalan[0], once = kalan[0];
        for (size_t i = 1; i <= kalan.size(); ++i) {
            if (i == kalan.size() || kalan[i] - once > 16) {
                s.kalan_bolge_listesi.emplace_back(
                    0x1000 + uint32_t(bas), uint32_t(once - bas + 1));
                if (i < kalan.size()) bas = kalan[i];
            }
            if (i < kalan.size()) once = kalan[i];
        }
    }
    s.kalan_bolge = int(s.kalan_bolge_listesi.size());
    s.fark_once = fark_once;
    s.text_boyut = text_o.size();
    s.restore = std::move(restore);
    return s;
}

}  // namespace vmp
