// vmp/vm/emulatu.hpp — x86-32 alt-küme emülatörü: taint-izli, belirsizlik-
// çatallı çoklu-yol stub izleme (H4 · legacy/python/vmp394/emulatu.py portu).
//
// Amaç (Y73 handler çözümünün referanssız karşılığı): VM giriş stub'ını
// GERÇEK yoldan yürütmek — decoy-yama (Ö56: 9c 81 44 24 04 imm32 dönüş
// adresini yamar) ve mutasyon-junk'ı (Ö59) DOĞAL takip edilir; doğrusal
// çözümleme yanlış negatif üretir (V474-1/2 dersleri).
//
//   Bellek      : 4 KB sayfalı seyrek bellek (yazma günlüğü + geri sarma)
//   Yazmaçlar   : eax..edi + eip + EFLAGS (CF PF AF ZF SF DF OF)
//   Leke (taint): dönüş adresinden türeyen değerler izlenir → kimlik sabiti
//   Belirsizlik : çağıran yazmaçları/argüman/sıfır-değer yükleri (H4)
//   Çatal       : koşullu dal belirsiz bayrakta → İKİ devam da geçerli
//
// Kanıt zinciri: Ö56-Ö60 (V474) + Y34-Y35 (VIP=RETADDR) + Y73 (VIP serimi)
// Python parite notu: RNG (mt19937) Python Random ile aynı diziyi üretmez;
// uzlaşım algoritması koşu-koşu değişkenliği ayrıştırdığı için birebir
// dizilim paritesi gerekmez (ölçümler C++ tarafında yeniden yapılır).
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"
#include "vmp/unpack/lzma.hpp"

namespace vmp {
namespace emulatu {

// ── hata türleri ─────────────────────────────────────────────────────────────
class EmulasyonHata : public std::runtime_error {
   public:
    explicit EmulasyonHata(const std::string& ne)
        : std::runtime_error(ne) {}
};

/// Koşullu dal belirsiz girdiye dayanıyor → ÇATAL sinyali (H4).
class DalBelirsiz : public std::runtime_error {
   public:
    DalBelirsiz(uint32_t hedef_, uint32_t sonraki_)
        : std::runtime_error("dal-belirsiz"), hedef(hedef_), sonraki(sonraki_) {}
    uint32_t hedef;    // dal alınırsa eip
    uint32_t sonraki;  // alınmazsa eip
};

// ── EFLAGS bit konumları (Python paritesi) ──────────────────────────────────
constexpr int CF = 0, PF = 2, AF = 4, ZF = 6, SF = 7, DF = 10, OF = 11;
extern const char* const REG32[8];  // "eax".."edi"

/// 4 KB sayfalı seyrek bellek (salt-okunur girdi + yazılabilir yığın).
class Bellek {
   public:
    bool yumusak = false;  // true: haritalanmamış erişim sıfır sayfa açar

    void ata(uint32_t va, const uint8_t* veri, size_t uzunluk);
    void ata(uint32_t va, const Bytes& veri) {
        ata(va, veri.data(), veri.size());
    }
    uint8_t oku8(uint32_t va);
    uint16_t oku16(uint32_t va);
    uint32_t oku32(uint32_t va);
    void oku_blob(uint32_t va, size_t n, uint8_t* cikti);
    void yaz8(uint32_t va, uint8_t v);
    void yaz16(uint32_t va, uint16_t v);
    void yaz32(uint32_t va, uint32_t v);

    void gunluk_ac() { if (!gunluk_) gunluk_.emplace(); }
    void gunluk_kapat() { gunluk_.reset(); }
    size_t gunluk_uzunluk() const { return gunluk_ ? gunluk_->size() : 0; }
    void gunluk_geri_sar(size_t uzunluk);

    /// Sayfayı izlemsiz olarak hazırla (Emulator kurulumu — Python
    /// 'sayfalar.setdefault' eşdeğeri; yumuşak-sayfa izine GİRMEZ).
    void sayfa_hazirla(uint32_t taban) {
        sayfalar_.emplace(taban, std::vector<uint8_t>(0x1000, 0));
    }

    /// Yumuşak açılan sayfaları rastgele doldur (Ö59: çalışma-zamanı tablo
    /// okumaları statikte sıfır — koşu-koşu değişkenlik gerçek-yolu ayırır).
    void rastgele_doldur(std::mt19937& rng);
    bool yumusak_sayfa_mi(uint32_t va) const {
        return rastgele_anahtarlar_.count(va & ~0xFFFu) > 0;
    }

   private:
    struct GunlukKaydi {
        uint32_t sayfa_taban;
        uint16_t ofset;
        uint8_t eski;
    };
    std::map<uint32_t, std::vector<uint8_t>> sayfalar_;
    std::vector<uint32_t> rastgele_sayfalar_;
    std::map<uint32_t, bool> rastgele_anahtarlar_;
    std::optional<std::vector<GunlukKaydi>> gunluk_;

    std::vector<uint8_t>& sayfa_al(uint32_t va, bool& yumusak_acildi);
};

// ── yazmaç lekesi/belirsizlik anlık-görüntüsü (çoklu-yol geri sarma) ────────
struct EmulatorAnlik {
    uint32_t r[8];
    uint32_t eip;
    int fl[12];            // EFLAGS bit konumlarına göre indeksli
    uint32_t leke[8];
    uint8_t belirsiz[8];
    uint8_t fl_belirsiz[12];
    uint32_t yuk_kaynak[8];
    std::map<uint32_t, uint32_t> ylk;
    uint32_t adim_sayisi;
    size_t gunluk_uzunluk;
    size_t dallar_uzunluk;
};

/// x86-32 alt-küme yürütücüsü — mutasyon alfabesini tam sadakatle koşar.
class Emulator {
   public:
    Emulator(Bellek& bellek, uint32_t giris_va, uint32_t donus_va,
             uint32_t yigin_va = 0x00190000,
             uint32_t guvenli_va = 0x00210000, uint32_t butce = 60000,
             std::optional<uint32_t> arguman = std::nullopt);

    // durum alanları (Python paritesi)
    uint32_t r[8] = {0};
    uint32_t eip = 0;
    int fl[12] = {0};                 // CF PF AF ZF SF DF OF kullanılır
    uint32_t butce = 0;
    std::vector<std::array<uint32_t, 4>> iz;   // (eip, op, hedef, leke)
    std::vector<uint32_t> dallar;
    uint32_t adim_sayisi = 0;
    const char* durum = nullptr;      // durma nedeni (nullptr = sürüyor)
    std::string hata;
    std::optional<uint32_t> vip_aday, vip_slot;
    std::optional<uint8_t> vip_belirsiz;
    uint32_t vip_leke = 0, donus_leke = 0;
    std::vector<std::array<uint32_t, 3>> sabit_tohumlari;  // (eip, imm, reg)
    uint32_t leke[8] = {0};
    uint8_t belirsiz[8] = {0};
    uint8_t fl_belirsiz[12] = {0};
    uint32_t guvenli_va = 0;
    std::optional<std::pair<uint32_t, uint32_t>> kod_alani;  // (lo, hi)
    uint32_t yuk_kaynak[8] = {0};     // yazmaç ← son bellek yükleme VA'sı
    bool catal_modu = false;          // H4: belirsiz dalda çatal sinyali

    // ── API ─────────────────────────────────────────────────────────────────
    struct AdimSonuc {
        std::string ad;      // "0fa2" biçiminde opcode adı
        bool hedef_var = false;
        uint32_t hedef = 0;
    };
    /// Bir talimat çöz ve yürüt.
    AdimSonuc adim();
    /// Bütçe dolana ya da duruş koşuluna kadar koş.
    struct Ozet {
        std::string durum;
        std::optional<uint32_t> vip_aday, vip_slot;
        std::string hata;
        uint32_t adim = 0;
        uint32_t eip = 0;
        std::vector<std::array<std::string, 3>> kimlik_yazmaclar;  // (ad,değer,leke)
        std::vector<uint32_t> dallar;
        size_t dallar_benzersiz = 0;
    };
    Ozet calis();

    // anlık-görüntü (çoklu-yol geri sarma)
    EmulatorAnlik anlik() const;
    void geri_sar(const EmulatorAnlik& a);

    // bayrak paketleme (pushfd/popfd)
    uint32_t bayraklar() const;
    void bayraklar_ata(uint32_t v);

   private:
    Bellek& b_;
    uint32_t donus_va_ = 0;
    std::map<uint32_t, uint32_t> ylk_;  // yığın leke izi (adres→leke)
    uint8_t tampon_[16] = {0};          // talimat getirme tamponu
    std::pair<uint8_t, uint8_t> girdi_belirsiz_ = {0, 0};

    // yardımcılar (Python paritesi — _modrm/_alu/...)
    uint8_t bayt_(size_t of);
    struct ModrmSonuc {
        size_t i;
        uint8_t reg;
        bool bellek_mi;
        uint8_t rm_reg;    // bellek_mi=false ise yazmaç indeksi
        uint32_t rm_va;    // bellek_mi=true ise adres
    };
    ModrmSonuc modrm_(size_t i);
    uint32_t yazmac_oku_(uint8_t idx, int boy);
    void yazmac_yaz_(uint8_t idx, uint32_t v, int boy,
                     std::optional<uint32_t> leke = std::nullopt);
    uint32_t isle_oku_(const ModrmSonuc& m, int boy);
    void isle_yaz_(const ModrmSonuc& m, uint32_t v, int boy,
                   std::optional<uint32_t> leke = std::nullopt);
    uint32_t isle_leke_(const ModrmSonuc& m);
    uint8_t isle_belirsiz_(const ModrmSonuc& m,
                           std::optional<uint32_t> deger = std::nullopt);
    uint32_t alu_(uint8_t op, uint32_t a, uint32_t b, int boy,
                  std::optional<uint8_t> ba = std::nullopt,
                  std::optional<uint8_t> bb = std::nullopt);
    uint32_t kaydir_(uint8_t op, uint32_t v, uint32_t sayi, int boy);
    std::pair<size_t, uint32_t> imm_(size_t i, int boy);
    std::pair<size_t, int32_t> imm_isaretli_(size_t i, int boy);
    std::pair<size_t, uint32_t> rel_(size_t i, int boy, uint32_t sonraki);
    void push_leke_(uint32_t va, uint32_t lk);
    uint32_t pop_leke_(uint32_t va);
    void push32_(uint32_t v);
    uint32_t pop32_();
    void mantik_bayrak_(uint32_t sonuc, uint32_t maske);
    uint32_t toplama_bayrak_(uint32_t a, uint32_t b, uint32_t tasan,
                             uint32_t maske);
    uint32_t cikarma_bayrak_(uint32_t a, uint32_t b, uint32_t borc,
                             uint32_t maske);
    void bayrak_belirsiz_guncelle_();
    bool sart_(uint8_t kod);
    bool ret_devam_(uint32_t hedef);
    void dal_denetle_(uint8_t kod, uint32_t hedef, size_t i);
};

// ── H4 entegrasyon katmanı ──────────────────────────────────────────────────

/// Decode akışları + ham bölümleri VA uzayına eşleyen yumuşak bellek.
std::pair<Bellek, uint32_t> bellek_gorseli(
    const PE32& pak_pe, const std::map<uint32_t, Bytes>& akislar,
    std::optional<uint32_t> ib = std::nullopt);

/// Çoklu-koşu uzlaşımıyla tek VM girişini izle (Ö59 → H4).
struct StubIzlemeSonuc {
    std::string durum;
    std::optional<uint32_t> vip_aday, vip_slot;
    double uzlasim = 0.0;
    uint32_t adim = 0;
    std::vector<std::array<std::string, 3>> kimlik;  // (ad, değer-hex, leke-hex)
    int kosu = 0;
    std::map<std::string, int> durum_dagilimi;
    std::string anahtar;
};
StubIzlemeSonuc stub_izle(Bellek& bellek, uint32_t ib, uint32_t vm_rva,
                          uint32_t e8_rva,
                          const std::pair<uint32_t, uint32_t>& kod_alani,
                          int kosu = 6, uint32_t butce = 40000,
                          uint32_t tohum = 0);

/// H4: belirsiz dallarda ÇATALlanan çoklu-yol stub izleme (Ö59 kapanışı).
struct CokluYolSonuc {
    std::string durum;
    std::optional<uint32_t> vip_aday, vip_slot;
    std::optional<uint8_t> vip_belirsiz;
    std::string hata;
    uint32_t adim = 0;
    std::vector<std::array<std::string, 3>> kimlik;
    uint32_t leke = 0;
    std::optional<uint32_t> ret_hedef;
    int yol_sayisi = 0;
    int catal = 0;
    uint32_t toplam_adim = 0;
    int dolayli_terminal = 0;
    int deterministik_terminal = 0;
    int lekeli_terminal = 0;
};
CokluYolSonuc coklu_yol_izle(Bellek& bellek, uint32_t ib, uint32_t vm_rva,
                             uint32_t e8_rva,
                             const std::pair<uint32_t, uint32_t>& kod_alani,
                             uint32_t yol_butce = 4000,
                             uint32_t toplam_butce = 60000,
                             int catal_siniri = 600);

}  // namespace emulatu
}  // namespace vmp
