// vmp/unpack/okv.hpp — Aşama OKV (V476+V477): import isim şifresinin
// REFERANSSIZ statik kırığı + FULLUNPACK üretimi (asama_okv.py çevirisi).
//
// Yöntem zinciri Y455-Y466: kayıt dizisi (Y462) → konumsal-XOR K akışı
// (Y463) → referanssız K önyüklemesi (Y464) → import tablosu →
// FULLUNPACK (Y456 yapısal OEP ayırtıcı + Y458 kopyasız kural).
#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "vmp/core/kb.hpp"
#include "vmp/core/types.hpp"
#include "vmp/pe/pe32.hpp"

namespace vmp {

struct OkvKayit {
    uint32_t konum = 0;  // EP-bölgesi RVA'sı
    uint32_t dw1 = 0;    // DLL-grup-başı RVA (yalnız grup ilk kaydı)
    uint32_t dw2 = 0;    // isim-blob RVA
    uint32_t T = 0;      // .Okv-T RVA (VM bölümünde)
};

struct OkvRapor {
    std::string durum = "yok";   // "yok" / "tamam"
    std::string neden;
    std::string ep_bolumu;
    std::string vm_bolumu;
    int kayit_sayisi = 0;
    int tekil_T = 0;
    // K önyüklemesi detayları
    int duzmetin_isim = 0;
    int dll_adi = 0;
    int capraz_destekli_aday = 0;
    int k_capa_oylamasi_boyut = 0;
    int k_boyut = 0;
    std::string K_hex;
    // import tablosu
    std::map<uint32_t, std::string> referanssiz_import;  // T → "dll!api"
    int import_girdi_sayisi = 0;
    int dll_grup_sayisi = 0;
    // FULLUNPACK
    bool fullunpack_uretildi = false;
    uint32_t oep_secilen = 0;
    std::string oep_secim_modu;
    std::string kanit = "V476 · V477 · Y455-Y466 · doc/BL_03 §5-6";
};

/// Büyük VM bölümü (Ö27 sınıfı — asama_devirt.vm_bolumu_bul, V474 Ö60):
/// vsz>=1MB adaylar arasında rsz=0/decode-hedefi olanlardan EN YÜKSEK VA'lısı.
const Bolum* vm_bolumu_bul(const PE32& pak_pe,
                           const std::map<uint32_t, Bytes>& akislar);

/// Kayıt dizisini tara (Y462): EP-bölümü ham verisinde 12-bayt adımlı üçlüler.
std::vector<OkvKayit> kayit_dizisi_bul(const PE32& pak_pe, const Bytes& pak_veri,
                                       const std::map<uint32_t, Bytes>& akislar);

/// Konumsal-XOR anahtar-akışını referanssız türet (Y463/Y464/Y465).
std::optional<Bytes> k_onyukle(const std::vector<OkvKayit>& kayitlar,
                               const Bytes& ham, uint32_t b9_lo,
                               const Bytes& okv, OkvRapor& detay);

/// OKV aşaması — boru hattı bağlamı. Asla hata ÜRETMEZ (K13).
/// mat_veri verilirse FULLUNPACK baytları da üretilir (çıktı fonksiyonuyla).
OkvRapor okv_asamasi(const PE32& pak_pe, const Bytes& pak_veri,
                     const std::map<uint32_t, Bytes>& akislar, const KB& kb,
                     const PE32* mat_pe = nullptr, const Bytes* mat_veri = nullptr,
                     const std::string& girdi_sha = "",
                     std::optional<Bytes>* fu_cikti = nullptr);

/// Y456 yapısal OEP ayırtıcı: int3-dolgu +2 · '55 8b ec' +2 · saçma rel32 cezası.
int oep_yapisal_puanla(const Bytes& mat_veri, const Bolum& mt, uint32_t rva);

/// FULLUNPACK üret: malzemeleşmiş PE + OEP seçimi → EP alanı yazımı.
Bytes fullunpack_uret(const Bytes& mat_veri, const PE32& mat_pe,
                      const std::map<uint32_t, Bytes>& akislar, const KB& kb,
                      const std::string& girdi_sha, uint32_t& secilen,
                      std::string& secim_modu);

}  // namespace vmp
