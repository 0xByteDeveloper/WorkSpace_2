// vmp/core/hexutil.hpp — bayt/hex/dosya yardımcıları + SHA-256.
#pragma once
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <optional>
#include <string>
#include "vmp/core/types.hpp"

namespace vmp {

/// "5d 00 00 00 01" → bayt dizisi (kb.bayt_dizisi).
Bytes bayt_dizisi(const std::string& hex_ayrilmis);

/// Bayt dizisi → "5d 00 ..." (küçük harf).
std::string hex_yaz(const uint8_t* p, size_t n, bool bosluk = true);
inline std::string hex_yaz(const Bytes& b, bool bosluk = true) {
    return hex_yaz(b.data(), b.size(), bosluk);
}

/// "0x9eb0" / "9eb0" → tamsayı (kb.hex_int).
uint64_t hex_int(const std::string& metin);

/// hex0x — tamsayı → "0x..." dizgesi.
std::string hex0x(uint64_t v);

/// Tüm dosyayı oku (salt-okur; hata → std::nullopt).
std::optional<Bytes> dosya_oku(const std::string& yol);

/// Dosya yaz (kum havuzu disiplini: yalnız çıktılar yazılır).
bool dosya_yaz(const std::string& yol, const uint8_t* p, size_t n);
inline bool dosya_yaz(const std::string& yol, const Bytes& b) {
    return dosya_yaz(yol, b.data(), b.size());
}

/// SHA-256 (bağımlılıksız uygulama — manifest parmak izleri için).
std::string sha256_hex(const uint8_t* p, size_t n);
inline std::string sha256_hex(const Bytes& b) {
    return sha256_hex(b.data(), b.size());
}
std::string sha256_dosya(const std::string& yol);

/// Alt-dizgi yardımcıları (Türkçe kodda okunur adlar).
bool ile_baslar(const std::string& s, const std::string& on);
bool ile_biter(const std::string& s, const std::string& son);
std::string kucrelt(std::string s);

/// Memmem: buf içinde deseni ara; başarısız → -1.
int64_t ara(const uint8_t* buf, size_t n, const uint8_t* desen, size_t m,
            int64_t baslangic = 0);
/// Bytes overload.
inline int64_t ara(const Bytes& buf, const Bytes& desen, int64_t baslangic = 0) {
    return ara(buf.data(), buf.size(), desen.data(), desen.size(), baslangic);
}

/// ROL32.
inline uint32_t rol32(uint32_t x, unsigned n) {
    n &= 31;
    return n ? (x << n) | (x >> (32 - n)) : x;
}

/// CRC32 (standart polinom 0xEDB88320) — KozCRC ve genel kullanım.
uint32_t crc32_hesapla(const uint8_t* p, size_t n, uint32_t baslangic = 0);
inline uint32_t crc32_hesapla(const Bytes& b, uint32_t baslangic = 0) {
    return crc32_hesapla(b.data(), b.size(), baslangic);
}

}  // namespace vmp
