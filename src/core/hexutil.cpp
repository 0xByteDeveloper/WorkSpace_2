// vmp/core/hexutil.cpp
#include "vmp/core/hexutil.hpp"

#include <algorithm>
#include <cstring>
#include <sstream>

namespace vmp {

static int hex_deger(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes bayt_dizisi(const std::string& hex_ayrilmis) {
    Bytes out;
    out.reserve(hex_ayrilmis.size() / 2 + 1);
    int ust = -1;
    for (char c : hex_ayrilmis) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',') continue;
        int v = hex_deger(c);
        if (v < 0) break;
        if (ust < 0) {
            ust = v;
        } else {
            out.push_back(static_cast<uint8_t>((ust << 4) | v));
            ust = -1;
        }
    }
    return out;
}

std::string hex_yaz(const uint8_t* p, size_t n, bool bosluk) {
    static const char* H = "0123456789abcdef";
    std::string s;
    s.reserve(n * (bosluk ? 3 : 2));
    for (size_t i = 0; i < n; ++i) {
        if (bosluk && i) s += ' ';
        s += H[p[i] >> 4];
        s += H[p[i] & 0xF];
    }
    return s;
}

uint64_t hex_int(const std::string& metin) {
    std::string m = metin;
    if (ile_baslar(m, "0x") || ile_baslar(m, "0X")) m = m.substr(2);
    return static_cast<uint64_t>(std::strtoull(m.c_str(), nullptr, 16));
}

std::string hex0x(uint64_t v) {
    std::ostringstream os;
    os << "0x" << std::hex << v;
    return os.str();
}

std::optional<Bytes> dosya_oku(const std::string& yol) {
    std::ifstream f(yol, std::ios::binary);
    if (!f) return std::nullopt;
    f.seekg(0, std::ios::end);
    std::streamoff n = f.tellg();
    if (n < 0) return std::nullopt;
    f.seekg(0, std::ios::beg);
    Bytes b(static_cast<size_t>(n));
    if (n > 0) f.read(reinterpret_cast<char*>(b.data()), n);
    return b;
}

bool dosya_yaz(const std::string& yol, const uint8_t* p, size_t n) {
    std::ofstream f(yol, std::ios::binary);
    if (!f) return false;
    if (n) f.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
    return static_cast<bool>(f);
}

// ── SHA-256 (FIPS 180-4, bağımlılıksız) ─────────────────────────────────────
namespace {
struct Sha256 {
    uint32_t h[8];
    uint64_t toplam = 0;
    uint8_t tampon[64];
    size_t dolu = 0;

    static uint32_t rotr(uint32_t x, unsigned n) {
        return (x >> n) | (x << (32 - n));
    }
    Sha256() {
        static const uint32_t IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                                       0xa54ff53a, 0x510e527f, 0x9b05688c,
                                       0x1f83d9ab, 0x5be0cd19};
        memcpy(h, IV, sizeof(IV));
    }
    void blok(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b,
            0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
            0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
            0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152,
            0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
            0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
            0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
            0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
            0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(p[i * 4]) << 24) | (uint32_t(p[i * 4 + 1]) << 16) |
                   (uint32_t(p[i * 4 + 2]) << 8) | uint32_t(p[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void guncelle(const uint8_t* p, size_t n) {
        toplam += n;
        while (n) {
            size_t alis = std::min(n, size_t(64) - dolu);
            memcpy(tampon + dolu, p, alis);
            dolu += alis; p += alis; n -= alis;
            if (dolu == 64) {
                blok(tampon);
                dolu = 0;
            }
        }
    }
    std::string sonuc() {
        uint64_t bit = toplam * 8;
        uint8_t son = 0x80;
        guncelle(&son, 1);
        uint8_t sifir = 0;
        while (dolu != 56) guncelle(&sifir, 1);
        uint8_t uzun[8];
        for (int i = 0; i < 8; ++i) uzun[i] = uint8_t(bit >> (56 - i * 8));
        guncelle(uzun, 8);
        std::string out;
        out.reserve(64);
        static const char* H = "0123456789abcdef";
        for (int i = 0; i < 8; ++i)
            for (int j = 28; j >= 0; j -= 4) out += H[(h[i] >> j) & 0xF];
        return out;
    }
};
}  // namespace

std::string sha256_hex(const uint8_t* p, size_t n) {
    Sha256 s;
    s.guncelle(p, n);
    return s.sonuc();
}

std::string sha256_dosya(const std::string& yol) {
    auto b = dosya_oku(yol);
    if (!b) return "";
    return sha256_hex(*b);
}

bool ile_baslar(const std::string& s, const std::string& on) {
    return s.size() >= on.size() && s.compare(0, on.size(), on) == 0;
}

bool ile_biter(const std::string& s, const std::string& son) {
    return s.size() >= son.size() &&
           s.compare(s.size() - son.size(), son.size(), son) == 0;
}

std::string kucrelt(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    return s;
}

int64_t ara(const uint8_t* buf, size_t n, const uint8_t* desen, size_t m,
            int64_t baslangic) {
    if (m == 0 || n < m) return -1;
    if (baslangic < 0) baslangic = 0;
    for (int64_t i = baslangic; i + int64_t(m) <= int64_t(n); ++i) {
        if (buf[i] == desen[0] && memcmp(buf + i, desen, m) == 0) return i;
    }
    return -1;
}

uint32_t crc32_hesapla(const uint8_t* p, size_t n, uint32_t baslangic) {
    static uint32_t tablo[256];
    static bool hazir = false;
    if (!hazir) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            tablo[i] = c;
        }
        hazir = true;
    }
    uint32_t c = baslangic ? baslangic : 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i)
        c = tablo[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

}  // namespace vmp
