#include "CryptoExtended.h"

#include <stdio.h>
#include <string.h>

#include "Blake2b.h"
#include "CryptoPrimitives.h"
#include "WalletSecurity.h"

namespace hexwallet
{
  namespace
  {
    static bool selftest_report(const char *name, bool ok)
    {
      if (!ok)
        ::printf("FAIL: %s\n", name);
      return ok;
    }

    // ===========================================================================
    // SHA3-256 (FIPS 202) — Keccak-f[1600] with the 0x06 domain byte.
    // ===========================================================================

    constexpr size_t kSha3RateBytes = 136;
    constexpr size_t kSha3RoundCount = 24;
    constexpr uint8_t kSha3DomainSuffix = 0x06;
    constexpr uint8_t kSha3FinalBit = 0x80;

    constexpr uint64_t kSha3RoundConstants[kSha3RoundCount] = {
        UINT64_C(0x0000000000000001),
        UINT64_C(0x0000000000008082),
        UINT64_C(0x800000000000808a),
        UINT64_C(0x8000000080008000),
        UINT64_C(0x000000000000808b),
        UINT64_C(0x0000000080000001),
        UINT64_C(0x8000000080008081),
        UINT64_C(0x8000000000008009),
        UINT64_C(0x000000000000008a),
        UINT64_C(0x0000000000000088),
        UINT64_C(0x0000000080008009),
        UINT64_C(0x000000008000000a),
        UINT64_C(0x000000008000808b),
        UINT64_C(0x800000000000008b),
        UINT64_C(0x8000000000008089),
        UINT64_C(0x8000000000008003),
        UINT64_C(0x8000000000008002),
        UINT64_C(0x8000000000000080),
        UINT64_C(0x000000000000800a),
        UINT64_C(0x800000008000000a),
        UINT64_C(0x8000000080008081),
        UINT64_C(0x8000000000008080),
        UINT64_C(0x0000000080000001),
        UINT64_C(0x8000000080008008),
    };

    constexpr uint8_t kSha3Rotation[5][5] = {
        {0, 36, 3, 41, 18},
        {1, 44, 10, 45, 2},
        {62, 6, 43, 15, 61},
        {28, 55, 25, 21, 56},
        {27, 20, 39, 8, 14},
    };

    uint64_t rotate_left64(uint64_t value, uint8_t shift)
    {
      return shift == 0 ? value : (value << shift) | (value >> (64U - shift));
    }

    uint64_t load_le64(const uint8_t *data)
    {
      uint64_t value = 0;
      for (uint8_t index = 0; index < 8; ++index)
      {
        value |= static_cast<uint64_t>(data[index]) << (index * 8U);
      }
      return value;
    }

    void store_be64_into(uint8_t *out, uint64_t value)
    {
      for (uint8_t index = 0; index < 8; ++index)
      {
        out[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
      }
    }

    void keccakf1600(uint64_t state[25])
    {
      for (size_t round = 0; round < kSha3RoundCount; ++round)
      {
        uint64_t column[5];
        uint64_t delta[5];
        uint64_t moved[25];

        for (uint8_t x = 0; x < 5; ++x)
        {
          column[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for (uint8_t x = 0; x < 5; ++x)
        {
          delta[x] = column[(x + 4) % 5] ^ rotate_left64(column[(x + 1) % 5], 1);
        }
        for (uint8_t y = 0; y < 5; ++y)
        {
          for (uint8_t x = 0; x < 5; ++x)
          {
            state[x + 5 * y] ^= delta[x];
          }
        }

        for (uint8_t y = 0; y < 5; ++y)
        {
          for (uint8_t x = 0; x < 5; ++x)
          {
            moved[y + 5 * ((2 * x + 3 * y) % 5)] =
                rotate_left64(state[x + 5 * y], kSha3Rotation[x][y]);
          }
        }

        for (uint8_t y = 0; y < 5; ++y)
        {
          for (uint8_t x = 0; x < 5; ++x)
          {
            state[x + 5 * y] = moved[x + 5 * y] ^ ((~moved[(x + 1) % 5 + 5 * y]) & moved[(x + 2) % 5 + 5 * y]);
          }
        }

        state[0] ^= kSha3RoundConstants[round];
      }
    }

    bool sha3_256_one_shot(const uint8_t *data, size_t size, uint8_t out[32])
    {
      uint64_t state[25] = {0};
      uint8_t buffer[kSha3RateBytes] = {0};
      size_t position = 0;
      bool ok = true;

      for (size_t index = 0; index < size; ++index)
      {
        buffer[position++] ^= data[index];
        if (position == kSha3RateBytes)
        {
          for (size_t lane = 0; lane < kSha3RateBytes / 8; ++lane)
          {
            state[lane] ^= load_le64(buffer + lane * 8);
          }
          keccakf1600(state);
          position = 0;
          // The next block must start from a zero buffer; leaving the previous
          // block in place would XOR two blocks together.
          memset(buffer, 0, sizeof(buffer));
        }
      }
      buffer[position] ^= kSha3DomainSuffix;
      buffer[kSha3RateBytes - 1] ^= kSha3FinalBit;
      for (size_t lane = 0; lane < kSha3RateBytes / 8; ++lane)
      {
        state[lane] ^= load_le64(buffer + lane * 8);
      }
      keccakf1600(state);

      for (size_t index = 0; index < 32; ++index)
      {
        out[index] = static_cast<uint8_t>(state[index / 8] >> (8U * (index % 8)));
      }
      secure_zero(state, sizeof(state));
      secure_zero(buffer, sizeof(buffer));
      return ok;
    }

    // ===========================================================================
    // SHA-512/256 (FIPS 180-4) — SHA-512 compression with the 512/256 IV.
    // ===========================================================================

    constexpr uint64_t kSha512K[80] = {
        UINT64_C(0x428a2f98d728ae22),
        UINT64_C(0x7137449123ef65cd),
        UINT64_C(0xb5c0fbcfec4d3b2f),
        UINT64_C(0xe9b5dba58189dbbc),
        UINT64_C(0x3956c25bf348b538),
        UINT64_C(0x59f111f1b605d019),
        UINT64_C(0x923f82a4af194f9b),
        UINT64_C(0xab1c5ed5da6d8118),
        UINT64_C(0xd807aa98a3030242),
        UINT64_C(0x12835b0145706fbe),
        UINT64_C(0x243185be4ee4b28c),
        UINT64_C(0x550c7dc3d5ffb4e2),
        UINT64_C(0x72be5d74f27b896f),
        UINT64_C(0x80deb1fe3b1696b1),
        UINT64_C(0x9bdc06a725c71235),
        UINT64_C(0xc19bf174cf692694),
        UINT64_C(0xe49b69c19ef14ad2),
        UINT64_C(0xefbe4786384f25e3),
        UINT64_C(0x0fc19dc68b8cd5b5),
        UINT64_C(0x240ca1cc77ac9c65),
        UINT64_C(0x2de92c6f592b0275),
        UINT64_C(0x4a7484aa6ea6e483),
        UINT64_C(0x5cb0a9dcbd41fbd4),
        UINT64_C(0x76f988da831153b5),
        UINT64_C(0x983e5152ee66dfab),
        UINT64_C(0xa831c66d2db43210),
        UINT64_C(0xb00327c898fb213f),
        UINT64_C(0xbf597fc7beef0ee4),
        UINT64_C(0xc6e00bf33da88fc2),
        UINT64_C(0xd5a79147930aa725),
        UINT64_C(0x06ca6351e003826f),
        UINT64_C(0x142929670a0e6e70),
        UINT64_C(0x27b70a8546d22ffc),
        UINT64_C(0x2e1b21385c26c926),
        UINT64_C(0x4d2c6dfc5ac42aed),
        UINT64_C(0x53380d139d95b3df),
        UINT64_C(0x650a73548baf63de),
        UINT64_C(0x766a0abb3c77b2a8),
        UINT64_C(0x81c2c92e47edaee6),
        UINT64_C(0x92722c851482353b),
        UINT64_C(0xa2bfe8a14cf10364),
        UINT64_C(0xa81a664bbc423001),
        UINT64_C(0xc24b8b70d0f89791),
        UINT64_C(0xc76c51a30654be30),
        UINT64_C(0xd192e819d6ef5218),
        UINT64_C(0xd69906245565a910),
        UINT64_C(0xf40e35855771202a),
        UINT64_C(0x106aa07032bbd1b8),
        UINT64_C(0x19a4c116b8d2d0c8),
        UINT64_C(0x1e376c085141ab53),
        UINT64_C(0x2748774cdf8eeb99),
        UINT64_C(0x34b0bcb5e19b48a8),
        UINT64_C(0x391c0cb3c5c95a63),
        UINT64_C(0x4ed8aa4ae3418acb),
        UINT64_C(0x5b9cca4f7763e373),
        UINT64_C(0x682e6ff3d6b2b8a3),
        UINT64_C(0x748f82ee5defb2fc),
        UINT64_C(0x78a5636f43172f60),
        UINT64_C(0x84c87814a1f0ab72),
        UINT64_C(0x8cc702081a6439ec),
        UINT64_C(0x90befffa23631e28),
        UINT64_C(0xa4506cebde82bde9),
        UINT64_C(0xbef9a3f7b2c67915),
        UINT64_C(0xc67178f2e372532b),
        UINT64_C(0xca273eceea26619c),
        UINT64_C(0xd186b8c721c0c207),
        UINT64_C(0xeada7dd6cde0eb1e),
        UINT64_C(0xf57d4f7fee6ed178),
        UINT64_C(0x06f067aa72176fba),
        UINT64_C(0x0a637dc5a2c898a6),
        UINT64_C(0x113f9804bef90dae),
        UINT64_C(0x1b710b35131c471b),
        UINT64_C(0x28db77f523047d84),
        UINT64_C(0x32caab7b40c72493),
        UINT64_C(0x3c9ebe0a15c9bebc),
        UINT64_C(0x431d67c49c100d4c),
        UINT64_C(0x4cc5d4becb3e42b6),
        UINT64_C(0x597f299cfc657e2a),
        UINT64_C(0x5fcb6fab3ad6faec),
        UINT64_C(0x6c44198c4a475817),
    };

    uint64_t rotate_right64(uint64_t value, uint8_t shift)
    {
      return shift == 0 ? value : (value >> shift) | (value << (64U - shift));
    }

    uint64_t load_be64(const uint8_t *data)
    {
      uint64_t value = 0;
      for (uint8_t index = 0; index < 8; ++index)
      {
        value = (value << 8) | data[index];
      }
      return value;
    }

    void sha512_compress(uint64_t state[8], const uint8_t block[128])
    {
      uint64_t w[80];
      for (uint8_t word = 0; word < 16; ++word)
      {
        w[word] = load_be64(block + word * 8);
      }
      for (uint8_t word = 16; word < 80; ++word)
      {
        const uint64_t s0 = rotate_right64(w[word - 15], 1) ^ rotate_right64(w[word - 15], 8) ^ (w[word - 15] >> 7);
        const uint64_t s1 = rotate_right64(w[word - 2], 19) ^ rotate_right64(w[word - 2], 61) ^ (w[word - 2] >> 6);
        w[word] = w[word - 16] + s0 + w[word - 7] + s1;
      }
      uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
      uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
      for (uint8_t word = 0; word < 80; ++word)
      {
        const uint64_t s1 = rotate_right64(e, 14) ^ rotate_right64(e, 18) ^ rotate_right64(e, 41);
        const uint64_t ch = (e & f) ^ ((~e) & g);
        const uint64_t t1 = h + s1 + ch + kSha512K[word] + w[word];
        const uint64_t s0 = rotate_right64(a, 28) ^ rotate_right64(a, 34) ^ rotate_right64(a, 39);
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
      }
      state[0] += a;
      state[1] += b;
      state[2] += c;
      state[3] += d;
      state[4] += e;
      state[5] += f;
      state[6] += g;
      state[7] += h;
      secure_zero(w, sizeof(w));
    }

    void sha512_half_one_shot(const uint8_t *data, size_t size, uint8_t out[32])
    {
      uint64_t state[8] = {
          UINT64_C(0x6a09e667f3bcc908),
          UINT64_C(0xbb67ae8584caa73b),
          UINT64_C(0x3c6ef372fe94f82b),
          UINT64_C(0xa54ff53a5f1d36f1),
          UINT64_C(0x510e527fade682d1),
          UINT64_C(0x9b05688c2b3e6c1f),
          UINT64_C(0x1f83d9abfb41bd6b),
          UINT64_C(0x5be0cd19137e2179),
      };
      const uint64_t total_bits = static_cast<uint64_t>(size) * 8U;
      const uint64_t total_high = static_cast<uint64_t>(size) >> 61;
      uint8_t block[128] = {0};
      size_t block_used = 0;
      while (size >= 128 - block_used)
      {
        const size_t take = 128 - block_used;
        memcpy(block + block_used, data, take);
        sha512_compress(state, block);
        data += take;
        size -= take;
        block_used = 0;
      }
      if (size != 0)
      {
        memcpy(block + block_used, data, size);
        block_used += size;
      }
      block[block_used++] = 0x80;
      if (block_used > 112)
      {
        memset(block + block_used, 0, sizeof(block) - block_used);
        sha512_compress(state, block);
        block_used = 0;
        memset(block, 0, sizeof(block));
      }
      memset(block + block_used, 0, sizeof(block) - block_used);
      store_be64_into(block + 112, total_high);
      store_be64_into(block + 120, total_bits);
      sha512_compress(state, block);
      for (uint8_t index = 0; index < 32; ++index)
      {
        out[index] = static_cast<uint8_t>(state[index / 8] >> (56U - 8U * (index % 8)));
      }
      secure_zero(state, sizeof(state));
      secure_zero(block, sizeof(block));
    }

    void sha512_256_one_shot(const uint8_t *data, size_t size, uint8_t out[32])
    {
      uint64_t state[8] = {
          UINT64_C(0x22312194fc2bf72c),
          UINT64_C(0x9f555fa3c84c64c2),
          UINT64_C(0x2393b86b6f53b151),
          UINT64_C(0x963877195940eabd),
          UINT64_C(0x96283ee2a88effe3),
          UINT64_C(0xbe5e1e2553863992),
          UINT64_C(0x2b0199fc2c85b8aa),
          UINT64_C(0x0eb72ddc81c52ca2),
      };
      const uint64_t total_bits = static_cast<uint64_t>(size) * 8U;
      const uint64_t total_high = static_cast<uint64_t>(size) >> 61;
      uint8_t block[128] = {0};
      size_t block_used = 0;

      while (size >= 128 - block_used)
      {
        const size_t take = 128 - block_used;
        memcpy(block + block_used, data, take);
        sha512_compress(state, block);
        data += take;
        size -= take;
        block_used = 0;
      }
      if (size != 0)
      {
        memcpy(block + block_used, data, size);
        block_used += size;
      }
      block[block_used++] = 0x80;
      if (block_used > 112)
      {
        // The block still holds the previous message chunk; the whole tail must
        // be zeroed, including the high half of the 128-bit length field.
        memset(block + block_used, 0, sizeof(block) - block_used);
        sha512_compress(state, block);
        block_used = 0;
        memset(block, 0, sizeof(block));
      }
      memset(block + block_used, 0, sizeof(block) - block_used);
      store_be64_into(block + 112, total_high);
      store_be64_into(block + 120, total_bits);
      sha512_compress(state, block);

      for (uint8_t index = 0; index < 32; ++index)
      {
        out[index] = static_cast<uint8_t>(state[index / 8] >> (56U - 8U * (index % 8)));
      }
      secure_zero(state, sizeof(state));
      secure_zero(block, sizeof(block));
    }

  } // namespace

  // Public one-shot hashes -----------------------------------------------------

  bool crypto_sha3_256(const uint8_t *data, size_t size, uint8_t out[32])
  {
    if (out == nullptr || (data == nullptr && size != 0))
      return false;
    sha3_256_one_shot(data, size, out);
    return true;
  }

  bool crypto_sha512_256(const uint8_t *data, size_t size, uint8_t out[32])
  {
    if (out == nullptr || (data == nullptr && size != 0))
      return false;
    sha512_256_one_shot(data, size, out);
    return true;
  }

  bool crypto_sha512_half(const uint8_t *data, size_t size, uint8_t out[32])
  {
    if (out == nullptr || (data == nullptr && size != 0))
      return false;
    sha512_half_one_shot(data, size, out);
    return true;
  }

  bool crypto_blake2b(const uint8_t *data, size_t size, uint8_t *out,
                      size_t out_size)
  {
    return blake2b_keyed_hash(nullptr, 0, data, size, out, out_size);
  }

  // Base encodings -------------------------------------------------------------

  bool base32_encode(const uint8_t *data, size_t size, char *out, size_t out_size,
                     bool lowercase, bool pad)
  {
    static const char kUpper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    static const char kLower[] = "abcdefghijklmnopqrstuvwxyz234567";
    const char *alphabet = lowercase ? kLower : kUpper;
    const size_t output_size = ((size + 4) / 5) * 8;
    // Base32 without padding is ceil(bits / 5), not the padded length minus a
    // partial byte. The previous formula over-counted 36-byte Algorand
    // addresses (60 instead of 58) and made an exact-size buffer fail.
    const size_t needed = pad ? output_size : (size * 8 + 4) / 5;
    if (out == nullptr || out_size < needed + 1)
      return false;

    size_t written = 0;
    size_t index = 0;
    while (index + 5 <= size)
    {
      uint64_t value = 0;
      for (size_t offset = 0; offset < 5; ++offset)
      {
        value = (value << 8) | data[index + offset];
      }
      for (int bit = 7; bit >= 0; --bit)
      {
        out[written++] = alphabet[(value >> (bit * 5)) & 0x1f];
      }
      index += 5;
    }
    const size_t remaining = size - index;
    if (remaining != 0)
    {
      uint64_t value = 0;
      for (size_t offset = 0; offset < remaining; ++offset)
      {
        value = (value << 8) | data[index + offset];
      }
      value <<= (5 - remaining) * 8;
      for (int bit = 7; bit >= 0; --bit)
      {
        if (static_cast<size_t>(bit) * 5U + 4U + remaining * 8U >= 40U)
        {
          out[written++] = alphabet[(value >> (bit * 5)) & 0x1f];
        }
      }
    }
    if (pad)
    {
      while (written < output_size)
        out[written++] = '=';
    }
    out[written] = '\0';
    return true;
  }

  namespace
  {

    constexpr char kBase32Charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    uint8_t size_bits_for(size_t payload_size)
    {
      switch (payload_size)
      {
      case 20:
        return 0;
      case 24:
        return 1;
      case 28:
        return 2;
      case 32:
        return 3;
      case 40:
        return 4;
      case 48:
        return 5;
      case 56:
        return 6;
      case 64:
        return 7;
      default:
        return 0;
      }
    }

    size_t convert_8to5(const uint8_t *data, size_t size, uint8_t *out)
    {
      size_t written = 0;
      uint32_t accumulator = 0;
      uint32_t bits = 0;
      for (size_t index = 0; index < size; ++index)
      {
        accumulator = (accumulator << 8) | data[index];
        bits += 8;
        while (bits >= 5)
        {
          bits -= 5;
          out[written++] = static_cast<uint8_t>((accumulator >> bits) & 0x1f);
        }
      }
      if (bits != 0)
      {
        out[written++] = static_cast<uint8_t>((accumulator << (5 - bits)) & 0x1f);
      }
      return written;
    }

    uint64_t cashaddr_polymod(const uint8_t *values, size_t size)
    {
      static const uint64_t kGenerators[5] = {
          UINT64_C(0x98f2bc8e61),
          UINT64_C(0x79b76d99e2),
          UINT64_C(0xf33e5fb3c4),
          UINT64_C(0xae2eabe2a8),
          UINT64_C(0x1e4f43e470),
      };
      uint64_t checksum = 1;
      for (size_t index = 0; index < size; ++index)
      {
        const uint8_t top = static_cast<uint8_t>(checksum >> 35);
        checksum = ((checksum & UINT64_C(0x07ffffffff)) << 5) ^ values[index];
        for (uint8_t bit = 0; bit < 5; ++bit)
        {
          if ((top >> bit) & 1)
            checksum ^= kGenerators[bit];
        }
      }
      return checksum ^ 1;
    }

  } // namespace

  bool cashaddr_encode(const char *prefix, uint8_t type_bits,
                       const uint8_t *payload, size_t payload_size, char *out,
                       size_t out_size)
  {
    if (prefix == nullptr || payload == nullptr || out == nullptr)
      return false;
    const size_t prefix_size = strlen(prefix);
    uint8_t data[256];
    const size_t payload5_size = convert_8to5(payload, payload_size, data);
    // prefix(5-bit) || 0 || payload5 || checksum(8 groups)
    const size_t total = prefix_size + 1 + payload5_size + 8;
    if (payload5_size > 200 || out_size < total + prefix_size + 1 + 1)
    {
      return false;
    }
    uint8_t poly_input[512];
    size_t poly_size = 0;
    for (size_t index = 0; index < prefix_size; ++index)
    {
      poly_input[poly_size++] = static_cast<uint8_t>(prefix[index] & 0x1f);
    }
    poly_input[poly_size++] = 0;
    poly_input[poly_size++] =
        static_cast<uint8_t>(type_bits | size_bits_for(payload_size));
    memcpy(poly_input + poly_size, data, payload5_size);
    poly_size += payload5_size;
    memset(poly_input + poly_size, 0, 8);
    poly_size += 8;
    const uint64_t polymod = cashaddr_polymod(poly_input, poly_size);
    uint8_t checksum[8];
    for (uint8_t index = 0; index < 8; ++index)
    {
      checksum[index] =
          static_cast<uint8_t>((polymod >> (5 * (7 - index))) & 0x1f);
    }

    size_t written = 0;
    for (size_t index = 0; index < prefix_size; ++index)
    {
      out[written++] = prefix[index];
    }
    out[written++] = ':';
    out[written++] = kBase32Charset[type_bits | size_bits_for(payload_size)];
    for (size_t index = 0; index < payload5_size; ++index)
    {
      out[written++] = kBase32Charset[data[index]];
    }
    for (uint8_t index = 0; index < 8; ++index)
    {
      out[written++] = kBase32Charset[checksum[index]];
    }
    out[written] = '\0';
    return true;
  }

  bool bech32_encode(const char *hrp, const uint8_t *payload, size_t payload_size,
                     char *out, size_t out_size, bool bech32m)
  {
    static const uint32_t kGenerators[5] = {
        0x3b6a57b2,
        0x26508e6d,
        0x1ea119fa,
        0x3d4233dd,
        0x2a1462b3,
    };
    if (hrp == nullptr || payload == nullptr || out == nullptr)
      return false;
    const size_t hrp_size = strlen(hrp);
    uint8_t data[256];
    const size_t data_size = convert_8to5(payload, payload_size, data);
    if (hrp_size == 0 || hrp_size > 83 || data_size > 200 || out_size < hrp_size + 1 + data_size + 6 + 1)
    {
      return false;
    }
    // BIP-173 polymod over: hrp>>5 groups, 0, hrp&31 groups, data, six zeroes.
    uint32_t checksum = 1;
    auto step = [&](uint32_t value)
    {
      const uint8_t top = static_cast<uint8_t>(checksum >> 25);
      checksum = ((checksum & 0x1ffffff) << 5) ^ value;
      for (uint8_t bit = 0; bit < 5; ++bit)
      {
        if ((top >> bit) & 1)
          checksum ^= kGenerators[bit];
      }
    };
    for (size_t index = 0; index < hrp_size; ++index)
    {
      step(static_cast<uint32_t>(hrp[index]) >> 5);
    }
    step(0);
    for (size_t index = 0; index < hrp_size; ++index)
    {
      step(static_cast<uint32_t>(hrp[index]) & 0x1f);
    }
    for (size_t index = 0; index < data_size; ++index)
      step(data[index]);
    for (uint8_t index = 0; index < 6; ++index)
      step(0);
    checksum ^= bech32m ? 0x2bc830a3U : 1U;

    size_t written = 0;
    for (size_t index = 0; index < hrp_size; ++index)
    {
      out[written++] = hrp[index];
    }
    out[written++] = '1';
    for (size_t index = 0; index < data_size; ++index)
    {
      out[written++] = kBase32Charset[data[index]];
    }
    for (uint8_t index = 0; index < 6; ++index)
    {
      out[written++] =
          kBase32Charset[static_cast<uint8_t>((checksum >> (5 * (5 - index))) & 0x1f)];
    }
    out[written] = '\0';
    return true;
  }

  bool kaspa_bech32_encode(const char *hrp, uint8_t version,
                           const uint8_t *payload, size_t payload_size, char *out,
                           size_t out_size)
  {
    if (hrp == nullptr || payload == nullptr || out == nullptr)
      return false;
    const size_t hrp_size = strlen(hrp);
    uint8_t versioned[64];
    versioned[0] = version;
    if (payload_size >= sizeof(versioned))
      return false;
    memcpy(versioned + 1, payload, payload_size);
    uint8_t data[256];
    const size_t data_size = convert_8to5(versioned, payload_size + 1, data);
    uint8_t poly_input[512];
    if (hrp_size == 0 || hrp_size > sizeof(poly_input) - 1 - data_size - 8 ||
        out_size < hrp_size + 1 + data_size + 8 + 1)
    {
      return false;
    }
    size_t poly_size = 0;
    for (size_t index = 0; index < hrp_size; ++index)
    {
      poly_input[poly_size++] = static_cast<uint8_t>(hrp[index] & 0x1f);
    }
    poly_input[poly_size++] = 0;
    memcpy(poly_input + poly_size, data, data_size);
    poly_size += data_size;
    memset(poly_input + poly_size, 0, 8);
    poly_size += 8;
    const uint64_t polymod = cashaddr_polymod(poly_input, poly_size);
    uint8_t checksum[8];
    for (uint8_t index = 0; index < 8; ++index)
    {
      checksum[index] =
          static_cast<uint8_t>((polymod >> (8 * (7 - index))) & 0xff);
    }
    // Only the last 5 bytes of the 8-byte checksum are used, converted 8->5.
    uint8_t checksum5[8];
    const size_t checksum5_size = convert_8to5(checksum + 3, 5, checksum5);

    size_t written = 0;
    for (size_t index = 0; index < hrp_size; ++index)
    {
      out[written++] = hrp[index];
    }
    out[written++] = ':';
    for (size_t index = 0; index < data_size; ++index)
    {
      out[written++] = kBase32Charset[data[index]];
    }
    for (size_t index = 0; index < checksum5_size; ++index)
    {
      out[written++] = kBase32Charset[checksum5[index]];
    }
    out[written] = '\0';
    secure_zero(versioned, sizeof(versioned));
    return true;
  }

  bool kaspa_bech32_decode(const char *expected_hrp, const char *address,
                           uint8_t *out_version, uint8_t *out_payload,
                           size_t *in_out_payload_size)
  {
    if (expected_hrp == nullptr || address == nullptr || out_version == nullptr ||
        out_payload == nullptr || in_out_payload_size == nullptr)
    {
      return false;
    }
    const size_t hrp_size = strlen(expected_hrp);
    if (strlen(address) < hrp_size + 2 ||
        strncmp(address, expected_hrp, hrp_size) != 0 ||
        address[hrp_size] != ':')
    {
      return false;
    }
    const char *data = address + hrp_size + 1;
    const size_t data_chars = strlen(data);
    if (data_chars < 8)
      return false;
    uint8_t values[128];
    if (data_chars > sizeof(values))
      return false;
    for (size_t index = 0; index < data_chars; ++index)
    {
      const char *found = strchr(kBase32Charset, data[index]);
      if (found == nullptr)
        return false;
      values[index] = static_cast<uint8_t>(found - kBase32Charset);
    }
    // polymod over hrp[0..] & 0x1f, separator 0, data, then 8 zero symbols.
    uint8_t poly_input[256];
    size_t poly_size = 0;
    if (hrp_size + 1 + data_chars + 8 > sizeof(poly_input))
      return false;
    for (size_t index = 0; index < hrp_size; ++index)
    {
      poly_input[poly_size++] = static_cast<uint8_t>(expected_hrp[index] & 0x1f);
    }
    poly_input[poly_size++] = 0;
    memcpy(poly_input + poly_size, values, data_chars);
    poly_size += data_chars;
    const uint64_t polymod = cashaddr_polymod(poly_input, poly_size);
    if (polymod != 0)
      return false;

    const size_t body_symbols = data_chars - 8;
    uint8_t bytes[128];
    size_t byte_count = 0;
    uint32_t accumulator = 0;
    uint8_t bits = 0;
    for (size_t index = 0; index < body_symbols; ++index)
    {
      accumulator = (accumulator << 5) | values[index];
      bits = static_cast<uint8_t>(bits + 5);
      if (bits >= 8)
      {
        bits = static_cast<uint8_t>(bits - 8);
        if (byte_count >= sizeof(bytes))
          return false;
        bytes[byte_count++] = static_cast<uint8_t>((accumulator >> bits) & 0xff);
      }
    }
    if (bits >= 5 || (bits != 0 && (accumulator & ((1U << bits) - 1U)) != 0))
    {
      return false;
    }
    if (byte_count < 2)
      return false;
    const size_t payload_size = byte_count - 1;
    if (*in_out_payload_size < payload_size)
    {
      *in_out_payload_size = payload_size;
      return false;
    }
    *out_version = bytes[0];
    memcpy(out_payload, bytes + 1, payload_size);
    *in_out_payload_size = payload_size;
    secure_zero(bytes, sizeof(bytes));
    return true;
  }

  bool run_crypto_extended_self_tests()
  {
    {
      const uint8_t one[32] = {1}, zero[32] = {};
      uint8_t base[32], identity[32], negative_zero[32] = {1}, result[32];
      negative_zero[31] = 0x80;
      memset(base, 0x66, sizeof(base));
      base[0] = 0x58;
      if (!ed25519_point_sub_compressed(base, base, identity) ||
          memcmp(identity, one, 32) != 0 ||
          !ed25519_point_mul_compressed(base, zero, result) ||
          memcmp(result, one, 32) != 0 ||
          ed25519_point_mul_compressed(negative_zero, one, result))
        return false;
    }
    static const uint8_t kSha3Empty[kSha3RateBytes] = {0};
    (void)kSha3Empty;
    uint8_t digest[32];
    static const uint8_t kSha3EmptyExpected[32] = {
        0xa7,
        0xff,
        0xc6,
        0xf8,
        0xbf,
        0x1e,
        0xd7,
        0x66,
        0x51,
        0xc1,
        0x47,
        0x56,
        0xa0,
        0x61,
        0xd6,
        0x62,
        0xf5,
        0x80,
        0xff,
        0x4d,
        0xe4,
        0x3b,
        0x49,
        0xfa,
        0x82,
        0xd8,
        0x0a,
        0x4b,
        0x80,
        0xf8,
        0x43,
        0x4a,
    };
    static const uint8_t kSha3AbcExpected[32] = {
        0x3a,
        0x98,
        0x5d,
        0xa7,
        0x4f,
        0xe2,
        0x25,
        0xb2,
        0x04,
        0x5c,
        0x17,
        0x2d,
        0x6b,
        0xd3,
        0x90,
        0xbd,
        0x85,
        0x5f,
        0x08,
        0x6e,
        0x3e,
        0x9d,
        0x52,
        0x5b,
        0x46,
        0xbf,
        0xe2,
        0x45,
        0x11,
        0x43,
        0x15,
        0x32,
    };
    static const uint8_t kAbc[] = {'a', 'b', 'c'};
    bool passed = selftest_report("sha3 empty", crypto_sha3_256(nullptr, 0, digest) && crypto_constant_time_equal(digest, kSha3EmptyExpected, 32));
    passed = selftest_report("sha3 abc", crypto_sha3_256(kAbc, sizeof(kAbc), digest) && crypto_constant_time_equal(digest, kSha3AbcExpected, 32)) && passed;

    // FIPS 180-4 SHA-512/256 vectors.
    static const uint8_t kSha512256Empty[32] = {
        0xc6,
        0x72,
        0xb8,
        0xd1,
        0xef,
        0x56,
        0xed,
        0x28,
        0xab,
        0x87,
        0xc3,
        0x62,
        0x2c,
        0x51,
        0x14,
        0x06,
        0x9b,
        0xdd,
        0x3a,
        0xd7,
        0xb8,
        0xf9,
        0x73,
        0x74,
        0x98,
        0xd0,
        0xc0,
        0x1e,
        0xce,
        0xf0,
        0x96,
        0x7a,
    };
    static const uint8_t kSha512256Abc[32] = {
        0x53,
        0x04,
        0x8e,
        0x26,
        0x81,
        0x94,
        0x1e,
        0xf9,
        0x9b,
        0x2e,
        0x29,
        0xb7,
        0x6b,
        0x4c,
        0x7d,
        0xab,
        0xe4,
        0xc2,
        0xd0,
        0xc6,
        0x34,
        0xfc,
        0x6d,
        0x46,
        0xe0,
        0xe2,
        0xf1,
        0x31,
        0x07,
        0xe7,
        0xaf,
        0x23,
    };
    passed = selftest_report("sha512/256 empty", crypto_sha512_256(nullptr, 0, digest) && crypto_constant_time_equal(digest, kSha512256Empty, 32)) && passed;
    passed = selftest_report("sha512/256 abc", crypto_sha512_256(kAbc, sizeof(kAbc), digest) && crypto_constant_time_equal(digest, kSha512256Abc, 32)) && passed;
    static const uint8_t kSha512HalfAbc[32] = {
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
        0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a};
    passed = selftest_report("sha512half abc", crypto_sha512_half(kAbc, sizeof(kAbc), digest) &&
                                                   crypto_constant_time_equal(digest, kSha512HalfAbc, 32)) &&
             passed;
    // Multi-block vector guards the 128-bit length field: a reused block left
    // bits 112..119 of the final chunk set to the previous message tail.
    static const uint8_t kSha512256Block[32] = {
        0xb8,
        0x8f,
        0x97,
        0xe2,
        0x74,
        0xf9,
        0xc1,
        0xd4,
        0x9f,
        0x18,
        0x1c,
        0x8c,
        0xbd,
        0x01,
        0xa9,
        0xc7,
        0x49,
        0x30,
        0xad,
        0x05,
        0x5a,
        0x46,
        0xac,
        0x44,
        0x99,
        0xa1,
        0xd6,
        0x01,
        0xf1,
        0xc8,
        0x0b,
        0xf2,
    };
    uint8_t block_message[128];
    memset(block_message, 'a', sizeof(block_message));
    passed = selftest_report("sha512/256 128-byte block", crypto_sha512_256(
                                                              block_message, sizeof(block_message), digest) &&
                                                              crypto_constant_time_equal(digest, kSha512256Block, 32)) &&
             passed;

    // RFC 7693 BLAKE2b-512("abc") and BLAKE2b-256("abc").
    static const uint8_t kBlake2b512Abc[64] = {
        0xba,
        0x80,
        0xa5,
        0x3f,
        0x98,
        0x1c,
        0x4d,
        0x0d,
        0x6a,
        0x27,
        0x97,
        0xb6,
        0x9f,
        0x12,
        0xf6,
        0xe9,
        0x4c,
        0x21,
        0x2f,
        0x14,
        0x68,
        0x5a,
        0xc4,
        0xb7,
        0x4b,
        0x12,
        0xbb,
        0x6f,
        0xdb,
        0xff,
        0xa2,
        0xd1,
        0x7d,
        0x87,
        0xc5,
        0x39,
        0x2a,
        0xab,
        0x79,
        0x2d,
        0xc2,
        0x52,
        0xd5,
        0xde,
        0x45,
        0x33,
        0xcc,
        0x95,
        0x18,
        0xd3,
        0x8a,
        0xa8,
        0xdb,
        0xf1,
        0x92,
        0x5a,
        0xb9,
        0x23,
        0x86,
        0xed,
        0xd4,
        0x00,
        0x99,
        0x23,
    };
    uint8_t blake64[64];
    passed = selftest_report("blake2b-512 abc", crypto_blake2b(kAbc, sizeof(kAbc), blake64, sizeof(blake64)) && crypto_constant_time_equal(blake64, kBlake2b512Abc, sizeof(blake64))) && passed;
    static const uint8_t kBlake2b256Abc[32] = {
        0xbd,
        0xdd,
        0x81,
        0x3c,
        0x63,
        0x42,
        0x39,
        0x72,
        0x31,
        0x71,
        0xef,
        0x3f,
        0xee,
        0x98,
        0x57,
        0x9b,
        0x94,
        0x96,
        0x4e,
        0x3b,
        0xb1,
        0xcb,
        0x3e,
        0x42,
        0x72,
        0x62,
        0xc8,
        0xc0,
        0x68,
        0xd5,
        0x23,
        0x19,
    };
    passed = selftest_report("blake2b-256 abc", crypto_blake2b(kAbc, sizeof(kAbc), digest, 32) && crypto_constant_time_equal(digest, kBlake2b256Abc, 32)) && passed;

    // RFC 4648 base32.
    char encoded[128];
    static const uint8_t kBase32Input[] = {'f', 'o', 'o'};
    passed = selftest_report("base32 foo", base32_encode(kBase32Input, sizeof(kBase32Input), encoded, sizeof(encoded), false, true) && strcmp(encoded, "MZXW6===") == 0) && passed;

    // CashAddr (bitcoin-cash.info spec) official test vector: P2PKH of
    // 76a04053bda0a88bda5177b86a15c3b29f559873.
    static const uint8_t kCashPayload[20] = {
        0x76,
        0xa0,
        0x40,
        0x53,
        0xbd,
        0xa0,
        0xa8,
        0x8b,
        0xda,
        0x51,
        0x77,
        0xb8,
        0x6a,
        0x15,
        0xc3,
        0xb2,
        0x9f,
        0x55,
        0x98,
        0x73,
    };
    char cashaddr[128];
    passed = selftest_report("cashaddr", cashaddr_encode("bitcoincash", 0, kCashPayload, sizeof(kCashPayload), cashaddr, sizeof(cashaddr)) && strcmp(cashaddr, "bitcoincash:qw6syq5aa5z5ghkj3w7ux59wrk204txrnxjeq7f94") == 0) && passed;

    // bech32 with an in-band version byte (Avalanche-style whole-stream
    // 8->5 conversion, the format this encoder serves for CRO/SEI/AVAX).
    static const uint8_t kBech32Payload[20] = {
        0x75,
        0x1e,
        0x76,
        0xe8,
        0x19,
        0x91,
        0x96,
        0xd4,
        0x54,
        0x94,
        0x1c,
        0x45,
        0xd1,
        0xb3,
        0xa3,
        0x23,
        0xf1,
        0x43,
        0x3b,
        0xd6,
    };
    char bech32[128];
    static const uint8_t kBech32Versioned[sizeof(kBech32Payload) + 1] = {0, 0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6};
    passed = selftest_report("bech32", bech32_encode("bc", kBech32Versioned, sizeof(kBech32Versioned), bech32, sizeof(bech32), false) && strcmp(bech32, "bc1qp63uahgrxged4z5jswyt5dn5v3lzsem6c0qqhg8") == 0) && passed;

    // bech32m with an in-band version byte (same whole-stream conversion).
    static const uint8_t kBech32mPayload[32] = {
        0x79,
        0xbe,
        0x66,
        0x7e,
        0xf9,
        0xdc,
        0xbb,
        0xac,
        0x55,
        0xa0,
        0x62,
        0x95,
        0xce,
        0x87,
        0x0b,
        0x07,
        0x02,
        0x9b,
        0xfc,
        0xdb,
        0x2d,
        0xce,
        0x28,
        0xd9,
        0x59,
        0xf2,
        0x81,
        0x5b,
        0x16,
        0xf8,
        0x17,
        0x98,
    };
    char bech32m[256];
    static const uint8_t kBech32mVersioned[sizeof(kBech32mPayload) + 1] = {1, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98};
    passed = selftest_report("bech32m", bech32_encode("bc", kBech32mVersioned, sizeof(kBech32mVersioned), bech32m, sizeof(bech32m), true) && strcmp(bech32m, "bc1q9umuen7l8wthtz45p3ftn58pvrs9xlumvkuu2xet8egzkcklqtesq0reqa") == 0) && passed;

    // Kaspa bech32 (kaspa-addresses test vectors).
    uint8_t zeros[32] = {0};
    char kaspa[128];
    passed = selftest_report("kaspa zero", kaspa_bech32_encode("kaspa", 0, zeros, sizeof(zeros), kaspa, sizeof(kaspa)) && strcmp(kaspa, "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e") == 0) && passed;
    static const uint8_t kKaspaPayload[32] = {
        0x5f,
        0xff,
        0x3c,
        0x4d,
        0xa1,
        0x8f,
        0x45,
        0xad,
        0xcd,
        0xd4,
        0x99,
        0xe4,
        0x46,
        0x11,
        0xe9,
        0xff,
        0xf1,
        0x48,
        0xba,
        0x69,
        0xdb,
        0x3c,
        0x4e,
        0xa2,
        0xdd,
        0xd9,
        0x55,
        0xfc,
        0x46,
        0xa5,
        0x95,
        0x22,
    };
    passed = selftest_report("kaspa payload", kaspa_bech32_encode("kaspa", 0, kKaspaPayload, sizeof(kKaspaPayload), kaspa, sizeof(kaspa)) && strcmp(kaspa, "kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj") == 0) && passed;

    // RFC 8032 Ed25519 test vectors 1 and 2.
    static const uint8_t kEdSeed1[32] = {
        0x9d,
        0x61,
        0xb1,
        0x9d,
        0xef,
        0xfd,
        0x5a,
        0x60,
        0xba,
        0x84,
        0x4a,
        0xf4,
        0x92,
        0xec,
        0x2c,
        0xc4,
        0x44,
        0x49,
        0xc5,
        0x69,
        0x7b,
        0x32,
        0x69,
        0x19,
        0x70,
        0x3b,
        0xac,
        0x03,
        0x1c,
        0xae,
        0x7f,
        0x60,
    };
    static const uint8_t kEdPk1[32] = {
        0xd7,
        0x5a,
        0x98,
        0x01,
        0x82,
        0xb1,
        0x0a,
        0xb7,
        0xd5,
        0x4b,
        0xfe,
        0xd3,
        0xc9,
        0x64,
        0x07,
        0x3a,
        0x0e,
        0xe1,
        0x72,
        0xf3,
        0xda,
        0xa6,
        0x23,
        0x25,
        0xaf,
        0x02,
        0x1a,
        0x68,
        0xf7,
        0x07,
        0x51,
        0x1a,
    };
    static const uint8_t kEdSig1[64] = {
        0xe5,
        0x56,
        0x43,
        0x00,
        0xc3,
        0x60,
        0xac,
        0x72,
        0x90,
        0x86,
        0xe2,
        0xcc,
        0x80,
        0x6e,
        0x82,
        0x8a,
        0x84,
        0x87,
        0x7f,
        0x1e,
        0xb8,
        0xe5,
        0xd9,
        0x74,
        0xd8,
        0x73,
        0xe0,
        0x65,
        0x22,
        0x49,
        0x01,
        0x55,
        0x5f,
        0xb8,
        0x82,
        0x15,
        0x90,
        0xa3,
        0x3b,
        0xac,
        0xc6,
        0x1e,
        0x39,
        0x70,
        0x1c,
        0xf9,
        0xb4,
        0x6b,
        0xd2,
        0x5b,
        0xf5,
        0xf0,
        0x59,
        0x5b,
        0xbe,
        0x24,
        0x65,
        0x51,
        0x41,
        0x43,
        0x8e,
        0x7a,
        0x10,
        0x0b,
    };
    uint8_t ed_pk[32];
    uint8_t ed_sig[64];
    passed = selftest_report("ed25519 TC1 pk", ed25519_public_key(kEdSeed1, ed_pk) && crypto_constant_time_equal(ed_pk, kEdPk1, 32)) && passed;
    passed = selftest_report("ed25519 TC1 sig", ed25519_sign(kEdSeed1, nullptr, 0, ed_sig) && crypto_constant_time_equal(ed_sig, kEdSig1, 64)) && passed;

    static const uint8_t kEdSeed2[32] = {
        0x4c,
        0xcd,
        0x08,
        0x9b,
        0x28,
        0xff,
        0x96,
        0xda,
        0x9d,
        0xb6,
        0xc3,
        0x46,
        0xec,
        0x11,
        0x4e,
        0x0f,
        0x5b,
        0x8a,
        0x31,
        0x9f,
        0x35,
        0xab,
        0xa6,
        0x24,
        0xda,
        0x8c,
        0xf6,
        0xed,
        0x4f,
        0xb8,
        0xa6,
        0xfb,
    };
    static const uint8_t kEdPk2[32] = {
        0x3d,
        0x40,
        0x17,
        0xc3,
        0xe8,
        0x43,
        0x89,
        0x5a,
        0x92,
        0xb7,
        0x0a,
        0xa7,
        0x4d,
        0x1b,
        0x7e,
        0xbc,
        0x9c,
        0x98,
        0x2c,
        0xcf,
        0x2e,
        0xc4,
        0x96,
        0x8c,
        0xc0,
        0xcd,
        0x55,
        0xf1,
        0x2a,
        0xf4,
        0x66,
        0x0c,
    };
    static const uint8_t kEdMsg2[1] = {0x72};
    static const uint8_t kEdSig2[64] = {
        0x92,
        0xa0,
        0x09,
        0xa9,
        0xf0,
        0xd4,
        0xca,
        0xb8,
        0x72,
        0x0e,
        0x82,
        0x0b,
        0x5f,
        0x64,
        0x25,
        0x40,
        0xa2,
        0xb2,
        0x7b,
        0x54,
        0x16,
        0x50,
        0x3f,
        0x8f,
        0xb3,
        0x76,
        0x22,
        0x23,
        0xeb,
        0xdb,
        0x69,
        0xda,
        0x08,
        0x5a,
        0xc1,
        0xe4,
        0x3e,
        0x15,
        0x99,
        0x6e,
        0x45,
        0x8f,
        0x36,
        0x13,
        0xd0,
        0xf1,
        0x1d,
        0x8c,
        0x38,
        0x7b,
        0x2e,
        0xae,
        0xb4,
        0x30,
        0x2a,
        0xee,
        0xb0,
        0x0d,
        0x29,
        0x16,
        0x12,
        0xbb,
        0x0c,
        0x00,
    };
    passed = selftest_report("ed25519 TC2 pk", ed25519_public_key(kEdSeed2, ed_pk) && crypto_constant_time_equal(ed_pk, kEdPk2, 32)) && passed;
    passed = selftest_report("ed25519 TC2 sig", ed25519_sign(kEdSeed2, kEdMsg2, sizeof(kEdMsg2), ed_sig) && crypto_constant_time_equal(ed_sig, kEdSig2, 64)) && passed;
    secure_zero(ed_pk, sizeof(ed_pk));
    secure_zero(ed_sig, sizeof(ed_sig));

    // SLIP-0010 Ed25519 test vector 1: 16-byte seed 000102...0f, m/0'.
    static const uint8_t kSlipSeed[16] = {
        0x00,
        0x01,
        0x02,
        0x03,
        0x04,
        0x05,
        0x06,
        0x07,
        0x08,
        0x09,
        0x0a,
        0x0b,
        0x0c,
        0x0d,
        0x0e,
        0x0f,
    };
    static const uint32_t kSlipPath[] = {kHardenedOffset};
    static const uint8_t kSlipChild[32] = {
        0x68,
        0xe0,
        0xfe,
        0x46,
        0xdf,
        0xb6,
        0x7e,
        0x36,
        0x8c,
        0x75,
        0x37,
        0x9a,
        0xce,
        0xc5,
        0x91,
        0xda,
        0xd1,
        0x9d,
        0xf3,
        0xcd,
        0xe2,
        0x6e,
        0x63,
        0xb9,
        0x3a,
        0x8e,
        0x70,
        0x4f,
        0x1d,
        0xad,
        0xe7,
        0xa3,
    };
    uint8_t slip_child[32];
    passed = selftest_report("slip10 child 0'", slip10_ed25519_derive(kSlipSeed, sizeof(kSlipSeed), kSlipPath, 1, slip_child) && crypto_constant_time_equal(slip_child, kSlipChild, 32)) && passed;
    secure_zero(slip_child, sizeof(slip_child));

    // BLS12-381 G1: secret key 1 -> compressed generator.
    static const uint8_t kBlsOne[32] = {
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
    };
    static const uint8_t kBlsGenerator[48] = {
        0x97,
        0xf1,
        0xd3,
        0xa7,
        0x31,
        0x97,
        0xd7,
        0x94,
        0x26,
        0x95,
        0x63,
        0x8c,
        0x4f,
        0xa9,
        0xac,
        0x0f,
        0xc3,
        0x68,
        0x8c,
        0x4f,
        0x97,
        0x74,
        0xb9,
        0x05,
        0xa1,
        0x4e,
        0x3a,
        0x3f,
        0x17,
        0x1b,
        0xac,
        0x58,
        0x6c,
        0x55,
        0xe8,
        0x3f,
        0xf9,
        0x7a,
        0x1a,
        0xef,
        0xfb,
        0x3a,
        0xf0,
        0x0a,
        0xdb,
        0x22,
        0xc6,
        0xbb,
    };
    uint8_t bls_pk[48];
    passed = selftest_report("bls pk(sk=1)", bls12_381_g1_public_key(kBlsOne, bls_pk) && crypto_constant_time_equal(bls_pk, kBlsGenerator, 48)) && passed;
    secure_zero(bls_pk, sizeof(bls_pk));

    // EIP-2333 test case 0.
    static const uint8_t kEipSeed[64] = {
        0xc5,
        0x52,
        0x57,
        0xc3,
        0x60,
        0xc0,
        0x7c,
        0x72,
        0x02,
        0x9a,
        0xeb,
        0xc1,
        0xb5,
        0x3c,
        0x05,
        0xed,
        0x03,
        0x62,
        0xad,
        0xa3,
        0x8e,
        0xad,
        0x3e,
        0x3e,
        0x9e,
        0xfa,
        0x37,
        0x08,
        0xe5,
        0x34,
        0x95,
        0x53,
        0x1f,
        0x09,
        0xa6,
        0x98,
        0x75,
        0x99,
        0xd1,
        0x82,
        0x64,
        0xc1,
        0xe1,
        0xc9,
        0x2f,
        0x2c,
        0xf1,
        0x41,
        0x63,
        0x0c,
        0x7a,
        0x3c,
        0x4a,
        0xb7,
        0xc8,
        0x1b,
        0x2f,
        0x00,
        0x16,
        0x98,
        0xe7,
        0x46,
        0x3b,
        0x04,
    };
    static const uint8_t kEipMaster[32] = {
        0x0b,
        0xef,
        0xca,
        0xbf,
        0xf4,
        0xa6,
        0x64,
        0x46,
        0x1c,
        0xc8,
        0xf1,
        0x90,
        0xcd,
        0xd5,
        0x1c,
        0x05,
        0x62,
        0x1e,
        0xb2,
        0x83,
        0x7c,
        0x71,
        0xa1,
        0x36,
        0x2d,
        0xf5,
        0xb4,
        0x65,
        0xa6,
        0x74,
        0xec,
        0xfb,
    };
    static const uint8_t kEipChild[32] = {
        0x1a,
        0x1d,
        0xe3,
        0x34,
        0x68,
        0x83,
        0x40,
        0x1f,
        0x1e,
        0x3b,
        0x22,
        0x81,
        0xbe,
        0x57,
        0x74,
        0x08,
        0x0e,
        0xdb,
        0x8e,
        0x5e,
        0xbe,
        0x6f,
        0x77,
        0x6b,
        0x0f,
        0x7a,
        0xf9,
        0xfe,
        0xa9,
        0x42,
        0x55,
        0x3a,
    };
    uint8_t eip_master[32];
    uint8_t eip_child[32];
    passed = selftest_report("eip2333 master", eip2333_master_key(kEipSeed, sizeof(kEipSeed), eip_master) && crypto_constant_time_equal(eip_master, kEipMaster, 32)) && passed;
    passed = selftest_report("eip2333 child0", eip2333_derive_child(eip_master, 0, eip_child) && crypto_constant_time_equal(eip_child, kEipChild, 32)) && passed;
    secure_zero(eip_master, sizeof(eip_master));
    secure_zero(eip_child, sizeof(eip_child));

    // Chia standard address (EIP-2333 seed -> m/12381/8444/0/0).
    char chia[128];
    passed = selftest_report("chia addr v0", chia_standard_address(kEipSeed, sizeof(kEipSeed), 0, chia, sizeof(chia)) && strcmp(chia, "xch1yvsm3y992u28l4huuxna9awedksrhnk690ja8y9euvxfdg3elausddflas") == 0) && passed;
    // Chia with a 64-byte 0x01 seed.
    uint8_t ones_seed[64];
    memset(ones_seed, 0x01, sizeof(ones_seed));
    passed = selftest_report("chia addr ones", chia_standard_address(ones_seed, sizeof(ones_seed), 0, chia, sizeof(chia)) && strcmp(chia, "xch14e2x99tuyhpkvx5f452z275dnhjlsakyth374j40vjep4t0x3jdse4v56e") == 0) && passed;
    secure_zero(ones_seed, sizeof(ones_seed));

    // Monero tests/crypto/tests.txt hash_to_point vectors.
    static const uint8_t kHtp0in[32] = {
        0x83,
        0xef,
        0xb7,
        0x74,
        0x65,
        0x77,
        0x00,
        0xe3,
        0x72,
        0x91,
        0xf4,
        0xb8,
        0xdd,
        0x10,
        0xc8,
        0x39,
        0xd1,
        0xc7,
        0x39,
        0xfd,
        0x13,
        0x5c,
        0x07,
        0xa2,
        0xfd,
        0x73,
        0x82,
        0x33,
        0x4d,
        0xaf,
        0xdd,
        0x6a,
    };
    static const uint8_t kHtp0out[32] = {
        0x27,
        0x89,
        0xec,
        0xba,
        0xf3,
        0x6e,
        0x4f,
        0xcb,
        0x41,
        0xc6,
        0x15,
        0x72,
        0x28,
        0x00,
        0x15,
        0x38,
        0xb4,
        0x0c,
        0xa3,
        0x79,
        0x46,
        0x4b,
        0x71,
        0x8d,
        0x83,
        0x0c,
        0x58,
        0xca,
        0xae,
        0x7e,
        0xa4,
        0xca,
    };
    static const uint8_t kHtp1in[32] = {
        0x5c,
        0x38,
        0x0f,
        0x98,
        0x79,
        0x4a,
        0xb7,
        0xa9,
        0xbe,
        0x7c,
        0x2d,
        0x32,
        0x59,
        0xb9,
        0x27,
        0x72,
        0x12,
        0x5c,
        0xe9,
        0x35,
        0x27,
        0xbe,
        0x6a,
        0x76,
        0x21,
        0x06,
        0x31,
        0xfd,
        0xd8,
        0x00,
        0x14,
        0x98,
    };
    static const uint8_t kHtp1out[32] = {
        0x31,
        0xa1,
        0xfe,
        0xb4,
        0x98,
        0x6d,
        0x42,
        0xe2,
        0x13,
        0x7a,
        0xe0,
        0x61,
        0xea,
        0x03,
        0x18,
        0x38,
        0xd2,
        0x4f,
        0xa5,
        0x23,
        0x23,
        0x49,
        0x54,
        0xcf,
        0x88,
        0x60,
        0xbc,
        0xd4,
        0x24,
        0x21,
        0xae,
        0x94,
    };
    static const uint8_t kHtp2in[32] = {
        0x47,
        0x75,
        0xd3,
        0x9f,
        0x91,
        0xa4,
        0x66,
        0x26,
        0x2f,
        0x0c,
        0xcf,
        0x21,
        0xf5,
        0xa7,
        0xee,
        0x44,
        0x6f,
        0x79,
        0xa0,
        0x54,
        0x48,
        0x86,
        0x1e,
        0x21,
        0x2b,
        0xe0,
        0x63,
        0xa1,
        0x06,
        0x32,
        0x98,
        0xf0,
    };
    static const uint8_t kHtp2out[32] = {
        0x89,
        0x7b,
        0x35,
        0x89,
        0xf2,
        0x9e,
        0xa4,
        0x0e,
        0x57,
        0x6a,
        0x91,
        0x50,
        0x6d,
        0x9a,
        0xec,
        0xa4,
        0xc0,
        0x5a,
        0x49,
        0x49,
        0x22,
        0xa8,
        0x0d,
        0xe5,
        0x72,
        0x76,
        0xf4,
        0xb4,
        0x0c,
        0x0a,
        0x98,
        0xbc,
    };
    uint8_t point[32];
    passed = selftest_report(
                 "hash_to_point 0",
                 ed25519_hash_to_point(kHtp0in, point) &&
                     crypto_constant_time_equal(point, kHtp0out, 32)) &&
             passed;
    passed = selftest_report(
                 "hash_to_point 1",
                 ed25519_hash_to_point(kHtp1in, point) &&
                     crypto_constant_time_equal(point, kHtp1out, 32)) &&
             passed;
    passed = selftest_report(
                 "hash_to_point 2",
                 ed25519_hash_to_point(kHtp2in, point) &&
                     crypto_constant_time_equal(point, kHtp2out, 32)) &&
             passed;
    secure_zero(point, sizeof(point));

    uint8_t seed_a[32] = {0};
    uint8_t seed_b[32] = {0};
    for (size_t index = 0; index < sizeof(seed_a); ++index)
    {
      seed_a[index] = static_cast<uint8_t>(index + 1);
      seed_b[index] = static_cast<uint8_t>(0x101 - index);
    }
    uint8_t public_a[32];
    uint8_t public_b[32];
    uint8_t shared_a[32];
    uint8_t shared_b[32];
    static const uint8_t kLinkMessage[] = "HexWallet link handshake";
    uint8_t signature[64];
    const bool keys_ok = ed25519_public_key(seed_a, public_a) &&
                         ed25519_public_key(seed_b, public_b);
    passed = selftest_report("ed25519 ecdh symmetry",
                             keys_ok &&
                                 ed25519_ecdh(seed_a, public_b, shared_a) &&
                                 ed25519_ecdh(seed_b, public_a, shared_b) &&
                                 crypto_constant_time_equal(shared_a, shared_b, 32)) &&
             passed;
    const bool sign_ok = keys_ok &&
                         ed25519_sign(seed_a, kLinkMessage, sizeof(kLinkMessage) - 1,
                                      signature) &&
                         ed25519_verify(public_a, kLinkMessage,
                                        sizeof(kLinkMessage) - 1, signature);
    passed = selftest_report("ed25519 verify", sign_ok) && passed;
    uint8_t tampered[64];
    memcpy(tampered, signature, sizeof(tampered));
    tampered[17] ^= 0x01;
    passed = selftest_report("ed25519 reject tamper",
                             sign_ok &&
                                 !ed25519_verify(public_a, kLinkMessage,
                                                 sizeof(kLinkMessage) - 1, tampered) &&
                                 !ed25519_verify(public_b, kLinkMessage,
                                                 sizeof(kLinkMessage) - 1, signature) &&
                                 !ed25519_verify(public_a, kLinkMessage,
                                                 sizeof(kLinkMessage) - 2, signature)) &&
             passed;
    // The identity public key must never verify (classic small-order forgery).
    static const uint8_t kIdentityKey[32] = {1};
    passed = selftest_report("ed25519 reject identity key",
                             !ed25519_verify(kIdentityKey, kLinkMessage,
                                             sizeof(kLinkMessage) - 1, signature)) &&
             passed;
    secure_zero(seed_a, sizeof(seed_a));
    secure_zero(seed_b, sizeof(seed_b));
    secure_zero(public_a, sizeof(public_a));
    secure_zero(public_b, sizeof(public_b));
    secure_zero(shared_a, sizeof(shared_a));
    secure_zero(shared_b, sizeof(shared_b));
    secure_zero(signature, sizeof(signature));
    secure_zero(tampered, sizeof(tampered));

    secure_zero(digest, sizeof(digest));
    secure_zero(blake64, sizeof(blake64));
    return passed;
  }

  // RFC 7748 X25519. Every expected value below is copied from the RFC or
  // produced by an independent implementation, never by this code:
  //   * section 5.2 vectors 1 and 2;
  //   * section 6.1 the Alice/Bob Diffie-Hellman exchange;
  //   * the iterated test at 1 and 1000 rounds, which is the one that catches a
  //     ladder that leaks or mishandles the swap bit;
  //   * the RFC 8032 test-1 seed, whose Curve25519 public key comes from
  //     clamping SHA-512(seed)[0..31];
  //   * the birational map, checked against that same seed, so the Edwards and
  //     Montgomery halves of the curve have to agree.
  bool run_x25519_self_tests()
  {
    bool passed = true;
    uint8_t result[32];
    uint8_t other[32];

    // Section 5.2, vector 1.
    static const uint8_t kV1Scalar[32] = {
        0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15,
        0x4b, 0x82, 0x46, 0x5e, 0xdd, 0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc,
        0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4};
    static const uint8_t kV1Point[32] = {
        0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1,
        0xa4, 0x24, 0xb1, 0x5f, 0x7c, 0x72, 0x66, 0x24, 0xec, 0x26, 0xb3,
        0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c};
    static const uint8_t kV1Expected[32] = {
        0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea,
        0x4d, 0xf2, 0x8d, 0x08, 0x4f, 0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c,
        0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52};
    passed = selftest_report(
                 "x25519 rfc7748 vector 1",
                 x25519_scalar_mult(kV1Scalar, kV1Point, result) &&
                     crypto_constant_time_equal(result, kV1Expected, 32)) &&
             passed;

    static const uint8_t kV2Scalar[32] = {
        0x4b, 0x66, 0xe9, 0xd4, 0xd1, 0xb4, 0x67, 0x3c, 0x5a, 0xd2, 0x26,
        0x91, 0x95, 0x7d, 0x6a, 0xf5, 0xc1, 0x1b, 0x64, 0x21, 0xe0, 0xea,
        0x01, 0xd4, 0x2c, 0xa4, 0x16, 0x9e, 0x79, 0x18, 0xba, 0x0d};
    static const uint8_t kV2Point[32] = {
        0xe5, 0x21, 0x0f, 0x12, 0x78, 0x68, 0x11, 0xd3, 0xf4, 0xb7, 0x95,
        0x9d, 0x05, 0x38, 0xae, 0x2c, 0x31, 0xdb, 0xe7, 0x10, 0x6f, 0xc0,
        0x3c, 0x3e, 0xfc, 0x4c, 0xd5, 0x49, 0xc7, 0x15, 0xa4, 0x93};
    static const uint8_t kV2Expected[32] = {
        0x95, 0xcb, 0xde, 0x94, 0x76, 0xe8, 0x90, 0x7d, 0x7a, 0xad, 0xe4,
        0x5c, 0xb4, 0xb8, 0x73, 0xf8, 0x8b, 0x59, 0x5a, 0x68, 0x79, 0x9f,
        0xa1, 0x52, 0xe6, 0xf8, 0xf7, 0x64, 0x7a, 0xac, 0x79, 0x57};
    passed = selftest_report(
                 "x25519 rfc7748 vector 2",
                 x25519_scalar_mult(kV2Scalar, kV2Point, result) &&
                     crypto_constant_time_equal(result, kV2Expected, 32)) &&
             passed;

    // Section 6.1: Alice and Bob must land on the same secret from both sides.
    static const uint8_t kAliceScalar[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
        0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
        0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    static const uint8_t kAlicePublic[32] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
        0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
        0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
    static const uint8_t kBobScalar[32] = {
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f,
        0x8b, 0x83, 0x80, 0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18,
        0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb};
    static const uint8_t kBobPublic[32] = {
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61,
        0xc2, 0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78,
        0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};
    static const uint8_t kShared[32] = {
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b,
        0xf4, 0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1,
        0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42};
    passed = selftest_report(
                 "x25519 rfc7748 public keys",
                 x25519_public_key(kAliceScalar, result) &&
                     crypto_constant_time_equal(result, kAlicePublic, 32) &&
                     x25519_public_key(kBobScalar, other) &&
                     crypto_constant_time_equal(other, kBobPublic, 32)) &&
             passed;
    passed = selftest_report(
                 "x25519 rfc7748 shared secret",
                 x25519_ecdh(kAliceScalar, kBobPublic, result) &&
                     x25519_ecdh(kBobScalar, kAlicePublic, other) &&
                     crypto_constant_time_equal(result, other, 32) &&
                     crypto_constant_time_equal(result, kShared, 32)) &&
             passed;

    // Iterated test: k = X25519(k, u); u = previous k.
    {
      uint8_t k[32] = {9};
      uint8_t u[32] = {9};
      uint8_t next[32];
      static const uint8_t kAfterOne[32] = {
          0x42, 0x2c, 0x8e, 0x7a, 0x62, 0x27, 0xd7, 0xbc, 0xa1, 0x35, 0x0b,
          0x3e, 0x2b, 0xb7, 0x27, 0x9f, 0x78, 0x97, 0xb8, 0x7b, 0xb6, 0x85,
          0x4b, 0x78, 0x3c, 0x60, 0xe8, 0x03, 0x11, 0xae, 0x30, 0x79};
      static const uint8_t kAfterThousand[32] = {
          0x68, 0x4c, 0xf5, 0x9b, 0xa8, 0x33, 0x09, 0x55, 0x28, 0x00, 0xef,
          0x56, 0x6f, 0x2f, 0x4d, 0x3c, 0x1c, 0x38, 0x87, 0xc4, 0x93, 0x60,
          0xe3, 0x87, 0x5f, 0x2e, 0xb9, 0x4d, 0x99, 0x53, 0x2c, 0x51};
      bool one_ok = true;
      bool thousand_ok = true;
      bool ladder_ok = true;
      for (size_t round = 0; round < 1000; ++round)
      {
        if (!x25519_scalar_mult(k, u, next))
        {
          ladder_ok = false;
          break;
        }
        memcpy(u, k, sizeof(u));
        memcpy(k, next, sizeof(k));
        if (round == 0 && !crypto_constant_time_equal(k, kAfterOne, 32))
          one_ok = false;
      }
      thousand_ok = crypto_constant_time_equal(k, kAfterThousand, 32);
      passed = selftest_report("x25519 rfc7748 iteration",
                               ladder_ok && one_ok && thousand_ok) &&
               passed;
      secure_zero(k, sizeof(k));
      secure_zero(u, sizeof(u));
      secure_zero(next, sizeof(next));
    }

    static const uint8_t kRfc8032Seed[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
        0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
        0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
    static const uint8_t kRfc8032EdPublic[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
        0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
        0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};
    static const uint8_t kX25519Public[32] = {
        0xd8, 0x5e, 0x07, 0xec, 0x22, 0xb0, 0xad, 0x88, 0x15, 0x37, 0xc2,
        0xf4, 0x4d, 0x66, 0x2d, 0x1a, 0x14, 0x3c, 0xf8, 0x30, 0xc5, 0x7a,
        0xca, 0x43, 0x05, 0xd8, 0x5c, 0x7a, 0x90, 0xf6, 0xb6, 0x2e};
    uint8_t ed_public[32];
    uint8_t x_scalar[32];
    passed = selftest_report(
                 "ed25519 public key to x25519",
                 ed25519_public_key(kRfc8032Seed, ed_public) &&
                     crypto_constant_time_equal(ed_public, kRfc8032EdPublic, 32) &&
                     ed25519_public_to_x25519(ed_public, result) &&
                     crypto_constant_time_equal(result, kX25519Public, 32)) &&
             passed;
    passed = selftest_report(
                 "ed25519 seed to x25519",
                 ed25519_seed_to_x25519(kRfc8032Seed, x_scalar) &&
                     x25519_public_key(x_scalar, other) &&
                     crypto_constant_time_equal(other, kX25519Public, 32)) &&
             passed;

    static const uint8_t kZeroPoint[32] = {};
    static const uint8_t kOrderOne[32] = {1};
    // y=2 has no Edwards point. y=p is noncanonical. y=0 has order four.
    // B + (0,-1) has y=-4/5 with the opposite x sign and a torsion component.
    uint8_t invalid[5][32] = {{2}, {}, {}, {1}, {}};
    memset(invalid[1], 0xff, 32);
    invalid[1][0] = 0xed;
    invalid[1][31] = 0x7f;
    memset(invalid[4], 0x99, 32);
    invalid[4][0] = 0x95;
    for (const auto &key : invalid) {
      memset(result, 0xa5, 32);
      passed = selftest_report("Ed25519 conversion rejects invalid public key",
          !ed25519_public_to_x25519(key, result) &&
          crypto_constant_time_equal(result, kZeroPoint, 32)) && passed;
    }
    passed = selftest_report(
                 "x25519 rejects small-order peers",
                 !x25519_ecdh(kAliceScalar, kZeroPoint, result) &&
                     !x25519_ecdh(kAliceScalar, kOrderOne, result)) &&
             passed;
    memset(result, 0xa5, sizeof(result));
    passed = selftest_report("x25519 rejects null input",
                             !x25519_scalar_mult(nullptr, kV1Point, result) &&
                             crypto_constant_time_equal(result, kZeroPoint, 32)) &&
             passed;

    secure_zero(result, sizeof(result));
    secure_zero(other, sizeof(other));
    secure_zero(ed_public, sizeof(ed_public));
    secure_zero(x_scalar, sizeof(x_scalar));
    return passed;
  }

}
