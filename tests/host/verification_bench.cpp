// Host-only benchmark. Key derivation, signing and negative controls are untimed.
#include "src/EcdsaCurve.h"
#include <mbedtls/platform_util.h>
#include <chrono>
#include <cstdio>

namespace hexwallet {
void secure_zero(void *data, size_t size) { mbedtls_platform_zeroize(data, size); }
}

namespace {
using namespace hexwallet;
struct Sample {
  uint8_t point[64], digest[32], signature[64];
};

bool measure(const char *name, EcdsaCurve curve, bool schnorr) {
  constexpr unsigned count = 16, repetitions = 6;
  Sample samples[count]{};
  auto verify = [&](const Sample &sample) {
    return schnorr ? ecdsa_bip340_verify(curve, sample.point, sample.digest, sample.signature)
                   : ecdsa_verify_digest(curve, sample.point, sample.digest, sample.signature);
  };
  for (unsigned i = 0; i < count; ++i) {
    uint8_t key[32]{}, aux[32]{};
    key[31] = static_cast<uint8_t>(i + 3);
    auto &sample = samples[i];
    if (!crypto_sha256(key, sizeof(key), sample.digest) || !ecdsa_public_key(curve, key, sample.point))
      return false;
    if (!(schnorr ? ecdsa_bip340_sign(curve, key, sample.digest, aux, sample.signature)
                  : ecdsa_sign_digest(curve, key, sample.digest, sample.signature)))
      return false;
    sample.digest[0] ^= 1;
    if (verify(sample)) return false;
    sample.digest[0] ^= 1;
  }
  uint8_t fingerprint[32];
  if (!crypto_sha256(reinterpret_cast<const uint8_t *>(samples), sizeof(samples), fingerprint))
    return false;
  auto run = [&]() {
    for (const auto &sample : samples)
      if (!verify(sample)) return false;
    return true;
  };
  if (!run()) return false;
  const auto start = std::chrono::steady_clock::now();
  for (unsigned i = 0; i < repetitions; ++i)
    if (!run()) return false;
  const auto elapsed = std::chrono::steady_clock::now() - start;
  std::printf("%s,%u,%.3f,", name, count * repetitions,
              std::chrono::duration<double, std::micro>(elapsed).count() / (count * repetitions));
  for (uint8_t byte : fingerprint) std::printf("%02x", unsigned(byte));
  std::puts("");
  return true;
}
} // namespace

int main() {
  return measure("secp256k1", hexwallet::EcdsaCurve::Secp256k1, false) &&
         measure("P-256", hexwallet::EcdsaCurve::Secp256r1, false) &&
         measure("BIP340", hexwallet::EcdsaCurve::Secp256k1, true) ? 0 : 1;
}
