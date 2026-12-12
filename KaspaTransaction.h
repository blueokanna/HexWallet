#ifndef HEXWALLET_KASPA_TRANSACTION_H
#define HEXWALLET_KASPA_TRANSACTION_H

#include <stddef.h>
#include <stdint.h>

#include "CryptoPrimitives.h"
#include "WalletEngine.h"
#include "WalletNetworks.h"

namespace hexwallet
{
  constexpr size_t kKaspaMaxInputs = 8;
  constexpr size_t kKaspaMaxOutputs = 16;
  constexpr size_t kKaspaMaxPayloadSize = 64;
  constexpr size_t kKaspaMaxScriptPublicKeySize = 64;
  constexpr size_t kKaspaMaxSignatureScriptSize = 96;
  constexpr size_t kKaspaOutpointSize = 36;
  constexpr size_t kKaspaSignatureSize = 65;
  constexpr size_t kKaspaP2pkSignatureScriptSize = 1 + kKaspaSignatureSize;
  constexpr uint64_t kKaspaSompiPerKaspa = 100000000ULL;
  constexpr uint64_t kKaspaMaxSompi = 29000000000ULL * kKaspaSompiPerKaspa;

  enum class KaspaError : uint8_t
  {
    Ok = 0,
    InvalidArgument,
    Truncated,
    NonCanonical,
    Unsupported,
    TooLarge,
    MissingField,
    DuplicateField,
    WrongWallet,
    InvalidAmount,
    FeePolicy,
    CryptoFailure,
    BufferTooSmall,
  };

  enum class KaspaSighash : uint8_t
  {
    All = 0x01,
    None = 0x02,
    Single = 0x04,
    AllAnyoneCanPay = 0x81,
    NoneAnyoneCanPay = 0x82,
    SingleAnyoneCanPay = 0x84,
  };

  struct KaspaOutpoint
  {
    uint8_t transaction_id[32];
    uint32_t index;
  };

  struct KaspaInput
  {
    KaspaOutpoint previous_outpoint;
    uint64_t sequence;
    // Sigop count carried in the v0 sighash. Standard P2PK spends use 1.
    uint8_t sigop_count;
    // BIP44 account and change branch for this UTXO. Kaspa wallets spend both
    // receive (change=0) and change (change=1) keys, so the signer must use the
    // exact branch instead of assuming a single receive path.
    uint32_t account_index;
    uint8_t change;
    // BIP44 address index this UTXO was received at; the signer re-derives the
    // key from it and refuses the transaction unless the x-only key matches.
    uint32_t address_index;
    // Previous output being spent (from the wallet's UTXO set or the caller).
    uint64_t value;
    uint16_t script_version;
    uint8_t script[kKaspaMaxScriptPublicKeySize];
    uint8_t script_size;
  };

  struct KaspaOutput
  {
    uint64_t value;
    uint16_t script_version;
    uint8_t script[kKaspaMaxScriptPublicKeySize];
    uint8_t script_size;
    char address[kAddressTextSize];
    bool wallet_owned;
    bool change;
  };

  struct KaspaTransaction
  {
    uint16_t version;
    uint64_t lock_time;
    KaspaInput inputs[kKaspaMaxInputs];
    KaspaOutput outputs[kKaspaMaxOutputs];
    uint8_t input_count;
    uint8_t output_count;
    uint8_t payload[kKaspaMaxPayloadSize];
    uint8_t payload_size;
    uint64_t input_total;
    uint64_t output_total;
    uint64_t fee;
    uint64_t compute_mass;
    uint64_t transient_mass;
    uint64_t storage_mass;
    uint32_t request_hash; // Short display/debug fingerprint, not authorization.
    uint8_t review_hash[32]; // Domain-separated commitment to all reviewed fields.
  };

  // BLAKE2b-256 keyed transaction id over the signed transaction (the signature
  // script is excluded from the ID, per the reference implementation).
  KaspaError kaspa_transaction_id(const KaspaTransaction &transaction,
                                  uint8_t out_id[32]);

  // Sompi sighash. `sighash` selects which outputs/inputs are committed.
  KaspaError kaspa_sighash(const KaspaTransaction &transaction, size_t input_index,
                           KaspaSighash sighash, uint8_t out_digest[32]);

  // KIP-0009 masses. `compute_mass` covers size, script public keys and sigops;
  // `storage_mass` is the persistent UTXO-set cost.
  KaspaError kaspa_masses(const KaspaTransaction &transaction,
                          uint64_t *compute_mass, uint64_t *transient_mass,
                          uint64_t *storage_mass);

  // Parse the compact review payload accepted by the CLI. All integers are
  // little-endian and the layout is:
  //   u16 version, u64 lock_time, u8 payload_size + payload,
  //   u8 input_count, {txid[32], u32 index, u64 sequence, u64 value,
  //                    u16 script_version, u8 script_size + script,
  //                    u32 account_index, u8 change, u32 address_index,
  //                    u8 sigop_count} * input_count,
  //   u8 output_count, {u64 value, u16 script_version,
  //                     u8 script_size + script} * output_count.
  // The parser validates every bound and then calls kaspa_review().
  KaspaError kaspa_parse_review_payload(const uint8_t *data, size_t size,
                                        KaspaTransaction *transaction);

  // Recompute every derived field (totals, fee, masses, address rendering) and
  // apply the fee policy. Call after populating inputs/outputs.
  KaspaError kaspa_review(KaspaTransaction *transaction);

  // Revalidate the complete review, sign every input and serialize the P2P
  // protowire TransactionMessage. gRPC uses a different RpcTransaction schema;
  // the host must decode this message before calling SubmitTransaction.
  KaspaError kaspa_sign_transaction(const KaspaTransaction &transaction,
                                    const HdPrivateNode &master,
                                    uint8_t *out_transaction,
                                    size_t *in_out_size);

  // Serialize with caller-supplied signature scripts (64-byte Schnorr || hash
  // type per input). Exposed so the wire format can be pinned to the reference
  // encoder independent of key derivation.
  KaspaError kaspa_serialize_transaction(
      const KaspaTransaction &transaction,
      const uint8_t signature_scripts[kKaspaMaxInputs][kKaspaSignatureSize],
      uint8_t *out_transaction, size_t *in_out_size);

  // Both supported script classes use script version 0. Their address version
  // bytes (0 and 8) are only part of the checksummed address encoding.
  enum class KaspaScriptType : uint8_t { Unsupported, P2pk, P2sh };
  KaspaScriptType kaspa_script_type(uint16_t script_version, const uint8_t *script, uint8_t size);
  KaspaError kaspa_script_from_address(const char *prefix, const char *address,
                                       uint16_t *out_script_version, uint8_t *out_script,
                                       uint8_t *out_script_size);
  // Render a script public key back as a Kaspa address.
  KaspaError kaspa_address_from_script(const char *prefix, uint16_t script_version,
                                       const uint8_t *script, uint8_t script_size,
                                       char *out, size_t out_size);

  const char *kaspa_error_text(KaspaError error);
  void clear_kaspa_transaction(KaspaTransaction *transaction);
  bool run_kaspa_self_tests();

} // namespace hexwallet

#endif
