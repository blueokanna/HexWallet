#include "ZcashTransaction.h"

#include <mbedtls/ecdsa.h>
#include <string.h>

#include "Blake2b.h"
#include "SensitiveValue.h"
#include "WalletAltAddresses.h"
#include "WalletConfig.h"
#include "WalletSecurity.h"
#include "src/Secp256k1Sign.h"

namespace hexwallet
{
  namespace
  {

    constexpr uint32_t kSighashAll = 1;
    constexpr uint32_t kSighashNone = 2;
    constexpr uint32_t kSighashSingle = 3;
    constexpr uint32_t kSighashAnyoneCanPay = 0x80;
    constexpr uint32_t kSighashMask = 0x1f;
    constexpr size_t kMaxTransparentScriptSize = 10000;
    constexpr size_t kShieldedSpendSize = 384;
    constexpr size_t kShieldedOutputSize = 948;
    constexpr size_t kJoinSplitSize = 1698;
    constexpr size_t kP2pkhScriptSize = 25;
    constexpr size_t kP2shScriptSize = 23;
    constexpr uint8_t kZcashPayloadMagic[4] = {'Z', 'E', 'C', '4'};
    constexpr uint8_t kZcashPayloadMagicRedeem[4] = {'Z', 'E', 'C', '5'};

    // The admitted subset has single-byte counts, empty scriptSigs and no
    // shielded bundles. v4 has the larger fixed overhead (29 vs 25 bytes).
    static_assert(kZcashMaxInputs < 253 && kZcashMaxOutputs < 253 && kZcashMaxScriptSize < 253,
                  "Revisit CompactSize bounds for transparent transactions");
    constexpr size_t kReviewHeaderSize = 4 + 4 + 4;
    constexpr size_t kMaxUnsignedSize = 29 + kZcashMaxInputs * (36 + 1 + 4) +
                                        kZcashMaxOutputs * (8 + 1 + kZcashMaxScriptSize);
    constexpr size_t kMaxReviewSize = kReviewHeaderSize + kMaxUnsignedSize + 1 +
        kZcashMaxInputs * (8 + 1 + kZcashMaxScriptSize + 4 + 1 + 4 + 1 + kZcashMaxRedeemScriptSize);

    struct Cursor
    {
      const uint8_t *data;
      size_t size;
      size_t position;
    };

    struct Writer
    {
      uint8_t *data;
      size_t size;
      size_t position;
    };

    struct TxInputView
    {
      const uint8_t *prevout;
      const uint8_t *script_sig;
      size_t script_sig_size;
      uint32_t sequence;
    };

    struct TxOutputView
    {
      const uint8_t *script;
      size_t script_size;
      uint64_t value;
    };

    struct TxView
    {
      uint32_t version;
      uint32_t version_group_id;
      uint32_t lock_time;
      uint32_t expiry_height;
      int64_t value_balance;
      TxInputView inputs[kZcashMaxInputs];
      TxOutputView outputs[kZcashMaxOutputs];
      size_t input_count;
      size_t output_count;
      size_t shielded_spend_offset;
      size_t shielded_spend_count;
      size_t shielded_output_offset;
      size_t shielded_output_count;
      size_t joinsplit_offset;
      size_t joinsplit_count;
      const uint8_t *joinsplit_pubkey;
      const uint8_t *joinsplit_sig;
      const uint8_t *binding_sig;
    };

    bool add_u64(uint64_t left, uint64_t right, uint64_t *out)
    {
      if (out == nullptr || UINT64_MAX - left < right)
        return false;
      *out = left + right;
      return true;
    }

    bool read_bytes(Cursor *cursor, size_t count, const uint8_t **out)
    {
      if (cursor == nullptr || count > cursor->size - cursor->position)
        return false;
      if (out != nullptr)
        *out = cursor->data + cursor->position;
      cursor->position += count;
      return true;
    }

    bool read_u32(Cursor *cursor, uint32_t *out)
    {
      const uint8_t *bytes;
      if (!read_bytes(cursor, 4, &bytes))
        return false;
      *out = static_cast<uint32_t>(bytes[0]) |
             (static_cast<uint32_t>(bytes[1]) << 8) |
             (static_cast<uint32_t>(bytes[2]) << 16) |
             (static_cast<uint32_t>(bytes[3]) << 24);
      return true;
    }

    bool read_u64(Cursor *cursor, uint64_t *out)
    {
      const uint8_t *bytes;
      if (!read_bytes(cursor, 8, &bytes))
        return false;
      uint64_t value = 0;
      for (size_t index = 0; index < 8; ++index)
      {
        value |= static_cast<uint64_t>(bytes[index]) << (index * 8);
      }
      *out = value;
      return true;
    }

    ZcashError read_compact_size(Cursor *cursor, uint64_t *out)
    {
      const uint8_t *first;
      if (!read_bytes(cursor, 1, &first))
        return ZcashError::Truncated;
      if (*first < 0xfd)
      {
        *out = *first;
        return ZcashError::Ok;
      }
      const size_t length = *first == 0xfd ? 2 : (*first == 0xfe ? 4 : 8);
      const uint8_t *bytes;
      if (!read_bytes(cursor, length, &bytes))
        return ZcashError::Truncated;
      uint64_t value = 0;
      for (size_t index = 0; index < length; ++index)
      {
        value |= static_cast<uint64_t>(bytes[index]) << (index * 8);
      }
      if ((length == 2 && value < 0xfd) || (length == 4 && value <= 0xffff) ||
          (length == 8 && value <= 0xffffffffULL))
      {
        return ZcashError::NonCanonical;
      }
      *out = value;
      return ZcashError::Ok;
    }

    bool write_bytes(Writer *writer, const void *data, size_t count)
    {
      if (writer == nullptr || count > writer->size - writer->position)
        return false;
      if (count != 0)
        memcpy(writer->data + writer->position, data, count);
      writer->position += count;
      return true;
    }

    bool write_u32(Writer *writer, uint32_t value)
    {
      uint8_t bytes[4] = {static_cast<uint8_t>(value),
                          static_cast<uint8_t>(value >> 8),
                          static_cast<uint8_t>(value >> 16),
                          static_cast<uint8_t>(value >> 24)};
      return write_bytes(writer, bytes, sizeof(bytes));
    }

    bool write_u64(Writer *writer, uint64_t value)
    {
      uint8_t bytes[8];
      for (size_t index = 0; index < sizeof(bytes); ++index)
      {
        bytes[index] = static_cast<uint8_t>(value >> (index * 8));
      }
      return write_bytes(writer, bytes, sizeof(bytes));
    }

    bool write_compact_size(Writer *writer, uint64_t value)
    {
      if (value < 0xfd)
      {
        const uint8_t byte = static_cast<uint8_t>(value);
        return write_bytes(writer, &byte, 1);
      }
      if (value <= 0xffff)
      {
        const uint8_t bytes[3] = {0xfd, static_cast<uint8_t>(value),
                                  static_cast<uint8_t>(value >> 8)};
        return write_bytes(writer, bytes, sizeof(bytes));
      }
      if (value <= 0xffffffffULL)
      {
        const uint8_t prefix = 0xfe;
        return write_bytes(writer, &prefix, 1) &&
               write_u32(writer, static_cast<uint32_t>(value));
      }
      const uint8_t prefix = 0xff;
      return write_bytes(writer, &prefix, 1) && write_u64(writer, value);
    }

    bool output_address(const ZcashChainParams &chain, const ZcashOutput &output,
                        char (&address)[kAddressTextSize])
    {
      return address_zcash_transparent_from_script(
                 chain.p2pkh_version, chain.p2sh_version, output.script,
                 output.script_size, address, sizeof(address)) == WalletError::Ok;
    }

    bool p2pkh_script(const uint8_t *script, size_t script_size)
    {
      return script != nullptr && script_size == kP2pkhScriptSize &&
             script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
             script[23] == 0x88 && script[24] == 0xac;
    }

    bool p2sh_script(const uint8_t *script, size_t script_size)
    {
      return script != nullptr && script_size == kP2shScriptSize &&
             script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87;
    }

    // The only redeem form this device can prove it owns and can satisfy:
    // a single compressed public key followed by OP_CHECKSIG.
    bool p2pk_redeem_script(const uint8_t *script, size_t script_size)
    {
      return script != nullptr && script_size == kZcashMaxRedeemScriptSize &&
             script[0] == kCompressedPublicKeySize && script[34] == 0xac &&
             (script[1] == 0x02 || script[1] == 0x03);
    }

    ZcashError parse_transaction(const uint8_t *data, size_t size, TxView *view,
                                 bool allow_script_sig, uint32_t v5_branch = 0)
    {
      if (data == nullptr || view == nullptr || size == 0)
      {
        return ZcashError::InvalidArgument;
      }
      memset(view, 0, sizeof(*view));
      Cursor cursor = {data, size, 0};
      if (!read_u32(&cursor, &view->version) ||
          !read_u32(&cursor, &view->version_group_id))
      {
        return ZcashError::Truncated;
      }
      if (view->version != (v5_branch ? kZcashV5Version : kZcashV4Version) ||
          view->version_group_id != (v5_branch ? kZcashV5VersionGroupId : kZcashSaplingVersionGroupId))
      {
        return ZcashError::Unsupported;
      }
      if (v5_branch)
      {
        uint32_t branch;
        if (!read_u32(&cursor, &branch) || !read_u32(&cursor, &view->lock_time) ||
            !read_u32(&cursor, &view->expiry_height)) return ZcashError::Truncated;
        if (branch != v5_branch || view->expiry_height >= 500000000UL) return ZcashError::Unsupported;
      }
      uint64_t input_count;
      ZcashError result = read_compact_size(&cursor, &input_count);
      if (result != ZcashError::Ok)
        return result;
      if (input_count > kZcashMaxInputs)
        return ZcashError::TooLarge;
      view->input_count = static_cast<size_t>(input_count);
      for (size_t index = 0; index < view->input_count; ++index)
      {
        TxInputView &input = view->inputs[index];
        if (!read_bytes(&cursor, 36, &input.prevout))
          return ZcashError::Truncated;
        uint64_t script_size;
        result = read_compact_size(&cursor, &script_size);
        if (result != ZcashError::Ok)
          return result;
        if (script_size > kMaxTransparentScriptSize)
          return ZcashError::TooLarge;
        if (!read_bytes(&cursor, static_cast<size_t>(script_size),
                        &input.script_sig))
        {
          return ZcashError::Truncated;
        }
        input.script_sig_size = static_cast<size_t>(script_size);
        if (!allow_script_sig && input.script_sig_size != 0)
        {
          return ZcashError::Unsupported;
        }
        if (!read_u32(&cursor, &input.sequence))
          return ZcashError::Truncated;
      }
      uint64_t output_count;
      result = read_compact_size(&cursor, &output_count);
      if (result != ZcashError::Ok)
        return result;
      if (output_count > kZcashMaxOutputs)
        return ZcashError::TooLarge;
      view->output_count = static_cast<size_t>(output_count);
      for (size_t index = 0; index < view->output_count; ++index)
      {
        TxOutputView &output = view->outputs[index];
        if (!read_u64(&cursor, &output.value))
          return ZcashError::Truncated;
        if (output.value > kZcashTransparentParseMaxZats)
          return ZcashError::InvalidAmount;
        uint64_t script_size;
        result = read_compact_size(&cursor, &script_size);
        if (result != ZcashError::Ok)
          return result;
        if (script_size > kMaxTransparentScriptSize)
          return ZcashError::TooLarge;
        if (!read_bytes(&cursor, static_cast<size_t>(script_size), &output.script))
        {
          return ZcashError::Truncated;
        }
        output.script_size = static_cast<size_t>(script_size);
      }
      if (v5_branch)
      {
        // ZIP 225 orders the Sapling spend, Sapling output and Orchard action
        // counts after vout. Any non-empty bundle is outside this signer.
        for (unsigned i = 0; i < 3; ++i)
        {
          uint64_t count;
          result = read_compact_size(&cursor, &count);
          if (result != ZcashError::Ok) return result;
          if (count) return ZcashError::Unsupported;
        }
        return cursor.position == size ? ZcashError::Ok : ZcashError::NonCanonical;
      }
      if (!read_u32(&cursor, &view->lock_time) ||
          !read_u32(&cursor, &view->expiry_height))
      {
        return ZcashError::Truncated;
      }
      if (view->expiry_height >= 500000000UL)
        return ZcashError::Unsupported;
      uint64_t value_balance;
      if (!read_u64(&cursor, &value_balance))
        return ZcashError::Truncated;
      view->value_balance = static_cast<int64_t>(value_balance);
      uint64_t shielded_spends;
      result = read_compact_size(&cursor, &shielded_spends);
      if (result != ZcashError::Ok)
        return result;
      if (shielded_spends > (cursor.size - cursor.position) / kShieldedSpendSize)
      {
        return ZcashError::Truncated;
      }
      view->shielded_spend_offset = cursor.position;
      view->shielded_spend_count = static_cast<size_t>(shielded_spends);
      cursor.position += view->shielded_spend_count * kShieldedSpendSize;
      uint64_t shielded_outputs;
      result = read_compact_size(&cursor, &shielded_outputs);
      if (result != ZcashError::Ok)
        return result;
      if (shielded_outputs > (cursor.size - cursor.position) / kShieldedOutputSize)
      {
        return ZcashError::Truncated;
      }
      view->shielded_output_offset = cursor.position;
      view->shielded_output_count = static_cast<size_t>(shielded_outputs);
      cursor.position += view->shielded_output_count * kShieldedOutputSize;
      uint64_t joinsplits;
      result = read_compact_size(&cursor, &joinsplits);
      if (result != ZcashError::Ok)
        return result;
      if (joinsplits > (cursor.size - cursor.position) / kJoinSplitSize)
      {
        return ZcashError::Truncated;
      }
      view->joinsplit_offset = cursor.position;
      view->joinsplit_count = static_cast<size_t>(joinsplits);
      cursor.position += view->joinsplit_count * kJoinSplitSize;
      if (view->joinsplit_count > 0)
      {
        if (!read_bytes(&cursor, 32, &view->joinsplit_pubkey) ||
            !read_bytes(&cursor, 64, &view->joinsplit_sig))
        {
          return ZcashError::Truncated;
        }
      }
      if (view->shielded_spend_count > 0 || view->shielded_output_count > 0)
      {
        if (!read_bytes(&cursor, 64, &view->binding_sig))
        {
          return ZcashError::Truncated;
        }
      }
      return cursor.position == cursor.size ? ZcashError::Ok
                                            : ZcashError::NonCanonical;
    }

    ZcashError hash_prevouts(const TxView &view, uint8_t out[kSha256Size])
    {
      Blake2bState state;
      if (!blake2b_init_personal(
              &state, kSha256Size,
              reinterpret_cast<const uint8_t *>(view.version == kZcashV5Version ? "ZTxIdPrevoutHash" : "ZcashPrevoutHash")))
      {
        return ZcashError::CryptoFailure;
      }
      for (size_t index = 0; index < view.input_count; ++index)
      {
        blake2b_update(&state, view.inputs[index].prevout, 36);
      }
      return blake2b_final(&state, out) ? ZcashError::Ok
                                        : ZcashError::CryptoFailure;
    }

    ZcashError hash_sequence(const TxView &view, uint8_t out[kSha256Size])
    {
      Blake2bState state;
      if (!blake2b_init_personal(
              &state, kSha256Size,
              reinterpret_cast<const uint8_t *>(view.version == kZcashV5Version ? "ZTxIdSequencHash" : "ZcashSequencHash")))
      {
        return ZcashError::CryptoFailure;
      }
      for (size_t index = 0; index < view.input_count; ++index)
      {
        uint8_t sequence[4] = {
            static_cast<uint8_t>(view.inputs[index].sequence),
            static_cast<uint8_t>(view.inputs[index].sequence >> 8),
            static_cast<uint8_t>(view.inputs[index].sequence >> 16),
            static_cast<uint8_t>(view.inputs[index].sequence >> 24)};
        blake2b_update(&state, sequence, sizeof(sequence));
      }
      return blake2b_final(&state, out) ? ZcashError::Ok
                                        : ZcashError::CryptoFailure;
    }

    void hash_output(Blake2bState *state, const TxOutputView &output)
    {
      uint8_t value[8];
      for (size_t index = 0; index < sizeof(value); ++index)
      {
        value[index] = static_cast<uint8_t>(output.value >> (index * 8));
      }
      uint8_t size[9];
      size_t size_length;
      const uint64_t script_size = output.script_size;
      if (script_size < 0xfd)
      {
        size[0] = static_cast<uint8_t>(script_size);
        size_length = 1;
      }
      else if (script_size <= 0xffff)
      {
        size[0] = 0xfd;
        size[1] = static_cast<uint8_t>(script_size);
        size[2] = static_cast<uint8_t>(script_size >> 8);
        size_length = 3;
      }
      else if (script_size <= 0xffffffffULL)
      {
        size[0] = 0xfe;
        for (size_t index = 0; index < 4; ++index)
        {
          size[1 + index] = static_cast<uint8_t>(script_size >> (index * 8));
        }
        size_length = 5;
      }
      else
      {
        size[0] = 0xff;
        for (size_t index = 0; index < 8; ++index)
        {
          size[1 + index] = static_cast<uint8_t>(script_size >> (index * 8));
        }
        size_length = 9;
      }
      blake2b_update(state, value, sizeof(value));
      blake2b_update(state, size, size_length);
      blake2b_update(state, output.script, output.script_size);
    }

    ZcashError hash_outputs(const TxView &view, const TxOutputView *single,
                            uint8_t out[kSha256Size])
    {
      Blake2bState state;
      if (!blake2b_init_personal(
              &state, kSha256Size,
              reinterpret_cast<const uint8_t *>(view.version == kZcashV5Version ? "ZTxIdOutputsHash" : "ZcashOutputsHash")))
      {
        return ZcashError::CryptoFailure;
      }
      if (single != nullptr)
      {
        hash_output(&state, *single);
      }
      else
      {
        for (size_t index = 0; index < view.output_count; ++index)
        {
          hash_output(&state, view.outputs[index]);
        }
      }
      return blake2b_final(&state, out) ? ZcashError::Ok
                                        : ZcashError::CryptoFailure;
    }

    bool zip244_hash(const char (&domain)[17], const uint8_t *bytes, size_t size, uint8_t out[32])
    {
      Blake2bState state;
      if (!blake2b_init_personal(&state, 32, reinterpret_cast<const uint8_t *>(domain))) return false;
      if (size) blake2b_update(&state, bytes, size);
      return blake2b_final(&state, out);
    }

    // ZIP 244 uses the same header, empty shielded digests and branch domain
    // for the transaction ID and the signature digest.
    bool zip244_digest(const uint8_t *header, const uint8_t *transparent, size_t size, uint8_t out[32])
    {
      uint8_t root[4][32];
      char domain[17] = "ZcashTxHash_";
      memcpy(domain + 12, header + 8, 4);
      return zip244_hash("ZTxIdHeadersHash", header, 20, root[0]) &&
             zip244_hash("ZTxIdTranspaHash", transparent, size, root[1]) &&
             zip244_hash("ZTxIdSaplingHash", nullptr, 0, root[2]) &&
             zip244_hash("ZTxIdOrchardHash", nullptr, 0, root[3]) &&
             zip244_hash(domain, reinterpret_cast<const uint8_t *>(&root), sizeof(root), out);
    }

    // ZIP 244 S.2, transparent-only SIGHASH_ALL. The view is the serialization
    // of this validated request. P2SH commits to the prevout scriptPubKey.
    ZcashError zip244_sighash(const ZcashSigningRequest &request, const uint8_t *wire,
                              size_t size, size_t index, uint8_t out[32])
    {
      TxView view;
      const ZcashError parsed = parse_transaction(wire, size, &view, true, request.chain.branch_id);
      if (parsed != ZcashError::Ok) return parsed;
      if (index >= view.input_count || view.input_count != request.input_count) return ZcashError::InvalidArgument;
      uint8_t amounts[kZcashMaxInputs * 8];
      uint8_t scripts[kZcashMaxInputs * (1 + kZcashMaxScriptSize)];
      Writer values{amounts, sizeof(amounts), 0}, prev_scripts{scripts, sizeof(scripts), 0};
      for (size_t i = 0; i < request.input_count; ++i)
      {
        const ZcashInput &input = request.inputs[i];
        if (input.script_size > sizeof(input.script) || !write_u64(&values, input.value) ||
            !write_compact_size(&prev_scripts, input.script_size) ||
            !write_bytes(&prev_scripts, input.script, input.script_size)) return ZcashError::InvalidArgument;
      }
      const ZcashInput &input = request.inputs[index];
      uint8_t txin[36 + 8 + 1 + kZcashMaxScriptSize + 4];
      Writer one{txin, sizeof(txin), 0};
      if (!write_bytes(&one, view.inputs[index].prevout, 36) || !write_u64(&one, input.value) ||
          !write_compact_size(&one, input.script_size) || !write_bytes(&one, input.script, input.script_size) ||
          !write_u32(&one, view.inputs[index].sequence)) return ZcashError::InvalidArgument;

      struct { uint8_t type, prevouts[32], amounts[32], scripts[32], sequences[32], outputs[32], input[32]; }
          transparent{static_cast<uint8_t>(kSighashAll)};
      static_assert(sizeof(transparent) == 1 + 6 * 32, "ZIP 244 transparent signing preimage");
      if (hash_prevouts(view, transparent.prevouts) != ZcashError::Ok ||
          !zip244_hash("ZTxTrAmountsHash", amounts, values.position, transparent.amounts) ||
          !zip244_hash("ZTxTrScriptsHash", scripts, prev_scripts.position, transparent.scripts) ||
          hash_sequence(view, transparent.sequences) != ZcashError::Ok ||
          hash_outputs(view, nullptr, transparent.outputs) != ZcashError::Ok ||
          !zip244_hash("Zcash___TxInHash", txin, one.position, transparent.input) ||
          !zip244_digest(wire, reinterpret_cast<const uint8_t *>(&transparent), sizeof(transparent), out))
        return ZcashError::CryptoFailure;
      return ZcashError::Ok;
    }

    bool verify_digest(const uint8_t public_key[kCompressedPublicKeySize],
                       const uint8_t digest[kSha256Size], const uint8_t *der,
                       size_t der_size)
    {
      mbedtls_ecp_group group;
      mbedtls_ecp_point point;
      mbedtls_mpi r;
      mbedtls_mpi s;
      mbedtls_ecp_group_init(&group);
      mbedtls_ecp_point_init(&point);
      mbedtls_mpi_init(&r);
      mbedtls_mpi_init(&s);
      int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256K1);
      if (result == 0)
      {
        result = mbedtls_ecp_point_read_binary(&group, &point, public_key,
                                               kCompressedPublicKeySize);
      }
      if (result == 0)
        result = mbedtls_ecp_check_pubkey(&group, &point);
      if (result == 0 && der_size > 6 && der[0] == 0x30 &&
          der[1] == der_size - 2 && der[2] == 0x02)
      {
        const size_t r_size = der[3];
        if (r_size != 0 && 4 + r_size + 2 <= der_size &&
            der[4 + r_size] == 0x02)
        {
          const size_t s_size = der[5 + r_size];
          if (s_size != 0 && 6 + r_size + s_size == der_size)
          {
            result = mbedtls_mpi_read_binary(&r, der + 4, r_size);
            if (result == 0)
            {
              result = mbedtls_mpi_read_binary(&s, der + 6 + r_size, s_size);
            }
            if (result == 0)
            {
              result = mbedtls_ecdsa_verify(&group, digest, kSha256Size, &point,
                                            &r, &s);
            }
          }
          else
          {
            result = -1;
          }
        }
        else
        {
          result = -1;
        }
      }
      else
      {
        result = -1;
      }
      mbedtls_mpi_free(&s);
      mbedtls_mpi_free(&r);
      mbedtls_ecp_point_free(&point);
      mbedtls_ecp_group_free(&group);
      return result == 0;
    }

    ZcashError serialize_request(
        const ZcashSigningRequest &request,
        const uint8_t signatures[kZcashMaxInputs][kZcashMaxScriptSigSize],
        const uint8_t signature_sizes[kZcashMaxInputs],
        const uint8_t public_keys[kZcashMaxInputs][kCompressedPublicKeySize],
        uint8_t *out_transaction, size_t *in_out_size)
    {
      if (out_transaction == nullptr || in_out_size == nullptr ||
          request.input_count == 0 || request.input_count > kZcashMaxInputs ||
          request.output_count == 0 || request.output_count > kZcashMaxOutputs)
      {
        return ZcashError::InvalidArgument;
      }
      Writer writer = {out_transaction, *in_out_size, 0};
      const bool v5 = request.version == kZcashV5Version;
      bool ok = write_u32(&writer, request.version) && write_u32(&writer, request.version_group_id);
      if (v5) ok = ok && write_u32(&writer, request.chain.branch_id) &&
                   write_u32(&writer, request.lock_time) && write_u32(&writer, request.expiry_height);
      ok = ok && write_compact_size(&writer, request.input_count);
      for (size_t index = 0; ok && index < request.input_count; ++index)
      {
        const ZcashInput &input = request.inputs[index];
        ok = write_bytes(&writer, input.previous_txid, 32) &&
             write_u32(&writer, input.previous_index);
        if (!ok)
          break;
        if (signatures == nullptr)
        {
          ok = write_compact_size(&writer, 0);
        }
        else
        {
          const bool redeem_input = input.redeem_size != 0;
          const size_t pushed_size =
              redeem_input ? input.redeem_size : kCompressedPublicKeySize;
          const uint8_t *pushed = redeem_input ? input.redeem : public_keys[index];
          const size_t script_size =
              1 + signature_sizes[index] + 1 + pushed_size;
          ok = write_compact_size(&writer, script_size) &&
               write_compact_size(&writer, signature_sizes[index]) &&
               write_bytes(&writer, signatures[index], signature_sizes[index]) &&
               write_compact_size(&writer, pushed_size) &&
               write_bytes(&writer, pushed, pushed_size);
        }
        ok = ok && write_u32(&writer, input.sequence);
      }
      ok = ok && write_compact_size(&writer, request.output_count);
      for (size_t index = 0; ok && index < request.output_count; ++index)
      {
        const ZcashOutput &output = request.outputs[index];
        ok = output.script_size <= sizeof(output.script) && write_u64(&writer, output.value) &&
             write_compact_size(&writer, output.script_size) &&
             write_bytes(&writer, output.script, output.script_size);
      }
      if (!v5) ok = ok && write_u32(&writer, request.lock_time) &&
           write_u32(&writer, request.expiry_height) &&
            write_u64(&writer, static_cast<uint64_t>(request.value_balance));
      ok = ok && write_compact_size(&writer, 0) && write_compact_size(&writer, 0) &&
           write_compact_size(&writer, 0);
      if (!ok)
        return ZcashError::BufferTooSmall;
      *in_out_size = writer.position;
      return ZcashError::Ok;
    }

    // Reconstruct the exact bytes hashed by zcash_parse_review_payload. This
    // catches changes that leave totals and displayed addresses unchanged.
    ZcashError serialize_review(const ZcashSigningRequest &request,
                                uint8_t (&payload)[kMaxReviewSize],
                                size_t &wire_size, size_t &payload_size)
    {
      wire_size = kMaxUnsignedSize;
      const ZcashError result = serialize_request(request, nullptr, nullptr, nullptr,
                                                  payload + kReviewHeaderSize, &wire_size);
      if (result != ZcashError::Ok) return result;
      Writer writer{payload, sizeof(payload), 0};
      const auto *magic = request.has_redeem_field ? kZcashPayloadMagicRedeem : kZcashPayloadMagic;
      if (!write_bytes(&writer, magic, sizeof(kZcashPayloadMagic)) ||
          !write_u32(&writer, request.chain.branch_id) ||
          !write_u32(&writer, static_cast<uint32_t>(wire_size)))
        return ZcashError::BufferTooSmall;
      writer.position += wire_size;
      if (!write_bytes(&writer, &request.input_count, 1)) return ZcashError::BufferTooSmall;
      for (size_t index = 0; index < request.input_count; ++index)
      {
        const ZcashInput &input = request.inputs[index];
        if (input.script_size > sizeof(input.script) || input.redeem_size > sizeof(input.redeem) ||
            (!request.has_redeem_field && input.redeem_size))
          return ZcashError::NonCanonical;
        if (!write_u64(&writer, input.value) || !write_bytes(&writer, &input.script_size, 1) ||
            !write_bytes(&writer, input.script, input.script_size) || !write_u32(&writer, input.account) ||
            !write_bytes(&writer, &input.change, 1) || !write_u32(&writer, input.address_index) ||
            (request.has_redeem_field && (!write_bytes(&writer, &input.redeem_size, 1) ||
                                          !write_bytes(&writer, input.redeem, input.redeem_size))))
          return ZcashError::BufferTooSmall;
      }
      payload_size = writer.position;
      return ZcashError::Ok;
    }

    bool derive_and_verify_key(const HdPrivateNode &master,
                               const ZcashInput &input, uint32_t coin_type,
                               uint8_t out_private[kPrivateKeySize],
                               uint8_t out_public[kCompressedPublicKeySize])
    {
      if (coin_type >= kHardenedOffset || input.account >= kHardenedOffset ||
          !zcash_transparent_change_valid(input.change) || input.address_index >= kHardenedOffset)
      {
        return false;
      }
      const uint32_t path[5] = {
          44U | kHardenedOffset,
          coin_type | kHardenedOffset,
          input.account | kHardenedOffset,
          input.change,
          input.address_index};
      HdPrivateNode current = master;
      for (size_t depth = 0; depth < 5; ++depth)
      {
        SensitiveValue<HdPrivateNode> next;
        const WalletError result = hd_private_derive(&current, path[depth], &next.get());
        secure_zero(&current, sizeof(current));
        if (result != WalletError::Ok)
          return false;
        current = next.get();
      }
      uint8_t hash[kRipemd160Size];
      const bool public_ok =
          public_key_from_private(current.private_key, out_public) == WalletError::Ok &&
          crypto_hash160(out_public, kCompressedPublicKeySize, hash);
      bool script_ok = false;
      if (public_ok && p2pkh_script(input.script, input.script_size))
      {
        script_ok = crypto_constant_time_equal(hash, input.script + 3,
                                               kRipemd160Size);
      }
      else if (public_ok && p2sh_script(input.script, input.script_size))
      {
        script_ok =
            zcash_p2sh_redeem_commits(input.script, input.script_size,
                                      input.redeem, input.redeem_size) &&
            crypto_constant_time_equal(input.redeem + 1, out_public,
                                       kCompressedPublicKeySize);
      }
      if (script_ok) memcpy(out_private, current.private_key, kPrivateKeySize);
      secure_zero(&current, sizeof(current));
      secure_zero(hash, sizeof(hash));
      return script_ok;
    }

    uint32_t estimated_vbytes(const ZcashSigningRequest &request)
    {
      // version+group, vin count, vout count, lock, expiry, valueBalance and
      // the three zero component counts.
      uint64_t size = request.version == kZcashV5Version ? 25 : 29;
      for (size_t index = 0; index < request.input_count; ++index)
      {
        // prevout + scriptSig length + push(sig) + push(pubkey|redeem) +
        // sequence. The worst-case DER signature is what the fee policy must
        // reserve, so a t3 input is costed with its real redeem size.
        const size_t pushed = request.inputs[index].redeem_size != 0
                                  ? request.inputs[index].redeem_size
                                  : kCompressedPublicKeySize;
        size += 36 + 1 + (1 + kZcashMaxSignatureSize) + 1 + pushed + 4;
      }
      size += static_cast<uint64_t>(request.output_count) * 34;
      return size > UINT32_MAX ? 0 : static_cast<uint32_t>(size);
    }

    const ZcashNetworkPolicy *validated_chain(const ZcashChainParams &chain, bool *v5)
    {
      const NetworkProfile *network = find_network_profile(chain.network_id);
      const ZcashNetworkPolicy *policy = find_zcash_network_policy(chain.network_id);
      const NetworkSigningPolicy *signing = find_network_signing_policy(chain.network_id);
      if (!network || !policy || !signing || network->encoding != AddressEncoding::ZcashTransparent ||
          network->derivation != DerivationStyle::Bip44 || network->bip_purpose != 44 ||
          policy->branch_id != chain.branch_id || network->derivation_coin_type != chain.derivation_coin_type ||
          network->alt_p2pkh_version != chain.p2pkh_version || network->alt_p2sh_version != chain.p2sh_version ||
          (signing->family != SighashFamily::ZcashZip244 && signing->family != SighashFamily::ZcashZip243)) return nullptr;
      *v5 = signing->family == SighashFamily::ZcashZip244;
      return policy;
    }

    bool coinbase_prevout(const ZcashInput &input)
    {
      static constexpr uint8_t zero_hash[32] = {};
      return input.previous_index == UINT32_MAX && !memcmp(input.previous_txid, zero_hash, sizeof(zero_hash));
    }

    bool decode_hex(const char *text, uint8_t *out, size_t capacity,
                    size_t *out_size)
    {
      if (text == nullptr || out == nullptr || out_size == nullptr)
        return false;
      const size_t length = strlen(text);
      if (length == 0 || (length & 1U) != 0 || length / 2 > capacity)
        return false;
      *out_size = length / 2;
      for (size_t index = 0; index < *out_size; ++index)
      {
        const char high = text[index * 2];
        const char low = text[index * 2 + 1];
        uint8_t high_value;
        uint8_t low_value;
        if (high >= '0' && high <= '9')
          high_value = static_cast<uint8_t>(high - '0');
        else if (high >= 'a' && high <= 'f')
          high_value = static_cast<uint8_t>(high - 'a' + 10);
        else if (high >= 'A' && high <= 'F')
          high_value = static_cast<uint8_t>(high - 'A' + 10);
        else
          return false;
        if (low >= '0' && low <= '9')
          low_value = static_cast<uint8_t>(low - '0');
        else if (low >= 'a' && low <= 'f')
          low_value = static_cast<uint8_t>(low - 'a' + 10);
        else if (low >= 'A' && low <= 'F')
          low_value = static_cast<uint8_t>(low - 'A' + 10);
        else
          return false;
        out[index] = static_cast<uint8_t>((high_value << 4) | low_value);
      }
      return true;
    }

#include "src/generated/ZcashZip243VectorsTest.inc"

  } // namespace

  bool zcash_v5_txid(const uint8_t *wire, size_t size, uint32_t branch, uint8_t out[kSha256Size])
  {
    TxView view;
    if (!out || !branch || parse_transaction(wire, size, &view, true, branch) != ZcashError::Ok ||
        !view.input_count || !view.output_count) return false;
    uint8_t parts[3][32];
    return hash_prevouts(view, parts[0]) == ZcashError::Ok &&
           hash_sequence(view, parts[1]) == ZcashError::Ok &&
           hash_outputs(view, nullptr, parts[2]) == ZcashError::Ok &&
           zip244_digest(wire, reinterpret_cast<const uint8_t *>(&parts), sizeof(parts), out);
  }

  ZcashError zcash_zip243_sighash_v4(const uint8_t *transaction,
                                     size_t transaction_size,
                                     const uint8_t *script_code,
                                     size_t script_code_size,
                                     int32_t input_index, uint32_t hash_type,
                                     uint64_t amount, uint32_t branch_id,
                                     uint8_t out_digest[kSha256Size])
  {
    if (transaction == nullptr || out_digest == nullptr ||
        (script_code == nullptr && script_code_size != 0) ||
        script_code_size > kMaxTransparentScriptSize)
    {
      return ZcashError::InvalidArgument;
    }
    const uint32_t base_type = hash_type & kSighashMask;
    const bool anyone_can_pay = (hash_type & kSighashAnyoneCanPay) != 0;
    if ((hash_type & ~(kSighashMask | kSighashAnyoneCanPay)) != 0 ||
        (base_type != kSighashAll && base_type != kSighashNone &&
         base_type != kSighashSingle))
    {
      return ZcashError::Unsupported;
    }
    TxView view;
    ZcashError result = parse_transaction(transaction, transaction_size, &view,
                                             true);
    if (result != ZcashError::Ok)
      return result;
    if (input_index < -1 ||
        (input_index >= 0 &&
         static_cast<size_t>(input_index) >= view.input_count))
    {
      return ZcashError::InvalidArgument;
    }
    uint8_t hash_prevouts_value[kSha256Size] = {};
    uint8_t hash_sequence_value[kSha256Size] = {};
    uint8_t hash_outputs_value[kSha256Size] = {};
    uint8_t hash_joinsplits_value[kSha256Size] = {};
    uint8_t hash_shielded_spends_value[kSha256Size] = {};
    uint8_t hash_shielded_outputs_value[kSha256Size] = {};
    if (!anyone_can_pay)
    {
      result = hash_prevouts(view, hash_prevouts_value);
      if (result != ZcashError::Ok)
        return result;
    }
    if (!anyone_can_pay && base_type != kSighashSingle &&
        base_type != kSighashNone)
    {
      result = hash_sequence(view, hash_sequence_value);
      if (result != ZcashError::Ok)
        return result;
    }
    if (base_type != kSighashSingle && base_type != kSighashNone)
    {
      result = hash_outputs(view, nullptr, hash_outputs_value);
      if (result != ZcashError::Ok)
        return result;
    }
    else if (base_type == kSighashSingle && input_index >= 0 &&
             static_cast<size_t>(input_index) < view.output_count)
    {
      result = hash_outputs(view, &view.outputs[input_index],
                            hash_outputs_value);
      if (result != ZcashError::Ok)
        return result;
    }
    if (view.joinsplit_count > 0)
    {
      Blake2bState state;
      if (!blake2b_init_personal(
              &state, kSha256Size,
              reinterpret_cast<const uint8_t *>("ZcashJSplitsHash")))
      {
        return ZcashError::CryptoFailure;
      }
      blake2b_update(&state, transaction + view.joinsplit_offset,
                     view.joinsplit_count * kJoinSplitSize);
      blake2b_update(&state, view.joinsplit_pubkey, 32);
      if (!blake2b_final(&state, hash_joinsplits_value))
      {
        return ZcashError::CryptoFailure;
      }
    }
    if (view.shielded_spend_count > 0)
    {
      Blake2bState state;
      if (!blake2b_init_personal(
              &state, kSha256Size,
              reinterpret_cast<const uint8_t *>("ZcashSSpendsHash")))
      {
        return ZcashError::CryptoFailure;
      }
      for (size_t index = 0; index < view.shielded_spend_count; ++index)
      {
        blake2b_update(&state,
                       transaction + view.shielded_spend_offset +
                           index * kShieldedSpendSize,
                       kShieldedSpendSize - 64);
      }
      if (!blake2b_final(&state, hash_shielded_spends_value))
      {
        return ZcashError::CryptoFailure;
      }
    }
    if (view.shielded_output_count > 0)
    {
      Blake2bState state;
      if (!blake2b_init_personal(
              &state, kSha256Size,
              reinterpret_cast<const uint8_t *>("ZcashSOutputHash")))
      {
        return ZcashError::CryptoFailure;
      }
      blake2b_update(&state, transaction + view.shielded_output_offset,
                     view.shielded_output_count * kShieldedOutputSize);
      if (!blake2b_final(&state, hash_shielded_outputs_value))
      {
        return ZcashError::CryptoFailure;
      }
    }
    uint8_t personal[16] = {};
    memcpy(personal, "ZcashSigHash", 12);
    personal[12] = static_cast<uint8_t>(branch_id);
    personal[13] = static_cast<uint8_t>(branch_id >> 8);
    personal[14] = static_cast<uint8_t>(branch_id >> 16);
    personal[15] = static_cast<uint8_t>(branch_id >> 24);
    Blake2bState sighash;
    if (!blake2b_init_personal(&sighash, kSha256Size, personal))
    {
      return ZcashError::CryptoFailure;
    }
    uint8_t bytes[8];
    for (size_t index = 0; index < 4; ++index)
    {
      bytes[index] = static_cast<uint8_t>(view.version >> (index * 8));
    }
    blake2b_update(&sighash, bytes, 4);
    for (size_t index = 0; index < 4; ++index)
    {
      bytes[index] = static_cast<uint8_t>(view.version_group_id >> (index * 8));
    }
    blake2b_update(&sighash, bytes, 4);
    blake2b_update(&sighash, hash_prevouts_value, sizeof(hash_prevouts_value));
    blake2b_update(&sighash, hash_sequence_value, sizeof(hash_sequence_value));
    blake2b_update(&sighash, hash_outputs_value, sizeof(hash_outputs_value));
    blake2b_update(&sighash, hash_joinsplits_value,
                   sizeof(hash_joinsplits_value));
    blake2b_update(&sighash, hash_shielded_spends_value,
                   sizeof(hash_shielded_spends_value));
    blake2b_update(&sighash, hash_shielded_outputs_value,
                   sizeof(hash_shielded_outputs_value));
    for (size_t index = 0; index < 4; ++index)
    {
      bytes[index] = static_cast<uint8_t>(view.lock_time >> (index * 8));
    }
    blake2b_update(&sighash, bytes, 4);
    for (size_t index = 0; index < 4; ++index)
    {
      bytes[index] = static_cast<uint8_t>(view.expiry_height >> (index * 8));
    }
    blake2b_update(&sighash, bytes, 4);
    const uint64_t value_balance = static_cast<uint64_t>(view.value_balance);
    for (size_t index = 0; index < 8; ++index)
    {
      bytes[index] = static_cast<uint8_t>(value_balance >> (index * 8));
    }
    blake2b_update(&sighash, bytes, 8);
    for (size_t index = 0; index < 4; ++index)
    {
      bytes[index] = static_cast<uint8_t>(hash_type >> (index * 8));
    }
    blake2b_update(&sighash, bytes, 4);
    if (input_index >= 0)
    {
      const TxInputView &input = view.inputs[input_index];
      blake2b_update(&sighash, input.prevout, 36);
      if (script_code_size < 0xfd)
      {
        const uint8_t size_byte = static_cast<uint8_t>(script_code_size);
        blake2b_update(&sighash, &size_byte, 1);
      }
      else
      {
        uint8_t size_bytes[3] = {0xfd, static_cast<uint8_t>(script_code_size),
                                 static_cast<uint8_t>(script_code_size >> 8)};
        blake2b_update(&sighash, size_bytes, sizeof(size_bytes));
      }
      blake2b_update(&sighash, script_code, script_code_size);
      for (size_t index = 0; index < 8; ++index)
      {
        bytes[index] = static_cast<uint8_t>(amount >> (index * 8));
      }
      blake2b_update(&sighash, bytes, 8);
      for (size_t index = 0; index < 4; ++index)
      {
        bytes[index] = static_cast<uint8_t>(input.sequence >> (index * 8));
      }
      blake2b_update(&sighash, bytes, 4);
    }
    const bool hashed = blake2b_final(&sighash, out_digest);
    secure_zero(hash_prevouts_value, sizeof(hash_prevouts_value));
    secure_zero(hash_sequence_value, sizeof(hash_sequence_value));
    secure_zero(hash_outputs_value, sizeof(hash_outputs_value));
    secure_zero(hash_joinsplits_value, sizeof(hash_joinsplits_value));
    secure_zero(hash_shielded_spends_value, sizeof(hash_shielded_spends_value));
    secure_zero(hash_shielded_outputs_value, sizeof(hash_shielded_outputs_value));
    secure_zero(personal, sizeof(personal));
    return hashed ? ZcashError::Ok : ZcashError::CryptoFailure;
  }

  bool zcash_p2sh_redeem_commits(const uint8_t *script, size_t script_size,
                                 const uint8_t *redeem, size_t redeem_size)
  {
    if (!p2sh_script(script, script_size) ||
        !p2pk_redeem_script(redeem, redeem_size))
    {
      return false;
    }
    uint8_t hash[kRipemd160Size];
    if (!crypto_hash160(redeem, redeem_size, hash))
      return false;
    const bool matches =
        crypto_constant_time_equal(hash, script + 2, kRipemd160Size);
    secure_zero(hash, sizeof(hash));
    return matches;
  }

  ZcashError zcash_parse_review_payload(const uint8_t *data, size_t size,
                                        const ZcashChainParams &chain,
                                        ZcashSigningRequest *out)
  {
    if (data == nullptr || out == nullptr || chain.network_id == nullptr ||
        chain.p2pkh_version == 0 || chain.p2sh_version == 0 ||
        chain.branch_id == 0 || chain.derivation_coin_type == 0)
    {
      return ZcashError::InvalidArgument;
    }
    bool v5 = false;
    const ZcashNetworkPolicy *policy = validated_chain(chain, &v5);
    if (policy == nullptr)
    {
      return ZcashError::Unsupported;
    }
    Cursor cursor = {data, size, 0};
    const uint8_t *magic;
    uint32_t branch_id;
    uint32_t transaction_size;
    if (!read_bytes(&cursor, sizeof(kZcashPayloadMagic), &magic) ||
        magic == nullptr)
    {
      return ZcashError::NonCanonical;
    }
    const bool has_redeem_field =
        memcmp(magic, kZcashPayloadMagicRedeem,
               sizeof(kZcashPayloadMagicRedeem)) == 0;
    if (!has_redeem_field &&
        memcmp(magic, kZcashPayloadMagic, sizeof(kZcashPayloadMagic)) != 0)
    {
      return ZcashError::NonCanonical;
    }
    if (!read_u32(&cursor, &branch_id))
      return ZcashError::Truncated;
    if (branch_id != chain.branch_id)
      return ZcashError::Unsupported;
    if (!read_u32(&cursor, &transaction_size))
      return ZcashError::Truncated;
    if (transaction_size == 0)
      return ZcashError::MissingField;
    if (transaction_size > kZcashMaxTransactionSize)
      return ZcashError::TooLarge;
    const uint8_t *transaction;
    if (!read_bytes(&cursor, transaction_size, &transaction))
    {
      return ZcashError::Truncated;
    }
    TxView view;
    ZcashError result = parse_transaction(transaction, transaction_size, &view, false, v5 ? chain.branch_id : 0);
    if (result != ZcashError::Ok)
      return result;
    if (view.input_count == 0 || view.output_count == 0)
    {
      return ZcashError::MissingField;
    }
    if (view.value_balance != 0 || view.shielded_spend_count != 0 ||
        view.shielded_output_count != 0 || view.joinsplit_count != 0)
    {
      return ZcashError::Unsupported;
    }
    const uint8_t *payload_input_count;
    if (!read_bytes(&cursor, 1, &payload_input_count))
    {
      return ZcashError::Truncated;
    }
    if (*payload_input_count != view.input_count)
    {
      return ZcashError::NonCanonical;
    }
    ZcashSigningRequest parsed = {};
    parsed.chain = chain;
    parsed.has_redeem_field = has_redeem_field;
    parsed.version = view.version;
    parsed.version_group_id = view.version_group_id;
    parsed.lock_time = view.lock_time;
    parsed.expiry_height = view.expiry_height;
    parsed.value_balance = view.value_balance;
    parsed.input_count = static_cast<uint8_t>(view.input_count);
    parsed.output_count = static_cast<uint8_t>(view.output_count);
    for (size_t index = 0; index < view.input_count; ++index)
    {
      ZcashInput &input = parsed.inputs[index];
      uint64_t value;
      const uint8_t *script_size;
      if (!read_u64(&cursor, &value) ||
          !read_bytes(&cursor, 1, &script_size))
      {
        return ZcashError::Truncated;
      }
      if (value > policy->max_zats)
        return ZcashError::InvalidAmount;
      if (*script_size > kZcashMaxScriptSize)
        return ZcashError::Unsupported;
      const uint8_t *script;
      if (!read_bytes(&cursor, *script_size, &script))
      {
        return ZcashError::Truncated;
      }
      const bool prevout_is_p2pkh = p2pkh_script(script, *script_size);
      const bool prevout_is_p2sh = p2sh_script(script, *script_size);
      if (!prevout_is_p2pkh && !prevout_is_p2sh)
        return ZcashError::Unsupported;
      uint32_t account;
      uint32_t address_index;
      const uint8_t *change;
      if (!read_u32(&cursor, &account) || !read_bytes(&cursor, 1, &change) ||
          !read_u32(&cursor, &address_index))
      {
        return ZcashError::Truncated;
      }
      if (has_redeem_field)
      {
        const uint8_t *redeem_size;
        if (!read_bytes(&cursor, 1, &redeem_size))
          return ZcashError::Truncated;
        if (*redeem_size > kZcashMaxRedeemScriptSize)
          return ZcashError::Unsupported;
        if (*redeem_size != 0)
        {
          const uint8_t *redeem;
          if (!read_bytes(&cursor, *redeem_size, &redeem))
            return ZcashError::Truncated;
          memcpy(input.redeem, redeem, *redeem_size);
          input.redeem_size = *redeem_size;
        }
      }
      if (prevout_is_p2pkh && input.redeem_size != 0)
        return ZcashError::NonCanonical;
      if (prevout_is_p2sh)
      {
        if (input.redeem_size == 0)
          return ZcashError::Unsupported;
        if (!zcash_p2sh_redeem_commits(script, *script_size, input.redeem,
                                       input.redeem_size))
        {
          return p2pk_redeem_script(input.redeem, input.redeem_size)
                     ? ZcashError::InvalidArgument
                     : ZcashError::Unsupported;
        }
      }
      if (account >= kHardenedOffset || !zcash_transparent_change_valid(*change) ||
          address_index >= kHardenedOffset)
      {
        return ZcashError::InvalidArgument;
      }
      memcpy(input.previous_txid, view.inputs[index].prevout, 32);
      input.previous_index = static_cast<uint32_t>(
                                 view.inputs[index].prevout[32]) |
                             (static_cast<uint32_t>(view.inputs[index].prevout[33]) << 8) |
                             (static_cast<uint32_t>(view.inputs[index].prevout[34]) << 16) |
                             (static_cast<uint32_t>(view.inputs[index].prevout[35]) << 24);
      input.sequence = view.inputs[index].sequence;
      if (coinbase_prevout(input)) return ZcashError::Unsupported;
      input.value = value;
      input.script_size = *script_size;
      memcpy(input.script, script, *script_size);
      input.account = account;
      input.change = *change;
      input.address_index = address_index;
      if (!add_u64(parsed.input_total, value, &parsed.input_total))
      {
        return ZcashError::InvalidAmount;
      }
    }
    if (cursor.position != cursor.size)
      return ZcashError::NonCanonical;
    for (size_t index = 0; index < parsed.input_count; ++index)
    {
      for (size_t other = index + 1; other < parsed.input_count; ++other)
      {
        if (parsed.inputs[index].previous_index ==
                parsed.inputs[other].previous_index &&
            crypto_constant_time_equal(parsed.inputs[index].previous_txid,
                                       parsed.inputs[other].previous_txid, 32))
        {
          return ZcashError::NonCanonical;
        }
      }
    }
    for (size_t index = 0; index < view.output_count; ++index)
    {
      ZcashOutput &output = parsed.outputs[index];
      if (view.outputs[index].script_size > kZcashMaxScriptSize)
      {
        return ZcashError::Unsupported;
      }
      output.value = view.outputs[index].value;
      output.script_size = static_cast<uint8_t>(view.outputs[index].script_size);
      memcpy(output.script, view.outputs[index].script, output.script_size);
      if (!output_address(chain, output, output.address))
      {
        return ZcashError::Unsupported;
      }
      if (!add_u64(parsed.output_total, output.value, &parsed.output_total))
      {
        return ZcashError::InvalidAmount;
      }
    }
    if (parsed.input_total > policy->max_zats || parsed.input_total < parsed.output_total)
    {
      return ZcashError::InvalidAmount;
    }
    parsed.fee = parsed.input_total - parsed.output_total;
    parsed.estimated_vbytes = estimated_vbytes(parsed);
    if (parsed.estimated_vbytes == 0 ||
        parsed.fee > HEXWALLET_MAX_ZCASH_FEE_ZATS ||
        parsed.fee > HEXWALLET_MAX_ZCASH_FEE_RATE *
                         static_cast<uint64_t>(parsed.estimated_vbytes))
    {
      return ZcashError::FeePolicy;
    }
    if (!crypto_sha256(data, size, parsed.request_hash))
    {
      return ZcashError::CryptoFailure;
    }
    *out = parsed;
    return ZcashError::Ok;
  }

  ZcashError zcash_sign_request(const ZcashSigningRequest &request,
                                const HdPrivateNode &master,
                                uint8_t *out_transaction, size_t *in_out_size)
  {
    SigningOutputGuard output_guard(out_transaction, in_out_size);
    if (out_transaction == nullptr || in_out_size == nullptr ||
        request.input_count == 0 || request.input_count > kZcashMaxInputs ||
        request.output_count == 0 || request.output_count > kZcashMaxOutputs ||
        request.expiry_height >= 500000000UL ||
        request.value_balance != 0 || request.chain.branch_id == 0 ||
        request.chain.derivation_coin_type == 0)
    {
      return ZcashError::InvalidArgument;
    }
    bool v5 = false;
    const ZcashNetworkPolicy *zcash_policy = validated_chain(request.chain, &v5);
    if (zcash_policy == nullptr || request.version != (v5 ? kZcashV5Version : kZcashV4Version) ||
        request.version_group_id != (v5 ? kZcashV5VersionGroupId : kZcashSaplingVersionGroupId))
    {
      return ZcashError::Unsupported;
    }
    for (size_t index = 0; index < request.input_count; ++index)
    {
      for (size_t other = index + 1; other < request.input_count; ++other)
      {
        if (request.inputs[index].previous_index ==
                request.inputs[other].previous_index &&
            crypto_constant_time_equal(request.inputs[index].previous_txid,
                                       request.inputs[other].previous_txid, 32))
        {
          return ZcashError::NonCanonical;
        }
      }
    }
    uint64_t input_total = 0;
    uint64_t output_total = 0;
    for (size_t index = 0; index < request.input_count; ++index)
    {
      const ZcashInput &input = request.inputs[index];
      const bool p2pkh = p2pkh_script(input.script, input.script_size);
      const bool p2sh = p2sh_script(input.script, input.script_size);
      if (coinbase_prevout(input)) return ZcashError::Unsupported;
      if (input.value > zcash_policy->max_zats ||
          (!p2pkh && !p2sh) ||
          (p2pkh && input.redeem_size != 0) ||
          (p2sh && !p2pk_redeem_script(input.redeem, input.redeem_size)) ||
          !add_u64(input_total, input.value, &input_total))
      {
        return ZcashError::WrongWallet;
      }
    }
    for (size_t index = 0; index < request.output_count; ++index)
    {
      const ZcashOutput &output = request.outputs[index];
      // Bind the address used for review to the exact script about to be signed.
      char expected[kAddressTextSize];
      if (output.value > zcash_policy->max_zats ||
          !output_address(request.chain, output, expected) ||
          strncmp(expected, output.address, sizeof(expected)) != 0 ||
          !add_u64(output_total, output.value, &output_total))
      {
        return ZcashError::Unsupported;
      }
    }
    const uint32_t expected_vbytes = estimated_vbytes(request);
    if (input_total > zcash_policy->max_zats || input_total < output_total || input_total != request.input_total ||
        output_total != request.output_total ||
        input_total - output_total != request.fee ||
        expected_vbytes == 0 || request.estimated_vbytes != expected_vbytes ||
        request.fee > HEXWALLET_MAX_ZCASH_FEE_ZATS ||
        request.fee > HEXWALLET_MAX_ZCASH_FEE_RATE *
                          static_cast<uint64_t>(request.estimated_vbytes))
    {
      return ZcashError::FeePolicy;
    }
    SensitiveValue<uint8_t[kMaxReviewSize]> payload;
    size_t unsigned_size, payload_size;
    ZcashError result = serialize_review(request, payload.get(), unsigned_size, payload_size);
    if (result != ZcashError::Ok) return result;
    uint8_t review_hash[kSha256Size];
    if (!crypto_sha256(payload.get(), payload_size, review_hash)) return ZcashError::CryptoFailure;
    if (!crypto_constant_time_equal(review_hash, request.request_hash, sizeof(review_hash)))
      return ZcashError::NonCanonical;
    const uint8_t *unsigned_transaction = payload.get() + kReviewHeaderSize;
    uint8_t signatures[kZcashMaxInputs][kZcashMaxScriptSigSize] = {};
    uint8_t signature_sizes[kZcashMaxInputs] = {};
    uint8_t public_keys[kZcashMaxInputs][kCompressedPublicKeySize] = {};
    for (size_t index = 0; index < request.input_count; ++index)
    {
      uint8_t private_key[kPrivateKeySize];
      if (!derive_and_verify_key(master, request.inputs[index],
                                 request.chain.derivation_coin_type, private_key,
                                 public_keys[index]))
      {
        secure_zero(private_key, sizeof(private_key));
        secure_zero(signatures, sizeof(signatures));
        secure_zero(public_keys, sizeof(public_keys));
        return ZcashError::WrongWallet;
      }
      const uint8_t *script_code = request.inputs[index].script;
      size_t script_code_size = request.inputs[index].script_size;
      if (request.inputs[index].redeem_size != 0)
      {
        script_code = request.inputs[index].redeem;
        script_code_size = request.inputs[index].redeem_size;
      }
      uint8_t digest[kSha256Size];
      result = v5 ? zip244_sighash(request, unsigned_transaction, unsigned_size, index, digest) : zcash_zip243_sighash_v4(
          unsigned_transaction, unsigned_size, script_code, script_code_size,
          static_cast<int32_t>(index), kSighashAll,
          request.inputs[index].value, request.chain.branch_id, digest);
      size_t der_size = sizeof(signatures[index]) - 1;
      if (result == ZcashError::Ok &&
          !secp256k1_sign_der(private_key, digest, signatures[index], &der_size))
      {
        result = ZcashError::CryptoFailure;
      }
      if (result == ZcashError::Ok && der_size > kZcashMaxDerSignatureSize)
      {
        result = ZcashError::BufferTooSmall;
      }
      secure_zero(private_key, sizeof(private_key));
      secure_zero(digest, sizeof(digest));
      if (result != ZcashError::Ok || der_size + 1 > sizeof(signatures[index]))
      {
        secure_zero(signatures, sizeof(signatures));
        secure_zero(public_keys, sizeof(public_keys));
        return result == ZcashError::Ok ? ZcashError::BufferTooSmall : result;
      }
      signatures[index][der_size] = static_cast<uint8_t>(kSighashAll);
      signature_sizes[index] = static_cast<uint8_t>(der_size + 1);
    }
    result = serialize_request(request, signatures, signature_sizes, public_keys,
                               out_transaction, in_out_size);
    secure_zero(signatures, sizeof(signatures));
    secure_zero(signature_sizes, sizeof(signature_sizes));
    secure_zero(public_keys, sizeof(public_keys));
    if (result == ZcashError::Ok && !output_guard.commit()) return ZcashError::BufferTooSmall;
    return result;
  }

  const char *zcash_error_text(ZcashError error)
  {
    switch (error)
    {
    case ZcashError::Ok:
      return "ok";
    case ZcashError::InvalidArgument:
      return "invalid-argument";
    case ZcashError::Truncated:
      return "truncated";
    case ZcashError::NonCanonical:
      return "non-canonical";
    case ZcashError::Unsupported:
      return "unsupported";
    case ZcashError::TooLarge:
      return "too-large";
    case ZcashError::MissingField:
      return "missing-field";
    case ZcashError::DuplicateField:
      return "duplicate-field";
    case ZcashError::WrongWallet:
      return "wrong-wallet";
    case ZcashError::InvalidAmount:
      return "invalid-amount";
    case ZcashError::FeePolicy:
      return "fee-policy";
    case ZcashError::CryptoFailure:
      return "crypto-failure";
    case ZcashError::BufferTooSmall:
      return "buffer-too-small";
    }
    return "unknown";
  }

  void clear_zcash_request(ZcashSigningRequest *request)
  {
    if (request != nullptr)
      secure_zero(request, sizeof(*request));
  }

  bool run_zcash_sighash_self_tests()
  {
    static const char kOfficialTransaction[] =
        "0400008085202f8901"
        "a8c685478265f4c14dada651969c45a65e1aeb8cd6791f2f5bb6a1d9952104d9"
        "01000000"
        "6b483045022100a61e5d557568c2ddc1d9b03a7173c6ce7c996c4daecab007ac8f34bee01e6b9702204d38fdc0bcf2728a69fde78462a10fb45a9baa27873e6a5fc45fb5c76764202a01210365ffea3efa3908918a8b8627724af852fc9b86d7375b103ab0543cf418bcaa7f"
        "feffffff"
        "02"
        "005a6202000000001976a9148132712c3ff19f3a151234616777420a6d7ef22688ac"
        "8b959800000000001976a9145453e4698f02a38abdaa521cd1ff2dee6fac187188ac"
        "29b0040048b00400"
        "0000000000000000"
        "000000";
    static const uint8_t kScriptCode[25] = {
        0x76, 0xa9, 0x14, 0x50, 0x71, 0x73, 0x52, 0x7b, 0x4c, 0x33,
        0x18, 0xa2, 0xae, 0xcd, 0x79, 0x3b, 0xf1, 0xcf, 0xed, 0x70,
        0x59, 0x50, 0xcf, 0x88, 0xac};
    static const uint8_t kExpectedDigest[kSha256Size] = {
        0xf3, 0x14, 0x8f, 0x80, 0xdf, 0xab, 0x5e, 0x57,
        0x3d, 0x5e, 0xdf, 0xe7, 0xa8, 0x50, 0xf5, 0xfd,
        0x39, 0x23, 0x4f, 0x80, 0xb5, 0x42, 0x9d, 0x3a,
        0x57, 0xed, 0xcc, 0x11, 0xe3, 0x4c, 0x58, 0x5b};
    static uint8_t transaction[4096];
    static uint8_t scratch[4096];
    size_t transaction_size = 0;
    bool passed = decode_hex(kOfficialTransaction, transaction,
                             sizeof(transaction), &transaction_size);
    uint8_t digest[kSha256Size] = {};
    passed = passed &&
             zcash_zip243_sighash_v4(transaction, transaction_size, kScriptCode,
                                     sizeof(kScriptCode), 0, kSighashAll,
                                     50000000, 0x76b809bb, digest) ==
                 ZcashError::Ok &&
             crypto_constant_time_equal(digest, kExpectedDigest,
                                        sizeof(kExpectedDigest));
    for (size_t index = 0; index < sizeof(kZip243Vectors) / sizeof(kZip243Vectors[0]); ++index)
    {
      const ZcashSighashVector &vector = kZip243Vectors[index];
      uint8_t vector_digest[kSha256Size] = {};
      passed = passed &&
               zcash_zip243_sighash_v4(
                   vector.transaction, vector.transaction_size,
                   vector.script_code, vector.script_code_size,
                   vector.input_index, vector.hash_type, vector.amount,
                   vector.branch_id, vector_digest) == ZcashError::Ok &&
               crypto_constant_time_equal(vector_digest, vector.digest,
                                          kSha256Size);
      secure_zero(vector_digest, sizeof(vector_digest));
    }
    const ZcashChainParams chain = {
        "zer", 0x1cb8, 0x1cbd, 0x7361707a, 323};
    static const uint8_t kPrevout[36] = {
        0xa8, 0xc6, 0x85, 0x47, 0x82, 0x65, 0xf4, 0xc1,
        0x4d, 0xad, 0xa6, 0x51, 0x96, 0x9c, 0x45, 0xa6,
        0x5e, 0x1a, 0xeb, 0x8c, 0xd6, 0x79, 0x1f, 0x2f,
        0x5b, 0xb6, 0xa1, 0xd9, 0x95, 0x21, 0x04, 0xd9,
        0x01, 0x00, 0x00, 0x00};
    static const uint8_t kOutputA[25] = {
        0x76, 0xa9, 0x14, 0x81, 0x32, 0x71, 0x2c, 0x3f, 0xf1, 0x9f,
        0x3a, 0x15, 0x12, 0x34, 0x61, 0x67, 0x77, 0x42, 0x0a, 0x6d,
        0x7e, 0xf2, 0x26, 0x88, 0xac};
    static const uint8_t kOutputB[25] = {
        0x76, 0xa9, 0x14, 0x54, 0x53, 0xe4, 0x69, 0x8f, 0x02, 0xa3,
        0x8a, 0xbd, 0xaa, 0x52, 0x1c, 0xd1, 0xff, 0x2d, 0xee, 0x6f,
        0xac, 0x18, 0x71, 0x88, 0xac};
    uint8_t unsigned_transaction[256];
    Writer unsigned_writer = {unsigned_transaction,
                              sizeof(unsigned_transaction), 0};
    bool built = write_u32(&unsigned_writer, kZcashV4Version) &&
                 write_u32(&unsigned_writer, kZcashSaplingVersionGroupId) &&
                 write_compact_size(&unsigned_writer, 1) &&
                 write_bytes(&unsigned_writer, kPrevout, sizeof(kPrevout)) &&
                 write_compact_size(&unsigned_writer, 0) &&
                 write_u32(&unsigned_writer, 0xfffffffeU) &&
                 write_compact_size(&unsigned_writer, 2) &&
                 write_u64(&unsigned_writer, 40000000) &&
                 write_compact_size(&unsigned_writer, sizeof(kOutputA)) &&
                 write_bytes(&unsigned_writer, kOutputA, sizeof(kOutputA)) &&
                 write_u64(&unsigned_writer, 9999755) &&
                 write_compact_size(&unsigned_writer, sizeof(kOutputB)) &&
                 write_bytes(&unsigned_writer, kOutputB, sizeof(kOutputB)) &&
                 write_u32(&unsigned_writer, 307241) &&
                 write_u32(&unsigned_writer, 307272) &&
                 write_u64(&unsigned_writer, 0) &&
                 write_compact_size(&unsigned_writer, 0) &&
                 write_compact_size(&unsigned_writer, 0) &&
                 write_compact_size(&unsigned_writer, 0);
    static const uint8_t kP2shScriptCode[kZcashMaxRedeemScriptSize] = {
        0x21, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20, 0xac};
    static const uint8_t kP2shDigest[kSha256Size] = {
        0xaa, 0xbf, 0x33, 0xb8, 0x7a, 0xce, 0xeb, 0xc6,
        0x59, 0xf8, 0xb3, 0x2a, 0x5d, 0xcc, 0xa5, 0x6a,
        0xf5, 0x78, 0xc8, 0xfe, 0x71, 0xae, 0xa0, 0x21,
        0x93, 0xd3, 0x73, 0xd2, 0xd4, 0x36, 0x62, 0xe6};
    uint8_t p2sh_digest[kSha256Size] = {};
    passed = passed && built &&
             zcash_zip243_sighash_v4(unsigned_transaction,
                                     unsigned_writer.position, kP2shScriptCode,
                                     sizeof(kP2shScriptCode), 0, kSighashAll,
                                     50000000, 0x5437f330, // historical ZIP-243 digest fixture
                                     p2sh_digest) == ZcashError::Ok &&
             crypto_constant_time_equal(p2sh_digest, kP2shDigest,
                                        sizeof(kP2shDigest));
    secure_zero(p2sh_digest, sizeof(p2sh_digest));
    static uint8_t payload[4096];
    Writer payload_writer = {payload, sizeof(payload), 0};
    built = built &&
            write_bytes(&payload_writer, kZcashPayloadMagic,
                        sizeof(kZcashPayloadMagic)) &&
            write_u32(&payload_writer, chain.branch_id) &&
            write_u32(&payload_writer,
                      static_cast<uint32_t>(unsigned_writer.position)) &&
            write_bytes(&payload_writer, unsigned_transaction,
                        unsigned_writer.position) &&
            write_compact_size(&payload_writer, 1) &&
            write_u64(&payload_writer, 50000000) &&
            write_compact_size(&payload_writer, sizeof(kScriptCode)) &&
            write_bytes(&payload_writer, kScriptCode, sizeof(kScriptCode)) &&
            write_u32(&payload_writer, 0) &&
            write_bytes(&payload_writer, "\0", 1) &&
            write_u32(&payload_writer, 0);
    const size_t payload_size = payload_writer.position;
    ZcashSigningRequest parsed;
    passed = passed && built && payload_size <= sizeof(payload) &&
             zcash_parse_review_payload(payload, payload_size, chain, &parsed) ==
                 ZcashError::Ok &&
             parsed.input_count == 1 && parsed.output_count == 2 &&
             parsed.input_total == 50000000 && parsed.output_total == 49999755 &&
             parsed.fee == 245 && parsed.estimated_vbytes == 246 &&
             parsed.outputs[0].address[0] == 't' &&
             parsed.outputs[1].address[0] == 't';
    static uint8_t p2sh_script_pubkey[kP2shScriptSize] = {0xa9, 0x14};
    uint8_t redeem_hash[kRipemd160Size] = {};
    bool redeem_ready =
        crypto_hash160(kP2shScriptCode, sizeof(kP2shScriptCode), redeem_hash);
    p2sh_script_pubkey[22] = 0x87;
    memcpy(p2sh_script_pubkey + 2, redeem_hash, sizeof(redeem_hash));
    const auto build_redeem_payload =
        [&](const uint8_t magic[4], const uint8_t *script, size_t script_size,
            const uint8_t *redeem, size_t redeem_size, size_t *out_size)
    {
      Writer writer = {scratch, sizeof(scratch), 0};
      const uint8_t size_byte = static_cast<uint8_t>(redeem_size);
      const bool ok =
          write_bytes(&writer, magic, 4) &&
          write_u32(&writer, chain.branch_id) &&
          write_u32(&writer, static_cast<uint32_t>(unsigned_writer.position)) &&
          write_bytes(&writer, unsigned_transaction, unsigned_writer.position) &&
          write_compact_size(&writer, 1) &&
          write_u64(&writer, 50000000) &&
          write_compact_size(&writer, script_size) &&
          write_bytes(&writer, script, script_size) &&
          write_u32(&writer, 0) &&
          write_bytes(&writer, "\0", 1) &&
          write_u32(&writer, 0) &&
          write_bytes(&writer, &size_byte, 1) &&
          write_bytes(&writer, redeem, redeem_size);
      *out_size = writer.position;
      return ok;
    };
    size_t redeem_payload_size = 0;
    ZcashSigningRequest p2sh_parsed;
    ZcashSigningRequest rejected;
    passed = passed && redeem_ready &&
             build_redeem_payload(kZcashPayloadMagicRedeem, p2sh_script_pubkey,
                                  sizeof(p2sh_script_pubkey), kP2shScriptCode,
                                  sizeof(kP2shScriptCode),
                                  &redeem_payload_size) &&
             zcash_parse_review_payload(scratch, redeem_payload_size, chain,
                                        &p2sh_parsed) == ZcashError::Ok &&
             p2sh_parsed.inputs[0].redeem_size == kZcashMaxRedeemScriptSize &&
             p2sh_parsed.estimated_vbytes == 248;
    clear_zcash_request(&p2sh_parsed);
    size_t probe_size = 0;
    passed = passed && redeem_ready &&
             build_redeem_payload(kZcashPayloadMagic, p2sh_script_pubkey,
                                  sizeof(p2sh_script_pubkey), nullptr, 0,
                                  &probe_size) &&
             zcash_parse_review_payload(scratch, probe_size, chain, &rejected) ==
                 ZcashError::Unsupported;
    uint8_t wrong_redeem[kZcashMaxRedeemScriptSize];
    memcpy(wrong_redeem, kP2shScriptCode, sizeof(wrong_redeem));
    wrong_redeem[5] ^= 0x01;
    passed = passed && redeem_ready &&
             build_redeem_payload(kZcashPayloadMagicRedeem, p2sh_script_pubkey,
                                  sizeof(p2sh_script_pubkey), wrong_redeem,
                                  sizeof(wrong_redeem), &probe_size) &&
             zcash_parse_review_payload(scratch, probe_size, chain, &rejected) ==
                 ZcashError::InvalidArgument;
    secure_zero(wrong_redeem, sizeof(wrong_redeem));
    uint8_t multisig_redeem[kZcashMaxRedeemScriptSize] = {0x51, 0x21};
    passed = passed && redeem_ready &&
             build_redeem_payload(kZcashPayloadMagicRedeem, p2sh_script_pubkey,
                                  sizeof(p2sh_script_pubkey), multisig_redeem,
                                  sizeof(multisig_redeem), &probe_size) &&
             zcash_parse_review_payload(scratch, probe_size, chain, &rejected) ==
                 ZcashError::Unsupported;
    secure_zero(multisig_redeem, sizeof(multisig_redeem));
    passed = passed && redeem_ready &&
             build_redeem_payload(kZcashPayloadMagicRedeem, kScriptCode,
                                  sizeof(kScriptCode), kP2shScriptCode,
                                  sizeof(kP2shScriptCode), &probe_size) &&
             zcash_parse_review_payload(scratch, probe_size, chain, &rejected) ==
                 ZcashError::NonCanonical;
    secure_zero(redeem_hash, sizeof(redeem_hash));
    secure_zero(p2sh_script_pubkey, sizeof(p2sh_script_pubkey));
    {
      uint8_t synthetic_pubkey[kCompressedPublicKeySize] = {0x02};
      for (size_t index = 1; index < kCompressedPublicKeySize; ++index)
        synthetic_pubkey[index] = static_cast<uint8_t>(index);
      uint8_t synthetic_redeem[kZcashMaxRedeemScriptSize] = {0x21};
      memcpy(synthetic_redeem + 1, synthetic_pubkey, sizeof(synthetic_pubkey));
      synthetic_redeem[kZcashMaxRedeemScriptSize - 1] = 0xac;
      uint8_t synthetic_hash[kRipemd160Size] = {};
      uint8_t synthetic_script[kP2shScriptSize] = {0xa9, 0x14};
      synthetic_script[22] = 0x87;
      const bool hashed = crypto_hash160(synthetic_redeem,
                                         sizeof(synthetic_redeem),
                                         synthetic_hash);
      memcpy(synthetic_script + 2, synthetic_hash, sizeof(synthetic_hash));
      passed = passed && hashed &&
               zcash_p2sh_redeem_commits(synthetic_script,
                                         sizeof(synthetic_script),
                                         synthetic_redeem,
                                         sizeof(synthetic_redeem));
      synthetic_redeem[5] ^= 0x01;
      passed = passed && !zcash_p2sh_redeem_commits(synthetic_script,
                                                    sizeof(synthetic_script),
                                                    synthetic_redeem,
                                                    sizeof(synthetic_redeem));
      synthetic_redeem[5] ^= 0x01;
      // A multisig-shaped or truncated script is not a single-key redeem.
      uint8_t multisig_like[kZcashMaxRedeemScriptSize] = {0x51, 0x21};
      passed = passed && !zcash_p2sh_redeem_commits(synthetic_script,
                                                    sizeof(synthetic_script),
                                                    multisig_like,
                                                    sizeof(multisig_like));
      passed = passed && !zcash_p2sh_redeem_commits(synthetic_script,
                                                    sizeof(synthetic_script),
                                                    synthetic_redeem,
                                                    sizeof(synthetic_redeem) - 1);
      // A P2PKH prevout never uses a redeem script.
      passed = passed && !zcash_p2sh_redeem_commits(kScriptCode,
                                                    sizeof(kScriptCode),
                                                    synthetic_redeem,
                                                    sizeof(synthetic_redeem));
      secure_zero(synthetic_redeem, sizeof(synthetic_redeem));
      secure_zero(synthetic_pubkey, sizeof(synthetic_pubkey));
      secure_zero(synthetic_hash, sizeof(synthetic_hash));
      secure_zero(synthetic_script, sizeof(synthetic_script));
      secure_zero(multisig_like, sizeof(multisig_like));
    }
    Writer signed_writer = {scratch, sizeof(scratch), 0};
    built = write_bytes(&signed_writer, kZcashPayloadMagic,
                        sizeof(kZcashPayloadMagic)) &&
            write_u32(&signed_writer, chain.branch_id) &&
            write_u32(&signed_writer, static_cast<uint32_t>(transaction_size)) &&
            write_bytes(&signed_writer, transaction, transaction_size) &&
            write_compact_size(&signed_writer, 1) &&
            write_u64(&signed_writer, 50000000) &&
            write_compact_size(&signed_writer, sizeof(kScriptCode)) &&
            write_bytes(&signed_writer, kScriptCode, sizeof(kScriptCode)) &&
            write_u32(&signed_writer, 0) &&
            write_bytes(&signed_writer, "\0", 1) &&
            write_u32(&signed_writer, 0);
    ZcashSigningRequest signed_parse;
    passed = passed && built &&
             zcash_parse_review_payload(scratch, signed_writer.position,
                                        chain, &signed_parse) ==
                 ZcashError::Unsupported;
    secure_zero(scratch, sizeof(scratch));
    ZcashSigningRequest unused;
    memcpy(scratch, payload, payload_size);
    scratch[0] = 'X';
    passed = passed &&
             zcash_parse_review_payload(scratch, payload_size, chain, &unused) ==
                 ZcashError::NonCanonical;
    secure_zero(scratch, sizeof(scratch));
    ZcashChainParams wrong_branch = chain;
    wrong_branch.branch_id = 0x76b809bb;
    passed = passed &&
             zcash_parse_review_payload(payload, payload_size, wrong_branch,
                                        &unused) == ZcashError::Unsupported;
    passed = passed &&
             zcash_parse_review_payload(payload, payload_size - 1, chain,
                                        &unused) == ZcashError::Truncated;
    memcpy(scratch, payload, payload_size);
    const size_t value_balance_offset =
        sizeof(kZcashPayloadMagic) + 4 + 4 + unsigned_writer.position - 11;
    scratch[value_balance_offset] = 1;
    passed = passed &&
             zcash_parse_review_payload(scratch, payload_size, chain, &unused) ==
                 ZcashError::Unsupported;
    secure_zero(scratch, sizeof(scratch));
    memcpy(scratch, payload, payload_size);
    const size_t input_value_offset =
        sizeof(kZcashPayloadMagic) + 4 + 4 + unsigned_writer.position + 1;
    const uint64_t excessive_value = 100000000ULL;
    for (size_t index = 0; index < 8; ++index)
    {
      scratch[input_value_offset + index] =
          static_cast<uint8_t>(excessive_value >> (index * 8));
    }
    passed = passed &&
             zcash_parse_review_payload(scratch, payload_size, chain, &unused) ==
                 ZcashError::FeePolicy;
    secure_zero(scratch, sizeof(scratch));
    uint8_t oversized_tx[128];
    Writer oversized_writer = {oversized_tx, sizeof(oversized_tx), 0};
    static const uint8_t kOversizedScript[35] = {
        0x6a, 0x21, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
        0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f, 0x20};
    built = write_u32(&oversized_writer, kZcashV4Version) &&
            write_u32(&oversized_writer, kZcashSaplingVersionGroupId) &&
            write_compact_size(&oversized_writer, 1) &&
            write_bytes(&oversized_writer, kPrevout, sizeof(kPrevout)) &&
            write_compact_size(&oversized_writer, 0) &&
            write_u32(&oversized_writer, 0xfffffffeU) &&
            write_compact_size(&oversized_writer, 1) &&
            write_u64(&oversized_writer, 1000) &&
            write_compact_size(&oversized_writer, sizeof(kOversizedScript)) &&
            write_bytes(&oversized_writer, kOversizedScript,
                        sizeof(kOversizedScript)) &&
            write_u32(&oversized_writer, 0) &&
            write_u32(&oversized_writer, 307272) &&
            write_u64(&oversized_writer, 0) &&
            write_compact_size(&oversized_writer, 0) &&
            write_compact_size(&oversized_writer, 0) &&
            write_compact_size(&oversized_writer, 0);
    uint8_t oversized_payload[512];
    Writer oversized_payload_writer = {oversized_payload,
                                       sizeof(oversized_payload), 0};
    built = built &&
            write_bytes(&oversized_payload_writer, kZcashPayloadMagic,
                        sizeof(kZcashPayloadMagic)) &&
            write_u32(&oversized_payload_writer, chain.branch_id) &&
            write_u32(&oversized_payload_writer,
                      static_cast<uint32_t>(oversized_writer.position)) &&
            write_bytes(&oversized_payload_writer, oversized_tx,
                        oversized_writer.position) &&
            write_compact_size(&oversized_payload_writer, 1) &&
            write_u64(&oversized_payload_writer, 50000000) &&
            write_compact_size(&oversized_payload_writer, sizeof(kScriptCode)) &&
            write_bytes(&oversized_payload_writer, kScriptCode,
                        sizeof(kScriptCode)) &&
            write_u32(&oversized_payload_writer, 0) &&
            write_bytes(&oversized_payload_writer, "\0", 1) &&
            write_u32(&oversized_payload_writer, 0);
    passed = passed && built &&
             zcash_parse_review_payload(oversized_payload,
                                        oversized_payload_writer.position,
                                        chain, &unused) ==
                 ZcashError::Unsupported;
    passed = passed &&
             zcash_zip243_sighash_v4(transaction, transaction_size, kScriptCode,
                                     sizeof(kScriptCode), 0, 0x21, 50000000,
                                     0x76b809bb, digest) ==
                 ZcashError::Unsupported;
    passed = passed &&
             zcash_zip243_sighash_v4(transaction, transaction_size - 1,
                                     kScriptCode, sizeof(kScriptCode), 0,
                                     kSighashAll, 50000000, 0x76b809bb,
                                     digest) == ZcashError::Truncated;
    secure_zero(transaction, sizeof(transaction));
    secure_zero(payload, sizeof(payload));
    secure_zero(scratch, sizeof(scratch));
    secure_zero(unsigned_transaction, sizeof(unsigned_transaction));
    secure_zero(oversized_tx, sizeof(oversized_tx));
    secure_zero(oversized_payload, sizeof(oversized_payload));
    secure_zero(digest, sizeof(digest));
    clear_zcash_request(&parsed);
    clear_zcash_request(&signed_parse);
    return passed;
  }

  // Round-trip both transaction versions with the same public test wallet.
  // The host protocol test additionally compares every byte with independent
  // ZIP-243/244 and BIP32/ECDSA implementations.
  static bool verify_test_spend(const ZcashSigningRequest &request,
                                const uint8_t *wire, size_t size,
                                const uint8_t public_key[kCompressedPublicKeySize])
  {
    const bool v5 = request.version == kZcashV5Version;
    TxView view;
    if (parse_transaction(wire, size, &view, true, v5 ? request.chain.branch_id : 0) != ZcashError::Ok ||
        view.input_count != 1 || view.output_count != request.output_count)
      return false;

    const ZcashInput &input = request.inputs[0];
    const uint8_t *tail = input.redeem_size ? input.redeem : public_key;
    const size_t tail_size = input.redeem_size ? input.redeem_size : kCompressedPublicKeySize;
    const uint8_t *script = view.inputs[0].script_sig;
    if (!view.inputs[0].script_sig_size || script[0] < 2 || script[0] > kZcashMaxSignatureSize ||
        1 + script[0] + 1 + tail_size != view.inputs[0].script_sig_size ||
        script[script[0]] != kSighashAll || script[1 + script[0]] != tail_size ||
        !crypto_constant_time_equal(script + 2 + script[0], tail, tail_size))
      return false;

    uint8_t digest[kSha256Size];
    const ZcashError result = v5
        ? zip244_sighash(request, wire, size, 0, digest)
        : zcash_zip243_sighash_v4(wire, size, input.redeem_size ? input.redeem : input.script,
                                  input.redeem_size ? input.redeem_size : input.script_size,
                                  0, kSighashAll, input.value, request.chain.branch_id, digest);
    const bool ok = result == ZcashError::Ok && verify_digest(public_key, digest, script + 1, script[0] - 1);
    secure_zero(digest, sizeof(digest));
    return ok;
  }

  static bool test_transparent_signing(const char *network_id, uint32_t coin_type, bool v5)
  {
    const ZcashNetworkPolicy *policy = find_zcash_network_policy(network_id);
    if (!policy) return false;
    HdPrivateNode master = {};
    for (size_t index = 0; index < kPrivateKeySize; ++index)
    {
      master.private_key[index] = static_cast<uint8_t>(index + 1);
      master.chain_code[index] = static_cast<uint8_t>(0x80 + index);
    }
    const uint32_t path[5] = {
        44U | kHardenedOffset, coin_type | kHardenedOffset, kHardenedOffset, 0, 0};
    HdPrivateNode current = master;
    bool derived = true;
    for (size_t depth = 0; depth < 5; ++depth)
    {
      SensitiveValue<HdPrivateNode> next;
      if (hd_private_derive(&current, path[depth], &next.get()) != WalletError::Ok)
      {
        derived = false;
        secure_zero(&current, sizeof(current));
        break;
      }
      secure_zero(&current, sizeof(current));
      current = next.get();
    }
    uint8_t public_key[kCompressedPublicKeySize] = {};
    uint8_t hash[kRipemd160Size] = {};
    derived = derived &&
              public_key_from_private(current.private_key, public_key) ==
                  WalletError::Ok &&
              crypto_hash160(public_key, sizeof(public_key), hash);
    uint8_t input_script[25] = {0x76, 0xa9, 0x14};
    input_script[23] = 0x88;
    input_script[24] = 0xac;
    memcpy(input_script + 3, hash, sizeof(hash));
    static const uint8_t kSecondScript[25] = {
        0x76, 0xa9, 0x14, 0x54, 0x53, 0xe4, 0x69, 0x8f, 0x02, 0xa3,
        0x8a, 0xbd, 0xaa, 0x52, 0x1c, 0xd1, 0xff, 0x2d, 0xee, 0x6f,
        0xac, 0x18, 0x71, 0x88, 0xac};
    ZcashSigningRequest request = {};
    request.chain = {network_id, 0x1cb8, 0x1cbd, policy->branch_id, coin_type};
    request.version = v5 ? kZcashV5Version : kZcashV4Version;
    request.version_group_id = v5 ? kZcashV5VersionGroupId : kZcashSaplingVersionGroupId;
    request.lock_time = 0;
    request.expiry_height = v5 ? 4000000 : 1000000;
    request.input_count = 1;
    request.output_count = 2;
    request.inputs[0].value = 100000000;
    request.inputs[0].sequence = 0xfffffffeU;
    request.inputs[0].script_size = sizeof(input_script);
    memcpy(request.inputs[0].script, input_script, sizeof(input_script));
    request.outputs[0].value = 40000000;
    request.outputs[0].script_size = sizeof(input_script);
    memcpy(request.outputs[0].script, input_script, sizeof(input_script));
    request.outputs[1].value = 59999000;
    request.outputs[1].script_size = sizeof(kSecondScript);
    memcpy(request.outputs[1].script, kSecondScript, sizeof(kSecondScript));
    static uint8_t signed_transaction[kZcashMaxTransactionSize];
    auto parse = [&]() {
      uint8_t payload[kMaxReviewSize];
      size_t wire_size, payload_size;
      const ZcashChainParams chain = request.chain;
      return serialize_review(request, payload, wire_size, payload_size) == ZcashError::Ok &&
             zcash_parse_review_payload(payload, payload_size, chain, &request) == ZcashError::Ok;
    };
    auto round_trip = [&]() {
      size_t size = sizeof(signed_transaction);
      return parse() && zcash_sign_request(request, master, signed_transaction, &size) == ZcashError::Ok &&
             verify_test_spend(request, signed_transaction, size, public_key);
    };
    auto rejected = [&](ZcashError expected) {
      memset(signed_transaction, 0xa5, sizeof(signed_transaction));
      size_t size = sizeof(signed_transaction);
      if (zcash_sign_request(request, master, signed_transaction, &size) != expected || size != 0)
        return false;
      for (uint8_t byte : signed_transaction)
        if (byte != 0) return false;
      return true;
    };
    bool passed = derived && round_trip();
    if (passed)
    {
      request.outputs[1].address[3] ^= 1;
      passed = rejected(ZcashError::Unsupported);
      request.outputs[1].address[3] ^= 1;
      request.outputs[1].script[3] ^= 1;
      passed = passed && rejected(ZcashError::Unsupported);
      request.outputs[1].script[3] ^= 1;
      request.chain.branch_id ^= 1;
      passed = passed && rejected(ZcashError::Unsupported);
      request.chain.branch_id ^= 1;
      // Preserve the total and fee but redirect one zat between recipients.
      ++request.outputs[0].value;
      --request.outputs[1].value;
      passed = passed && rejected(ZcashError::NonCanonical);
      --request.outputs[0].value;
      ++request.outputs[1].value;
      request.inputs[0].sequence ^= 1;
      passed = passed && rejected(ZcashError::NonCanonical);
      request.inputs[0].sequence ^= 1;
      request.has_redeem_field = true;
      passed = passed && rejected(ZcashError::NonCanonical) && round_trip();
      request.inputs[0].address_index = 1;
      passed = passed && rejected(ZcashError::NonCanonical) && parse() && rejected(ZcashError::WrongWallet);
      request.inputs[0].address_index = 0;
    }
    if (passed)
    {
      ZcashInput &input = request.inputs[0];
      input.redeem[0] = 0x21;
      memcpy(input.redeem + 1, public_key, kCompressedPublicKeySize);
      input.redeem[kZcashMaxRedeemScriptSize - 1] = 0xac;
      input.redeem_size = kZcashMaxRedeemScriptSize;
      input.script[0] = 0xa9;
      input.script[1] = 0x14;
      input.script[22] = 0x87;
      input.script_size = kP2shScriptSize;
      passed = crypto_hash160(input.redeem, input.redeem_size, input.script + 2) && round_trip();
      input.script[5] ^= 1;
      passed = passed && rejected(ZcashError::NonCanonical);
      input.script[5] ^= 1;
      input.redeem_size = 0;
      passed = passed && rejected(ZcashError::WrongWallet);
      input.redeem_size = kZcashMaxRedeemScriptSize;
      input.change = 1;
      passed = passed && parse() && rejected(ZcashError::WrongWallet);
    }
    if (passed)
    {
      request.outputs[1].value = 1;
      request.output_total = 40000001;
      request.fee = 59999999;
      passed = rejected(ZcashError::FeePolicy);
    }
    secure_zero(&master, sizeof(master));
    secure_zero(&current, sizeof(current));
    secure_zero(public_key, sizeof(public_key));
    secure_zero(hash, sizeof(hash));
    secure_zero(input_script, sizeof(input_script));
    secure_zero(signed_transaction, sizeof(signed_transaction));
    clear_zcash_request(&request);
    return passed;
  }

  bool run_zcash_transaction_self_test()
  {
    return test_transparent_signing("zec", 133, true) &&
           test_transparent_signing("zer", 323, false);
  }

}
