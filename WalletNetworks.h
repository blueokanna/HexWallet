#ifndef HEXWALLET_NETWORKS_H
#define HEXWALLET_NETWORKS_H

#include <stddef.h>
#include <stdint.h>

#include "WalletAddresses.h"

namespace hexwallet
{
  struct CryptoNoteAddressProfile;

  // Address serialization family. Every branch in `derive_address` and in the
  // catalog capability logic keys off this enum; a network profile may only be
  // marked address-capable after its encoder has been verified against external
  // reference vectors.
  enum class AddressEncoding : uint8_t
  {
    P2pkh,                   // base58check with 1-byte p2pkh/p2sh versions (BTC, LTC, DOGE, DASH, BTG, RVN, VTC, AXE)
    P2shP2wpkh,              // base58check p2sh of witness program (BIP49)
    P2wpkh,                  // bech32 witness v0 (BIP84 / native segwit)
    P2tr,                    // bech32m witness v1 of the BIP86 tweaked x-only key
    Evm,                     // keccak-256 hex 0x... account
    Tron,                    // keccak-256 base58check with 0x41 version
    CryptoNote,              // Monero keccak-reduce standard address
    ZcashTransparent,        // 2-byte-version base58check t1/t3 (ZEC)
    CashAddr,                // CashAddr base32 with poly-mod checksum (BCH, XEC)
    Ed25519Base58,           // ed25519 pubkey base58 (SOL)
    Aeternity,               // "ak_" + base58(ed25519 pubkey || sha256d(pubkey)[0..3]) (AE)
    Ed25519Base32,           // ed25519 pubkey + sha512/256 checksum, base32 no-pad (ALGO)
    Ed25519Blake2bBase58,    // tz1: base58check blake2b-160(ed25519 pubkey) (XTZ)
    Ed25519Blake2b224Bech32, // addr1: bech32 blake2b-224(payment) + blake2b-224(stake) (ADA)
    Bech32Cosmos,            // bech32 hash160(secp256k1) with chain hrp (CRO-native, SEI)
    Bech32Avalanche,         // "X-" bech32 0x00 + hash160(secp256k1) (AVAX X/P)
    KaspaBech32,             // custom bech32, x-only secp256k1 pubkey (KAS)
    Blake2bBase32Filecoin,   // base32(0x01 + blake2b-160(secp256k1 pubkey)) (FIL)
    Blake2bBase58Ergo,       // base58check(0x01 + blake2b-256(secp256k1 pubkey)) (ERG)
    Bech32mBlsChia,          // bech32m(blake3-tree-hash puzzle of BLS12-381 G1 key) (XCH)
    QrlXmss,                 // QRL: XMSS-SHAKE256 root committed by sha256 (QRL)
    StellarStrKey,           // G address: Ed25519 + CRC16-XModem, base32
    NearImplicit,            // lowercase hex Ed25519 public key (64 characters)
    Ripple,                  // classic r-address: 0x00 + hash160, Ripple base58
    VeChainAddress,          // 0x + keccak256(uncompressed pubkey)[12..31] (VET)
    IconAddress,             // hx + sha3-256(uncompressed pubkey)[12..31] (ICX)
    Ss58Ed25519,             // Substrate SS58 of a 32-byte Ed25519 key (DOT/KSM)
    SuiEd25519,              // 0x + BLAKE2b-256(0x00 || Ed25519 public key)
    AptosEd25519,            // 0x + SHA3-256(Ed25519 public key || 0x00) (APT)
    TonAddress,              // TON wallet v4R2 user-friendly address (TON)
    DecredAddress,           // base58check with 2-byte version + BLAKE-256d (DCR)
    CkbAddress,              // bech32 short address of SECP256K1/blake160 (CKB)
    GraphenePubkey,          // "STM" + base58(pubkey || RIPEMD160(pubkey)[:4]) (HIVE)
    IcpPrincipal,            // SHA-224(pubkey) || 0x02 as base32 text (ICP)
    HederaKeyAlias,          // 0.0.<DER Ed25519 public key>; numeric IDs require node lookup
    SiaV2,                  // checksummed PolicyPublicKey hash (Sia v2)
    Nem,                    // NEM mainnet Keccak-Ed25519 account
    IcpLedgerAccount,       // default ICP ledger account identifier (32-byte CRC/hash)
    QrlMlDsa,               // QRL v2: SHAKE256(010000 || ML-DSA-87 pk), 'Q' + 128 hex
    StarknetKey,            // Starknet: 0x + 64 hex x-coordinate of grindKey(BIP32 child) * G
    P2pkhGroestl,           // base58check p2pkh whose checksum is Grøstl-512 twice (GRS)
    AlephiumP2pkh,          // Base58(0x00 || BLAKE2b-256(compressed SEC1 key))
    QuaiCyprus1,
    QuantusMlDsa87,
  };

  // BIP32-style derivation policy per network. `derive_address` selects the path
  // builder from this enum. Ed25519 networks use SLIP-0010 (hardened only);
  // Chia uses EIP-2333 Lamport/HKDF derivation from the BIP39 seed.
  enum class DerivationStyle : uint8_t
  {
    Bip44,            // m/purpose'/coin'/account'/change/index (secp256k1)
    AllHardenedBip44, // m/44'/coin'/account'/change'/index' (SLIP-0010 ed25519)
    SolanaBip44,      // m/44'/501'/account'/0'/index' (SLIP-0010 ed25519)
    CardanoBip1852,   // CIP-0003 Ledger master + BIP32-Ed25519 m/1852'/1815'/account'/role/index
    ChiaEip2333,      // EIP-2333 master + [12381,8444,0,index]
    QrlXmss,          // BIP39 seed -> SHAKE-256 -> XMSS(sk_seed, pub_seed); no BIP32 path
    StellarSep5,      // m/44'/148'/index'; account/change API selectors must be zero
    NearSlip10,       // m/44'/397'/index'; account/change API selectors must be zero
  };

  struct NetworkProfile
  {
    const char *id;
    const char *symbol;
    const char *name;
    uint32_t slip44_coin_type;
    uint32_t derivation_coin_type;
    uint32_t bip_purpose;
    DerivationStyle derivation;
    AddressEncoding encoding;
    UtxoAddressProfile utxo;    // 1-byte-version UTXO parameters (P2pkh family)
    uint8_t account_version;    // TRON 0x41, CryptoNote network prefix
    uint32_t evm_chain_id;      // EVM networks; 0 otherwise
    uint16_t alt_p2pkh_version; // ZcashTransparent 2-byte p2pkh (t1)
    uint16_t alt_p2sh_version;  // ZcashTransparent 2-byte p2sh (t3)
    const char *alt_hrp;        // cashaddr prefix / cosmos hrp / avalanche hrp
    uint16_t cryptonote_integrated_prefix;
    uint16_t cryptonote_subaddress_prefix;
    bool explicit_only_derivation;
    uint32_t ton_wallet_id;
    // Optional 64-bit CryptoNote profile. Monero keep their prefixes in
    // the legacy fields above; Ryo, Zano and similar chains carry three-byte
    // varint prefixes here because they do not fit in a uint16_t.
    const CryptoNoteAddressProfile *cryptonote_profile;
  };

  extern const NetworkProfile kNetworkProfiles[];
  extern const size_t kNetworkProfileCount;

  // Transaction signing policy.  Deliberately separate from NetworkProfile so an
  // address profile can never imply a signing capability: a network may be
  // signed only when it has an explicit row here.
  constexpr uint32_t kBitcoinGoldForkId = 79; // BTCGPU v0.17.3, src/script/interpreter.h
  enum class SighashFamily : uint8_t
  {
    None = 0,    // no transaction signing
    Bitcoin,     // legacy sighash for P2PKH inputs, BIP143 for witness inputs
    ForkId,      // BIP143 preimage with SIGHASH_FORKID (0x41) plus fork id bits
    ZcashZip243, // Zcash Overwinter/Sapling v4 BLAKE2b-256 with branch id
    // Groestlcoin: the Bitcoin legacy preimage byte for byte, but the digest is
    // a SINGLE SHA-256. Groestlcoin Core's HashWriter::GetHash() finalises once
    // (the second round is commented out in src/hash.h), which is also why a
    // transaction id there is SHA256(raw) rather than SHA256d(raw). There is no
    // SIGHASH_FORKID on this chain. Groestl-512 is used for the address
    // checksum and the block hash, NOT for the signature hash.
    GroestlLegacy,
    ZcashZip244, // transparent v5 transaction signatures
  };

  // True for the families whose signature hash is the pre-BIP143 transaction
  // serialisation. Their only difference is the final hash function.
  inline bool sighash_family_is_legacy(SighashFamily family)
  {
    return family == SighashFamily::Bitcoin ||
           family == SighashFamily::GroestlLegacy;
  }

  struct NetworkSigningPolicy
  {
    const char *network_id;
    SighashFamily family;
    uint32_t fork_id;
  };

  extern const NetworkSigningPolicy kNetworkSigningPolicies[];
  extern const size_t kNetworkSigningPolicyCount;
  const NetworkSigningPolicy *find_network_signing_policy(const char *network_id);
  struct ZcashNetworkPolicy
  {
    const char *network_id;
    uint32_t branch_id;
    uint64_t max_zats;
  };

  extern const ZcashNetworkPolicy kZcashNetworkPolicies[];
  extern const size_t kZcashNetworkPolicyCount;
  const ZcashNetworkPolicy *find_zcash_network_policy(const char *network_id);

  // Only advertise BIP44 branches that the transparent signer can spend from.
  constexpr bool zcash_transparent_change_valid(uint32_t change)
  {
    return change == 0 || change == 1;
  }

  const NetworkProfile *find_network_profile(const char *id);
  bool network_supports_token_accounts(const NetworkProfile &network);
  bool network_supports_eip1559(const NetworkProfile &network);
  bool network_supports_eip2930(const NetworkProfile &network);
  bool run_network_profile_self_tests();

} // namespace hexwallet

#endif
