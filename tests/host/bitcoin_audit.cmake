# Both Bitcoin audits link the same firmware dependencies and independent fixtures.
set(CMAKE_CXX_STANDARD 17)
get_filename_component(root "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
add_subdirectory("${root}/build/chain-mbedtls" mbedtls EXCLUDE_FROM_ALL)
set(wallet_sources
  CryptoPrimitives.cpp WalletSecurity.cpp UnicodeNormalizer.cpp src/unicode/utf8proc.c WalletEngine.cpp WalletAddresses.cpp
  WalletAltAddresses.cpp WalletNetworks.cpp WalletCatalog.cpp WalletMiningCatalog.cpp
  WalletTokens.cpp Blake2b.cpp Blake256.cpp CryptoExtended.cpp Ed25519.cpp BlsG1.cpp
  Bls12381.cpp base58.cpp local_bech32.cpp local_segwit.cpp keccak256.cpp local_ripemd160.cpp
  Groestl512.cpp ThetaTransaction.cpp ChainCommon.cpp ChainTransaction.cpp
  AeternityTransaction.cpp AlephiumTransaction.cpp Blake3.cpp QuaiTransaction.cpp
  QuantusAccount.cpp QuantusTransaction.cpp
  VeChainTransaction.cpp IconTransaction.cpp PolkadotTransaction.cpp SuiTransaction.cpp
  FilecoinTransaction.cpp TonTransaction.cpp TonCell.cpp DecredTransaction.cpp
  CkbTransaction.cpp ZcashTransaction.cpp CardanoDerivation.cpp CardanoTransaction.cpp
  HiveTransaction.cpp HederaTransaction.cpp SiaTransaction.cpp NemTransaction.cpp
  IcpTransaction.cpp ErgoTransaction.cpp Clvm.cpp ChiaTransaction.cpp BlsG2.cpp
  EvmTransaction.cpp TokenCalldata.cpp CosmosTransaction.cpp StellarTransaction.cpp
  AlgorandTransaction.cpp DashTransaction.cpp NearTransaction.cpp TezosTransaction.cpp
  QrlXmss.cpp QrlOtsJournal.cpp QrlOtsStore.cpp QrlTransaction.cpp QrlV2Transaction.cpp
  MlDsa87.cpp StarknetCrypto.cpp AptosTransaction.cpp StarknetTransaction.cpp
  WalletCustomTokens.cpp WalletCustody.cpp WalletSession.cpp SecureElementPort.cpp
  Se051Apdu.cpp Se051Curves.cpp RandomSource.cpp EinkPanel.cpp QrCode.cpp
  CryptoNoteAddress.cpp CryptoNoteRingCt.cpp CryptoNoteAmounts.cpp CryptoNoteSpend.cpp
  CryptoNoteTransaction.cpp CryptoNoteReview.cpp CryptoNoteBulletproofPlus.cpp)
list(TRANSFORM wallet_sources PREPEND "${root}/")
function(add_bitcoin_audit target)
  add_executable(${target} ${wallet_sources} "${root}/BitcoinTransaction.cpp"
    "${root}/tests/host/chain/platform.cpp" "${target}.cpp")
  target_include_directories(${target} PRIVATE "${root}" "${root}/tests/host"
    "${root}/tests/host/mock" "${root}/tests/host/chain")
  target_compile_definitions(${target} PRIVATE MBEDTLS_ALLOW_PRIVATE_ACCESS
    HEXWALLET_HOST_TEST=1 HEXWALLET_REAL_MBEDTLS=1
    HEXWALLET_ENABLE_LVGL=0 HEXWALLET_BOARD=0 _CRT_SECURE_NO_WARNINGS)
  target_compile_options(${target} PRIVATE /utf-8 /W3)
  target_link_libraries(${target} PRIVATE mbedcrypto bcrypt)
endfunction()
