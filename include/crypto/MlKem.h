#pragma once

#include "crypto/Secret.h"
#include "crypto/Types.h"

#include "common/Error.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace pp::crypto {

/** ML-KEM-768 (FIPS 203) via vendored mlkem-native. */
inline constexpr size_t kMlKem768PublicKeyBytes = 1184;
inline constexpr size_t kMlKem768CiphertextBytes = 1088;
inline constexpr size_t kMlKem768SharedSecretBytes = 32;
inline constexpr size_t kMlKem768PrivateKeyBytes = 2400;
/** FIPS 203 ML-KEM.KeyGen_Internal coins length (2 × SYMBYTES). */
inline constexpr size_t kMlKem768KeygenCoinsBytes = 64;

struct MlKemKeyPair {
  ByteVector public_key;
  ByteVector private_key;
};

struct MlKemEncapResult {
  ByteVector shared_secret;
  ByteVector ciphertext;
};

/** A key pair whose private key is held as secret bytes (docs/SECRETS.md): wiped when it goes. */
struct MlKemSecretKeyPair {
  ByteVector public_key;
  SecretBytes private_key;
};

/** An encapsulation whose shared secret is held as secret bytes (docs/SECRETS.md). */
struct MlKemSecretEncap {
  SecretArray<kMlKem768SharedSecretBytes> shared_secret;
  ByteVector ciphertext;
};

class MlKem {
public:
  static Roe<MlKemKeyPair> GenerateKeyPair();
  /** Deterministic KeyGen_Internal from 64-byte coins. */
  static Roe<MlKemKeyPair> GenerateKeyPairFromSeed(const ByteVector& coins);
  static Roe<MlKemEncapResult> Encapsulate(const ByteVector& peer_public_key);
  static Roe<ByteVector> Decapsulate(const ByteVector& private_key, const ByteVector& ciphertext);

  // The same three with the secret held as SecretBytes / SecretArray (docs/SECRETS.md): a call that gives a secret
  // back is named for it, so no call's result changes with the form of its arguments. Each byte is the same as the
  // call above gives.
  /** GenerateKeyPair, with the private key as secret bytes. */
  static Roe<MlKemSecretKeyPair> GenerateSecretKeyPair();
  /** Encapsulate, with the shared secret as secret bytes. */
  static Roe<MlKemSecretEncap> EncapsulateSecret(std::span<const uint8_t> peer_public_key);
  /** Decapsulate from a private key's View(), with the shared secret as secret bytes. */
  static Roe<SecretArray<kMlKem768SharedSecretBytes>> DecapsulateSecret(std::span<const uint8_t> private_key,
                                                                        std::span<const uint8_t> ciphertext);
};

} // namespace pp::crypto
