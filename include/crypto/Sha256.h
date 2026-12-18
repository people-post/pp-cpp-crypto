#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace pp::crypto {

/**
 * SHA-256 (FIPS 180-4), fed in pieces. Over BoringSSL, whose SHA-256 uses the CPU's SHA extensions where it has them
 * (x86 SHA-NI, ARMv8 crypto): several times libsodium's portable `crypto_hash_sha256`, with the same digests. For
 * hashing many bytes, such as a store's 1 MiB leaves: a prefix and a chunk go in as two Update() calls, no copy.
 *
 * Not thread-safe; copy it to fork a midstate. The state is wiped on destruction and by Final().
 */
class Sha256 {
public:
  static constexpr size_t kBytes = 32;
  using Digest = std::array<uint8_t, kBytes>;

  Sha256();
  ~Sha256();
  Sha256(const Sha256&) = default;
  Sha256& operator=(const Sha256&) = default;

  Sha256& Update(std::span<const uint8_t> data);
  /** The digest of everything given since construction or the last Final(); the hasher starts afresh after. */
  Digest Final();

  /** One message at once. */
  static Digest Hash(std::span<const uint8_t> data);

  /** Room for BoringSSL's SHA256_CTX (checked where it is defined). */
  static constexpr size_t kStateBytes = 128;

private:
  alignas(16) unsigned char state_[kStateBytes];
};

} // namespace pp::crypto
