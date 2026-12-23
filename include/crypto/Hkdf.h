#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace pp::crypto {

/** HKDF-SHA256's longest output: 255 blocks of 32 bytes (RFC 5869 § 2.3). */
inline constexpr size_t kHkdfSha256MaxOutBytes = 255 * 32;

/**
 * HKDF-SHA256 (RFC 5869): extract a pseudorandom key from `ikm` under `salt` (an empty salt is 32 zero bytes, as the
 * RFC says), then expand it with `info` into exactly `out.size()` bytes. The registry's KDF `hkdf-sha256`
 * (crypto/AlgId.h). Over BoringSSL; the bytes are libsodium's `crypto_kdf_hkdf_sha256_extract` + `_expand`.
 *
 * The caller owns `out`, so a key can live in a std::array the caller wipes, with no copy on the heap. False, with
 * `out` zeroed, when `ikm` is empty (a key from no secret is one anyone can compute: a caller's bug, not a use), when
 * `out` is empty or longer than kHkdfSha256MaxOutBytes, or when it overlaps `salt`, `ikm` or `info` (the inputs are
 * read while `out` is written, so an overlap is refused rather than read half written). The buffers it holds (the
 * pseudorandom key, each expand block and the HMAC state) are wiped before it returns; BoringSSL's own stack frames
 * are not (HMAC_Init_ex leaves padded copies of the key on its stack).
 */
bool HkdfSha256(std::span<const uint8_t> salt, std::span<const uint8_t> ikm, std::span<const uint8_t> info,
                std::span<uint8_t> out);

} // namespace pp::crypto
