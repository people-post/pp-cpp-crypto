#include "crypto/Hkdf.h"

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/sha.h>

#include <algorithm>
#include <functional>

namespace pp::crypto {

namespace {

bool Overlaps(std::span<const uint8_t> input, std::span<uint8_t> out) {
  if (input.empty()) {
    return false;
  }
  const std::less<const uint8_t*> before;
  const uint8_t* out_begin = out.data();
  const uint8_t* out_end = out.data() + out.size();
  return before(input.data(), out_end) && before(out_begin, input.data() + input.size());
}

/**
 * RFC 5869 § 2.3's expand by hand. BoringSSL's HKDF_expand leaves its last block on its stack, and when `out` ends
 * inside that block the rest is key-derived bytes nobody asked for. Here the block and the HMAC state (keyed with
 * `prk`) are wiped before it returns.
 */
bool Expand(std::span<const uint8_t> prk, std::span<const uint8_t> info, std::span<uint8_t> out) {
  HMAC_CTX ctx;
  HMAC_CTX_init(&ctx);
  uint8_t block[SHA256_DIGEST_LENGTH];
  unsigned int block_len = 0; // T(0) is empty
  bool ok = HMAC_Init_ex(&ctx, prk.data(), prk.size(), EVP_sha256(), nullptr) == 1;
  size_t done = 0;
  // At most 255 blocks (kHkdfSha256MaxOutBytes), so the one-byte counter never wraps inside the loop.
  for (uint8_t counter = 1; ok && done < out.size(); ++counter) {
    ok = (counter == 1 || HMAC_Init_ex(&ctx, nullptr, 0, nullptr, nullptr) == 1) &&
         HMAC_Update(&ctx, block, block_len) == 1 && HMAC_Update(&ctx, info.data(), info.size()) == 1 &&
         HMAC_Update(&ctx, &counter, 1) == 1 && HMAC_Final(&ctx, block, &block_len) == 1 && block_len == sizeof(block);
    if (ok) {
      const size_t take = std::min(out.size() - done, sizeof(block));
      std::copy_n(block, take, out.begin() + static_cast<std::ptrdiff_t>(done));
      done += take;
    }
  }
  OPENSSL_cleanse(block, sizeof(block));
  HMAC_CTX_cleanup(&ctx);
  return ok;
}

} // namespace

bool HkdfSha256(std::span<const uint8_t> salt, std::span<const uint8_t> ikm, std::span<const uint8_t> info,
                std::span<uint8_t> out) {
  if (out.empty()) {
    return false;
  }
  if (ikm.empty() || out.size() > kHkdfSha256MaxOutBytes || Overlaps(salt, out) || Overlaps(ikm, out) ||
      Overlaps(info, out)) {
    OPENSSL_cleanse(out.data(), out.size());
    return false;
  }
  // Extract and expand in steps rather than BoringSSL's HKDF(), which leaves the pseudorandom key on its stack.
  uint8_t prk[EVP_MAX_MD_SIZE];
  size_t prk_len = 0;
  const bool ok = HKDF_extract(prk, &prk_len, EVP_sha256(), ikm.data(), ikm.size(), salt.data(), salt.size()) == 1 &&
                  Expand(std::span<const uint8_t>(prk, prk_len), info, out);
  OPENSSL_cleanse(prk, sizeof(prk));
  if (!ok) {
    OPENSSL_cleanse(out.data(), out.size());
    return false;
  }
  return true;
}

} // namespace pp::crypto
