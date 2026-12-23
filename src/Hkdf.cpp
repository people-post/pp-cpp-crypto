#include "crypto/Hkdf.h"

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>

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

} // namespace

bool HkdfSha256(std::span<const uint8_t> salt, std::span<const uint8_t> ikm, std::span<const uint8_t> info,
                std::span<uint8_t> out) {
  if (out.empty()) {
    return false;
  }
  if (out.size() > kHkdfSha256MaxOutBytes || Overlaps(salt, out) || Overlaps(ikm, out) || Overlaps(info, out)) {
    OPENSSL_cleanse(out.data(), out.size());
    return false;
  }
  // Extract and expand by hand rather than BoringSSL's HKDF(), which leaves the pseudorandom key on its stack.
  uint8_t prk[EVP_MAX_MD_SIZE];
  size_t prk_len = 0;
  const bool ok = HKDF_extract(prk, &prk_len, EVP_sha256(), ikm.data(), ikm.size(), salt.data(), salt.size()) == 1 &&
                  HKDF_expand(out.data(), out.size(), EVP_sha256(), prk, prk_len, info.data(), info.size()) == 1;
  OPENSSL_cleanse(prk, sizeof(prk));
  if (!ok) {
    OPENSSL_cleanse(out.data(), out.size());
    return false;
  }
  return true;
}

} // namespace pp::crypto
