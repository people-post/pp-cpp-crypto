#include "crypto/Sha256.h"

#include <openssl/mem.h>
#include <openssl/sha.h>

namespace pp::crypto {

static_assert(sizeof(SHA256_CTX) <= Sha256::kStateBytes);
static_assert(alignof(SHA256_CTX) <= 16);

namespace {
SHA256_CTX* Ctx(unsigned char* state) {
  return reinterpret_cast<SHA256_CTX*>(state);
}
} // namespace

Sha256::Sha256() {
  SHA256_Init(Ctx(state_));
}

Sha256::~Sha256() {
  OPENSSL_cleanse(state_, sizeof(state_));
}

Sha256& Sha256::Update(const std::span<const uint8_t> data) {
  if (!data.empty()) {
    SHA256_Update(Ctx(state_), data.data(), data.size());
  }
  return *this;
}

Sha256::Digest Sha256::Final() {
  Digest digest{};
  SHA256_Final(digest.data(), Ctx(state_));
  OPENSSL_cleanse(state_, sizeof(state_));
  SHA256_Init(Ctx(state_));
  return digest;
}

Sha256::Digest Sha256::Hash(const std::span<const uint8_t> data) {
  Digest digest{};
  SHA256(data.data(), data.size(), digest.data());
  return digest;
}

} // namespace pp::crypto
