// pp::crypto from another project's build: an ML-DSA-65 key pair signs and verifies.

#include "crypto/MlDsa.h"

#include <cstdio>

int main() {
  using pp::crypto::MlDsa;
  const auto keys = MlDsa::GenerateKeyPair();
  if (!keys.isOk()) {
    return 1;
  }
  const pp::crypto::ByteVector message{'p', 'p'};
  const auto signature = MlDsa::Sign(keys.value().secret_key, message);
  if (!signature.isOk()) {
    return 1;
  }
  const auto verified = MlDsa::Verify(keys.value().public_key, message, signature.value());
  if (!verified.isOk() || !verified.value()) {
    return 1;
  }
  std::printf("ML-DSA-65 sign and verify: ok\n");
  return 0;
}
