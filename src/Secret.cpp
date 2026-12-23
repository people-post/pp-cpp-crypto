#include "crypto/Secret.h"

#include "crypto/SodiumUtil.h"

#include <sodium.h>

namespace pp::crypto {

void WipeBytes(std::span<uint8_t> bytes) noexcept {
  if (!bytes.empty()) {
    sodium_memzero(bytes.data(), bytes.size());
  }
}

void WipeWhole(ByteVector& bytes) noexcept {
  bytes.resize(bytes.capacity()); // within capacity: no reallocation, so nothing to throw
  WipeBytes(bytes);
  bytes.clear();
}

void WipeWhole(std::string& text) noexcept {
  text.resize(text.capacity()); // within capacity: no reallocation, so nothing to throw
  WipeBytes(std::span<uint8_t>(reinterpret_cast<uint8_t*>(text.data()), text.size()));
  text.clear();
}

namespace detail {

void FillRandom(std::span<uint8_t> bytes) {
  if (bytes.empty()) {
    return; // libsodium declares the pointer non-null, and an empty span may have none
  }
  EnsureSodiumInit();
  randombytes_buf(bytes.data(), bytes.size());
}

bool EqualInConstantTime(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  return a.empty() || sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

} // namespace detail

// Zeroed: bytes a fill leaves unwritten are zero, not what the heap block held before.
SecretBytes::SecretBytes(size_t size) : data_(size == 0 ? nullptr : new uint8_t[size]()), size_(size) {}

SecretBytes& SecretBytes::operator=(SecretBytes&& other) noexcept {
  if (this != &other) {
    Reset(); // the old bytes go before the new ones arrive
    data_ = std::move(other.data_);
    size_ = std::exchange(other.size_, size_t{0});
  }
  return *this;
}

void SecretBytes::Reset() noexcept {
  WipeBytes(std::span<uint8_t>(data_.get(), size_));
  data_.reset();
  size_ = 0;
}

SecretBytes SecretBytes::Random(size_t size) {
  SecretBytes value(size);
  detail::FillRandom(std::span<uint8_t>(value.data_.get(), value.size_));
  return value;
}

SecretBytes SecretBytes::CopyOf(std::span<const uint8_t> bytes) {
  SecretBytes value(bytes.size());
  std::copy(bytes.begin(), bytes.end(), value.data_.get());
  return value;
}

SecretBytes SecretBytes::Take(ByteVector&& bytes) {
  try {
    SecretBytes value = CopyOf(bytes);
    WipeWhole(bytes);
    return value;
  } catch (...) {
    WipeWhole(bytes); // a failed allocation still leaves no secret in the caller's vector
    throw;
  }
}

SecretBytes SecretBytes::Copy() const {
  return CopyOf(View());
}

} // namespace pp::crypto
