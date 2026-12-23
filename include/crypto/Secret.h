#pragma once

#include "crypto/Types.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>

// Secret bytes with one way in and one way out (docs/SECRETS.md): a data key, a seed, a private key, a KDF result.

namespace pp::crypto {

/** Zeroes `bytes` with stores the compiler keeps, even just before the memory is freed (sodium_memzero). */
void WipeBytes(std::span<uint8_t> bytes) noexcept;

/**
 * Zeroes all of `bytes`' storage, up to its capacity, then empties it. Copies that its earlier growth left on the heap
 * are out of reach: build secret bytes at their final size.
 */
void WipeWhole(ByteVector& bytes) noexcept;

/**
 * Zeroes all of `text`'s storage, up to its capacity, then empties it. A short text lives inside the string object, and
 * a move leaves its bytes there past a size of zero: a wipe over the size alone misses them.
 */
void WipeWhole(std::string& text) noexcept;

namespace detail {
void FillRandom(std::span<uint8_t> bytes);
bool EqualInConstantTime(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept;
} // namespace detail

/**
 * N secret bytes held inside the object (no heap), such as a 32-byte key.
 *
 * There is no default value: an all-zero key is one anyone knows. A value comes from `Filled`, `Random` or `CopyOf`.
 * A value that has been moved from is unset, not zero: `IsSet()` is false and `View()` is empty, so a function that
 * needs N bytes refuses it. The bytes are wiped at destruction, at assignment and when moved from.
 *
 * Nothing turns it into text or plain bytes: no streaming, no conversion, no copy constructor. `View()` is the one way
 * to the bytes, for the code that uses them; `Copy()` and `CopyOf()` are the one way to a copy.
 */
template <size_t N>
class SecretArray {
  static_assert(N > 0, "a secret has at least one byte");

public:
  SecretArray() = delete;
  SecretArray(const SecretArray&) = delete;
  SecretArray& operator=(const SecretArray&) = delete;
  SecretArray(SecretArray&& other) noexcept : bytes_(other.bytes_), set_(other.set_) { other.Reset(); }
  SecretArray& operator=(SecretArray&& other) noexcept {
    if (this != &other) {
      bytes_ = other.bytes_; // every old byte is overwritten
      set_ = other.set_;
      other.Reset();
    }
    return *this;
  }
  ~SecretArray() { WipeBytes(bytes_); }

  /**
   * The bytes `fill` writes into its span of N bytes, which starts zeroed. Nothing when `fill` returns false: what it
   * wrote is wiped, so a refused derivation never becomes a key.
   */
  template <typename Fill>
    requires std::is_invocable_r_v<bool, Fill&, std::span<uint8_t, N>>
  static std::optional<SecretArray> Filled(Fill&& fill) {
    SecretArray value(Unset{});
    if (!fill(std::span<uint8_t, N>(value.bytes_))) {
      return std::nullopt;
    }
    value.set_ = true;
    return std::optional<SecretArray>(std::move(value));
  }

  /** N bytes from the system's random source. */
  static SecretArray Random() {
    SecretArray value(Unset{});
    detail::FillRandom(value.bytes_);
    value.set_ = true;
    return value;
  }

  /** A copy of `bytes`; nothing unless it is exactly N bytes long. The source stays the caller's to wipe. */
  static std::optional<SecretArray> CopyOf(std::span<const uint8_t> bytes) {
    if (bytes.size() != N) {
      return std::nullopt;
    }
    SecretArray value(Unset{});
    std::copy(bytes.begin(), bytes.end(), value.bytes_.begin());
    value.set_ = true;
    return std::optional<SecretArray>(std::move(value));
  }

  /** Another value with the same bytes (unset if this one is). */
  SecretArray Copy() const {
    SecretArray value(Unset{});
    value.bytes_ = bytes_;
    value.set_ = set_;
    return value;
  }

  /** The bytes, for the code that uses them; empty when unset. */
  std::span<const uint8_t> View() const { return set_ ? std::span<const uint8_t>(bytes_) : std::span<const uint8_t>(); }
  bool IsSet() const { return set_; }
  static constexpr size_t size() { return N; }

  /** Constant time over the bytes. Two unset values are equal; an unset one equals no set one. */
  friend bool operator==(const SecretArray& a, const SecretArray& b) {
    return a.set_ == b.set_ && detail::EqualInConstantTime(a.View(), b.View());
  }
  friend std::ostream& operator<<(std::ostream&, const SecretArray&) = delete;

private:
  struct Unset {};
  explicit SecretArray(Unset) noexcept : bytes_{}, set_(false) {}

  void Reset() noexcept {
    WipeBytes(bytes_);
    set_ = false;
  }

  std::array<uint8_t, N> bytes_;
  bool set_;
};

/**
 * Secret bytes of a length known only at run time, on the heap. Same rules as SecretArray. Its storage is exactly its
 * length (no spare capacity for a wipe to miss), and the length is fixed when it is made. An empty value is unset.
 */
class SecretBytes {
public:
  SecretBytes() = delete;
  SecretBytes(const SecretBytes&) = delete;
  SecretBytes& operator=(const SecretBytes&) = delete;
  SecretBytes(SecretBytes&& other) noexcept
      : data_(std::move(other.data_)), size_(std::exchange(other.size_, size_t{0})) {}
  SecretBytes& operator=(SecretBytes&& other) noexcept;
  ~SecretBytes() { Reset(); }

  /**
   * The `size` bytes `fill` writes into its span, which starts zeroed (a byte it leaves is zero, never an old heap
   * block's). Nothing when `fill` returns false (what it wrote is wiped) or when `size` is 0.
   */
  template <typename Fill>
    requires std::is_invocable_r_v<bool, Fill&, std::span<uint8_t>>
  static std::optional<SecretBytes> Filled(size_t size, Fill&& fill) {
    if (size == 0) {
      return std::nullopt;
    }
    SecretBytes value(size);
    if (!fill(std::span<uint8_t>(value.data_.get(), value.size_))) {
      return std::nullopt;
    }
    return std::optional<SecretBytes>(std::move(value));
  }

  /** `size` bytes from the system's random source (unset when `size` is 0). */
  static SecretBytes Random(size_t size);
  /** A copy of `bytes` (unset when empty). The source stays the caller's to wipe. */
  static SecretBytes CopyOf(std::span<const uint8_t> bytes);
  /** The bytes of `bytes`, which is then wiped over its whole capacity (WipeWhole). Unset when it was empty. */
  static SecretBytes Take(ByteVector&& bytes);

  /** Another value with the same bytes (unset if this one is). */
  SecretBytes Copy() const;

  /** The bytes, for the code that uses them; empty when unset. */
  std::span<const uint8_t> View() const { return {data_.get(), size_}; }
  bool IsSet() const { return size_ != 0; }
  /** The length is not secret. */
  size_t size() const { return size_; }

  /** Constant time over equal lengths; different lengths are unequal at once. */
  friend bool operator==(const SecretBytes& a, const SecretBytes& b) {
    return detail::EqualInConstantTime(a.View(), b.View());
  }
  friend std::ostream& operator<<(std::ostream&, const SecretBytes&) = delete;

private:
  explicit SecretBytes(size_t size);
  void Reset() noexcept;

  std::unique_ptr<uint8_t[]> data_;
  size_t size_ = 0;
};

} // namespace pp::crypto
